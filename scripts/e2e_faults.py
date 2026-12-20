#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""How an emulator test step ended, read from the logs it added (Task 6d, Task 7; director decisions 6 §4, §5).

`classify` reads the lines of the device log (`adb logcat -b main -b system -b crash -b events`, and in stress mode
the kernel log, `su 0 dmesg`) that one step added. They come either from two snapshots taken before and after the
step (`--before`, `--after`: the lines of the later one not in the earlier one), or (Task 7, n-2 and o-3) from one
log streamed for the whole job (`--stream FILE --start N --end M`: the complete lines between two byte offsets; the
steps' windows follow each other, so the lines written between two steps are read too). Then:

- a **fault** is a fault of one of the app's own processes, the package itself (`main`) or `<package>:<suffix>`
  (`analyzer`; on Android 14+ the isolated one is named `<package>:analyzer:<service class>`; and `scan`, the camera
  capture of Plan 5c Task 21b, `<package>:scan`), of one of four kinds:
  `crash` (a Java crash), `signal` (a fatal signal, tombstone or debuggerd report), `anr`, and `kill` (Task 7): a
  process instance that died with none of the other three, no kill by ActivityManager (`Killing <pid>:` or `am_kill`)
  and no low-memory kill evidence, which is how a process that kills itself (`Process.killProcess`) or is killed by its
  own watchdog ends. Every pattern is anchored to the package name, so another app whose name starts the same way (the
  e2e target app) or the image's own crash loops never count. Faults are counted per process and kind as the number of
  process instances (pids) that faulted;
- a test that faults a process on purpose declares it first in the EgtKorinE2E log
  (`e2e-declared-fault process=<main|analyzer|scan> kind=<crash|signal|anr|kill> count=<n> what=<text>`). Per process
  and kind, every fault found must come **after** a declaration with a count left (n-3, o-2), and every declared
  count must be used: an undeclared fault, a fault of another kind or process, a fault before its declaration, and
  a declared fault that did not happen are all red. A declaration may carry `min=<m>` (director decisions-7 §44.2:
  a freshly written file that kills the analyzer is read once more when its first read fell in the racy window): then
  at most `count` faults and at least `m` of them;
- a run that did not pass is green only if it died by a declared `kill` of `main` (the kill between saving and
  alerting, Task 7), with no other fault;
- **killed** (stress mode only) is a run whose instrumentation reports the process gone, with no fault, and with
  low-memory kill evidence naming the app's **main** process (an lmkd or low-memory-killer line, an ActivityManager
  or `am_kill` line with a low-memory reason, or a kernel line naming one of the main process's pids). Without the
  kernel log on the image, every death is red. A death with no evidence is always red.

Pids are mapped to the app's processes from the process starts and deaths of the whole log up to the step's end.
A fault line that carries a process name is attributed by that name (director decisions 6 §13): the name in libc's
«Fatal signal … pid N (name)» and the command line in debuggerd's «>>> cmdline <<<». The name the system prints may
be cut (the last 15 characters of an app process's name, as in «pid 6379 (AnalyzerService)», the isolated analyzer
of push run 48846651633; the first 15 of a native daemon's, as in «android.hardwar»). It is **ours** when it is one
of the app's process names or a tail of at least 8 characters of one (red whatever the pid), **another process's**
when it is neither a head nor a tail of one of them (not ours, even on a pid that was ours: 37.2's UWB HAL crash
loop on reused pids), and otherwise it cannot be told apart from ours (a head cut such as «io.github.egt17», which
the e2e target's name shares, or a tail shorter than 8 characters): then, as for a line with no name, the pid
decides. A name that is no process's own is no name: a placeholder
(bionic's «<unknown>», debuggerd's «>>> <unknown> <<<», «<pre-initialized>»), the zygote's or an unspecialised
process's («zygote64», «usap64», «app_process64», «main»), or text no process is named (spaces, brackets): a crash of
ours before or while it is specialised, or with its memory too broken to read its name, prints exactly these. A pid
reused within the log stays mapped to the app's (n-1), so a line with no readable name fails closed, even next to
another process's named lines on the same pid (review of 27+28 m1), with one exception (director decisions 6 §18):
tombstoned's «received crash request for pid N» is never attributed alone. N is the crashing thread's id, which is
the process's pid only for its main thread (34's declared analyzer crash: N was a binder thread of the analyzer, on
a number that had been main's pid). The line takes the name and pid of its crash's header within PAIR_LINES after it:
debuggerd's «pid: P, tid: T, name: … >>> cmdline <<<», with N as P or T. Only forward (Task 29 review m1): debuggerd
writes its header after tombstoned's line of the same crash, so a header before it is another, earlier crash (libc's
«Fatal signal» comes before tombstoned's line, and is attributed by its own name). Ours ⇒ that process's fault on pid P (the same fault as the header's own lines); only another process's
headers ⇒ not ours (37.2's UWB HAL on reused pids); no header, or one with no readable name ⇒ the pid rule on N, red
when N was ours. A line that names one of the app's processes is labelled by that name, not by what the pid was last
(review m2).

The pid map starts again at a reboot of the device: after `adb reboot` the job writes the line
«e2e-faults: device rebooted, pid map reset» into the streamed log, and the lines after it are read with the processes
started after it only (review m3: boot daemons reuse the pids the app had).

A death ActivityManager caused (`Killing <pid>:`, `am_kill`) is not a `kill` fault only for a listed reason (Task 7
review m5; lmkd's kills always explain one): a low-memory one, or one of the system's own (`isolated not needed`, `stop <package>`, `finished inst`, `remove task`,
a revoked permission, a cached or empty process trimmed). Any other reason (`excessive cpu`, ...) leaves the death a
fault, reported with ActivityManager's line.

Exit status: 0 green, 1 red, 3 killed (2 is a usage error). The lines each verdict rests on are printed.

`buffers` reads `adb logcat -b <buffer> -g` outputs on stdin and exits 1 unless every buffer is at least the size
asked for (review 2 m-f: a buffer that rotates within a run loses fault lines).
"""
import argparse
import re
import sys

GREEN, RED, KILLED = 0, 1, 3
LISTED = 50
KINDS = ("crash", "signal", "anr", "kill")
MARKER = re.compile(r"EgtKorinE2E\s*:.*\be2e-declared-fault process=([a-z][a-z0-9_]*) kind=(crash|signal|anr|kill)"
                    r" count=(\d+)\b(?: min=(\d+)\b)?")
UNITS = {"b": 1, "kb": 1024, "kib": 1024, "mb": 1024**2, "mib": 1024**2, "gb": 1024**3, "gib": 1024**3}
RING = re.compile(r"^\s*(\w+): ring buffer is ([\d.]+)\s*([KMG]?i?B|[KMG]?b)\b", re.IGNORECASE)


class Patterns:
    """The package-anchored patterns. `{proc}` is the package, optionally `:suffix`, never a longer package name."""

    def __init__(self, package):
        pkg = re.escape(package)
        # The package, or one of its processes: `<package>:<name>`, and for an isolated process on Android 14+
        # `<package>:<name>:<service class>` (push run 48739766636: `…:analyzer:….analyzer.FileAnalyzerService`).
        proc = r"(%s(?::[A-Za-z0-9_]+(?::[A-Za-z0-9_.$]+)?)?)" % pkg
        self.package = package
        # Process starts: pid -> process name.
        self.start = re.compile(r"\bStart proc (\d+):%s/" % proc)
        self.proc_start_event = re.compile(r"\bam_proc_start\s*:\s*\[\d+,(\d+),\d+,%s," % proc)
        self.died = re.compile(r"\bProcess %s \(pid (\d+)\) has died" % proc)
        self.died_event = re.compile(r"\bam_proc_died\s*:\s*\[\d+,(\d+),%s[,\]]" % proc)
        # ActivityManager's own kills (unbind of an isolated process, force stop at the end of `am instrument`...).
        # The reason is the last group: only a listed one explains a death (Task 7 review m5).
        self.am_killing = re.compile(r"\bKilling (\d+):%s/\S*(?: \(adj -?\d+\))?:\s*(.*?)\s*$" % proc)
        self.am_kill_any = re.compile(r"\bam_kill\s*:\s*\[\d+,(\d+),%s,-?\d+,([^\],]*)" % proc)
        self.expected_kill = re.compile(
            r"^(?:isolated not needed|stop %s(?:\s.*)?|.*\bfinished inst\b.*|remove task\b.*"
            r"|.*\bpermissions? (?:revoked|changed?)\b.*|empty #\d+|cached #\d+|trim empty\b.*|too many cached\b.*"
            r"|.*\blow ?mem\w*.*|.*\blmk\b.*)$" % pkg, re.IGNORECASE)
        # Faults with the process in the line.
        self.java_crash = re.compile(r"\bProcess: %s, PID: (\d+)\b" % proc)
        self.debug_name = re.compile(r">>> %s <<<" % proc)
        self.anr = re.compile(r"\bANR in %s(?=\s|\(|$)" % proc)
        self.anr_event = re.compile(r"\bam_anr\s*:\s*\[\d+,(\d+),%s," % proc)
        # Faults found by pid (the process name there may be cut to 15 characters).
        self.fatal = re.compile(r"\bFatal signal \d+\b.*?\bpid (\d+) \(([^)]*)\)")
        self.tombstoned = re.compile(r"\btombstoned\s*:.*\bpid (\d+)\b")
        # debuggerd's tombstone header: «pid: P, [ppid: Q, ]tid: T, name: … >>> cmdline <<<».
        self.debug_header = re.compile(
            r"\b(?:DEBUG|crash_dump(?:32|64)?)\s*:.*\bpid: (\d+),(?: ppid: \d+,)? tid: (\d+)\b.*>>> .*? <<<")
        self.debug_pid = re.compile(r"\b(?:DEBUG|crash_dump(?:32|64)?)\s*:.*\bpid: (\d+)\b")
        self.pid_line = re.compile(r"\bPID: (\d+)\b")
        # Low-memory kill evidence.
        self.lmk_by_name = re.compile(r"\b(?:lowmemorykiller|lmkd)\s*:.*\bKill(?:ing)? '(%s)' \((\d+)\)" % pkg)
        self.lmk_by_pid = re.compile(r"\b(?:lowmemorykiller|lmkd)\s*:.*\bKill(?:ing)? '[^']*' \((\d+)\)")
        self.am_kill = re.compile(r"\bActivityManager\s*:.*\bKilling (\d+):%s/\S+.*\b(?:low ?mem\w*|lmk)" % pkg,
                                  re.IGNORECASE)
        self.am_kill_event = re.compile(r"\bam_kill\s*:\s*\[\d+,(\d+),%s,-?\d+,[^\]]*(?:lmk|low ?mem)" % pkg,
                                        re.IGNORECASE)
        self.kernel_kill = re.compile(
            r"lowmemorykiller: Kill(?:ing)? '[^']*' \((\d+)\)|Out of memory: Kill(?:ed)? process (\d+)\b"
            r"|\bKilled process (\d+)\b|oom_reaper: reaped process (\d+)\b|\boom-kill:.*\bpid=(\d+)\b")

    def label(self, process):
        """`main` for the package itself, else the process's own name after `:` (without the service class an
        isolated process's name ends with)."""
        return "main" if process == self.package else process.split(":")[1]


def new_lines(before, after):
    """The lines of `after` that are not in `before`, in order (a buffer may rotate, and a clear may fail)."""
    seen = set(before)
    return [line for line in after if line not in seen]


# Written by the job into the streamed log after `adb reboot` (review m3): the pid map starts again there.
REBOOT_MARK = "e2e-faults: device rebooted, pid map reset"


def is_reboot(line):
    return line.strip() == REBOOT_MARK


def app_pids(p, lines):
    """pid -> process name, from the process starts and deaths in the lines (the whole later snapshot), since the
    last reboot mark."""
    pids = {}
    for line in lines:
        if is_reboot(line):
            pids = {}
            continue
        for pattern in (p.start, p.proc_start_event):
            m = pattern.search(line)
            if m:
                pids[m.group(1)] = m.group(2)
        m = p.died.search(line)
        if m:
            pids[m.group(2)] = m.group(1)
    return pids


# The app's process names besides the package itself (the isolated analyzer: `<package>:analyzer` before Android 14,
# `<package>:analyzer:<package>.analyzer.FileAnalyzerService` from it, push run 48739766636; the camera capture of
# Plan 5c Task 21b, not isolated: `<package>:scan`).
OWN_SUFFIXES = (":analyzer", ":analyzer:{package}.analyzer.FileAnalyzerService", ":scan")
# A cut name shorter than this is not told apart from another process's.
MIN_TAIL = 8
OURS, FOREIGN = "ours", "foreign"
CMDLINE = re.compile(r">>> (.*?) <<<")
# What a process is named: no spaces, no brackets (review I1).
PROCESS_NAME = re.compile(r"[A-Za-z0-9_/][A-Za-z0-9_.:@/+$-]*")
# Names that are no process's own: the zygotes' and an unspecialised process's (review I1).
NOT_OWN = re.compile(r"(?:zygote(?:32|64)?|webview_zygote|usap(?:32|64)?|app_process(?:32|64)?|main)")


def readable(name):
    """True for a name a process of its own carries; False for a placeholder (`<unknown>`, `<pre-initialized>`), a
    zygote's or an unspecialised process's name, empty text, or text no process is named (review I1)."""
    n = (name or "").strip()
    return bool(PROCESS_NAME.fullmatch(n)) and not NOT_OWN.fullmatch(n.rsplit("/", 1)[-1])


def own_names(p, pids):
    """The full names of the app's processes: the package, its known processes and those started in the log."""
    names = {p.package} | {p.package + s.format(package=p.package) for s in OWN_SUFFIXES}
    return names | set(pids.values())


def owner(p, name, names):
    """OURS, FOREIGN or None (no readable name, or one that cannot be told apart from ours) for a process name as a
    fault line prints it (possibly cut, see the module's notes)."""
    n = (name or "").strip()
    if not readable(n):
        return None
    if n == p.package or n.startswith(p.package + ":") or any(
            n == f or (len(n) >= MIN_TAIL and f.endswith(n)) for f in names):
        return OURS
    if any(f.startswith(n) or f.endswith(n) for f in names):
        return None
    return FOREIGN


def named_full(p, name, names):
    """The full name of the app's process a name of ours stands for, when it stands for one process only (review
    m2: the line's own name labels it, not what its pid was last); else None."""
    n = name.strip()
    if n == p.package or n.startswith(p.package + ":"):
        return n
    full = {f for f in names if n == f or (len(n) >= MIN_TAIL and f.endswith(n))}
    return min(full, key=len) if len({p.label(f) for f in full}) == 1 else None


def line_owner(p, line, names):
    """(pid, owner, name) of a fault line that names its process (libc's Fatal signal, debuggerd's cmdline); else
    None. The owner is None when the name is not readable (a placeholder such as `<unknown>`, review I1)."""
    m = p.fatal.search(line)
    if m:
        return m.group(1), owner(p, m.group(2), names), m.group(2).strip()
    c = CMDLINE.search(line)
    pid = p.debug_pid.search(line)
    if c and pid:
        words = c.group(1).split()
        cmd = words[0] if words else ""
        if not readable(cmd):
            return pid.group(1), None, cmd
        mine = cmd == p.package or cmd.startswith(p.package + ":")
        return pid.group(1), OURS if mine else FOREIGN, cmd
    return None


# How far (in lines, after it) debuggerd's header may be from tombstoned's line of the same crash. In the saved logs
# of run 48910483970 they are a few lines apart (tombstoned first, debuggerd's header 11 ms (37.2) and 112 ms (34)
# later); a tombstone's own dump is hundreds of lines, but it comes after its header.
PAIR_LINES = 300


def crash_headers(p, lines):
    """debuggerd's header lines, which name a crash's process: (line index, the crash's pid and tid numbers, line), from
    «pid: P, tid: T, name: … >>> cmdline <<<». libc's «Fatal signal» is not one: it comes before tombstoned's line of
    its crash, and tombstoned's line pairs only forward (Task 29 review m1)."""
    out = []
    for i, line in enumerate(lines):
        if p.fatal.search(line):
            continue
        m = p.debug_header.search(line)
        if m:
            out.append((i, {m.group(1), m.group(2)}, line))
    return out


def header_owner(p, line, names):
    """(owner, process, pid) of a debuggerd header line: the owner as for the line itself, the full process name when it
    is ours, and the crash's process pid."""
    pid, who, cmd = line_owner(p, line, names)
    return who, cmd if who == OURS else None, pid


def faults(p, lines, pids):
    """The faults of crash, signal and anr kind: a list of (process label, kind, key, line index, line), the key a pid
    (or the line when none), one entry per (process, kind, key), at its first line. Lines that name their process
    are attributed by the name; the others by pid (see the module's notes)."""
    found, seen = [], set()
    names = own_names(p, pids)
    headers = crash_headers(p, lines)

    def add(process, kind, key, i, line):
        label = p.label(process)
        if (label, kind, key) not in seen:
            seen.add((label, kind, key))
            found.append((label, kind, key, i, line))

    for i, line in enumerate(lines):
        m = p.java_crash.search(line)
        if m:
            add(m.group(1), "crash", m.group(2), i, line)
            continue
        m = p.debug_name.search(line)
        if m:
            pid = p.debug_pid.search(line)
            add(m.group(1), "signal", pid.group(1) if pid else line, i, line)
            continue
        m = p.anr_event.search(line)
        if m:
            add(m.group(2), "anr", m.group(1), i, line)
            continue
        m = p.anr.search(line)
        if m:
            # ActivityManager prints «PID: n» on one of the next lines.
            pid = next((q.group(1) for q in map(p.pid_line.search, lines[i + 1:i + 4]) if q), None)
            add(m.group(1), "anr", pid or line, i, line)
            continue
        m = p.fatal.search(line)
        if m:
            pid, name = m.group(1), m.group(2)
            who = owner(p, name, names)
            if who == OURS:
                add(named_full(p, name, names) or pids.get(pid) or p.package, "signal", pid, i, line)
            elif who is None and pid in pids:
                add(pids[pid], "signal", pid, i, line)
            continue
        m = p.tombstoned.search(line)
        if m:
            # Director decisions 6 §18: tombstoned's number is the crashing thread's id (the process's pid only for
            # its main thread), and the line names no process. It is attributed by the header of the same crash
            # (debuggerd's): one whose pid or tid is that number, within PAIR_LINES after the line (only forward: a
            # header before it is an earlier crash; Task 29 review m1). Ours ⇒ that process's fault, keyed by its pid
            # (one fault with the header's own lines); only another process's headers ⇒ not ours; none, or one with no
            # readable name ⇒ the pid rule.
            n = m.group(1)
            paired = [header_owner(p, h[2], names) for h in headers if n in h[1] and 0 < h[0] - i <= PAIR_LINES]
            ours = [(process, pid) for who, process, pid in paired if who == OURS]
            for process, pid in ours:
                add(process, "signal", pid, i, line)
            if ours or (paired and all(who == FOREIGN for who, _, _ in paired)):
                continue
            if n in pids:
                add(pids[n], "signal", n, i, line)
            continue
        named = line_owner(p, line, names)
        if named and named[1] == FOREIGN:
            continue  # debuggerd's report of another process, whatever its pid was once
        if named and named[1] == OURS:
            add(named[2], "signal", named[0], i, line)
            continue
        m = p.debug_pid.search(line)
        if m and m.group(1) in pids:
            add(pids[m.group(1)], "signal", m.group(1), i, line)
    return found


def kills(p, context, in_window, kernel_news, other):
    """Faults of kind `kill`: a death, in the window, of one of the app's process instances whose pid has no other
    fault ([other]), was not killed by ActivityManager and has no low-memory kill evidence. [context] is the log up to
    the step's end and [in_window] says which of its lines the step added. The evidence counts only for the same
    process instance: between the pid's last start before the death and its next start (n-1: a reused pid never
    explains a death). Kernel lines ([kernel_news]) have no order with logcat and count for the step. Returns
    (process label, "kill", pid, index among the window's lines, line)."""
    kernel_pids = set()
    for line in kernel_news or ():
        m = p.kernel_kill.search(line)
        if m:
            kernel_pids.add(next(g for g in m.groups() if g))
    # Per pid: the instance number of each line (bumped at each start of that pid).
    instance, evidence, deaths, unlisted = {}, set(), [], {}
    window_index = -1
    for i, line in enumerate(context):
        if in_window(i):
            window_index += 1
        for pattern in (p.start, p.proc_start_event):
            m = pattern.search(line)
            if m:
                instance[m.group(1)] = instance.get(m.group(1), 0) + 1
        for pattern in (p.am_killing, p.am_kill_any):
            m = pattern.search(line)
            if m:
                key = (m.group(1), instance.get(m.group(1), 0))
                if p.expected_kill.match(m.group(m.lastindex)):
                    evidence.add(key)
                else:
                    unlisted.setdefault(key, line)
        m = p.lmk_by_pid.search(line)
        if m:
            evidence.add((m.group(1), instance.get(m.group(1), 0)))
        m = p.lmk_by_name.search(line)
        if m:
            evidence.add((m.group(2), instance.get(m.group(2), 0)))
        m = p.died.search(line)
        if m:
            proc, pid = m.group(1), m.group(2)
        else:
            m = p.died_event.search(line)
            if not m:
                continue
            proc, pid = m.group(2), m.group(1)
        if in_window(i):
            deaths.append((p.label(proc), pid, instance.get(pid, 0), window_index, line))
    found, seen = [], set()
    for label, pid, inst, index, line in deaths:
        if pid in other or pid in kernel_pids or (pid, inst) in evidence or (label, pid, inst) in seen:
            continue
        seen.add((label, pid, inst))
        # ActivityManager's kill for a reason not listed is shown in place of the death (review m5).
        found.append((label, "kill", pid, index, unlisted.get((pid, inst), line)))
    return found


def declared(lines):
    """The declarations in the lines, in order: (line index, process label, kind, count, min). Director decisions-7
    §44.2: `min=` makes the count an upper bound (at most `count` faults, at least `min`); without it both are
    `count`."""
    out = []
    for i, line in enumerate(lines):
        m = MARKER.search(line)
        if m:
            count = int(m.group(3))
            out.append((i, m.group(1), m.group(2), count, min(count, int(m.group(4))) if m.group(4) else count))
    return out


def match(found, declarations):
    """Problems (empty: every fault matched, in order, by a declaration of its process and kind, and every declared
    count used) and the declared kills of `main` that happened."""
    problems, main_kills = [], 0
    keys = sorted({(f[0], f[1]) for f in found} | {(d[1], d[2]) for d in declarations})
    for process, kind in keys:
        marks = sorted((d[0], d[3], d[4]) for d in declarations if (d[1], d[2]) == (process, kind))
        left = [count for _, count, _ in marks]
        for fault in sorted((f for f in found if (f[0], f[1]) == (process, kind)), key=lambda f: f[3]):
            # The earliest declaration before the fault with a count left.
            slot = next((j for j, (at, _, _) in enumerate(marks) if at < fault[3] and left[j] > 0), None)
            if slot is None:
                why = "before its declaration" if marks and any(at > fault[3] for at, _, _ in marks) else "undeclared"
                problems.append("process %s: %s fault %s (pid %s)" % (process, kind, why, fault[2]))
                continue
            left[slot] -= 1
            if (process, kind) == ("main", "kill"):
                main_kills += 1
        # §44.2: a declaration with `min=` needs only that many of its count used.
        missing = sum(max(0, floor - (count - left[j])) for j, (_, count, floor) in enumerate(marks))
        if missing:
            problems.append("process %s: %d declared %s fault(s) did not happen" % (process, missing, kind))
    return problems, main_kills


def kill_evidence(p, lines, kernel_lines, pids):
    """Lines that show a low-memory kill of the app's main process (by name, or by one of its pids)."""
    main = {pid for pid, process in pids.items() if process == p.package}
    out = []
    for line in lines:
        if p.lmk_by_name.search(line):
            out.append(line)
            continue
        for pattern in (p.lmk_by_pid, p.am_kill, p.am_kill_event):
            m = pattern.search(line)
            if m and m.group(1) in main:
                out.append(line)
                break
    for line in kernel_lines:
        m = p.kernel_kill.search(line)
        if m and next(g for g in m.groups() if g) in main:
            out.append(line)
    return out


def classify(package, mode, before, after, passed, died, kernel_before=None, kernel_after=None):
    """(verdict, report lines) from two snapshots. kernel_before/after are None when the kernel log cannot be read."""
    kernel = None if kernel_before is None or kernel_after is None else new_lines(kernel_before, kernel_after)
    return classify_window(package, mode, new_lines(before, after), after, passed, died, kernel)


def classify_window(package, mode, news, context, passed, died, kernel_news=None):
    """(verdict, report lines) from the step's lines [news], the log up to its end [context] and the kernel lines the
    step added ([kernel_news]; None when the kernel log cannot be read on the image)."""
    p = Patterns(package)
    pids = app_pids(p, context)
    first = len(context) - len(news)
    if context[first:] == news and any(is_reboot(line) for line in news):
        # Each part of the window between reboot marks is read with the processes of its own boot (review m3).
        other, start = [], 0
        for k, line in enumerate(news + [REBOOT_MARK]):
            if is_reboot(line):
                part = news[start:k]
                other += [(f[0], f[1], f[2], f[3] + start, f[4])
                          for f in faults(p, part, app_pids(p, context[:first + k]))]
                start = k + 1
    else:
        other = faults(p, news, pids)
    if context[first:] == news:
        in_window = lambda i: i >= first  # noqa: E731 (a stream: the window is the context's tail)
    else:
        # Two snapshots: the step's lines are those of the later one not in the earlier one.
        fresh = set(news)
        in_window = lambda i: context[i] in fresh  # noqa: E731
    found = other + kills(p, context, in_window, kernel_news, {f[2] for f in other})
    declarations = declared(news)
    problems, main_kills = match(found, declarations)
    shown = [f[4] for f in sorted(found, key=lambda f: f[3])]
    report = []
    if declarations:
        report.append("declared faults: %s" % ", ".join(
            "%s %s=%d" % (d[1], d[2], d[3]) for d in declarations))
    if problems:
        report.append("faults of the app's processes not as declared: " + "; ".join(problems))
        report += ["  " + line for line in shown[:LISTED]]
        return RED, report
    if shown:
        report.append("declared faults found as declared:")
        report += ["  " + line for line in shown[:LISTED]]
    if passed:
        return GREEN, report
    if died and main_kills:
        report.append("the run ended by its declared kill of the main process")
        return GREEN, report
    if mode == "push" or not died:
        report.append("the run did not pass")
        return RED, report
    if kernel_news is None:
        report.append("the app's process died, and the kernel log cannot be read on this image: every death is red")
        return RED, report
    evidence = kill_evidence(p, news, kernel_news, pids)
    if not evidence:
        report.append("the app's process died with no low-memory kill evidence naming its main process "
                      "(main pids %s): red" % (sorted(k for k, v in pids.items() if v == package) or "none"))
        return RED, report
    report.append("killed: low-memory kill evidence naming the main process:")
    report += ["  " + line for line in evidence[:LISTED]]
    return KILLED, report


def buffer_sizes(text):
    """Buffer name -> size in bytes, from `logcat -g` outputs."""
    out = {}
    for line in text.splitlines():
        m = RING.search(line)
        if m:
            out[m.group(1)] = int(float(m.group(2)) * UNITS[m.group(3).lower()])
    return out


def read_lines(path):
    with open(path, encoding="utf-8", errors="replace") as f:
        return f.read().splitlines()


def read_stream(path, start, end):
    """The complete lines of the stream before byte [end] (context) and those from byte [start] on (window), and the
    offset where the complete lines end (the next window's start: a line still being written is left to it)."""
    with open(path, "rb") as f:
        data = f.read(end)
    cut = data.rfind(b"\n") + 1
    if cut < start:
        raise ValueError("stream window %d..%d starts after its last complete line (%d)" % (start, end, cut))
    decode = lambda b: b.decode("utf-8", errors="replace").splitlines()  # noqa: E731
    return decode(data[:cut]), decode(data[start:cut]), cut


# The fault check's cost warning (director decisions 6 §17): warn only when the check takes more than this many
# milliseconds in a step, or more than this percentage of a step longer than LONG_STEP_MS. A percentage of a step of
# under a second is a few fixed seconds, which was accepted, and a warning that fires on every run is ignored.
COST_WARN_MS = 10_000
COST_WARN_PCT = 10
LONG_STEP_MS = 60_000


def cost_warns(check_ms, step_ms):
    """True when the fault check's cost in one step deserves a warning to the director."""
    return check_ms > COST_WARN_MS or (step_ms > LONG_STEP_MS and check_ms * 100 > COST_WARN_PCT * step_ms)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = parser.add_subparsers(dest="command", required=True)
    c = sub.add_parser("classify")
    c.add_argument("--package", required=True)
    c.add_argument("--mode", choices=("push", "stress"), required=True)
    c.add_argument("--before")
    c.add_argument("--after")
    c.add_argument("--stream", help="one log streamed for the whole job; with --start and --end (byte offsets)")
    c.add_argument("--start", type=int)
    c.add_argument("--end", type=int)
    c.add_argument("--end-out", help="file to write the offset where the window's complete lines end")
    c.add_argument("--passed", choices=("0", "1"), required=True)
    c.add_argument("--died", choices=("0", "1"), required=True)
    c.add_argument("--kernel-before")
    c.add_argument("--kernel-after")
    b = sub.add_parser("buffers")
    b.add_argument("--want-bytes", type=int, required=True)
    b.add_argument("--names", required=True, help="comma-separated buffers that must be listed")
    k = sub.add_parser("cost", help="print `warn` or `ok` for the fault check's cost in one step")
    k.add_argument("--check-ms", type=int, required=True)
    k.add_argument("--step-ms", type=int, required=True)
    args = parser.parse_args(argv)
    if args.command == "cost":
        print("warn" if cost_warns(args.check_ms, args.step_ms) else "ok")
        return 0
    if args.command == "buffers":
        sizes = buffer_sizes(sys.stdin.read())
        short = ["%s=%s" % (n, sizes.get(n, "missing")) for n in args.names.split(",")
                 if sizes.get(n, 0) < args.want_bytes]
        print("log buffers: " + ", ".join("%s=%d" % kv for kv in sorted(sizes.items())))
        if short:
            print("log buffers below %d bytes: %s" % (args.want_bytes, ", ".join(short)))
            return 1
        return 0
    streamed = args.stream is not None
    if streamed == (args.before is not None or args.after is not None):
        parser.error("give either --stream (with --start, --end) or --before and --after")
    kernel = None
    if args.kernel_before and args.kernel_after:
        kernel = new_lines(read_lines(args.kernel_before), read_lines(args.kernel_after))
    passed, died = args.passed == "1", args.died == "1"
    if streamed:
        if args.start is None or args.end is None or not 0 <= args.start <= args.end:
            parser.error("--stream needs 0 <= --start <= --end")
        context, news, cut = read_stream(args.stream, args.start, args.end)
        if args.end_out:
            with open(args.end_out, "w", encoding="utf-8") as f:
                f.write("%d\n" % cut)
        verdict, report = classify_window(args.package, args.mode, news, context, passed, died, kernel)
        report.insert(0, "log window: bytes %d..%d, %d lines" % (args.start, cut, len(news)))
    else:
        if args.before is None or args.after is None:
            parser.error("--before and --after go together")
        verdict, report = classify_window(
            args.package, args.mode, new_lines(read_lines(args.before), read_lines(args.after)),
            read_lines(args.after), passed, died, kernel)
    print("\n".join(report))
    print("e2e faults verdict: %s" % {GREEN: "green", RED: "red", KILLED: "killed"}[verdict])
    return verdict


if __name__ == "__main__":
    sys.exit(main())
