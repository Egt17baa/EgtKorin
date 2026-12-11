#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""How an emulator test step ended, read from the logs it added (Task 6d; director decisions 6 §4).

`classify` compares two log snapshots of the device (`adb logcat -d -b main -b system -b crash -b events`, and in
stress mode the kernel log, `su 0 dmesg`), taken before and after one `am instrument` run, and reads the lines the
run added:

- a **fault** is a crash, fatal signal, tombstone or ANR of the app's own processes: the package itself (`main`) or
  `<package>:<suffix>` (`analyzer`). Every pattern is anchored to the package name, so another app whose name starts
  the same way (the e2e target app) or the image's own crash loops never count. Faults are counted per process as
  the number of process instances (pids) that faulted;
- a test that faults a process on purpose declares it in the EgtKorinE2E log
  (`e2e-declared-fault process=<main|analyzer> count=<n> what=<text>`). Per process, the faults found must equal the
  declared count: an undeclared fault is red, and a declared fault that did not happen is red too;
- **killed** (stress mode only) is a run whose instrumentation reports the process gone, with no fault, and with
  low-memory kill evidence naming the app's **main** process (an lmkd or low-memory-killer line, an ActivityManager
  or `am_kill` line with a low-memory reason, or a kernel line naming one of the main process's pids). Without the
  kernel log on the image, every death is red. A death with no evidence is always red.

Exit status: 0 green, 1 red, 3 killed (2 is a usage error). The lines each verdict rests on are printed.

`buffers` reads `adb logcat -b <buffer> -g` outputs on stdin and exits 1 unless every buffer is at least the size
asked for (review 2 m-f: a buffer that rotates within a run loses fault lines).
"""
import argparse
import re
import sys

GREEN, RED, KILLED = 0, 1, 3
LISTED = 50
MARKER = re.compile(r"EgtKorinE2E\s*:.*\be2e-declared-fault process=([a-z][a-z0-9_]*) count=(\d+)\b")
UNITS = {"b": 1, "kb": 1024, "kib": 1024, "mb": 1024**2, "mib": 1024**2, "gb": 1024**3, "gib": 1024**3}
RING = re.compile(r"^\s*(\w+): ring buffer is ([\d.]+)\s*([KMG]?i?B|[KMG]?b)\b", re.IGNORECASE)


class Patterns:
    """The package-anchored patterns. `{proc}` is the package, optionally `:suffix`, never a longer package name."""

    def __init__(self, package):
        pkg = re.escape(package)
        proc = r"(%s(?::[A-Za-z0-9_]+)?)" % pkg
        self.package = package
        # Process starts: pid -> process name.
        self.start = re.compile(r"\bStart proc (\d+):%s/" % proc)
        self.proc_start_event = re.compile(r"\bam_proc_start\s*:\s*\[\d+,(\d+),\d+,%s," % proc)
        self.died = re.compile(r"\bProcess %s \(pid (\d+)\) has died" % proc)
        # Faults with the process in the line.
        self.java_crash = re.compile(r"\bProcess: %s, PID: (\d+)\b" % proc)
        self.debug_name = re.compile(r">>> %s <<<" % proc)
        self.anr = re.compile(r"\bANR in %s(?=\s|\(|$)" % proc)
        self.anr_event = re.compile(r"\bam_anr\s*:\s*\[\d+,(\d+),%s," % proc)
        # Faults found by pid (the process name there may be cut to 15 characters).
        self.fatal = re.compile(r"\bFatal signal \d+\b.*?\bpid (\d+) \(([^)]*)\)")
        self.tombstoned = re.compile(r"\btombstoned\s*:.*\bpid (\d+)\b")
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
        """`main` for the package itself, else the suffix after `:`."""
        return "main" if process == self.package else process.split(":", 1)[1]


def new_lines(before, after):
    """The lines of `after` that are not in `before`, in order (a buffer may rotate, and API 26 cannot clear main)."""
    seen = set(before)
    return [line for line in after if line not in seen]


def app_pids(p, lines):
    """pid -> process name, from the process starts and deaths in the lines (the whole later snapshot)."""
    pids = {}
    for line in lines:
        for pattern in (p.start, p.proc_start_event):
            m = pattern.search(line)
            if m:
                pids[m.group(1)] = m.group(2)
        m = p.died.search(line)
        if m:
            pids[m.group(2)] = m.group(1)
    return pids


def faults(p, lines, pids):
    """Process label -> {fault key (a pid, or the line when none)}, and the lines found."""
    found, shown = {}, []

    def add(process, key, line):
        found.setdefault(p.label(process), set()).add(key)
        shown.append(line)

    for i, line in enumerate(lines):
        m = p.java_crash.search(line)
        if m:
            add(m.group(1), m.group(2), line)
            continue
        m = p.debug_name.search(line)
        if m:
            pid = p.debug_pid.search(line)
            add(m.group(1), pid.group(1) if pid else line, line)
            continue
        m = p.anr_event.search(line)
        if m:
            add(m.group(2), m.group(1), line)
            continue
        m = p.anr.search(line)
        if m:
            # ActivityManager prints «PID: n» on one of the next lines.
            pid = next((q.group(1) for q in map(p.pid_line.search, lines[i + 1:i + 4]) if q), None)
            add(m.group(1), pid or line, line)
            continue
        m = p.fatal.search(line)
        if m:
            name = m.group(2)
            if m.group(1) in pids:
                add(pids[m.group(1)], m.group(1), line)
            elif name == p.package or name.startswith(p.package + ":"):
                add(name, m.group(1), line)
            continue
        for pattern in (p.tombstoned, p.debug_pid):
            m = pattern.search(line)
            if m and m.group(1) in pids:
                add(pids[m.group(1)], m.group(1), line)
                break
    return found, shown


def declared(lines):
    """Process label -> declared fault count, from the EgtKorinE2E markers in the lines."""
    out = {}
    for line in lines:
        m = MARKER.search(line)
        if m:
            out[m.group(1)] = out.get(m.group(1), 0) + int(m.group(2))
    return out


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
    """(verdict, report lines). kernel_before/after are None when the kernel log cannot be read on the image."""
    p = Patterns(package)
    news = new_lines(before, after)
    pids = app_pids(p, after)
    found, shown = faults(p, news, pids)
    expected = declared(news)
    report = []
    mismatch = []
    for process in sorted(set(found) | set(expected)):
        got, want = len(found.get(process, ())), expected.get(process, 0)
        if got != want:
            mismatch.append("process %s: %d fault(s), %d declared" % (process, got, want))
    if expected:
        report.append("declared faults: %s" % ", ".join("%s=%d" % kv for kv in sorted(expected.items())))
    if mismatch:
        report.append("faults of the app's processes not as declared: " + "; ".join(mismatch))
        report += ["  " + line for line in shown[:LISTED]]
        return RED, report
    if shown:
        report.append("declared faults found as declared:")
        report += ["  " + line for line in shown[:LISTED]]
    if passed:
        return GREEN, report
    if mode == "push" or not died:
        report.append("the run did not pass")
        return RED, report
    if kernel_before is None or kernel_after is None:
        report.append("the app's process died, and the kernel log cannot be read on this image: every death is red")
        return RED, report
    evidence = kill_evidence(p, news, new_lines(kernel_before, kernel_after), pids)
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


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = parser.add_subparsers(dest="command", required=True)
    c = sub.add_parser("classify")
    c.add_argument("--package", required=True)
    c.add_argument("--mode", choices=("push", "stress"), required=True)
    c.add_argument("--before", required=True)
    c.add_argument("--after", required=True)
    c.add_argument("--passed", choices=("0", "1"), required=True)
    c.add_argument("--died", choices=("0", "1"), required=True)
    c.add_argument("--kernel-before")
    c.add_argument("--kernel-after")
    b = sub.add_parser("buffers")
    b.add_argument("--want-bytes", type=int, required=True)
    b.add_argument("--names", required=True, help="comma-separated buffers that must be listed")
    args = parser.parse_args(argv)
    if args.command == "buffers":
        sizes = buffer_sizes(sys.stdin.read())
        short = ["%s=%s" % (n, sizes.get(n, "missing")) for n in args.names.split(",")
                 if sizes.get(n, 0) < args.want_bytes]
        print("log buffers: " + ", ".join("%s=%d" % kv for kv in sorted(sizes.items())))
        if short:
            print("log buffers below %d bytes: %s" % (args.want_bytes, ", ".join(short)))
            return 1
        return 0
    kernel = (args.kernel_before and args.kernel_after)
    verdict, report = classify(
        args.package, args.mode, read_lines(args.before), read_lines(args.after),
        args.passed == "1", args.died == "1",
        read_lines(args.kernel_before) if kernel else None,
        read_lines(args.kernel_after) if kernel else None,
    )
    print("\n".join(report))
    print("e2e faults verdict: %s" % {GREEN: "green", RED: "red", KILLED: "killed"}[verdict])
    return verdict


if __name__ == "__main__":
    sys.exit(main())
