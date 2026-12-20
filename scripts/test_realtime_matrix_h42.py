# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""Director decisions-7 §42.2 and §42.3, realtime_matrix.sh run whole against a stand-in `adb` that plays a device:
the look cases' folders (named by the script, always deleted, leftovers said), a lost log stream, `adb root` retried,
the positive control repeated once, §36.2 judged again after a restart and for `renamed/`, the reads through
MediaStore asked from inside an app, and row 9's logs (R-116)."""
import os
import re
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PKG = "io.github.egt17baa.egtkorin"

# The stand-in: every call logged; its state in $FAKE (a folder); what goes wrong chosen by environment variables
# that hold case names (FAKE_LOST: the trace has lost the case's first line; FAKE_DEAD: the case never starts;
# FAKE_NO_FILE: the app's own case file is not readable). FAKE_LOST_RUNS (o-3, ORD-4405): the non-UTF-8 case's runs
# (1: twin-first, 2: main) whose first line the trace has lost while the other run's is there; FAKE_DEAD_RUNS: the
# runs that die before their first line (in neither the stream nor the trace).
ADB = r'''#!/usr/bin/env python3
import os, re, sys, hashlib
from pathlib import Path
fake = Path(os.environ["FAKE"])
args = sys.argv[1:]
line = " ".join(args)
with open(fake / "calls.txt", "a") as f:
    f.write("adb " + line + "\n")
PKG = "io.github.egt17baa.egtkorin"
P = "12-19 02:00:0{s}.000   411   431 I EgtKorinE2E: "
def env(name): return os.environ.get(name, "").split()
def read(name, default=""):
    p = fake / name
    return p.read_text() if p.exists() else default
def last(): return (read("last").split() + ["", "", "", ""])[:4]
def bump(name):
    n = int(read(name, "0")) + 1
    (fake / name).write_text(str(n)); return n
def sha(text): return hashlib.sha256(text.encode()).hexdigest()
def files(d):
    """The files of a case folder on the lower file system, each with whether it reads empty through the mount."""
    if "-pc-" in d:
        tries = read("pc_stuck", "2").split()
        n = int(tries[min(int(d.rsplit("-", 1)[1]), len(tries)) - 1])
        two = [(f"{d}/two/p-0.txt", "frozen" if os.environ.get("FAKE_FROZEN") else False), (f"{d}/two/p-1.txt", False)]
        return [(f"{d}/f-{i}.txt", i < n) for i in range(3)] + two
    if "stuck_watched" in d:
        # §57.3 H2 (FAKE_NO_STUCK): the view healed before the listing (37.x, H-B), nothing reads empty.
        stuck = not os.environ.get("FAKE_NO_STUCK")
        return [(f"{d}/f-0.txt", stuck), (f"{d}/f-1.txt", stuck), (f"{d}/renamed/f-9.txt", stuck),
                (f"{d}/f-2.txt", False)]
    return [(f"{d}/f-0.txt", False)]
def outcome(case, pid):
    """Review h42 I-2: how the case's pass ended (FAKE_SETTLE_TIMEOUT: the cases whose settle timed out)."""
    settled = "timeout" if case in env("FAKE_SETTLE_TIMEOUT") else "ok"
    if case == "stuck_watched": return f"rt8 look stuck_watched settled={settled} watch=caught_up"
    if case == "stuck_restart":
        return (f"rt8 look stuck_restart settled={settled} periodic=true stamped=yes access=yes rescanned=3 pid={pid} "
                "rows=4 complete_empty=1")
    return ""
def nonutf8_end(pid, phase):
    """§57.3 H4: the twin-first run ends with its fields; the main run with the judged line (its twin-first fields as
    the script handed them, `-e e2eLookFirst`)."""
    if phase == "twin_first":
        return (f"rt8 look nonutf8 twin_first_done twin_first=written first_triggers=file-observer "
                f"shown_before_first=yes shown_twin_first=no pid_end={pid}")
    first = read("nonutf8-first").replace(",", " ")
    return f"rt8 look nonutf8 shell=- alive=yes {first} pid_end={pid}"
def run_of(phase):
    """o-3: the run number the device test writes on the non-UTF-8 case's first line (1: twin-first, 2: main)."""
    return "1" if phase == "twin_first" else "2"
def trace():
    case, config, d, pid = last()
    if not case or case in env("FAKE_DEAD"): return
    extra = read("trace-" + case).replace("@D@", d)
    if case in env("FAKE_LOST"):
        print(P.format(s=5) + "rt8 lookup lstat path=/storage/emulated/0/" + d + "/f-0.txt"); return
    phase = read("nonutf8-phase")
    run = ""
    if case == "nonutf8":
        # One dump holds both runs (the log is cleared before the first only): each run's first line, in order. A run
        # that died before its first line left nothing; the trace is the runs before it.
        dead = run_of(phase) in env("FAKE_DEAD_RUNS")
        runs = read("nonutf8-runs").splitlines()
        for n, p in (ln.split() for ln in (runs if dead else runs[:-1])):
            if n not in env("FAKE_LOST_RUNS"):
                print(P.format(s=0) + f"rt8 look case={case} config={config} dir={d} pid={p} run={n}")
        if dead: return
        print(P.format(s=0) + f"rt8 look nonutf8 pid={pid} debuggable=false phase={phase}")
        run = " run=" + run_of(phase)
    if run[5:] not in env("FAKE_LOST_RUNS"):
        print(P.format(s=1) + f"rt8 look case={case} config={config} dir={d} pid={pid}{run}")
    sys.stdout.write("".join(P.format(s=2) + ln + "\n" for ln in extra.splitlines()))
    if case == "nonutf8":
        print(P.format(s=8) + nonutf8_end(pid, phase))
    if outcome(case, pid): print(P.format(s=8) + outcome(case, pid))
    print(P.format(s=9) + f"rt8 look end case={case}")
if line == "shell getprop ro.build.version.sdk": print(os.environ.get("FAKE_SDK", "34"))
elif line == "shell getprop ro.build.version.release": print(14)
elif line == "shell date +%s":
    import time; print(int(time.time()))
elif line == "logcat -g": print("main: ring buffer is 64 MiB (60 MiB consumed), max entry is 5120 B")
elif line == "logcat -b main -G 64M" and os.environ.get("FAKE_REFUSE_64M"): sys.exit(1)
elif line == "logcat -b main -G 16M" and os.environ.get("FAKE_REFUSE_16M"): sys.exit(1)
elif line == "root":
    n = bump("roots")
    if str(n) in env("FAKE_ROOT_FAILS"):
        print("adb: unable to connect for root: closed"); sys.exit(1)
    (fake / "rooted").write_text("1"); print("restarting adbd as root")
elif line == "unroot": (fake / "rooted").unlink(missing_ok=True)
elif line == "shell id -u": print(0 if (fake / "rooted").exists() else 2000)
elif line == "devices": print("List of devices attached\nemulator-5554\tdevice")
elif "egtkorin-nonutf8-" in line and "printf" in line: print("refused: x left=0")
elif args[:1] == ["shell"] and "echo \"left=" in line and "/data/media/0/" in line:
    # §57.3 H4: what root sees of the twin-first folder after removing it (FAKE_TWIN_LEFT: an entry is still there).
    print("left=1 dir=yes" if os.environ.get("FAKE_TWIN_LEFT") else "left=0 dir=no")
elif line.startswith("shell am force-stop"): (fake / "stopped").write_text("1")
elif line.startswith("shell am start"): (fake / "stopped").unlink(missing_ok=True)
elif "am instrument" in line:
    (fake / "stopped").unlink(missing_ok=True)
    m = re.search(r"-e e2eLook (\S+)", line)
    case = m.group(1) if m else ""
    config = (re.search(r"-e e2eLookTriggers (\S+)", line) or [None, "none"])[1]
    d = (re.search(r"-e e2eLookDir (\S+)", line) or [None, "-"])[1]
    pid = 400 + bump("pids")
    (fake / "last").write_text(f"{case} {config} {d} {pid}")
    if case in env("FAKE_DEAD"): print("INSTRUMENTATION_FAILED: " + case); sys.exit(0)
    if case and case != "isdir" and case not in env("FAKE_NO_STREAM"):
        if case == "nonutf8":
            phase = (re.search(r"-e e2eLookPhase (\S+)", line) or [None, "main"])[1]
            (fake / "nonutf8-phase").write_text(phase)
            if run_of(phase) in env("FAKE_DEAD_RUNS"): print("INSTRUMENTATION_FAILED: " + case); sys.exit(0)
            (fake / "nonutf8-first").write_text((re.search(r"-e e2eLookFirst (\S+)", line) or [None, ""])[1])
            with open(fake / "nonutf8-runs", "a") as f:
                f.write(f"{run_of(phase)} {pid}\n")
            print(f"\nrt8 look nonutf8 pid={pid} debuggable=false phase={phase}")
            print("\n" + nonutf8_end(pid, phase))
        run = f" run={run_of(read('nonutf8-phase'))}" if case == "nonutf8" else ""
        print(f"\nrt8 look case={case} config={config} dir={d} pid={pid}{run}")
        if os.environ.get("FAKE_COUNT_ROWS"):
            # §57.3 H1: the rows the case dumped, as it logs them (FAKE_COUNT_WRONG: the cases whose count is off).
            n = sum(1 for ln in read("rows-" + case).splitlines() if ln.startswith("row "))
            print(f"\nrt8 look rows_dumped rows={n + 2 if case in env('FAKE_COUNT_WRONG') else n}")
        if outcome(case, pid): print("\n" + outcome(case, pid))
        print(f"\nrt8 look end case={case}")
    print("\nOK (1 test)")
elif line == f"shell run-as {PKG} cat files/look/case.txt":
    case, config, d, pid = last()
    if case and case not in env("FAKE_NO_FILE") + env("FAKE_DEAD") and not os.environ.get("FAKE_NOT_DEBUGGABLE"):
        print(f"case={case} config={config} dir={d} pid={pid}\nend case={case}")
elif line == f"shell run-as {PKG} cat files/look/rows.txt":
    case, config, d, pid = last()
    sys.stdout.write(read("rows-" + case).replace("@D@", d))
elif line == f"shell run-as {PKG} cat files/look/media-reads.txt":
    paths = read("media-paths").split()
    control = read("media-control").strip()
    if control and os.environ.get("FAKE_MEDIA_CONTROL_FAIL"):
        print(f"rt8 look media_control path={control} query_rows=1 id=9 media_size=3 bytes=none sha=none "
              "error=FileNotFoundException:x")
    elif control:
        print(f"rt8 look media_control path={control} query_rows=1 id=9 media_size=3 bytes=3 sha={sha('low')} error=-")
    if os.environ.get("FAKE_MEDIA_DROP"): paths = paths[:-1]
    for i, p in enumerate(paths):
        if os.environ.get("FAKE_MEDIA_MIX") and i == 0:
            print(f"rt8 look media_read path={p} query_rows=1 id=7 media_size=0 bytes=none sha=none "
                  "error=SecurityException:no_access")
        elif os.environ.get("FAKE_MEDIA_MIX") and i == 1:
            print(f"rt8 look media_read path={p} query_rows=-1 id=none media_size=none bytes=none sha=none error=-")
        elif os.environ.get("FAKE_MEDIA_MIX") and i == 2:
            print(f"rt8 look media_read path={p} query_rows=0 id=none media_size=none bytes=none sha=none error=-")
        else:
            print(f"rt8 look media_read path={p} query_rows=1 id=7 media_size=0 bytes=3 sha={sha('low')} error=-")
    print(f"rt8 look media_reads asked={len(paths)}")
elif line.startswith(f"shell run-as {PKG} sh -c") and "media-control.txt" in line:
    (fake / "media-control").write_text(sys.stdin.read())
elif line.startswith(f"shell run-as {PKG} sh -c") and "media-paths.txt" in line:
    if os.environ.get("FAKE_PUSH_FAIL"): print("run-as: package not debuggable"); sys.exit(1)
    (fake / "media-paths").write_text(sys.stdin.read())
elif "logcat -d -v threadtime" in line and "-b events" not in line and line != "logcat -d -v threadtime -b system":
    trace()
elif line == "shell ls -d /sdcard/Download/egtkorin-look-* 2>/dev/null": sys.stdout.write(read("leftovers"))
elif line == "shell rm -rf /sdcard/Download/egtkorin-look-*":
    if not os.environ.get("FAKE_STICKY"): (fake / "leftovers").unlink(missing_ok=True)
elif args[:1] == ["shell"] and "find '" in line:
    d = re.search(r"find '([^']+)'", line).group(1)
    lower = "/data/media/0" in line
    for path, stuck in files(d):
        text = "low" if lower or not stuck else ("lo" if stuck == "frozen" else "")
        print(f"{sha(text)}  {path}" if "sha256sum" in line else f"{len(text)} {path}")
elif "--method looked_burst" in line:
    print("Result: Bundle[{ok=true, looked=3, timing=timed=3,unread=0,min_us=80,p50_us=300,max_us=9000,before_close=1, "
          "prefix=files=2,stat=2,between=2,stat_zero=0,stat_first=2}]")
elif "content call" in line: print("Result: Bundle[{ok=true}]")
elif line == f"shell pidof {PKG}" and (fake / "stopped").exists(): pass
elif line == f"shell pidof {PKG}":
    pids = read("pidof", "411").split()
    n = bump("pidofs")
    print(pids[min(n, len(pids)) - 1])
elif line == f"shell dumpsys activity services {PKG}":
    print("  * ServiceRecord{1 u0 " + PKG + "/.files.FileWatchService}\n    isForeground=true")
elif line.startswith("shell dumpsys notification"):
    print(f"    NotificationRecord(0x1: pkg={PKG} user=UserHandle{{0}} id=7 tag=null importance=2 key=k: "
          "Notification(channel=file_watch shortcut=null))")
elif line == "logcat -d -v threadtime -b events":
    print(f"12-19 02:00:00.000  1 1 I am_proc_died: [0,411,{PKG},900,2]")
    print(f"12-19 02:00:01.000  1 1 I am_proc_start: [0,933,10123,{PKG},service,x]")
'''


def run(env=None, files=None, not_debuggable=False):
    """realtime_matrix.sh against the stand-in; returns (look.txt, calls, the output folder's texts by name)."""
    with tempfile.TemporaryDirectory() as d:
        d = Path(d)
        (d / "bin").mkdir()
        (d / "fake").mkdir()
        (d / "fake" / "calls.txt").write_text("")
        (d / "bin" / "adb").write_text(ADB, encoding="utf-8")
        (d / "bin" / "timeout").write_text('#!/usr/bin/env bash\nshift\nexec "$@"\n', encoding="utf-8")
        (d / "bin" / "sleep").write_text("#!/bin/sh\n", encoding="utf-8")
        for f in (d / "bin").iterdir():
            f.chmod(0o755)
        for name, text in (files or {}).items():
            (d / "fake" / name).write_text(text, encoding="utf-8")
        e = dict(os.environ, PATH=f"{d}/bin:{os.environ['PATH']}", FAKE=str(d / "fake"), LOOK_STAMP="7",
                 JOB_LIMIT_MIN="600", JOB_START_EPOCH=str(int(time.time())), **(env or {}))
        e.pop("GITHUB_STEP_SUMMARY", None)
        argv = ["bash", str(ROOT / "scripts" / "realtime_matrix.sh"), "/apks", "/e2e", f"{d}/out"]
        if not_debuggable:
            (d / "nd.apk").write_bytes(b"")
            argv.append(str(d / "nd.apk"))
        done = subprocess.run(argv, env=e, capture_output=True, text=True, timeout=600, check=False)
        out = {p.name: p.read_text(encoding="utf-8", errors="replace") for p in (d / "out").iterdir() if p.is_file()}
        out["stdout"] = done.stdout + done.stderr
        return out.get("look.txt", ""), (d / "fake" / "calls.txt").read_text().splitlines(), out


STUCK_ROWS = ("row FAILED -1 - @D@/f-0.txt\nrow FAILED -1 - @D@/f-1.txt\nrow FAILED -1 - @D@/renamed/f-9.txt\n"
              f"row COMPLETE 3 {__import__('hashlib').sha256(b'low').hexdigest()} @D@/f-2.txt\n")
# P-1 as API 35 showed it: in the next process the stuck files' rows are «COMPLETE, size 0».
RESTART_ROWS = STUCK_ROWS.replace("row FAILED -1 - @D@/f-1.txt", "row COMPLETE 0 - @D@/f-1.txt")


class WholeRunTest(unittest.TestCase):
    """One run where nothing is lost: the control reads no stuck file at first, `adb root` fails once."""

    @classmethod
    def setUpClass(cls):
        cls.look, cls.calls, cls.out = run(
            env={"FAKE_ROOT_FAILS": "1"},
            files={"pc_stuck": "0 2", "rows-stuck_watched": STUCK_ROWS, "rows-stuck_restart": RESTART_ROWS,
                   "pidof": "411 411 933"},
            not_debuggable=True)
        cls.instruments = [c for c in cls.calls if " am instrument " in c and "LookOracleTest#" in c]

    def test_the_script_names_every_case_folder_and_always_deletes_it(self):
        cases = [c for c in self.instruments if "#isdir" not in c and "#media_reads" not in c]
        self.assertGreater(len(cases), 15)
        for c in cases:
            case = re.search(r"-e e2eLook (\S+)", c).group(1)
            folder = "stuck_watched" if case == "stuck_restart" else case
            self.assertIn(f"-e e2eLookDir Download/egtkorin-look-{folder}-7 ", c, c)
            self.assertRegex(self.look, rf"rt8 look deleted case={folder} config=\S+ "
                                        rf"dir=Download/egtkorin-look-{folder}-7 left=no")
        self.assertNotIn("left=yes", self.look)
        self.assertNotIn("rt8 look leftovers", self.look)

    def test_each_case_says_where_its_first_and_last_lines_came_from(self):
        self.assertIn("rt8 look case_state case=writers config=both dir=Download/egtkorin-look-writers-7 "
                      "started=yes ended=yes pid=", self.look)
        self.assertRegex(self.look, r"rt8 look case_state case=writers .* by=file log_lost=no trace_lines=\d+ "
                                    r"logcat=main:_ring_buffer_is_64_MiB")
        self.assertIn("logcat buffers at the start on API 34: main=64M main: ring buffer is 64 MiB",
                      self.out["instrument.txt"])
        self.assertNotIn("adb logcat -b main -G 16M", self.calls)
        self.assertIn("adb logcat -b main -G 64M", self.calls)

    def test_adb_root_is_retried_and_each_try_logged(self):
        """H-5: the first `adb root` of the run fails as on 37.2; the second try roots and the case is judged."""
        self.assertIn("rt8 look root_try case=t0 config=control try=1 rc=1 "
                      "said=adb:_unable_to_connect_for_root:_closed id_u=2000", self.look)
        self.assertRegex(self.look, r"rt8 look root_try case=t0 config=control try=2 rc=0 said=\S+ id_u=0")
        self.assertNotIn("no_adb_root", self.look)

    def test_the_positive_control_is_repeated_once_when_it_reads_no_stuck_file(self):
        """H-4: a control, not a product row; the last try decides, and each try logs the looker's timing."""
        pc = [ln for ln in self.look.splitlines() if ln.startswith("look case=pc config=control ")]
        self.assertEqual(2, len(pc), pc)
        self.assertIn("stuck=0", pc[0])
        self.assertIn("oracle=unproven", pc[0])
        self.assertIn("oracle=proven", pc[1])
        self.assertIn("rt8 look pc repeat=yes reason=no_stuck_file_on_try_1", self.look)
        for n in (1, 2):
            self.assertIn(f"rt8 look pc app_running=no try={n} looked=3 "
                          "timing=timed=3,unread=0,min_us=80,p50_us=300,max_us=9000,before_close=1", self.look)
            self.assertIn(f"look-pc-control.try{n}.timing", self.out)
        self.assertIn("rt8 look pc oracle_proven=yes t1_counts=yes", self.look)
        self.assertEqual(2, sum(1 for c in self.calls if "--method looked_burst" in c))

    def test_stuck_files_are_judged_again_by_a_new_process_and_under_renamed(self):
        """§42.1: P-1 as the fake device plays it (a stuck file's row COMPLETE with size 0 after the restart) is red
        in `stuck-restart` while the first judgement and `renamed/` are green."""
        watched = next(ln for ln in self.look.splitlines() if ln.startswith("look case=stuck_watched config=both f"))
        self.assertIn("stuck=3 stuck_judged=2 stuck_complete=0", watched)
        self.assertIn("stuck_apart=1 apart_complete=0 apart_no_row=0 apart_verdict=green verdict=green", watched)
        restart = next(ln for ln in self.look.splitlines() if ln.startswith("look case=stuck_restart config=both f"))
        self.assertIn("stuck_judged=2 stuck_complete=1", restart)
        self.assertIn("verdict=red", restart)
        self.assertRegex(self.look, r"rt8 look stuck_restart state started=yes ended=yes pid=(\d+) by=file "
                                    r"pid_before=(\d+) pid_after=\1 new_process=yes")
        rows = self.out["rows.txt"]
        self.assertIn("LookOracleTest row=stuck-watched result=pass", rows)
        self.assertIn("LookOracleTest row=stuck-renamed result=pass", rows)
        self.assertRegex(rows, r"LookOracleTest row=stuck-restart result=fail .*stuck_complete=1")
        stop = self.calls.index(f"adb shell am force-stop {PKG}", self.calls.index(
            next(c for c in self.calls if "#stuck_watched" in c)))
        self.assertLess(stop, self.calls.index(next(c for c in self.calls if "#stuck_restart" in c)))

    def test_media_reads_are_asked_from_inside_the_app_renamed_included(self):
        self.assertFalse([c for c in self.calls if "content query --uri content://media" in c])
        reads = [ln for ln in self.look.splitlines() if ln.startswith("rt8 look stuck_watched media_read path=")]
        self.assertEqual(3, len(reads), reads)
        self.assertIn("/renamed/f-9.txt row=FAILED where=renamed query_rows=1 id=7 media_size=0 bytes=3 sha=",
                      reads[0])
        self.assertTrue(all(ln.endswith(" error=- sha_match=yes answer=ok") for ln in reads), reads)
        self.assertIn("rt8 look stuck_watched media_reads=3 asked=3 errors=0 no_cursor=0 renamed=1 ids=3 match=3 "
                      "push=0 app_asked=3 junit=ok", self.look)
        self.assertIn("LookOracleTest row=media-reads result=pass", self.out["rows.txt"])
        # After the second judgement, and before the folder goes.
        order = [next(i for i, c in enumerate(self.calls) if needle in c) for needle in (
            "#stuck_restart", "#media_reads", "--method delete_tree --arg Download/egtkorin-look-stuck_watched-7")]
        self.assertEqual(sorted(order), order)

    def test_review_h42_i2_each_pass_says_how_it_ended(self):
        """I-2: the stuck passes' outcome, from the instrumentation's stream, is in look.txt; both settled."""
        self.assertIn("rt8 look outcome case=stuck_watched by=stream settled=ok watch=caught_up", self.look)
        self.assertRegex(self.look, r"rt8 look outcome case=stuck_restart by=stream settled=ok periodic=true "
                                    r"stamped=yes access=yes rescanned=3 pid=\d+ rows=4 complete_empty=1")

    def test_review_h42_m5_each_try_of_the_control_keeps_its_own_listings(self):
        for n in (1, 2):
            for kind in ("fuse.sizes", "fuse.shas", "lower.sizes", "lower.shas", "events"):
                self.assertIn(f"look-pc-control-try{n}.{kind}", self.out, (n, kind))
        self.assertNotIn("look-pc-control.fuse.sizes", self.out)

    def test_review_h42_i3_the_control_compared_every_two_write_file(self):
        pc = [ln for ln in self.look.splitlines() if ln.startswith("look case=pc config=control ")]
        self.assertTrue(all(" two_compared=2 stuck_two=0" in ln for ln in pc), pc)
        self.assertIn("LookOracleTest row=frozen-prefix result=pass", self.out["rows.txt"])

    def test_the_twin_case_runs_clean_and_reads_its_pid_without_run_as(self):
        """§42.4: no case folder is left before the non-UTF-8 case, so twin-first can be judged on 35."""
        probe = next(ln for ln in self.look.splitlines() if ln.startswith("look nonutf8 build=not-debuggable "))
        self.assertRegex(probe, r"pid_before=(\d+) pid_after=\1 .* log_lost=no ")
        self.assertIn("rt8 look deleted case=nonutf8 config=both dir=Download/egtkorin-look-nonutf8-7 left=no",
                      self.look)
        self.assertIn("-e e2eLookDir Download/egtkorin-look-nonutf8-7 ", next(c for c in self.calls if "#nonutf8" in c))

    def test_nonutf8_both_headers_present_is_judged(self):
        """o-3 (ORD-4405), the control: both runs' first lines in the trace, so the twin case is judged."""
        look, out = self.look, self.out
        trace = out["trace-look-nonutf8-not-debuggable.txt"]
        for n in ("1", "2"):
            self.assertRegex(trace, r"rt8 look case=nonutf8 config=both dir=Download/egtkorin-look-nonutf8-7 "
                             r"pid=\d+ run=" + n)
        probe = next(ln for ln in look.splitlines() if ln.startswith("look nonutf8 build=not-debuggable "))
        self.assertRegex(probe, r" log_lost=no ")
        row = next(ln for ln in out["rows.txt"].splitlines() if "row=nonutf8-nd " in ln)
        self.assertNotIn("log_lost", row)

    def test_row_9_logs_what_r116_needs(self):
        """§42.3: the pid at each poll, the services dump, the system and events buffers after the kill, how many
        stops came before, and whether the watch's notification was still shown."""
        polls = self.out["row9-polls.txt"]
        self.assertRegex(polls, r"row 9 on API 34: main_pid=411 stops_before=\d+ notification_before=yes")
        self.assertIn("row 9 poll=1 pid=411 service_up=yes", polls)
        self.assertRegex(polls, r"row 9 poll=\d+ pid=933 service_up=yes\nrow 9 on API 34: FileWatchService running")
        self.assertIn("after-the-wait: notification_shown=yes service_records=1 am_proc_died=1 am_kill=0 "
                      "am_proc_start=1", polls)
        for name in ("row9-services-after-the-wait.txt", "row9-system-after-the-wait.txt",
                     "row9-events-after-the-wait.txt", "row9-notification-after-the-wait.txt"):
            self.assertIn(name, self.out)
        self.assertIn("FileWatchService", self.out["row9-services-after-the-wait.txt"])
        self.assertIn("am_proc_died", self.out["row9-events-after-the-wait.txt"])


class NonUtf8RunHeadersTest(unittest.TestCase):
    """o-3 (ORD-4405; review-hfix m-1): the non-UTF-8 case runs twice on one trace, and each run's first line is
    checked: the trace that lost the twin-first run's head but kept the main run's is `log_lost=yes`, its row is red
    as not judged and its `jni=` is not cited; with both lines it is judged."""

    @classmethod
    def setUpClass(cls):
        cls.look, cls.calls, cls.out = run(env={"FAKE_LOST_RUNS": "1"}, not_debuggable=True,
                                           files={"trace-nonutf8": "art F JNI DETECTED ERROR IN APPLICATION: x"})

    def test_each_run_writes_its_own_first_line(self):
        case = (ROOT / "android/app/src/androidTest/kotlin/io/github/egt17baa/egtkorin/files/LookOracleTest.kt") \
            .read_text(encoding="utf-8")
        self.assertIn('mark("rt8 look case=$name config=$config dir=$relative pid=${android.os.Process.myPid()}$run")',
                      case)
        self.assertIn("PHASE_TWIN_FIRST -> \" run=1\"", case)

    def test_nonutf8_first_run_without_its_header_is_log_lost(self):
        trace = self.out["trace-look-nonutf8-not-debuggable.txt"]
        dir_ = "dir=Download/egtkorin-look-nonutf8-7 "
        self.assertNotRegex(trace, "rt8 look case=nonutf8 config=both " + dir_ + r"pid=\d+ run=1")
        self.assertRegex(trace, "rt8 look case=nonutf8 config=both " + dir_ + r"pid=\d+ run=2")
        probe = next(ln for ln in self.look.splitlines() if ln.startswith("look nonutf8 build=not-debuggable "))
        self.assertRegex(probe, r" twin_first_by=none log_lost=yes ")
        row = next(ln for ln in self.out["rows.txt"].splitlines() if "row=nonutf8-nd " in ln)
        self.assertRegex(row, r"result=fail .*not run: log_lost")
        # The trace's JNI error is cited inside the not-judged reason, never as a judged finding (before the fix the
        # row was judged: `result=fail jni_errors=1`).
        self.assertIn("not run: log_lost (jni_errors=1)", row)
        self.assertIn("missing_runs=1", self.out["instrument.txt"])


class NonUtf8OtherRunsTest(unittest.TestCase):
    """o-3 (ORD-4405), review t0b minors 2 and 3: the main run's first line lost while the twin-first run's is there;
    the main run not launched (`skip`), so only run 1 is asked for; the main run dead before its first line (in neither
    the stream nor the trace), said as such and not as a lost log. Each stays red and not judged when it is not
    whole."""

    def _probe(self, out_look):
        return next(ln for ln in out_look.splitlines() if ln.startswith("look nonutf8 build=not-debuggable "))

    def _row(self, out):
        return next(ln for ln in out["rows.txt"].splitlines() if "row=nonutf8-nd " in ln)

    def test_nonutf8_second_run_without_its_header_is_log_lost(self):
        look, _, out = run(env={"FAKE_LOST_RUNS": "2"}, not_debuggable=True)
        trace = out["trace-look-nonutf8-not-debuggable.txt"]
        self.assertRegex(trace, r"rt8 look case=nonutf8 config=both dir=\S+ pid=\d+ run=1")
        self.assertNotRegex(trace, r"rt8 look case=nonutf8 config=both dir=\S+ pid=\d+ run=2")
        self.assertRegex(self._probe(look), r" log_lost=yes ")
        self.assertIn("missing_runs=2", out["instrument.txt"])
        self.assertRegex(self._row(out), r"result=fail .*not run: log_lost")

    def test_nonutf8_main_run_not_launched_asks_only_for_run_1(self):
        look, _, out = run(env={"FAKE_TWIN_LEFT": "1"}, not_debuggable=True)
        self.assertEqual(1, out["trace-look-nonutf8-not-debuggable.txt"].count("rt8 look case=nonutf8 "))
        self.assertRegex(self._probe(look), r" log_lost=no ")
        self.assertNotIn("missing_runs=", out["instrument.txt"])
        self.assertRegex(self._row(out), r"result=fail .*not run: leftover")

    def test_nonutf8_main_run_dead_before_its_header_is_not_started(self):
        look, _, out = run(env={"FAKE_DEAD_RUNS": "2"}, not_debuggable=True)
        self.assertRegex(self._probe(look), r" log_lost=no ")
        self.assertIn("missing_runs=2 not_started_runs=2 log_lost=no", out["instrument.txt"])
        self.assertIn("look nonutf8 build=not-debuggable verdict=not_run reason=run_not_started runs=2", look)
        self.assertRegex(self._row(out), r"result=fail .*not run: run_not_started")


class LostStreamTest(unittest.TestCase):
    """H-3: one case's trace lost its head, one case never started, and a folder of an earlier run is in Download."""

    @classmethod
    def setUpClass(cls):
        cls.look, cls.calls, cls.out = run(
            env={"FAKE_LOST": "writers nonutf8", "FAKE_NO_FILE": "writers", "FAKE_DEAD": "modify"},
            files={"leftovers": "/sdcard/Download/egtkorin-look-burst-123\n"}, not_debuggable=True)

    def test_a_lost_stream_is_not_run_log_lost_and_its_folder_still_goes(self):
        self.assertIn("rt8 look case_state case=writers config=both dir=Download/egtkorin-look-writers-7 "
                      "started=yes ended=yes pid=", self.look)
        self.assertRegex(self.look, r"case_state case=writers .* by=stream log_lost=yes")
        self.assertIn("look case=writers config=both verdict=not_run reason=log_lost", self.look)
        self.assertIn("rt8 look deleted case=writers config=both dir=Download/egtkorin-look-writers-7 left=no",
                      self.look)
        self.assertIn("rt8 look arrivals case=writers config=both unexplained_events=unknown stored_file=unknown",
                      self.look)
        self.assertRegex(self.out["rows.txt"], r"LookOracleTest row=t2 result=fail .*not run: log_lost")

    def test_a_case_that_never_started_is_no_dir_and_its_folder_still_goes(self):
        self.assertIn("rt8 look case_state case=modify config=both dir=Download/egtkorin-look-modify-7 "
                      "started=no ended=no pid=none by=none log_lost=no", self.look)
        self.assertIn("look case=modify config=both verdict=not_run reason=no_dir", self.look)
        self.assertIn(f"adb shell content call --uri content://io.github.egt17baa.e2ewriter --method delete_tree "
                      "--arg Download/egtkorin-look-modify-7", self.calls)

    def test_a_leftover_folder_is_said_and_removed_before_the_first_case(self):
        said = [ln for ln in self.look.splitlines() if ln.startswith("rt8 look leftovers ")]
        self.assertEqual(["rt8 look leftovers case=isdir config=none n=1 names=egtkorin-look-burst-123,"], said)
        self.assertIn("adb shell rm -rf /sdcard/Download/egtkorin-look-*", self.calls)
        # Removed, so the case runs and is judged.
        self.assertRegex(self.look, r"look case=burst config=both files=1 ")

    def test_the_twin_case_says_its_lost_stream_and_keeps_its_pid(self):
        probe = next(ln for ln in self.look.splitlines() if ln.startswith("look nonutf8 build=not-debuggable "))
        self.assertRegex(probe, r"pid_before=(\d+) pid_after=\1 jni_errors=0 unread=0 twin_first_by=none log_lost=yes")
        self.assertRegex(self.out["rows.txt"], r"LookOracleTest row=nonutf8-nd result=fail .*not run: log_lost")
        self.assertRegex(self.look, r"build=not-debuggable rt8 look nonutf8 shell=- alive=yes .*pid_end=\d+")


class StickyLeftoverTest(unittest.TestCase):
    def test_a_folder_that_cannot_be_removed_stops_the_cases(self):
        look, calls, out = run(env={"FAKE_STICKY": "1"},
                               files={"leftovers": "/sdcard/Download/egtkorin-look-burst-123\n"})
        self.assertIn("rt8 look leftovers case=burst config=both after_removal=1", look)
        self.assertIn("look case=isdir config=none verdict=not_run reason=leftovers", look)
        self.assertIn("look case=burst config=both verdict=not_run reason=leftovers", look)
        self.assertFalse([c for c in calls if "LookOracleTest#burst" in c])
        self.assertRegex(out["rows.txt"], r"LookOracleTest row=8o result=fail .*not run: leftovers")


class MissingMediaAnswerTest(unittest.TestCase):
    def test_a_path_with_no_answer_is_said_and_the_row_is_red(self):
        """§42.2: a missing line is a harness red."""
        look, _, out = run(env={"FAKE_MEDIA_DROP": "1"},
                           files={"rows-stuck_watched": STUCK_ROWS, "rows-stuck_restart": STUCK_ROWS})
        self.assertRegex(look, r"rt8 look stuck_watched media_read path=\S+/f-1.txt row=FAILED where=judged "
                               r"answer=none")
        self.assertIn("rt8 look stuck_watched media_reads=2 asked=3 errors=0 no_cursor=0 renamed=1 ids=2 match=2 "
                      "push=0 app_asked=2 junit=ok", look)
        self.assertRegex(out["rows.txt"], r"LookOracleTest row=media-reads result=fail .*a path asked has no answer")
        self.assertIn("LookOracleTest row=stuck-restart result=pass", out["rows.txt"])


class ControlStillUnprovenTest(unittest.TestCase):
    def test_two_tries_with_no_stuck_file_leave_the_version_red(self):
        """H-4: an unproven oracle is red for the version: 8c, T1 and the stuck rows; the control is not tried a
        third time."""
        look, calls, out = run(files={"pc_stuck": "0 0", "rows-stuck_watched": STUCK_ROWS,
                                      "rows-stuck_restart": STUCK_ROWS})
        self.assertEqual(2, sum(1 for c in calls if "--method looked_burst" in c))
        self.assertIn("rt8 look pc oracle_proven=no t1_counts=no", look)
        rows = out["rows.txt"]
        for rid in ("8c", "8o", "stuck-watched", "stuck-renamed", "stuck-restart"):
            self.assertRegex(rows, rf"LookOracleTest row={rid} result=fail", rid)
        self.assertRegex(rows, r"row=stuck-restart result=fail .*unproven")


class ReviewH42RunTest(unittest.TestCase):
    """Review h42 I-1, I-2, m-4 on the stand-in: a 64M main buffer refused, stuck_restart's settle timed out, and
    MediaStore answering one path with an error, one with no cursor and one with no row."""

    @classmethod
    def setUpClass(cls):
        cls.look, cls.calls, cls.out = run(
            env={"FAKE_REFUSE_64M": "1", "FAKE_SETTLE_TIMEOUT": "stuck_restart", "FAKE_MEDIA_MIX": "1"},
            files={"rows-stuck_watched": STUCK_ROWS, "rows-stuck_restart": STUCK_ROWS})

    def test_m4_a_refused_64m_falls_back_to_16m(self):
        self.assertIn("adb logcat -b main -G 16M", self.calls)
        self.assertIn("logcat buffers at the start on API 34: main=16M ", self.out["instrument.txt"])

    def test_i2_a_settle_timeout_is_not_judged(self):
        self.assertIn("rt8 look outcome case=stuck_restart by=stream settled=timeout periodic=true", self.look)
        self.assertRegex(self.out["rows.txt"], r"LookOracleTest row=stuck-restart result=fail .*not judged.*"
                                               r"settled=timeout")
        self.assertIn("LookOracleTest row=stuck-watched result=pass", self.out["rows.txt"])

    def test_i1_only_an_answer_with_no_error_and_a_cursor_counts(self):
        reads = [ln for ln in self.look.splitlines() if ln.startswith("rt8 look stuck_watched media_read path=")]
        # §44.5 (n-4): an error after the row was found is `read_failed`, a fact with the control passing.
        self.assertTrue(reads[0].endswith(" answer=read_failed"), reads[0])
        self.assertTrue(reads[1].endswith(" answer=no_cursor"), reads[1])
        self.assertTrue(reads[2].endswith(" answer=ok"), reads[2])
        self.assertIn("rt8 look stuck_watched media_reads=1 asked=3 errors=0 no_cursor=1 ", self.look)
        self.assertRegex(self.out["rows.txt"], r"LookOracleTest row=media-reads result=fail .*unknown: 1 paths with "
                                               r"an error or no cursor")


class ReviewH42PushTest(unittest.TestCase):
    """Review h42 m-7 and I-2: the paths' push fails; stuck_restart's stream is lost (its outcome from the trace); no
    main buffer size is accepted."""

    @classmethod
    def setUpClass(cls):
        cls.look, cls.calls, cls.out = run(
            env={"FAKE_PUSH_FAIL": "1", "FAKE_NO_STREAM": "stuck_restart", "FAKE_REFUSE_64M": "1",
                 "FAKE_REFUSE_16M": "1"},
            files={"rows-stuck_watched": STUCK_ROWS, "rows-stuck_restart": STUCK_ROWS})

    def test_m7_a_failed_push_is_logged_and_red(self):
        self.assertRegex(self.look, r"rt8 look stuck_watched media_reads=0 asked=3 .* push=1 app_asked=0 ")
        self.assertRegex(self.out["rows.txt"], r"LookOracleTest row=media-reads result=fail .*push failed \(push=1\)")

    def test_i2_the_outcome_comes_from_the_trace_when_the_stream_lacks_it(self):
        self.assertIn("rt8 look outcome case=stuck_restart by=trace settled=ok periodic=true", self.look)
        self.assertIn("LookOracleTest row=stuck-restart result=pass", self.out["rows.txt"])

    def test_m4_neither_size_held(self):
        self.assertIn("adb logcat -b main -G 16M", self.calls)
        self.assertIn("logcat buffers at the start on API 34: main=default ", self.out["instrument.txt"])


if __name__ == "__main__":
    unittest.main()
