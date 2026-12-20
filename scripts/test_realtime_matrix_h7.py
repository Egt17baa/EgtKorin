# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""Director decisions-7 §83.3 (H-7, run 50588155448 on API 34): realtime_matrix.sh died with exit code 141 (SIGPIPE)
130 ms after `rt8 look buffers case=nonutf8 … when=after`, so the whole real-time table had no row. The twin-first
reader (`twin_first_by=`) piped awk into `grep -m 1` under `set -euo pipefail`: grep left at its first line, awk was
killed writing the rest, and `set -e` ended the script. A window of 2 000 matching lines must still give the row. The
whole script runs against test_look_rows.py's stand-ins, as its TwinFirstByTest does."""
import os
import re
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_look_rows as tl  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
D = tl.TwinFirstByTest.D
P = tl.TwinFirstByTest.P
TW = f"/storage/emulated/0/{D}-tw/tw"


def run(window):
    """The whole script with WINDOW as the twin-first phase's lines; returns (exit code, stderr, the nonutf8 row or
    None)."""
    with tempfile.TemporaryDirectory() as d:
        calls = tl._stand_ins(Path(d))
        head = (P.format(s=0) + f"rt8 look case=nonutf8 config=both dir={D} pid=300 run=1\n"
                + P.format(s=0) + f"rt8 look case=nonutf8 config=both dir={D} pid=411 run=2\n"
                + P.format(s=0) + "rt8 look nonutf8 pid=411 debuggable=false\n")
        lines = [tl.TwinFirstByTest.BEGIN, *window, tl.TwinFirstByTest.END]
        tail = P.format(s=9) + "rt8 look nonutf8 shell=written alive=yes pid_end=411\n"
        logcat = Path(d) / "logcat.txt"
        logcat.write_text(head + "".join(P.format(s=5) + ln + "\n" for ln in lines) + tail, encoding="utf-8")
        env = dict(os.environ, PATH=f"{d}/bin:{os.environ['PATH']}", FAKE_LOG=str(calls), FAKE_LOGCAT=str(logcat),
                   JOB_LIMIT_MIN="240", JOB_START_EPOCH=str(int(time.time())), LOOK_STAMP="7")
        env.pop("GITHUB_STEP_SUMMARY", None)
        nd = Path(d) / "nd.apk"
        nd.write_bytes(b"")
        done = subprocess.run(["bash", str(ROOT / "scripts" / "realtime_matrix.sh"), "/apks", "/e2e", f"{d}/out",
                               str(nd)], env=env, capture_output=True, text=True, timeout=300, check=False)
        look = (Path(d) / "out" / "look.txt").read_text(encoding="utf-8")
    row = next((ln for ln in look.splitlines() if ln.startswith("look nonutf8 build=not-debuggable ")), None)
    return done.returncode, done.stderr, row


class TwinFirstBigWindowTest(unittest.TestCase):

    def test_a_window_of_2000_matching_lines_still_gives_the_row(self):
        window = [f"rt8 arrival unexplained seen=CREATED path={TW}/x{i}" for i in range(2000)]
        code, err, row = run(window)
        self.assertNotEqual(141, code, f"the script died by SIGPIPE: {err[-2000:]}")
        self.assertIsNotNone(row, f"no nonutf8 row (exit {code}): {err[-2000:]}")
        self.assertEqual("rule", re.search(r" twin_first_by=(\S+)", row).group(1))

    def test_in_a_big_window_the_first_line_still_decides(self):
        window = [f"rt8 watch unread dir={TW}", *(f"rt8 scan arrival-of-stored-file path={TW}/x{i}"
                                                 for i in range(2000))]
        code, err, row = run(window)
        self.assertIsNotNone(row, f"no nonutf8 row (exit {code}): {err[-2000:]}")
        self.assertEqual("listing", re.search(r" twin_first_by=(\S+)", row).group(1))

    def test_no_reader_of_the_script_can_kill_its_writer(self):
        """§83.3: every pipeline whose reader can leave early (`grep -m`, `grep -q`, `head`, `sed …q`) has its writer
        inside `{ … || true; }`, or is an argument of a command (its status is not the script's), or runs in the
        device's shell; the twin-first reader has no pipe at all."""
        text = (ROOT / "scripts" / "realtime_matrix.sh").read_text(encoding="utf-8")
        script = "\n".join(ln for ln in text.splitlines() if not ln.lstrip().startswith("#"))
        probe = script[script.index("\nnonutf8_probe() {"):]
        probe = probe[:probe.index("\n}\n")]
        self.assertFalse("grep -m" in probe, "nonutf8_probe still pipes into grep -m")
        self.assertNotRegex(script, r"\|\s*(\{\s*)?grep\s+(-[a-zA-Z]*\s+)*-[a-zA-Z]*m\b")


if __name__ == "__main__":
    unittest.main()
