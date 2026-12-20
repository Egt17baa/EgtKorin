# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""The harness fixes H1–H5 of director decisions-7 §57.3 (the run on c9fcf0d, facts-c9fcf0d/analysis.md):

- H1: each case logs how many rows it dumped (`rt8 look rows_dumped rows=N`); the script compares every pulled dump
  with that number. An empty dump is «run» only when the case logged 0; a mismatch or no count is «not run»;
- H2: the `rt8 look sdk` line survives into look.txt (written after its truncation), so the «healed» rule can fire;
- H3: media-reads is never red (§53.3): nothing asked reads «not judged»;
- H4: the twin-first folder is removed by root from the host, between the case's two runs, and its leftover is
  judged on what root sees; the shell's own try logs its stderr and exit status;
- H5: save_as's empty reads inside the window (before the file's write) are no harm by themselves."""
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_hz_fix1 as f1  # noqa: E402
import test_realtime_matrix_h42 as rm  # noqa: E402
from test_look_rows import all_green, verdicts  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
LOOK = (ROOT / "android/app/src/androidTest/kotlin/io/github/egt17baa/egtkorin/files/LookOracleTest.kt").read_text(
    encoding="utf-8")
CE = next(ln for ln in all_green().splitlines() if ln.startswith("rt8 look complete_empty "))
MEDIA = next(ln for ln in all_green().splitlines() if ln.startswith("rt8 look stuck_watched media_reads="))
SAVE_AS = next(ln for ln in all_green().splitlines() if ln.startswith("look case=save_as config=both "))
WINDOW = next(ln for ln in all_green().splitlines() if ln.startswith("rt8 look save_as in_window="))
# The save_as numbers of c9fcf0d on 37.2 (look.txt:307): 120 files in the window, 80 empty reads after a MODIFY, every
# one of them before the file's write (a reopen's truncation, a read of 0 bytes, then the write and a whole read).
C9_WINDOW = ("rt8 look save_as in_window=120 files=360 modify_read_empty=80 in_window_by_pause=500:0,1000:0,2900:0,"
             "3100:0,5900:60,6100:60 gap_ms_by_pause=500:0,1000:500,2900:2400,3100:2600,5900:5400,6100:5600 "
             "modify_read_empty_after_write=0")


class H3MediaReadsNeverRedTest(unittest.TestCase):
    """§53.3: media-reads is a fact with a passing control, «not judged» without one, never red."""

    def row(self, line):
        return verdicts(all_green().replace(MEDIA, line))["media-reads"]

    def test_nothing_asked_is_not_judged_never_red(self):
        for line in ("rt8 look stuck_watched media_reads=0 asked=0 match=0 reason=no_stuck_list",
                     "rt8 look stuck_watched media_reads=0 asked=0 errors=0 no_cursor=0 match=0 push=0 app_asked=0 "
                     "junit=ok read_failed=0 control=passed"):
            r = self.row(line)
            self.assertEqual(("not_judged", "not_judged"), (r.result, r.red), line)
            self.assertIn("nothing asked", r.reason)


class H5SaveAsEmptyReadsTest(unittest.TestCase):
    """§57.3 H5: an empty read inside the window (before the file's write) is no harm by itself. A row not the lower
    file's bytes with no stuck file is harm only when a file was read empty after its write (stuck, then healed before
    the listing); with every empty read before the write it is a missed write (detection); unknown names both. A file
    still stuck in the listing stays harm; nothing here is ever green."""

    ROW_DIFF = SAVE_AS.replace("row_diff=0", "row_diff=2").replace("verdict=green", "verdict=red")

    def row(self, window, oracle=None):
        return verdicts(all_green().replace(WINDOW, window).replace(SAVE_AS, oracle or self.ROW_DIFF))["save-as"]

    def test_the_c9fcf0d_numbers_with_a_row_difference_are_detection_not_harm(self):
        r = self.row(C9_WINDOW)
        self.assertEqual(("fail", "product-detection"), (r.result, r.red), r.reason)

    def test_the_c9fcf0d_numbers_with_no_row_difference_pass(self):
        r = self.row(C9_WINDOW, SAVE_AS)
        self.assertEqual("pass", r.result, r.reason)
        self.assertIn("modify_read_empty=80", r.reason)

    def test_an_empty_read_after_the_write_is_harm(self):
        r = self.row(C9_WINDOW.replace("modify_read_empty_after_write=0", "modify_read_empty_after_write=2"))
        self.assertEqual(("fail", "product-harm"), (r.result, r.red), r.reason)
        self.assertIn("modify_read_empty_after_write=2", r.reason)

    def test_empty_reads_with_no_split_name_both(self):
        for after in (" modify_read_empty_after_write=unknown", ""):
            r = self.row(C9_WINDOW.replace(" modify_read_empty_after_write=0", after))
            self.assertEqual(("fail", "product-harm-or-detection"), (r.result, r.red), after)

    def test_a_file_still_stuck_stays_harm(self):
        stuck = self.ROW_DIFF.replace("stuck=0", "stuck=1")
        r = self.row(C9_WINDOW, stuck)
        self.assertEqual(("fail", "product-harm"), (r.result, r.red), r.reason)

    def test_the_script_counts_the_empty_reads_after_the_write_apart(self):
        trace = f1.InWindowScriptTest.TRACE + (
            "12-19 10:00:05.000  1  1 I EgtKorinE2E: rt8 scan modify-read-empty path=/storage/emulated/0/Download/x/"
            "b1/s500-0.txt\n")
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "trace.txt").write_text(trace, encoding="utf-8")
            done = f1.run_function("save_as_window", f"save_as_window '{d}/trace.txt' no", d)
            lost = f1.run_function("save_as_window", f"save_as_window '{d}/trace.txt' yes", d)
        self.assertEqual(0, done.returncode, done.stderr)
        self.assertIn("rt8 look save_as in_window=1 files=3 modify_read_empty=2 ", done.stdout)
        self.assertRegex(done.stdout, r"gap_ms_by_pause=\S+ modify_read_empty_after_write=1\n")
        self.assertIn("modify_read_empty=unknown reason=log_lost modify_read_empty_after_write=unknown", lost.stdout)


class H2HealedOn37RunTest(unittest.TestCase):
    """§57.3 H2: realtime_matrix.sh run whole on a 37 stand-in whose stuck view healed before the listing (8c proven,
    stuck_watched's listing with no stuck file): the sdk line is in look.txt, so the «healed» rule fires."""

    @classmethod
    def setUpClass(cls):
        rows = rm.STUCK_ROWS.replace("row FAILED -1 - ", "row COMPLETE 3 %s " % rm.STUCK_ROWS.split()[-2])
        cls.look, cls.calls, cls.out = rm.run(env={"FAKE_SDK": "37", "FAKE_NO_STUCK": "1"},
                                              files={"rows-stuck_watched": rows, "rows-stuck_restart": rows})
        cls.rows = cls.out["rows.txt"]

    def test_the_sdk_line_survives_into_look_txt(self):
        self.assertTrue(self.look.startswith("rt8 look sdk sdk=37 release=14\n"), self.look[:200])

    def test_the_healed_rule_fires(self):
        for rid in ("stuck-watched", "stuck-renamed", "stuck-restart", "media-reads"):
            self.assertRegex(self.rows, rf"LookOracleTest row={rid} result=not_judged .*reason=not judged: healed "
                                        r"before the listing on API 37 ", rid)


class H1DumpCountTest(unittest.TestCase):
    """§57.3 H1: the case logs how many rows it dumped and the script compares the pulled dump with it. An empty dump
    is «run» only when that number is 0; a mismatch or no count is «not run». The four EICAR cases of c9fcf0d dump no
    rows (the file was quarantined) and logged 0: complete-empty is judged."""

    EICAR = ("look-never_closed-both.rows,look-dropper_late-both.rows,look-dropper_append-both.rows,"
             "look-held_empty-both.rows")

    def row(self, line):
        return verdicts(all_green().replace(CE, line))["complete-empty"]

    def test_the_four_empty_eicar_dumps_with_a_logged_0_are_run(self):
        r = self.row(f"rt8 look complete_empty dumps=20 rows=37438 complete_empty=0 empty_dumps=4 "
                     f"empty_dumps_all={self.EICAR} unproven_dumps=0")
        self.assertEqual("pass", r.result, r.reason)

    def test_a_dump_that_differs_from_its_count_is_not_run(self):
        r = self.row("rt8 look complete_empty dumps=20 rows=37438 complete_empty=0 empty_dumps=0 unproven_dumps=1 "
                     "unproven_dumps_all=look-writers-both.rows:logged=2000/pulled=1500")
        self.assertEqual(("fail", "not_predicted"), (r.result, r.red))
        self.assertIn("not run", r.reason)
        self.assertIn("look-writers-both.rows:logged=2000/pulled=1500", r.reason)

    def test_no_count_is_not_run(self):
        r = self.row("rt8 look complete_empty dumps=20 rows=37438 complete_empty=0 empty_dumps=0")
        self.assertEqual(("fail", "not_predicted"), (r.result, r.red))
        self.assertIn("not run", r.reason)

    def test_the_script_compares_each_dump_with_its_logged_count(self):
        script = (ROOT / "scripts/realtime_matrix.sh").read_text(encoding="utf-8")
        body = script[script.index("complete_empty() {"):script.index("\n}\n", script.index("complete_empty() {")) + 3]
        with tempfile.TemporaryDirectory() as d:
            files = {"look-a-both.rows": "row COMPLETE 3 x d/a\nrow PARTIAL 0 - d/b\n", "look-a-both.dumped": "2\n",
                     "look-b-both.rows": "", "look-b-both.dumped": "0\n",
                     "look-c-both.rows": "", "look-c-both.dumped": "3\n",
                     "look-d-both.rows": "row COMPLETE 3 x d/d\n",
                     "look-e-both.rows": "", "look-e-both.dumped": "none\n",
                     "look-b-both.lower.sizes": "", "look-c-both.lower.sizes": "3 d/c\n"}
            for name, text in files.items():
                (Path(d) / name).write_text(text, encoding="utf-8")
            head = f"set -euo pipefail; out='{d}'; look_file='{d}/look.txt'\n"
            done = subprocess.run(["bash", "-c", head + body + "complete_empty\n"], capture_output=True, text=True,
                                  check=False)
        self.assertEqual(0, done.returncode, done.stderr)
        self.assertIn("dumps=5 rows=3 complete_empty=0 empty_dumps=3 ", done.stdout)
        # The cross-check, never the proof: the files the lower listing has under the empty dumps' folders.
        self.assertIn(" empty_dumps_lower=1 ", done.stdout)
        self.assertIn(" unproven_dumps=3 unproven_dumps_all=look-c-both.rows:logged=3/pulled=0,"
                      "look-d-both.rows:logged=none/pulled=1,look-e-both.rows:logged=none/pulled=0", done.stdout)

    def test_every_dump_logs_its_count_through_the_stream(self):
        start = LOOK.index("    private fun dumpRows(relative: String)")
        body = LOOK[start:LOOK.index("\n    }\n", start)]
        self.assertIn('mark("rt8 look rows_dumped rows=${rows.size}")', body)
        self.assertLess(body.index('File(out, "rows.txt").writeText('), body.index("rt8 look rows_dumped"))

    def test_the_count_is_read_from_the_stream_then_the_trace(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "t.txt").write_text("x rt8 look rows_dumped rows=5\r\ny rt8 look rows_dumped rows=7\r\n",
                                           encoding="utf-8")
            said = {}
            for name, text in (("stream", "\nrt8 look rows_dumped rows=0\n"), ("trace", ""), ("none", "")):
                trace = f"{d}/t.txt" if name != "none" else f"{d}/missing.txt"
                said[name] = f1.run_function("dumped_count", f"dumped_count '{text}' '{trace}'", d).stdout.strip()
        self.assertEqual({"stream": "0", "trace": "7", "none": ""}, said)


class H1DumpCountRunTest(unittest.TestCase):
    """§57.3 H1, realtime_matrix.sh run whole: each case's stream says how many rows it dumped (the stand-in's own
    dumps, most of them empty); held_empty's count is wrong. Only that dump is unproven."""

    @classmethod
    def setUpClass(cls):
        cls.look, cls.calls, cls.out = rm.run(
            env={"FAKE_COUNT_ROWS": "1", "FAKE_COUNT_WRONG": "held_empty"},
            files={"rows-stuck_watched": rm.STUCK_ROWS, "rows-stuck_restart": rm.STUCK_ROWS})
        cls.rows = cls.out["rows.txt"]

    def test_each_pulled_dump_has_its_logged_count_beside_it(self):
        dumps = sorted(n for n in self.out if n.endswith(".rows"))
        self.assertGreater(len(dumps), 15)
        for n in dumps:
            self.assertIn(n[:-len(".rows")] + ".dumped", self.out, n)
        self.assertEqual("4", self.out["look-stuck_watched-both.dumped"].strip())
        self.assertEqual("0", self.out["look-dropper_late-both.dumped"].strip())

    def test_only_the_dump_whose_count_differs_is_unproven(self):
        line = next(ln for ln in self.look.splitlines() if ln.startswith("rt8 look complete_empty "))
        self.assertIn(" unproven_dumps=1 unproven_dumps_all=look-held_empty-both.rows:logged=2/pulled=0", line)
        self.assertRegex(self.rows, r"LookOracleTest row=complete-empty result=fail .*reason=not run: .*"
                                    r"look-held_empty-both.rows:logged=2/pulled=0")



def kotlin_fun(head):
    """The text of LookOracleTest's member starting with [head], to its closing brace at member indentation."""
    start = LOOK.index(head)
    end = LOOK.find("\n    }\n", start)
    nxt = LOOK.find("\n    @Test", start + 1)
    return LOOK[start:end if nxt < 0 or end < nxt else nxt]


class H4TwinCleanupSourceTest(unittest.TestCase):
    """§57.3 H4, the instrumented case: two runs. The twin-first run tries the shell's cleanup through the mount and
    logs its stderr and each step's exit status; it judges no leftover. The main run takes the twin-first fields from
    the script, which removed the folder as root and judged the leftover on what root sees."""

    CLEANUP = LOOK[LOOK.index("        val TWIN_CLEANUP ="):LOOK.index('""".trimIndent()', LOOK.index("val TWIN_CLEANUP"))]

    def test_the_shells_stderr_and_exit_statuses_are_kept(self):
        self.assertNotIn("2>/dev/null", self.CLEANUP)
        self.assertIn("exec 2>&1", self.CLEANUP)
        for step in ("rm", "find", "inum", "rmdir"):
            self.assertIn(f'echo "status {step}=$?"', self.CLEANUP, step)
        clean = kotlin_fun("    private fun cleanTwinFolder(")
        self.assertIn("rt8 look nonutf8 twin_first_cleanup by=shell", clean)

    def test_the_test_judges_no_leftover_and_runs_in_two_phases(self):
        body = kotlin_fun("    fun nonutf8() =")
        self.assertNotIn("reason=leftover", body)
        self.assertNotIn("TWIN_CLEAN ", LOOK)
        self.assertIn('const val PHASE_ARGUMENT = "e2eLookPhase"', LOOK)
        self.assertIn('const val FIRST_ARGUMENT = "e2eLookFirst"', LOOK)
        order = [body.index(step) for step in (
            "val first = twinFirst(dir, state, shown)", "cleanTwinFolder(twinFolder(dir))",
            '"rt8 look nonutf8 twin_first_done twin_first=${first.twin} first_triggers=${first.triggers} ',
            "return@case", "startWatch(TRIGGERS_BOTH)", "twinFirstFields()")]
        self.assertEqual(sorted(order), order)


class H4TwinCleanupRunTest(unittest.TestCase):
    """§57.3 H4, realtime_matrix.sh run whole (the not-debuggable build): the twin-first run, then the folder removed
    by root from the host and judged on what root sees (here: gone), then the main run with the twin-first fields."""

    @classmethod
    def setUpClass(cls):
        cls.look, cls.calls, cls.out = rm.run(not_debuggable=True)
        cls.rows = cls.out["rows.txt"]
        cls.runs = [i for i, c in enumerate(cls.calls) if "LookOracleTest#nonutf8" in c]

    def test_the_case_runs_twice_with_the_root_cleanup_between(self):
        self.assertEqual(2, len(self.runs), self.runs)
        first, main = (self.calls[i] for i in self.runs)
        self.assertIn("-e e2eLookPhase twin_first ", first)
        self.assertIn("-e e2eLookPhase main -e e2eLookFirst twin_first=written,first_triggers=file-observer,"
                      "shown_before_first=yes,shown_twin_first=no ", main)
        rm_root = self.calls.index("adb shell rm -rf /data/media/0/Download/egtkorin-look-nonutf8-7-tw")
        self.assertLess(self.runs[0], rm_root)
        self.assertLess(rm_root, self.runs[1])

    def test_the_leftover_is_judged_on_what_root_sees(self):
        self.assertIn("rt8 look nonutf8 twin_first_cleanup by=root left=0 dir=no", self.look)
        self.assertNotIn("reason=leftover", self.look)
        self.assertRegex(self.look, r"build=not-debuggable rt8 look nonutf8 shell=\S+ .*twin_first=written ")
        self.assertRegex(self.look, r"look nonutf8 build=not-debuggable pid_before=(\d+) pid_after=\1 ")


if __name__ == "__main__":
    unittest.main()
