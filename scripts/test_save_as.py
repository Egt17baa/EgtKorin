# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""Director decisions-7 §48.4 (M-10), the «Guardar como» pattern: a file created and closed empty, opened later, a
pause, then written (how many apps, and Clavero, save to `Download`). First writes 0.5, 1, 2.9, 3.1, 5.9 and 6.1 s
after the empty close (§53.2), three bursts per version, judged by the lower-layer oracle (size and hash on the lower
file system against the mount and against EgtKorin's row). A stuck file with EgtKorin on is a PRODUCT red, named so in
the row (`red=product-harm`) and in the table, to the director; §53.1: a row not the lower file's bytes with no stuck
file is one too (`red=product-detection`). «Not judged» goes by §45.3.

What the judges make of the lines is tested here; the case and the other app's writer run on a device only, so their
shape is pinned in their source."""
import re
import subprocess
import tempfile
import unittest
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import look_oracle as lo  # noqa: E402
import look_rows as lr  # noqa: E402
from test_h42_harness import LOOK, WRITER, fun  # noqa: E402
from test_look_rows import PROVEN, UNPROVEN, all_green, verdicts  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = (ROOT / "scripts/realtime_matrix.sh").read_text(encoding="utf-8")
A = "a" * 64
B = "b" * 64
EMPTY = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
ORACLE = next(ln for ln in all_green().splitlines() if ln.startswith("look case=save_as config=both "))
BURSTS = [ln for ln in all_green().splitlines() if ln.startswith("rt8 look save_as burst=")]
STUCK = ("look case=save_as config=both files=360 stuck=2 row_diff=2 missing=0 stuck_modify=2 stuck_no_modify=0 "
         "stuck_no_events=0 verdict=red stuck_first=d/b2/s3100-4.txt:0/48,d/b3/s6100-0.txt:0/48 "
         "diff_all=d/b2/s3100-4.txt,d/b3/s6100-0.txt stuck_empty=2")


def row(text):
    return verdicts(text)["save-as"]


class SaveAsRowTest(unittest.TestCase):
    """The row `save-as`: the case's oracle line, its three bursts, every written file compared."""

    def test_it_is_a_row_judged_by_the_oracle(self):
        self.assertEqual(("save_as", "both"), lr.ORACLE_CASES["save-as"])
        self.assertIn("save-as", lr.ROW_IDS)
        self.assertEqual(3, len(BURSTS))
        r = row(all_green())
        self.assertEqual("pass", r.result, r.reason)

    def test_a_stuck_file_is_a_product_red(self):
        r = row(all_green().replace(ORACLE, STUCK))
        self.assertEqual(("fail", "product-harm"), (r.result, r.red))
        self.assertTrue(r.reason.startswith("PRODUCT red (harm)"), r.reason)
        self.assertIn("§48.4", r.reason)
        self.assertIn("stuck=2", r.reason)
        self.assertIn("d/b2/s3100-4.txt", r.reason)

    def test_a_stuck_file_is_a_product_red_whatever_else_is_missing(self):
        # The stuck file is the evidence: neither the bursts' lines nor the positive control take it away.
        text = all_green().replace(ORACLE, STUCK)
        for b in BURSTS:
            text = text.replace(b + "\n", "")
        text = text.replace(f"look case=pc config=control {PROVEN}", f"look case=pc config=control {UNPROVEN}")
        text = text.replace("rt8 look save_as in_window=60 ", "rt8 look save_as in_window=0 ")
        r = row(text)
        self.assertEqual(("fail", "product-harm"), (r.result, r.red))

    ROW_DIFF = (ORACLE.replace("row_diff=0", "row_diff=1").replace("verdict=green", "verdict=red")
                + " diff_all=d/b1/s2900-3.txt")

    def test_a_row_that_is_not_the_lower_files_is_a_product_detection_red(self):
        """Director decisions-7 §53.1: written, settled, and its row still not the lower file's bytes: EgtKorin
        missed the write."""
        r = row(all_green().replace(ORACLE, self.ROW_DIFF))
        self.assertEqual(("fail", "product-detection"), (r.result, r.red))
        self.assertTrue(r.reason.startswith("PRODUCT red (detection)"), r.reason)
        self.assertIn("§53.1", r.reason)
        self.assertIn("row_diff=1", r.reason)

    def test_a_row_diff_with_the_pass_not_settled_is_not_judged(self):
        settled = "rt8 look outcome case=save_as by=stream settled=ok watch=caught_up"
        r = row(all_green().replace(ORACLE, self.ROW_DIFF).replace(settled, settled.replace("settled=ok", "settled=timeout")))
        self.assertEqual("not_judged", r.result)
        self.assertIn("settled=timeout", r.reason)

    def test_a_row_diff_over_an_empty_rows_dump_is_not_run(self):
        # hz fix 2 (Nm-3): from the case's own dump count, not from a list the script cuts at 600 characters.
        for dump in ("rt8 look save_as dump_rows=0", "rt8 look save_as dump_rows=", ""):
            r = row(all_green().replace(ORACLE, self.ROW_DIFF).replace("rt8 look save_as dump_rows=360", dump))
            self.assertEqual(("fail", "not_predicted"), (r.result, r.red), dump)
            self.assertIn("not run", r.reason)
            self.assertIn("rows dump", r.reason)

    def test_a_missing_file_is_red_not_product(self):
        line = ORACLE.replace("missing=0", "missing=1").replace("verdict=green", "verdict=red")
        r = row(all_green().replace(ORACLE, line))
        self.assertEqual(("fail", "not_predicted"), (r.result, r.red))
        self.assertNotIn("PRODUCT", r.reason)

    def test_fewer_than_three_bursts_is_not_run(self):
        r = row(all_green().replace(BURSTS[2] + "\n", ""))
        self.assertEqual(("fail", "not_predicted"), (r.result, r.red))
        self.assertIn("not run", r.reason)
        self.assertIn("2 of 3 bursts", r.reason)

    def test_every_written_file_must_be_compared(self):
        r = row(all_green().replace(ORACLE, ORACLE.replace("files=360", "files=359")))
        self.assertEqual("fail", r.result)
        self.assertIn("359", r.reason)
        self.assertIn("360", r.reason)

    def test_green_with_the_oracle_unproven_is_not_judged(self):
        # No stuck file seen is no evidence when the positive control saw none on this version either (§45.3).
        text = all_green().replace(f"look case=pc config=control {PROVEN}", f"look case=pc config=control {UNPROVEN}")
        self.assertNotEqual("pass", verdicts(text)["8c"].result)
        r = row(text)
        self.assertEqual("not_judged", r.result)
        self.assertIn("8c", r.reason)

    def test_bursts_lost_with_the_trace_head_are_not_judged(self):
        text = all_green()
        for b in BURSTS:
            text = text.replace(b + "\n", "")
        text += "rt8 look trace_parts case=save_as config=both judged=no reason=log_lost\n"
        r = row(text)
        self.assertEqual("not_judged", r.result)
        self.assertIn("log_lost", r.reason)

    def test_not_run_is_red(self):
        r = row(all_green().replace(ORACLE, "look case=save_as config=both verdict=not_run reason=budget"))
        self.assertEqual(("fail", "not_predicted"), (r.result, r.red))
        self.assertIn("not run", r.reason)


class StuckEmptyOracleTest(unittest.TestCase):
    """The oracle's line counts the stuck files that read empty through the mount while the lower file has bytes
    (`stuck_empty=`): the saved copy the user would find empty (D1 check 12 compares its size by USB)."""

    def test_stuck_files_read_empty_are_counted(self):
        lower = {"d/b1/s0-0.txt": (48, A), "d/b1/s0-1.txt": (48, A), "d/b1/s0-2.txt": (48, A)}
        fuse = {"d/b1/s0-0.txt": (0, EMPTY), "d/b1/s0-1.txt": (20, B), "d/b1/s0-2.txt": (48, A)}
        r = lo.compare(lower, fuse, {}, {}, want_rows=False)
        self.assertIn(" stuck_empty=1", lo.line("save_as", "both", r))

    def test_no_stuck_file_no_count(self):
        lower = {"d/b1/s0-0.txt": (48, A)}
        r = lo.compare(lower, dict(lower), {}, {}, want_rows=False)
        self.assertNotIn("stuck_empty", lo.line("save_as", "both", r))


class SaveAsTableTest(unittest.TestCase):
    """A product red is named as such in the table and in an error line; the column is not green."""

    def test_the_table_names_a_product_red(self):
        table_part = SCRIPT[SCRIPT.index("\nrows=(1 2 3") + 1:]
        listed = re.search(r"^rows=\(([^)]*)\)", SCRIPT, re.M).group(1).split()
        self.assertIn("save-as", listed)
        lines = [r.line() for r in lr.judge(all_green().replace(ORACLE, STUCK))]
        lines += [f"RealtimeMatrixTest row={n} result=pass ms=1 bound=2 triggers=both" for n in listed
                  if n not in lr.ROW_IDS]
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "rows.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
            (Path(d) / "j.txt").write_text("", encoding="utf-8")
            head = f"set -euo pipefail; out='{d}'; rows_file='{d}/rows.txt'; junit_file='{d}/j.txt'; sdk=99; release=x\n"
            done = subprocess.run(["bash", "-c", head + table_part], capture_output=True, text=True, check=False)
        rows = {ln.split("|")[1].strip(): ln for ln in done.stdout.splitlines() if ln.startswith("| ")}
        self.assertIn("| PRODUCT red: harm (decisions-7 §48.4, §53.1) |", rows["save-as"])
        self.assertIn("PRODUCT reds, to the director (decisions-7 §48.4, §53.1): save-as.", done.stdout)
        self.assertIn("::error::real-time matrix on API 99: PRODUCT reds", done.stdout)
        self.assertIn("Column NOT green", done.stdout)
        self.assertNotIn("Reds not predicted", done.stdout)
        self.assertEqual(1, done.returncode)


class SaveAsScriptTest(unittest.TestCase):
    """realtime_matrix.sh runs the case with both triggers, with a budget of its own, and names its row."""

    def test_the_case_runs_with_a_budget(self):
        self.assertRegex(SCRIPT, r"(?m)^look_case save_as both$")
        self.assertRegex(SCRIPT, r"\[save_as\]=\d+")
        self.assertRegex(SCRIPT, r'\[save-as\]="[^"]*§48\.4[^"]*"')


class SaveAsSourceTest(unittest.TestCase):
    """The case and the other app's writer, which run on a device only."""

    def test_the_case_writes_three_bursts_at_the_directors_pauses(self):
        # §53.2: the first write's time from the empty close, the reopen 500 ms after it.
        self.assertRegex(LOOK, r"val SAVE_AS_PAUSES = longArrayOf\(500, 1_000, 2_900, 3_100, 5_900, 6_100\)")
        self.assertRegex(LOOK, r"const val SAVE_AS_REOPEN_MS = 500L")
        self.assertRegex(LOOK, r"const val SAVE_AS_BURSTS = 3\b")
        body = fun(LOOK, "    fun save_as()")
        self.assertIn('case("save_as")', body)
        self.assertIn("looked(relative)", body)
        self.assertIn("repeat(SAVE_AS_BURSTS)", body)
        self.assertIn('call("save_as", "$relative/b', body)
        self.assertIn('putLongArray("pausesMs", SAVE_AS_PAUSES)', body)
        self.assertIn("rt8 look save_as burst=", body)
        self.assertIn("written=", body)
        self.assertLess(body.rindex("repeat(SAVE_AS_BURSTS)"), body.index("settle(watchCaughtUp = true)"))
        self.assertLess(body.index("settle(watchCaughtUp = true)"),
                        body.index('mark("rt8 look save_as settled=${settledWord()} watch=$watchAtSettle")'))

    def test_the_writer_creates_empty_then_reopens_pauses_and_writes(self):
        self.assertIn('case "save_as":', WRITER)
        body = fun(WRITER, "    private static int saveAs(")
        empty = body.index("new FileOutputStream(file).close()")
        reopen_wait = body.index("SystemClock.sleep(reopenMs)")
        opened = body.index("(FileOutputStream stream = new FileOutputStream(file))")
        pause = body.index("SystemClock.sleep(Math.max(0L, pause - reopenMs))")
        self.assertNotIn("SystemClock.sleep(pause)", body)
        # §53.2: the writer says each file's reopen and first write, in the trace, for the window count.
        self.assertLess(opened, body.index('Log.i(TAG, "rt8 save_as reopen path=" + file.getPath())'))
        self.assertLess(body.index('Log.i(TAG, "rt8 save_as reopen path=" + file.getPath())'), pause)
        self.assertLess(pause, body.index('Log.i(TAG, "rt8 save_as write path=" + file.getPath())'))
        self.assertLess(body.index('Log.i(TAG, "rt8 save_as write path=" + file.getPath())'), body.index(
            "stream.write(content(file, false))"))
        written = body.index("stream.write(content(file, false))")
        self.assertLess(empty, reopen_wait)
        self.assertLess(reopen_wait, opened)
        self.assertLess(opened, pause)
        self.assertLess(pause, written)
        self.assertIn('"s" + pause + "-" + i + ".txt"', body)


if __name__ == "__main__":
    unittest.main()
