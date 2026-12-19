# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""Fix round 1 of the hz harness round (review-hz.md; director decisions-7 §53):

- §53.2: a green `save_as` needs at least 60 files whose trace shows an EgtKorin look between the file's reopen and
  its first write (`in_window=`); the script counts them from the writer's own lines in the same trace;
- §53.1: in the table, `red=product-detection` and `red=product-harm`, each a product red with its `::error::`;
- review I-2: on 37.x, with 8c proving the oracle and stuck_watched's listing showing no stuck file, stuck-watched,
  stuck-renamed, stuck-restart and media-reads read «not judged» (healed before the listing), with the
  modify-read-empty count of the case's trace as the fact; on 34, 35 and 36 they stay required;
- review M-1: the workflow's comment no longer says the step fails unless every row passed."""
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import look_rows as lr  # noqa: E402
from test_look_rows import PROVEN, UNPROVEN, all_green, verdicts  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = (ROOT / "scripts/realtime_matrix.sh").read_text(encoding="utf-8")
WORKFLOW = (ROOT / ".github/workflows/android.yml").read_text(encoding="utf-8")
WINDOW = "rt8 look save_as in_window=60 files=360 modify_read_empty=0"
SDK = "rt8 look sdk sdk=36 release=16"
STUCK_LINE = next(ln for ln in all_green().splitlines() if ln.startswith("look case=stuck_watched config=both "))
RESTART_LINE = next(ln for ln in all_green().splitlines() if ln.startswith("look case=stuck_restart config=both "))
MEDIA = next(ln for ln in all_green().splitlines() if ln.startswith("rt8 look stuck_watched media_reads="))
HEALED = ("files=7050 stuck=0 stuck_judged=0 stuck_complete=0 stuck_no_row=0 missing=0 stuck_apart=0 apart_complete=0 "
          "apart_no_row=0 apart_verdict=none verdict=red proven=no control_path=d/ok.txt")
FOUR = ("stuck-watched", "stuck-renamed", "stuck-restart", "media-reads")


def function(name):
    """The text of the script's shell function [name], to its closing brace."""
    start = SCRIPT.index(f"\n{name}() {{\n") + 1
    return SCRIPT[start:SCRIPT.index("\n}\n", start) + 3]


def run_function(name, call, d):
    head = f"set -euo pipefail; out='{d}'; look_file='{d}/look.txt'\n"
    return subprocess.run(["bash", "-c", head + function(name) + call + "\n"], capture_output=True, text=True,
                          check=False)


class InWindowRowTest(unittest.TestCase):
    """§53.2: no green without the window hit on at least 60 files of the version."""

    def row(self, text):
        return verdicts(text)["save-as"]

    def test_sixty_files_in_the_window_pass(self):
        self.assertEqual("pass", self.row(all_green()).result, self.row(all_green()).reason)

    def test_fewer_than_sixty_is_not_judged(self):
        r = self.row(all_green().replace(WINDOW, WINDOW.replace("in_window=60", "in_window=59")))
        self.assertEqual(("not_judged", "not_judged"), (r.result, r.red))
        self.assertIn("in_window=59", r.reason)
        self.assertIn("60", r.reason)

    def test_no_count_is_not_judged(self):
        for line in ("", "rt8 look save_as in_window=unknown files=unknown modify_read_empty=unknown reason=log_lost"):
            r = self.row(all_green().replace(WINDOW, line))
            self.assertEqual("not_judged", r.result, line)

    def test_the_count_is_no_excuse_for_a_stuck_file(self):
        oracle = next(ln for ln in all_green().splitlines() if ln.startswith("look case=save_as config=both "))
        stuck = oracle.replace("stuck=0", "stuck=1").replace("verdict=green", "verdict=red")
        r = self.row(all_green().replace(WINDOW, "").replace(oracle, stuck))
        self.assertEqual(("fail", "product-harm"), (r.result, r.red))


class InWindowScriptTest(unittest.TestCase):
    """§53.2: the count, from the trace: the writer's `rt8 save_as reopen` and `rt8 save_as write` lines for each file
    and EgtKorin's lookups (`rt8 lookup`, `rt8 scan`, `rt8 rs`) of that file between them."""

    TRACE = "\n".join([
        "12-19 10:00:00.000  1  1 I EgtKorinE2E: rt8 lookup deb path=/storage/emulated/0/Download/x/b1/s500-0.txt",
        "12-19 10:00:00.500  2  2 I EgtKorinE2E: rt8 save_as reopen path=/storage/emulated/0/Download/x/b1/s500-0.txt",
        "12-19 10:00:00.501  2  2 I EgtKorinE2E: rt8 save_as write path=/storage/emulated/0/Download/x/b1/s500-0.txt",
        "12-19 10:00:00.500  2  3 I EgtKorinE2E: rt8 save_as reopen path=/storage/emulated/0/Download/x/b1/s3100-0.txt",
        "12-19 10:00:03.000  1  1 I EgtKorinE2E: rt8 lookup stat path=/storage/emulated/0/Download/x/b1/s3100-0.txt",
        "12-19 10:00:03.001  1  1 I EgtKorinE2E: rt8 scan modify-read-empty path=/storage/emulated/0/Download/x/b1/"
        "s3100-0.txt",
        "12-19 10:00:03.100  2  3 I EgtKorinE2E: rt8 save_as write path=/storage/emulated/0/Download/x/b1/s3100-0.txt",
        "12-19 10:00:00.500  2  4 I EgtKorinE2E: rt8 save_as reopen path=/storage/emulated/0/Download/x/b1/s3100-1.txt",
        "12-19 10:00:03.000  1  1 I EgtKorinE2E: rt8 lookup stat path=/storage/emulated/0/Download/x/b1/s3100-10.txt",
        "12-19 10:00:03.100  2  4 I EgtKorinE2E: rt8 save_as write path=/storage/emulated/0/Download/x/b1/s3100-1.txt",
        "12-19 10:00:04.000  1  1 I EgtKorinE2E: rt8 scan readStart=1 before=a after=b path=/storage/emulated/0/"
        "Download/x/b1/s3100-1.txt",
    ]) + "\n"

    def test_counts_the_files_looked_at_inside_their_window(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "trace.txt").write_text(self.TRACE.replace("\n", "\r\n"), encoding="utf-8")
            done = run_function("save_as_window", f"save_as_window '{d}/trace.txt' no", d)
        self.assertEqual(0, done.returncode, done.stderr)
        self.assertIn("rt8 look save_as in_window=1 files=3 modify_read_empty=1", done.stdout)

    def test_a_lost_head_has_no_count(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "trace.txt").write_text(self.TRACE, encoding="utf-8")
            done = run_function("save_as_window", f"save_as_window '{d}/trace.txt' yes", d)
        self.assertIn("rt8 look save_as in_window=unknown files=unknown modify_read_empty=unknown reason=log_lost",
                      done.stdout)

    def test_no_writer_line_has_no_count(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "trace.txt").write_text("", encoding="utf-8")
            done = run_function("save_as_window", f"save_as_window '{d}/trace.txt' no", d)
        self.assertIn("rt8 look save_as in_window=unknown files=0 ", done.stdout)
        self.assertIn("reason=no_writer_lines", done.stdout)

    def test_look_case_runs_it_and_the_outcome_for_save_as(self):
        body = function("look_case")
        self.assertIn('if [ "$1" = save_as ]; then', body)
        self.assertIn('outcome save_as "$text" "$trace"', body)
        self.assertIn('save_as_window "$trace" "$lost"', body)


class ProductTableTest(unittest.TestCase):
    """§53.1: each product red has its own label in the table; both go to the director with an `::error::`."""

    def table(self, text):
        table_part = SCRIPT[SCRIPT.index("\nrows=(1 2 3") + 1:]
        listed = re.search(r"^rows=\(([^)]*)\)", SCRIPT, re.M).group(1).split()
        lines = [r.line() for r in lr.judge(text)]
        lines += [f"RealtimeMatrixTest row={n} result=pass ms=1 bound=2 triggers=both" for n in listed
                  if n not in lr.ROW_IDS]
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "rows.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
            (Path(d) / "j.txt").write_text("", encoding="utf-8")
            head = f"set -euo pipefail; out='{d}'; rows_file='{d}/rows.txt'; junit_file='{d}/j.txt'; sdk=99; release=x\n"
            return subprocess.run(["bash", "-c", head + table_part], capture_output=True, text=True, check=False)

    def test_a_detection_red_is_named(self):
        oracle = next(ln for ln in all_green().splitlines() if ln.startswith("look case=save_as config=both "))
        bad = oracle.replace("row_diff=0", "row_diff=2").replace("verdict=green", "verdict=red")
        done = self.table(all_green().replace(oracle, bad))
        rows = {ln.split("|")[1].strip(): ln for ln in done.stdout.splitlines() if ln.startswith("| ")}
        self.assertIn("| PRODUCT red: detection (decisions-7 §53.1) |", rows["save-as"])
        self.assertIn("PRODUCT reds, to the director (decisions-7 §48.4, §53.1): save-as.", done.stdout)
        self.assertIn("::error::real-time matrix on API 99: PRODUCT reds", done.stdout)
        self.assertNotIn("Reds not predicted", done.stdout)
        self.assertEqual(1, done.returncode)


class HealedTest(unittest.TestCase):
    """Review I-2: on 37.x the view heals before the oracle lists (H-B), a platform cause: with 8c proving the oracle
    and no stuck file in stuck_watched's listing, the four rows read «not judged», never green and never red."""

    @staticmethod
    def healed(sdk="37", restart=HEALED, extra="rt8 look stuck_watched modify_read_empty=12"):
        text = all_green().replace(SDK, f"rt8 look sdk sdk={sdk} release=x")
        text = text.replace(STUCK_LINE, f"look case=stuck_watched config=both {HEALED}")
        text = text.replace(RESTART_LINE, f"look case=stuck_restart config=both {restart}")
        text = text.replace(MEDIA, "rt8 look stuck_watched media_reads=0 asked=0 errors=0 no_cursor=0 match=0 push=0 "
                                   "app_asked=0 junit=ok read_failed=0 control=passed")
        return text + extra + "\n"

    def test_on_37_the_four_rows_read_not_judged_with_the_fact(self):
        rows = verdicts(self.healed())
        for rid in FOUR:
            self.assertEqual(("not_judged", "not_judged"), (rows[rid].result, rows[rid].red), rid)
            self.assertIn("healed before the listing", rows[rid].reason, rid)
            self.assertIn("modify_read_empty=12", rows[rid].reason, rid)

    def assert_required(self, rows, why):
        """The three stuck rows red; media-reads, never red (§53.3, §57.3 H3), «not judged» for nothing asked, not
        «healed»."""
        for rid in FOUR[:3]:
            self.assertEqual("fail", rows[rid].result, (why, rid))
        media = rows["media-reads"]
        self.assertEqual(("not_judged", "not_judged"), (media.result, media.red), why)
        self.assertIn("nothing asked", media.reason, why)
        self.assertNotIn("healed", media.reason, why)

    def test_on_34_35_36_they_stay_required(self):
        for sdk in ("34", "35", "36"):
            self.assert_required(verdicts(self.healed(sdk)), sdk)

    def test_with_the_oracle_unproven_they_stay_red(self):
        text = self.healed().replace(f"look case=pc config=control {PROVEN}", f"look case=pc config=control {UNPROVEN}")
        self.assert_required(verdicts(text), "unproven")

    def test_a_stuck_file_after_the_restart_with_a_complete_row_stays_red(self):
        bad = HEALED.replace("stuck=0 stuck_judged=0 stuck_complete=0", "stuck=1 stuck_judged=1 stuck_complete=1")
        rows = verdicts(self.healed(restart=bad))
        self.assertEqual("fail", rows["stuck-restart"].result)

    def test_no_sdk_line_keeps_them_required(self):
        self.assert_required(verdicts(self.healed().replace("rt8 look sdk sdk=37 release=x\n", "")), "no sdk")

    def test_the_script_logs_the_sdk_and_the_count(self):
        self.assertIn('echo "rt8 look sdk sdk=$sdk release=$release" | tee -a "$look_file"', SCRIPT)
        self.assertLess(SCRIPT.index('look_file="$out/look.txt"'), SCRIPT.index("rt8 look sdk sdk=$sdk"))
        self.assertIn('if [ "$1" = stuck_watched ]; then modify_read_empty "$trace" "$lost"; fi', function("look_case"))

    def test_the_count_comes_from_the_trace(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "t.txt").write_text("x rt8 scan modify-read-empty path=/a\r\ny\nz rt8 scan modify-read-empty "
                                           "path=/b\n", encoding="utf-8")
            done = run_function("modify_read_empty", f"modify_read_empty '{d}/t.txt' no", d)
            lost = run_function("modify_read_empty", f"modify_read_empty '{d}/t.txt' yes", d)
        self.assertIn("rt8 look stuck_watched modify_read_empty=2", done.stdout)
        self.assertIn("rt8 look stuck_watched modify_read_empty=unknown reason=log_lost", lost.stdout)


class WorkflowCommentTest(unittest.TestCase):
    """Review M-1: with rows «not judged» the step is green; the close table is read row by row (§45.3)."""

    def test_the_comment_says_what_the_step_does(self):
        self.assertNotIn("fails the job unless every row passed", WORKFLOW)
        self.assertIn("not judged", WORKFLOW)


if __name__ == "__main__":
    unittest.main()
