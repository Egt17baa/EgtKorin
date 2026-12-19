# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""Director decisions-7 §42.1 and §42.2, the rows the harness lane adds or changes: §36.2 judged three times
(stuck-watched as before, stuck-renamed, stuck-restart), the reads through MediaStore (media-reads: a missing line is
a harness red), and a lost log stream or a leftover folder as `not run`, never as a count or a pass."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import look_oracle as lo  # noqa: E402
import look_rows as lr  # noqa: E402
from test_look_rows import PROVEN, UNPROVEN, all_green, verdicts  # noqa: E402

WATCHED = next(ln for ln in all_green().splitlines() if ln.startswith("look case=stuck_watched config=both "))
RESTART = next(ln for ln in all_green().splitlines() if ln.startswith("look case=stuck_restart config=both "))
STATE = next(ln for ln in all_green().splitlines() if ln.startswith("rt8 look stuck_restart state "))
READS = next(ln for ln in all_green().splitlines() if ln.startswith("rt8 look stuck_watched media_reads="))


def unproven(text):
    return text.replace(f"look case=pc config=control {PROVEN}", f"look case=pc config=control {UNPROVEN}")


class RowsTest(unittest.TestCase):
    def test_the_new_rows_are_rows_of_the_table_and_pass_when_green(self):
        script = (Path(__file__).resolve().parent / "realtime_matrix.sh").read_text(encoding="utf-8")
        got = verdicts(all_green())
        for rid in ("stuck-watched", "stuck-renamed", "stuck-restart", "media-reads"):
            self.assertIn(rid, lr.ROW_IDS)
            self.assertIn(f"[{rid}]=", script)
            self.assertEqual("pass", got[rid].result, got[rid].reason)


class StuckRenamedTest(unittest.TestCase):
    """§42.1: the files under `renamed/` are judged, no longer «predicted red»: every one proven stuck has a row that
    is not COMPLETE."""

    def row(self, line):
        return verdicts(all_green().replace(WATCHED, line))["stuck-renamed"]

    def test_a_complete_or_missing_row_under_renamed_is_red(self):
        r = self.row(WATCHED.replace("apart_complete=0", "apart_complete=2").replace("apart_verdict=green",
                                                                                     "apart_verdict=red"))
        self.assertEqual(("fail", "not_predicted"), (r.result, r.red))
        self.assertIn("apart_complete=2", r.reason)
        r = self.row(WATCHED.replace("apart_no_row=0", "apart_no_row=1").replace("apart_verdict=green",
                                                                                 "apart_verdict=red"))
        self.assertIn("apart_no_row=1", r.reason)

    def test_no_stuck_file_under_renamed_is_not_proven(self):
        r = self.row(WATCHED.replace("stuck_apart=3", "stuck_apart=0").replace("apart_verdict=green",
                                                                               "apart_verdict=none"))
        self.assertEqual("fail", r.result)
        self.assertIn("no stuck file under renamed", r.reason)

    def test_a_line_without_the_judgement_is_not_run(self):
        r = self.row(WATCHED.replace(" apart_verdict=green", ""))
        self.assertEqual("fail", r.result)
        self.assertIn("not run", r.reason)
        r = verdicts(all_green().replace(WATCHED, "look case=stuck_watched config=both verdict=not_run "
                                                  "reason=log_lost"))["stuck-renamed"]
        self.assertIn("not run: log_lost", r.reason)

    def test_it_needs_the_oracle_proven(self):
        r = verdicts(unproven(all_green()))["stuck-renamed"]
        self.assertEqual("fail", r.result)
        self.assertIn("unproven", r.reason)


class StuckRestartTest(unittest.TestCase):
    """§42.1, P-1: the same judgement over the rows a new EgtKorin process dumped after it started and passed."""

    def row(self, old, new):
        return verdicts(all_green().replace(old, new))["stuck-restart"]

    def test_a_complete_row_after_the_restart_is_red(self):
        r = self.row(RESTART, RESTART.replace("stuck_complete=0", "stuck_complete=7").replace("verdict=green",
                                                                                              "verdict=red"))
        self.assertEqual(("fail", "not_predicted"), (r.result, r.red))
        self.assertIn("stuck_complete=7", r.reason)

    def test_the_renamed_files_count_after_the_restart_too(self):
        r = self.row(RESTART, RESTART.replace("apart_complete=0", "apart_complete=1").replace("apart_verdict=green",
                                                                                              "apart_verdict=red"))
        self.assertEqual("fail", r.result)
        self.assertIn("apart_complete=1", r.reason)
        # No stuck file under renamed/: that part has nothing to say here (stuck-renamed is red for it).
        r = self.row(RESTART, RESTART.replace("apart_verdict=green", "apart_verdict=none"))
        self.assertEqual("pass", r.result)

    def test_the_rows_must_be_another_processs(self):
        r = self.row(STATE, STATE.replace("pid_after=911", "pid_after=411").replace("new_process=yes",
                                                                                    "new_process=no"))
        self.assertEqual("fail", r.result)
        self.assertIn("new_process=no", r.reason)
        r = self.row(STATE + "\n", "")
        self.assertEqual("fail", r.result)
        self.assertIn("not run", r.reason)

    def test_not_run_a_junit_failure_and_an_unproven_oracle_are_red(self):
        r = self.row(RESTART, "look case=stuck_restart config=both verdict=not_run reason=not_ended")
        self.assertIn("not run: not_ended", r.reason)
        r = self.row(RESTART, RESTART + "\nlook case=stuck_restart config=both junit=failed")
        self.assertIn("junit failed", r.reason)
        r = verdicts(unproven(all_green()))["stuck-restart"]
        self.assertIn("unproven", r.reason)


class MediaReadsRowTest(unittest.TestCase):
    """§42.2: the fact owed for step 2. A missing line is a harness red: every path asked has its answer."""

    def row(self, new):
        return verdicts(all_green().replace(READS, new))["media-reads"]

    def test_every_path_asked_is_answered(self):
        self.assertEqual("fail", self.row(READS.replace("media_reads=40", "media_reads=39")).result)
        r = self.row("rt8 look stuck_watched media_reads=0 asked=40 match=0 reason=budget")
        self.assertEqual("fail", r.result)
        self.assertIn("budget", r.reason)

    def test_nothing_asked_is_not_judged(self):
        # Director decisions-7 §53.3, §57.3 H3: the row is never red; nothing asked is no fact, «not judged».
        r = self.row("rt8 look stuck_watched media_reads=0 asked=0 match=0 reason=no_stuck_list")
        self.assertEqual(("not_judged", "not_judged"), (r.result, r.red))
        self.assertIn("no_stuck_list", r.reason)

    def test_no_line_at_all_is_not_run(self):
        r = verdicts(all_green().replace(READS + "\n", ""))["media-reads"]
        self.assertEqual(("fail", "not_predicted"), (r.result, r.red))
        self.assertIn("not run", r.reason)

    def test_a_failed_junit_is_red(self):
        self.assertEqual("fail", self.row(READS.replace("junit=ok", "junit=failed")).result)

    def test_what_was_read_is_a_fact_not_a_verdict(self):
        """Whether MediaStore's descriptor gave the lower bytes (`match=`) is the fact asked for, either way."""
        self.assertEqual("pass", self.row(READS.replace("match=40", "match=0")).result)


class LostStreamTest(unittest.TestCase):
    """§42.2 H-3: a lost stream is `not_run reason=log_lost`; a case that could not start clean is `leftovers`."""

    def test_an_oracle_case_whose_stream_was_lost_is_not_run(self):
        for reason in ("log_lost", "leftovers"):
            text = all_green() + f"look case=writers config=both verdict=not_run reason={reason}\n"
            r = verdicts(text)["t2"]
            self.assertEqual(("fail", "not_predicted"), (r.result, r.red))
            self.assertIn(f"not run: {reason}", r.reason)

    def test_the_non_utf8_probe_says_a_lost_stream(self):
        probe = next(ln for ln in all_green().splitlines() if ln.startswith("look nonutf8 build=not-debuggable "))
        self.assertIn(" log_lost=no ", probe)
        r = verdicts(all_green().replace(probe, probe.replace("log_lost=no", "log_lost=yes")))["nonutf8-nd"]
        self.assertEqual("fail", r.result)
        self.assertIn("not run: log_lost", r.reason)


class OracleApartTest(unittest.TestCase):
    """look_oracle.py: the stuck files under the apart folder get their own verdict (§42.1)."""

    @staticmethod
    def line(rows):
        lower = {f"d/f{i}": (32, "aa") for i in range(2)} | {"d/renamed/f9": (32, "bb")}
        fuse = {p: (0, "e3") for p in lower}
        row_map = dict(rows)
        r = lo.compare(lower, fuse, row_map, {}, want_rows=True)
        return lo.stuck_line("stuck_watched", "both", r, lo.stuck_rows(r, row_map, "renamed"))

    def test_apart_verdict(self):
        failed = ("FAILED", -1, None)
        ok = {"d/f0": failed, "d/f1": failed}
        self.assertIn("apart_complete=0 apart_no_row=0 apart_verdict=green", self.line(ok | {"d/renamed/f9": failed}))
        self.assertIn("apart_complete=1 apart_no_row=0 apart_verdict=red",
                      self.line(ok | {"d/renamed/f9": ("COMPLETE", 0, "e3")}))
        self.assertIn("apart_complete=0 apart_no_row=1 apart_verdict=red", self.line(ok))

    def test_no_stuck_file_apart_is_none(self):
        lower = {"d/f0": (32, "aa")}
        r = lo.compare(lower, {"d/f0": (0, "e3")}, {"d/f0": ("FAILED", -1, None)}, {}, want_rows=True)
        line = lo.stuck_line("stuck_watched", "both", r, lo.stuck_rows(r, {"d/f0": ("FAILED", -1, None)}, "renamed"))
        self.assertIn("stuck_apart=0 apart_complete=0 apart_no_row=0 apart_verdict=none", line)
        self.assertIn("verdict=green proven=yes", line)


if __name__ == "__main__":
    unittest.main()
