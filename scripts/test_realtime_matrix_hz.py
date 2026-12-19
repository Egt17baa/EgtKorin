# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""Director decisions-7 §44.5 and §45.5 (full run 093ad8b), realtime_matrix.sh run whole against the stand-in `adb` of
test_realtime_matrix_h42.py: the log buffers set again before each look case and logged before and after it; a trace
that lost its head while the case's own file says it started and ended deletes nothing and leaves only its
trace-based parts «not judged»; the reads through MediaStore with a control; the twin-first folder's leftover; and the
count of COMPLETE rows of size 0 in every dump."""
import re
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_realtime_matrix_h42 as rm  # noqa: E402

D = "Download/egtkorin-look-stuck_watched-7"


class LostHeadRunTest(unittest.TestCase):
    """stuck_watched's and held_empty's traces lost their head (34's 2 MiB buffer), the app's own file says both
    started and ended; the twin-first folder kept an entry; after the restart one stuck file's row is COMPLETE, size
    0."""

    @classmethod
    def setUpClass(cls):
        cls.look, cls.calls, cls.out = rm.run(
            env={"FAKE_LOST": "stuck_watched held_empty", "FAKE_TWIN_LEFT": "1", "FAKE_COUNT_ROWS": "1"},
            files={"rows-stuck_watched": rm.STUCK_ROWS, "rows-stuck_restart": rm.RESTART_ROWS},
            not_debuggable=True)
        cls.rows = cls.out["rows.txt"]

    def test_the_buffers_are_set_again_before_each_case_and_logged_before_and_after(self):
        for case, config in (("writers", "both"), ("stuck_watched", "both"), ("stuck_restart", "both"),
                             ("media_reads", "-"), ("nonutf8", "both")):
            found = self.look.index(f"rt8 look buffers case={case} config={config} when=found sizes=main:")
            set_ = self.look.index(f"rt8 look buffers case={case} config={config} when=set main=64M sizes=main:")
            after = self.look.index(f"rt8 look buffers case={case} config={config} when=after sizes=main:")
            self.assertLess(found, set_, case)
            self.assertLess(set_, after, case)
        cases = sum(1 for c in self.calls if " am instrument " in c and "LookOracleTest#" in c)
        self.assertGreater(sum(1 for c in self.calls if c == "adb logcat -b main -G 64M"), cases)

    def test_a_lost_head_with_the_cases_own_file_deletes_nothing_and_is_judged(self):
        self.assertRegex(self.look, rf"rt8 look case_state case=stuck_watched config=both dir={D} started=yes "
                                    r"ended=yes pid=\d+ by=file log_lost=yes")
        self.assertNotIn("look case=stuck_watched config=both verdict=not_run", self.look)
        self.assertIn("rt8 look trace_parts case=stuck_watched config=both judged=no reason=log_lost", self.look)
        self.assertIn("look case=stuck_watched config=both files=4 stuck=3 stuck_judged=2 stuck_complete=0",
                      self.look)
        self.assertIn("LookOracleTest row=stuck-watched result=pass", self.rows)
        # The folder is kept for its follow-ups, which ran, and deleted after them.
        self.assertIn("look case=stuck_restart config=both files=4 ", self.look)
        order = [next(i for i, c in enumerate(self.calls) if needle in c) for needle in (
            "#stuck_restart", "#media_reads", f"--method delete_tree --arg {D}")]
        self.assertEqual(sorted(order), order)

    def test_only_the_trace_based_parts_read_not_judged(self):
        self.assertIn("rt8 look arrivals case=stuck_watched config=both unexplained_events=unknown "
                      "stored_file=unknown", self.look)
        self.assertRegex(self.rows, r"LookOracleTest row=arrivals result=not_judged .*reason=not judged: .*"
                                    r"stuck_watched/both")
        self.assertNotRegex(self.rows, r"row=arrivals .*unexplained arrivals")
        self.assertIn("rt8 look held_empty looks_before_modify=unknown modify_seen=unknown create_heard=unknown "
                      "reason=log_lost", self.look)
        # The row's wording from that line is test_hz_harness.LostHeadTest's: here the stand-in's rows make
        # held_empty's oracle red first (row_diff), which the row reports before its lookups.
        self.assertNotRegex(self.rows, r"row=held-empty result=pass")

    def test_a_lost_head_without_the_cases_own_file_is_still_not_run(self):
        """Not this run's cases: the old rule stands when only the stream says the case started (LostStreamTest)."""
        self.assertNotIn("reason=log_lost", "\n".join(ln for ln in self.look.splitlines()
                                                      if ln.startswith("look case=") and "verdict=not_run" in ln))

    def test_the_media_reads_have_a_passing_control(self):
        self.assertRegex(self.look, rf"rt8 look stuck_watched media_control path={D}/f-2.txt query_rows=1 id=9 "
                                    r"media_size=3 bytes=3 sha=[0-9a-f]+ error=- sha_match=yes control=passed")
        self.assertRegex(self.look, r"rt8 look stuck_watched media_reads=3 asked=3 .* junit=ok read_failed=0 "
                                    r"control=passed")
        self.assertIn("LookOracleTest row=media-reads result=pass", self.rows)

    def test_a_twin_first_leftover_is_not_run_leftover_and_its_folder_goes(self):
        # §57.3 H4: the leftover is what root still sees once it removed the folder; the main run does not start.
        self.assertIn("rt8 look nonutf8 twin_first_cleanup by=root left=1 dir=yes", self.look)
        self.assertEqual(1, sum(1 for c in self.calls if "LookOracleTest#nonutf8" in c))
        self.assertIn("look nonutf8 build=not-debuggable verdict=not_run reason=leftover left=1 dir=yes", self.look)
        self.assertRegex(self.rows, r"LookOracleTest row=nonutf8-nd result=fail .*not run: leftover")
        self.assertIn("rt8 look deleted case=nonutf8 config=both dir=Download/egtkorin-look-nonutf8-7-tw left=no",
                      self.look)
        self.assertIn("adb shell rm -rf '/sdcard/Download/egtkorin-look-nonutf8-7-tw'", self.calls)

    def test_every_dump_is_counted_for_complete_rows_of_size_0(self):
        line = next(ln for ln in self.look.splitlines() if ln.startswith("rt8 look complete_empty "))
        # §57.3 H1: every dump is proven by its case's count (FAKE_COUNT_ROWS), so the red is the COMPLETE row of size 0.
        self.assertRegex(line, r"^rt8 look complete_empty dumps=\d+ rows=\d+ complete_empty=1 empty_dumps=\d+ "
                               r"(empty_dumps_all=\S+ )?empty_dumps_lower=\d+ unproven_dumps=0 complete_empty_all=")
        self.assertIn(f"look-stuck_restart-both.rows:{D}/f-1.txt", line)
        self.assertRegex(self.rows, r"LookOracleTest row=complete-empty result=fail .*reason=COMPLETE rows of size 0")
        self.assertIn("| complete-empty |", self.out["realtime-matrix.md"])


class ControlFailsRunTest(unittest.TestCase):
    """n-4: the control query fails; one stuck file's read failed after its row was found, one had no cursor."""

    @classmethod
    def setUpClass(cls):
        cls.look, cls.calls, cls.out = rm.run(
            env={"FAKE_MEDIA_CONTROL_FAIL": "1", "FAKE_MEDIA_MIX": "1"},
            files={"rows-stuck_watched": rm.STUCK_ROWS, "rows-stuck_restart": rm.STUCK_ROWS})
        cls.rows = cls.out["rows.txt"]

    def test_without_a_passing_control_the_row_is_not_established(self):
        self.assertRegex(self.look, r"rt8 look stuck_watched media_control path=\S+/f-2.txt .*error=FileNotFound\S* "
                                    r"sha_match=no control=failed")
        self.assertRegex(self.rows, r"LookOracleTest row=media-reads result=not_judged .*reason=not judged: not "
                                    r"established")

    def test_a_read_that_failed_after_the_row_was_found_is_said_apart(self):
        reads = [ln for ln in self.look.splitlines() if ln.startswith("rt8 look stuck_watched media_read path=")]
        self.assertTrue(reads[0].endswith(" answer=read_failed"), reads[0])
        self.assertIn("rt8 look stuck_watched media_reads=1 asked=3 errors=0 no_cursor=1 ", self.look)
        self.assertRegex(self.look, r"read_failed=1 control=failed")

    def test_no_complete_row_of_size_0_and_the_empty_dumps_named(self):
        line = next(ln for ln in self.look.splitlines() if ln.startswith("rt8 look complete_empty "))
        self.assertRegex(line, r"^rt8 look complete_empty dumps=\d+ rows=\d+ complete_empty=0 empty_dumps=\d+")
        dumps = int(re.search(r"complete_empty dumps=(\d+)", line).group(1))
        self.assertEqual(dumps, sum(1 for name in self.out if name.endswith(".rows")))
        # Review hz I-3: the stand-in dumps no rows for most cases; those dumps are named. §57.3 H1: this stand-in's
        # cases log no count of the rows they dumped, so no dump is proven and the row is not run.
        empty = sorted(name.rsplit("/", 1)[-1] for name, body in self.out.items()
                       if name.endswith(".rows") and not re.search(r"(?m)^row ", body))
        self.assertTrue(empty)
        self.assertIn(f"empty_dumps={len(empty)} ", line + " ")
        self.assertIn(f" unproven_dumps={dumps} ", line + " ")
        self.assertRegex(self.rows, r"LookOracleTest row=complete-empty result=fail .*reason=not run: rows dumps "
                                    r"not as many rows as their case logged, or no count")


if __name__ == "__main__":
    unittest.main()
