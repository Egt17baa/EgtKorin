# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""Director decisions-7 §43.6, a fact for the harness lane: «no frozen prefix» was never established. In the positive
control a second looker stats each two-write file after its first write; a file whose size through the mount is above
0 and below its size on the lower file system after its writer closed is a frozen prefix: logged, the row
`frozen-prefix` red, to the director."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import look_oracle as lo  # noqa: E402
import look_rows as lr  # noqa: E402
import test_realtime_matrix_h42 as rm  # noqa: E402
from test_look_rows import all_green, verdicts  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
WRITER = (ROOT / "android/e2e-writer/src/io/github/egt17baa/e2ewriter/WriterProvider.java").read_text(encoding="utf-8")
PC = next(ln for ln in all_green().splitlines() if ln.startswith("look case=pc config=control "))
TRY = next(ln for ln in all_green().splitlines() if ln.startswith("rt8 look pc app_running="))


class OracleTest(unittest.TestCase):
    def line(self, fuse):
        lower = {"d/f-0.txt": (30, "a"), "d/two/p-0.txt": (40, "b"), "d/two/p-1.txt": (40, "c")}
        r = lo.compare(lower, {"d/f-0.txt": (0, "x"), **fuse}, {}, {}, want_rows=False)
        return lo.line("pc", "control", r, expect_stuck=True)

    def test_a_size_above_0_and_below_the_lower_size_is_a_frozen_prefix(self):
        line = self.line({"d/two/p-0.txt": (20, "y"), "d/two/p-1.txt": (40, "c")})
        self.assertIn(" frozen=1 ", line + " ")
        self.assertIn("frozen_all=d/two/p-0.txt:20/40", line)

    def test_a_size_of_0_or_the_whole_size_is_not(self):
        line = self.line({"d/two/p-0.txt": (0, "y"), "d/two/p-1.txt": (40, "c")})
        self.assertIn(" frozen=0", line)
        self.assertNotIn("frozen_all=", line)
        # A size above the lower one is a difference (stuck), not a prefix.
        self.assertIn(" frozen=0", self.line({"d/two/p-0.txt": (41, "y"), "d/two/p-1.txt": (40, "c")}))

    def test_only_the_positive_control_prints_it(self):
        r = lo.compare({"d/f-0.txt": (30, "a")}, {"d/f-0.txt": (30, "a")}, {}, {}, want_rows=False)
        self.assertNotIn("frozen", lo.line("burst", "both", r))


class RowTest(unittest.TestCase):
    def row(self, text):
        return verdicts(text)["frozen-prefix"]

    def test_it_is_a_row_of_the_table_and_passes_with_no_frozen_file(self):
        script = (ROOT / "scripts/realtime_matrix.sh").read_text(encoding="utf-8")
        self.assertIn("frozen-prefix", lr.ROW_IDS)
        self.assertIn("[frozen-prefix]=", script)
        self.assertIn(" frozen=0", PC)
        self.assertIn(",between=", TRY)
        self.assertEqual("pass", self.row(all_green()).result, self.row(all_green()).reason)

    def test_one_frozen_file_is_red_and_to_the_director(self):
        text = all_green().replace(PC, PC.replace(" frozen=0", " frozen=1") + " frozen_all=d/two/p-7.txt:20/40")
        r = self.row(text)
        self.assertEqual(("fail", "not_predicted"), (r.result, r.red))
        self.assertIn("to the director", r.reason)
        self.assertIn("d/two/p-7.txt:20/40", r.reason)

    def test_a_frozen_file_on_the_first_try_still_counts_when_the_control_was_repeated(self):
        first = PC.replace(" frozen=0", " frozen=2") + " frozen_all=d/two/p-7.txt:20/40,d/two/p-8.txt:1/40"
        text = all_green().replace(PC, first + "\n" + PC)
        self.assertEqual("fail", self.row(text).result)

    def test_no_line_is_not_run(self):
        r = self.row(all_green().replace(PC, PC.replace(" frozen=0", "")))
        self.assertEqual("fail", r.result)
        self.assertIn("not run", r.reason)

    def test_no_stat_between_the_two_writes_establishes_nothing(self):
        """The second looker's stat must have come after the first write and before the second, at least once: else
        «no frozen prefix» is as unestablished as before."""
        none = TRY.replace(",between=" + lr._field("prefix", TRY).split("between=")[1].split(",")[0], ",between=0")
        r = self.row(all_green().replace(TRY, none))
        # Director decisions-7 §45.5: «not established» is «not judged», neither red nor green.
        self.assertEqual("not_judged", r.result)
        self.assertIn("not established", r.reason)
        # Review hz M-3: no prefix= at all, the handshake never ran (§45.2): not run, red.
        r = self.row(all_green().replace(TRY, TRY.split(" prefix=")[0]))
        self.assertEqual("fail", r.result)
        self.assertIn("not run", r.reason)

    def test_it_does_not_change_the_positive_controls_own_row(self):
        text = all_green().replace(PC, PC.replace(" frozen=0", " frozen=1") + " frozen_all=d/two/p-7.txt:20/40")
        self.assertEqual("pass", verdicts(text)["8c"].result)


class WriterTest(unittest.TestCase):
    def test_a_second_looker_stats_each_two_write_file_between_its_writes(self):
        """§44.5 H-C: no longer at its first MODIFY with a 200 ms wait; a handshake (test_hz_harness pins it)."""
        looker = WRITER[WRITER.index("    private static final class PrefixLooker {"):]
        looker = looker[:looker.index("\n    }\n")]
        self.assertIn("Os.stat(", looker)
        body = WRITER[WRITER.index("    private static String twoWrites("):]
        body = body[:body.index("\n    }\n")]
        # The first part, the looker's answer awaited (bounded), then the rest, then the close.
        order = [body.index(s) for s in ("stream.write(bytes, 0, half)", "looker.ask(", "stream.write(bytes, half,")]
        self.assertEqual(sorted(order), order)
        self.assertIn("pc-prefix.txt", WRITER)
        self.assertIn('out.putString("prefix", twoWrites(', WRITER)
        self.assertIn('in.getInt("prefixCount"', WRITER)


class ScriptTest(unittest.TestCase):
    """realtime_matrix.sh whole, against the stand-in device."""

    def test_a_frozen_prefix_on_the_device_is_logged_and_the_row_is_red(self):
        look, calls, out = rm.run(env={"FAKE_FROZEN": "1"})
        pc = next(ln for ln in look.splitlines() if ln.startswith("look case=pc config=control "))
        self.assertIn(" frozen=1 ", pc)
        self.assertRegex(pc, r"frozen_all=Download/egtkorin-look-pc-7-1/two/p-0.txt:2/3")
        self.assertIn("rt8 look pc frozen_prefix=1 to_the_director=yes", look)
        self.assertRegex(out["rows.txt"], r"LookOracleTest row=frozen-prefix result=fail .*to the director")
        self.assertIn("::error::look on API 34: 1 frozen prefix file(s) in the positive control", out["stdout"])

    def test_with_none_the_row_passes_and_the_second_lookers_facts_are_kept(self):
        look, calls, out = rm.run()
        self.assertTrue(any("--method looked_burst" in c and "--extra prefixCount:i:" in c for c in calls))
        self.assertRegex(look, r"rt8 look pc app_running=no try=1 looked=3 timing=\S+ "
                               r"prefix=files=2,stat=2,between=2,stat_zero=0,stat_first=2")
        self.assertIn("rt8 look pc frozen_prefix=0 to_the_director=no", look)
        self.assertIn("look-pc-control.try1.prefix", out)
        self.assertIn("LookOracleTest row=frozen-prefix result=pass", out["rows.txt"])


if __name__ == "__main__":
    unittest.main()
