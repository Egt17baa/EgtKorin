#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""Tests for look_oracle.py (director decisions-7 §25.4, R16): made-up listings of the lower file system, of the
FUSE view, of EgtKorin's rows and of the test looker's events."""
import contextlib
import io
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import look_oracle as lo  # noqa: E402

A = "a" * 64
B = "b" * 64
EMPTY = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"


class ParseTest(unittest.TestCase):
    def test_listing_lines_and_noise(self):
        text = f"32 {A} Download/x/f-1.txt\nfind: permission denied\n0 {EMPTY} Download/x/f 2.txt\n\n"
        self.assertEqual(
            {"Download/x/f-1.txt": (32, A), "Download/x/f 2.txt": (0, EMPTY)},
            lo.listing(text),
        )

    def test_sizes_and_sha256sum_output_are_joined(self):
        sizes = "32 Download/x/f-1.txt\n0 Download/x/f-2.txt\nstat: cannot stat\n"
        shas = f"{A}  Download/x/f-1.txt\n{EMPTY}  Download/x/f-2.txt\n{B}  Download/x/gone.txt\n"
        self.assertEqual(
            {"Download/x/f-1.txt": (32, A), "Download/x/f-2.txt": (0, EMPTY)},
            lo.joined(sizes, shas),
        )

    def test_rows_and_events(self):
        rows = lo.rows(f"row COMPLETE 32 {A} Download/x/f-1.txt\nrow FAILED 0 - Download/x/f-2.txt\nnoise\n")
        self.assertEqual(("COMPLETE", 32, A), rows["Download/x/f-1.txt"])
        self.assertEqual(("FAILED", 0, None), rows["Download/x/f-2.txt"])
        events = lo.events("ev Download/x/f-1.txt C,M,W\nev Download/x/f-2.txt C,W\n")
        self.assertEqual(["C", "M", "W"], events["Download/x/f-1.txt"])


class CompareTest(unittest.TestCase):
    def test_all_whole_is_green(self):
        lower = {"d/f1": (32, A), "d/f2": (32, B)}
        rows = {"d/f1": ("COMPLETE", 32, A), "d/f2": ("COMPLETE", 32, B)}
        r = lo.compare(lower, dict(lower), rows, {}, want_rows=True)
        self.assertEqual((2, [], [], []), (r.files, r.stuck, r.row_diff, r.missing))
        self.assertTrue(r.green)

    def test_a_file_reading_empty_through_fuse_is_stuck(self):
        lower = {"d/f1": (32, A)}
        r = lo.compare(lower, {"d/f1": (0, EMPTY)}, {"d/f1": ("COMPLETE", 0, EMPTY)}, {}, want_rows=True)
        self.assertEqual(["d/f1"], r.stuck)
        self.assertEqual(["d/f1"], r.row_diff)
        self.assertFalse(r.green)

    def test_a_row_for_other_bytes_or_not_complete_or_absent_differs(self):
        lower = {"d/f1": (32, A), "d/f2": (32, A), "d/f3": (32, A)}
        rows = {"d/f1": ("COMPLETE", 32, B), "d/f2": ("FAILED", 32, A)}
        r = lo.compare(lower, dict(lower), rows, {}, want_rows=True)
        self.assertEqual(["d/f1", "d/f2", "d/f3"], r.row_diff)
        self.assertEqual([], r.stuck)

    def test_the_control_compares_no_rows(self):
        lower = {"d/f1": (32, A)}
        r = lo.compare(lower, dict(lower), {}, {}, want_rows=False)
        self.assertTrue(r.green)

    def test_a_file_missing_from_the_fuse_view_differs(self):
        r = lo.compare({"d/f1": (32, A)}, {}, {}, {}, want_rows=False)
        self.assertEqual(["d/f1"], r.missing)
        self.assertFalse(r.green)

    def test_an_empty_lower_listing_is_never_green(self):
        r = lo.compare({}, {}, {}, {}, want_rows=False)
        self.assertFalse(r.green)

    def test_modify_before_close_on_stuck_files(self):
        lower = {"d/f1": (32, A), "d/f2": (32, A), "d/f3": (32, A)}
        fuse = {"d/f1": (0, EMPTY), "d/f2": (0, EMPTY), "d/f3": (32, A)}
        events = {"d/f1": ["C", "M", "W"], "d/f2": ["C", "W"]}
        r = lo.compare(lower, fuse, {}, events, want_rows=False)
        self.assertEqual((1, 1, 0), (r.stuck_modify, r.stuck_no_modify, r.stuck_no_events))


class LineTest(unittest.TestCase):
    def test_the_summary_line(self):
        lower = {"d/f1": (32, A), "d/f2": (32, A)}
        r = lo.compare(lower, {"d/f1": (0, EMPTY), "d/f2": (32, A)}, {}, {}, want_rows=False)
        line = lo.line("t1", "both", r)
        self.assertIn("look case=t1 config=both files=2 stuck=1 row_diff=0 missing=0", line)
        self.assertIn("verdict=red", line)
        self.assertIn("stuck_first=d/f1:0/32", line)



class PositiveControlTest(unittest.TestCase):
    """§27.3: the positive control proves the oracle on the device: green only when it sees a stuck file."""

    def test_a_stuck_file_makes_the_positive_control_green(self):
        lower = {"d/f1": (32, A), "d/f2": (32, A)}
        r = lo.compare(lower, {"d/f1": (0, EMPTY), "d/f2": (32, A)}, {}, {}, want_rows=False)
        line = lo.line("pc", "control", r, expect_stuck=True)
        self.assertIn("verdict=green", line)
        self.assertIn("control=positive", line)

    def test_no_stuck_file_leaves_the_oracle_unproven(self):
        lower = {"d/f1": (32, A)}
        r = lo.compare(lower, dict(lower), {}, {}, want_rows=False)
        line = lo.line("pc", "control", r, expect_stuck=True)
        self.assertIn("verdict=red", line)
        self.assertIn("oracle=unproven", line)

    def test_an_empty_control_is_never_green(self):
        r = lo.compare({}, {}, {}, {}, want_rows=False)
        self.assertIn("verdict=red", lo.line("pc", "control", r, expect_stuck=True))

    def test_every_stuck_file_is_listed_with_its_lower_size(self):
        lower = {f"d/f{i}": (32, A) for i in range(SHOWN_PLUS)}
        fuse = {p: (0, EMPTY) for p in lower}
        r = lo.compare(lower, fuse, {}, {}, want_rows=False)
        line = lo.line("pc", "control", r, expect_stuck=True)
        for p in lower:
            self.assertIn(f"{p}:0/32", line.split("stuck_all=", 1)[1])

    def test_the_cli_takes_the_positive_control_flag(self):
        self.assertTrue(lo.parser().parse_args(
            ["--case", "pc", "--lower-sizes", "a", "--lower-shas", "b", "--fuse-sizes", "c", "--fuse-shas", "d",
             "--expect-stuck"]).expect_stuck)


class MainExitTest(unittest.TestCase):
    """Review I-2: the oracle's exit status says its verdict; a difference or an unproven control is non-zero."""

    def run_main(self, lower_sizes, fuse_sizes, *extra):
        import io
        import tempfile
        from contextlib import redirect_stdout
        with tempfile.TemporaryDirectory() as d:
            files = {}
            for name, text in (("ls", lower_sizes), ("fs", fuse_sizes)):
                files[name] = Path(d) / name
                files[name].write_text(text, encoding="utf-8")
            shas = Path(d) / "shas"
            shas.write_text(f"{A}  d/f1\n", encoding="utf-8")
            fshas = Path(d) / "fshas"
            fshas.write_text(f"{A if fuse_sizes.startswith('32') else EMPTY}  d/f1\n", encoding="utf-8")
            with redirect_stdout(io.StringIO()):
                return lo.main(["--case", "c", "--lower-sizes", str(files["ls"]), "--lower-shas", str(shas),
                                "--fuse-sizes", str(files["fs"]), "--fuse-shas", str(fshas), *extra])

    def test_green_is_zero(self):
        self.assertEqual(0, self.run_main("32 d/f1\n", "32 d/f1\n"))

    def test_a_difference_is_non_zero(self):
        self.assertEqual(1, self.run_main("32 d/f1\n", "0 d/f1\n"))

    def test_an_unproven_positive_control_is_non_zero(self):
        self.assertEqual(1, self.run_main("32 d/f1\n", "32 d/f1\n", "--expect-stuck"))

    def test_a_proven_positive_control_is_zero(self):
        self.assertEqual(0, self.run_main("32 d/f1\n", "0 d/f1\n", "--expect-stuck"))


class DiffListTest(unittest.TestCase):
    """§29.1: the line lists every differing file (stuck, row differs or missing) when there are few, so a red can be
    told predicted or not; past DIFF_ALL_MAX it says `diff_all=over`."""

    def test_every_differing_file_is_listed(self):
        lower = {"d/a": (32, A), "d/b": (32, A), "d/c": (32, A)}
        r = lo.compare(lower, {"d/a": (0, EMPTY), "d/b": (32, A)}, {"d/a": ("COMPLETE", 0, EMPTY)}, {}, want_rows=True)
        self.assertIn("diff_all=d/a,d/b,d/c", lo.line("t2", "both", r))

    def test_a_long_list_is_over(self):
        lower = {f"d/f{i}": (32, A) for i in range(lo.DIFF_ALL_MAX + 1)}
        r = lo.compare(lower, {}, {}, {}, want_rows=False)
        self.assertIn("diff_all=over", lo.line("b", "both", r))

    def test_a_green_line_lists_nothing(self):
        lower = {"d/a": (32, A)}
        r = lo.compare(lower, dict(lower), {}, {}, want_rows=False)
        self.assertNotIn("diff_all=", lo.line("b", "both", r))


class StuckNotCompleteTest(unittest.TestCase):
    """§36.2 (`stuck_watched`): every file the oracle proves stuck must have a row that is not COMPLETE; files under
    the folder named by --apart (renamed after its files were written) are listed apart and not judged."""

    LOWER = {"d/a": (32, A), "d/b": (32, A), "d/renamed/c": (32, A), "d/ok": (32, A)}
    FUSE = {"d/a": (0, EMPTY), "d/b": (0, EMPTY), "d/renamed/c": (0, EMPTY), "d/ok": (32, A)}

    def judged(self, row_map):
        r = lo.compare(self.LOWER, self.FUSE, row_map, {}, want_rows=True)
        s = lo.stuck_rows(r, row_map, "renamed")
        return s, lo.stuck_line("stuck_watched", "both", r, s)

    def test_stuck_files_with_rows_not_complete_are_green(self):
        s, text = self.judged({"d/a": ("FAILED", 0, None), "d/b": ("FAILED", 0, None),
                               "d/renamed/c": ("COMPLETE", 0, EMPTY)})
        self.assertTrue(s.green)
        self.assertIn("stuck_judged=2 stuck_complete=0 stuck_no_row=0", text)
        self.assertIn("stuck_apart=1 apart_complete=1", text)
        self.assertIn("verdict=green proven=yes", text)
        self.assertIn("stuck_all=d/a:0/32:FAILED,d/b:0/32:FAILED", text)
        self.assertIn("apart_all=d/renamed/c:0/32:COMPLETE", text)

    def test_a_complete_row_of_a_stuck_file_is_red(self):
        s, text = self.judged({"d/a": ("FAILED", 0, None), "d/b": ("COMPLETE", 0, EMPTY)})
        self.assertFalse(s.green)
        self.assertEqual(["d/b"], s.bad)
        self.assertIn("stuck_complete=1", text)
        self.assertIn("verdict=red", text)

    def test_a_stuck_file_with_no_row_is_red(self):
        s, text = self.judged({"d/a": ("FAILED", 0, None)})
        self.assertEqual(["d/b"], s.bad)
        self.assertIn("stuck_no_row=1", text)
        self.assertIn("d/b:0/32:none", text)

    def test_nothing_stuck_outside_the_apart_folder_proves_nothing(self):
        lower = {"d/renamed/c": (32, A)}
        r = lo.compare(lower, {"d/renamed/c": (0, EMPTY)}, {}, {}, want_rows=True)
        s = lo.stuck_rows(r, {}, "renamed")
        self.assertFalse(s.green)
        self.assertIn("verdict=red proven=no", lo.stuck_line("stuck_watched", "both", r, s))

    def test_the_cli_exit_follows_the_rows(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)
            (p / "ls").write_text("32 d/a\n")
            (p / "lh").write_text(f"{A}  d/a\n")
            (p / "fs").write_text("0 d/a\n")
            (p / "fh").write_text(f"{EMPTY}  d/a\n")
            base = ["--case", "stuck_watched", "--lower-sizes", str(p / "ls"), "--lower-shas", str(p / "lh"),
                    "--fuse-sizes", str(p / "fs"), "--fuse-shas", str(p / "fh"), "--stuck-not-complete",
                    "--apart", "renamed", "--rows", str(p / "rows")]
            (p / "rows").write_text("row FAILED 0 - d/a\n")
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(0, lo.main(base))
            (p / "rows").write_text(f"row COMPLETE 0 {EMPTY} d/a\n")
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(1, lo.main(base))


SHOWN_PLUS = lo.SHOWN + 3

if __name__ == "__main__":
    unittest.main()
