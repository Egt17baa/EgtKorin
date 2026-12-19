# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""Fix round 2 of the hz harness round (rereview-hz-1.md):

- NI-1: a save_as row not the lower file's bytes with no stuck file in the listing is told apart by the case's own
  `modify_read_empty=N`: N > 0, a file stuck during the case and healed before the listing, is harm; a known 0 is
  detection; unknown is a product red that names both;
- Nm-1, Nm-4: the window count per pause and the mean ms from each file's reopen to its first write, per pause, on the
  case's line and on the row (the gate stays 60 in all);
- Nm-3: the detection's empty-dump guard reads the save_as dump's own row count."""
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import look_rows as lr  # noqa: E402
import test_hz_fix1 as f1  # noqa: E402
from test_look_rows import all_green, verdicts  # noqa: E402

ORACLE = next(ln for ln in all_green().splitlines() if ln.startswith("look case=save_as config=both "))
WINDOW = next(ln for ln in all_green().splitlines() if ln.startswith("rt8 look save_as in_window="))
ROW_DIFF = ORACLE.replace("row_diff=0", "row_diff=2").replace("verdict=green", "verdict=red")


def row(text):
    return verdicts(text)["save-as"]


def with_mre(value):
    """all_green with a row_diff and the window line's modify_read_empty= set to [value] (None: no window line)."""
    text = all_green().replace(ORACLE, ROW_DIFF)
    if value is None:
        return text.replace(WINDOW + "\n", "")
    return text.replace(WINDOW, WINDOW.replace("modify_read_empty=0", f"modify_read_empty={value}"))


class HealedHarmTest(unittest.TestCase):
    def test_a_file_read_empty_during_the_case_is_harm(self):
        # Director decisions-7 §57.3 H5: harm when the empty read came after the file's write (stuck, then healed);
        # the in-window reads before it are no harm by themselves (test_hfix.H5SaveAsEmptyReadsTest).
        r = row(with_mre("3").replace("modify_read_empty=3", "modify_read_empty=3 modify_read_empty_after_write=3"))
        self.assertEqual(("fail", "product-harm"), (r.result, r.red))
        self.assertTrue(r.reason.startswith("PRODUCT red (harm)"), r.reason)
        self.assertIn("healed before the listing", r.reason)
        self.assertIn("modify_read_empty=3", r.reason)

    def test_a_known_zero_is_detection(self):
        r = row(with_mre("0"))
        self.assertEqual(("fail", "product-detection"), (r.result, r.red))

    def test_unknown_names_both(self):
        for value in ("unknown", None):
            r = row(with_mre(value))
            self.assertEqual(("fail", "product-harm-or-detection"), (r.result, r.red), value)
            self.assertTrue(r.reason.startswith("PRODUCT red (harm or detection)"), r.reason)
            self.assertIn("harm", r.reason)
            self.assertIn("detection", r.reason)

    def test_the_table_names_it_a_product_red(self):
        table_part = f1.SCRIPT[f1.SCRIPT.index("\nrows=(1 2 3") + 1:]
        listed = re.search(r"^rows=\(([^)]*)\)", f1.SCRIPT, re.M).group(1).split()
        lines = [r.line() for r in lr.judge(with_mre("unknown"))]
        lines += [f"RealtimeMatrixTest row={n} result=pass ms=1 bound=2 triggers=both" for n in listed
                  if n not in lr.ROW_IDS]
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "rows.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
            (Path(d) / "j.txt").write_text("", encoding="utf-8")
            head = f"set -euo pipefail; out='{d}'; rows_file='{d}/rows.txt'; junit_file='{d}/j.txt'; sdk=99; release=x\n"
            done = subprocess.run(["bash", "-c", head + table_part], capture_output=True, text=True, check=False)
        rows = {ln.split("|")[1].strip(): ln for ln in done.stdout.splitlines() if ln.startswith("| ")}
        self.assertIn("| PRODUCT red: harm or detection (decisions-7 §53.1) |", rows["save-as"])
        self.assertIn("PRODUCT reds, to the director (decisions-7 §48.4, §53.1): save-as.", done.stdout)
        self.assertEqual(1, done.returncode)


class PerPauseTest(unittest.TestCase):
    def test_the_case_line_has_the_count_and_the_gap_per_pause(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "trace.txt").write_text(f1.InWindowScriptTest.TRACE, encoding="utf-8")
            done = f1.run_function("save_as_window", f"save_as_window '{d}/trace.txt' no", d)
        self.assertEqual(0, done.returncode, done.stderr)
        self.assertIn("rt8 look save_as in_window=1 files=3 modify_read_empty=1 in_window_by_pause=500:0,3100:1 "
                      "gap_ms_by_pause=500:1,3100:2600", done.stdout)

    def test_the_row_shows_them_when_green(self):
        r = row(all_green())
        self.assertEqual("pass", r.result, r.reason)
        self.assertIn("in_window=60", r.reason)
        self.assertIn("in_window_by_pause=500:0,1000:0,2900:0,3100:20,5900:20,6100:20", r.reason)
        self.assertIn("gap_ms_by_pause=", r.reason)

    def test_the_gate_is_still_sixty_in_all(self):
        self.assertEqual(60, lr.IN_WINDOW_MIN)


class DumpRowsTest(unittest.TestCase):
    def test_look_case_logs_the_save_as_dumps_rows(self):
        body = f1.function("look_case")
        self.assertIn('rt8 look save_as dump_rows=', body)
        self.assertLess(body.index('oracle "$1" "$2" "$dir" yes'), body.index("rt8 look save_as dump_rows="))


if __name__ == "__main__":
    unittest.main()
