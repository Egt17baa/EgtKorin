#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""A row of the real-time matrix is «not judged» only with the very line of a known cause; anything else stays red."""
import datetime
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import known_causes as kc  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = (ROOT / "scripts" / "realtime_matrix.sh").read_text(encoding="utf-8")
DAY = datetime.date(2027, 1, 15)
START = "LookOracleTest row=%s result=fail ms=- bound=- triggers=both red=%s reason=%s"
UNPROVEN = "oracle unproven on this version: the positive control (8c) did not pass"
STUCK = ("files=7050 stuck=0 stuck_judged=0 stuck_complete=0 stuck_no_row=0 missing=0 stuck_apart=0 apart_complete=0 "
         "apart_no_row=0 apart_verdict=none verdict=red proven=no "
         "control_path=Download/egtkorin-look-stuck_watched-1798787793846360311/dl-0.txt")
SELF_LOOK = START % ("self-look", "predicted",
                     "T-evade untested: no file stuck by its own writer's look (tries=2000)")
# The rows that the emulator of 37.2 gave in two rounds, as it wrote them.
EIGHT_O = ("8o", "8o-fo", "8o-ms", "8o-walks", "8o-media", "8o-pending", "8o-download")
STUCK_ROWS = ("stuck-watched", "stuck-renamed", "stuck-restart")
R372 = {
    "8c": START % ("8c", "not_predicted", "files=5500 stuck=0 row_diff=0 missing=0 stuck_modify=0 stuck_no_modify=0 "
                   "stuck_no_events=0 verdict=red control=positive oracle=unproven frozen=0 two_compared=500 stuck_two=0"),
    **{r: START % (r, "not_predicted", UNPROVEN) for r in EIGHT_O},
    "self-look": SELF_LOOK,
    "stuck-watched": START % ("stuck-watched", "not_predicted", STUCK),
    "stuck-renamed": START % ("stuck-renamed", "not_predicted",
                              "not proven: no stuck file under renamed/ (" + STUCK + ")"),
    "stuck-restart": START % ("stuck-restart", "not_predicted", STUCK),
}


def excused(rows, api="37.2", today=DAY, what="not_judged"):
    """The rows that the repository's own file excuses, among these lines."""
    return {row for kind, row, _ in kc.judge(kc.load(kc.CAUSES.read_text(encoding="utf-8")),
                                             kc.read_rows("\n".join(rows.values())), api, today) if kind == what}


def altered(line):
    """The line with one value changed, one taken away and one more, for each value in it."""
    for m in re.finditer(r"(?<=[ (])[a-z_]+=[^ )]+", line):
        key, value = m[0].split("=", 1)
        if key in ("row", "control_path"):
            continue
        other = str(int(value) + 1) if value.isdigit() else value + "x"
        yield line[:m.start()] + key + "=" + other + line[m.end():]
        yield line[:m.start()] + line[m.end() + 1:]
        yield line[:m.end()] + " " + m[0] + line[m.end():]


class RealRows(unittest.TestCase):
    def test_what_the_emulator_gave_is_not_judged(self):
        self.assertEqual(set(R372), excused(R372))
        for api in ("34", "35", "36", "37.0"):
            self.assertEqual({"self-look"}, excused({"self-look": SELF_LOOK}, api))

    def test_one_altered_value_is_red(self):
        for row, line in R372.items():
            changed = list(altered(line))
            self.assertGreaterEqual(len(changed), 12, row)
            for other in changed:
                self.assertNotIn(row, excused(R372 | {row: other}), other)

    def test_another_path_of_the_same_shape_is_the_same_and_another_shape_is_red(self):
        for row in STUCK_ROWS:
            line = R372[row]
            self.assertIn(row, excused(R372 | {row: line.replace("1798787793846360311", "1798761274432522620")}))
            for path in ("DCIM/x.txt", "Download/egtkorin-look-stuck_watched-1/../dl-0.txt", "", "yes"):
                other = re.sub(r"control_path=[^ )]*", "control_path=" + path, line)
                self.assertNotIn(row, excused(R372 | {row: other}), other)

    def test_another_version_or_another_row_is_red(self):
        for api in ("34", "35", "36", "37.0", "37", "37.3", ""):
            self.assertLessEqual(excused(R372, api), {"self-look"}, api)
        self.assertEqual(set(), excused({"t3": SELF_LOOK.replace("row=self-look", "row=t3")}))

    def test_what_follows_from_8c_is_red_when_8c_is_not_the_known_red(self):
        rest = set(R372) - {"8c", *EIGHT_O, *STUCK_ROWS}
        for line in ("LookOracleTest row=8c result=pass ms=- bound=- triggers=both red=- reason=", "",
                     R372["8c"].replace("stuck=0 row_diff", "stuck=1 row_diff"),
                     R372["8c"].replace("frozen=0", "frozen=1")):
            self.assertEqual(rest, excused(R372 | {"8c": line}), line)

    def test_two_lines_of_a_row_that_differ_are_red(self):
        twice = R372 | {"again": SELF_LOOK, "other": SELF_LOOK.replace("2000", "1999")}
        self.assertNotIn("self-look", excused(twice))
        self.assertNotIn("self-look", excused({"first": twice["other"]} | R372))
        self.assertIn("self-look", excused(R372 | {"again": SELF_LOOK}))

    def test_out_of_date_is_red_and_said(self):
        for day in (datetime.date(2027, 3, 3), datetime.date(2026, 12, 31)):
            self.assertEqual(set(), excused(R372, today=day))
            self.assertLessEqual({"8c", "self-look"}, excused(R372, today=day, what="expired"))
        self.assertEqual(set(R372), excused(R372, today=datetime.date(2027, 3, 2)))

    def test_a_row_that_passed_says_that_its_entry_is_not_needed(self):
        passed = "LookOracleTest row=self-look result=pass ms=- bound=- triggers=both red=- reason="
        self.assertEqual({"self-look"}, excused({"self-look": passed}, "36", what="superfluous"))


class TheFile(unittest.TestCase):
    TEXT = kc.CAUSES.read_text(encoding="utf-8")

    def test_a_file_that_is_not_as_expected_is_an_error(self):
        for old, new in (("expires = 2027-03-02", "expires = 2027-03-03"), ("expires = 2027-03-02", "expires = 'never'"),
                         ("expires = 2027-03-02", "expires = 2026-12-31"),
                         ("expires = 2027-03-02\n", ""), ('rows = ["8c"]', 'rows = ["self-look"]'),
                         ('rows = ["8c"]', "rows = []"), ('rows = ["8c"]', 'rows = "8c"'),
                         ('id = "no-stuck-file"', 'id = "self-look-untested"'),
                         ('needs = "no-stuck-file"', 'needs = "other"'), ('path = "control_path"\n', ""),
                         ("[[cause]]", "[[causes]]"), ("[[cause]]", "x = 1\n[[cause]]"), ("cause = ", "why = "),
                         ("since = ", "regex = '.*'\nsince = "), ('stuck = "0"', "stuck = 0")):
            self.assertIn(old, self.TEXT)
            with self.assertRaises(kc.CausesError, msg=(old, new)):
                kc.load(self.TEXT.replace(old, new, 1))

    def test_with_a_bad_file_nothing_is_excused(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "rows").write_text(SELF_LOOK)
            for text in ("x", "\udcff"):
                (Path(d) / "bad").write_bytes(text.encode("utf-8", "surrogateescape"))
                done = subprocess.run([sys.executable, "-I", str(ROOT / "scripts" / "known_causes.py"), "--rows",
                                       d + "/rows", "--api", "36", "--causes", d + "/bad"], capture_output=True, text=True)
                self.assertEqual((2, ""), (done.returncode, done.stdout))


class Table(unittest.TestCase):
    """The end of realtime_matrix.sh, run by bash on the rows of a whole round."""
    PART = SCRIPT[SCRIPT.index("\n# What the emulator could not judge"):]

    def table(self, lines, api="37.2", sdk="37", today="2027-01-15"):
        rows = re.search(r"^rows=\(([^)]*)\)", SCRIPT, re.M)[1].split()
        text = "".join(lines.get(r, "LookOracleTest row=%s result=pass ms=- bound=- triggers=both red=- reason=" % r) + "\n"
                       for r in rows)
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "rows.txt").write_text(text)
            (Path(d) / "j.txt").write_text("")
            head = ("set -euo pipefail; out='%s'; rows_file='%s/rows.txt'; junit_file='%s/j.txt'; sdk=%s; release=x; here='%s'\n"
                    "export BENCH_API='%s' BENCH_TODAY='%s' GITHUB_STEP_SUMMARY='%s/summary'\n"
                    % (d, d, d, sdk, ROOT / "scripts", api, today, d))
            done = subprocess.run(["bash", "-c", head + self.PART], capture_output=True, text=True)
            return done.returncode, done.stdout + done.stderr, (Path(d) / "summary").read_text()

    def test_a_round_with_only_known_causes_is_green_and_begins_with_them(self):
        code, _, summary = self.table(R372)
        self.assertEqual(0, code, summary)
        first = summary.splitlines()[2]
        self.assertTrue(first.startswith("**Not judged: 12 of 49 rows**"), first)
        self.assertIn("\n- 8c: the positive control makes no stuck file", summary)
        self.assertLess(summary.index("- stuck-restart: "), summary.index("| Row |"))
        self.assertIn("for review", summary.splitlines()[-1])
        self.assertIn("| fail: files=5500 stuck=0 ", summary)

    def test_each_altered_round_is_red(self):
        for lines, api, today in ((R372, "37.0", "2027-01-15"), (R372, "", "2027-01-15"), (R372, "37.2", "2027-03-03"),
                                  (R372 | {"8o": R372["8o"].replace("(8c)", "(8d)")}, "37.2", "2027-01-15"),
                                  (R372 | {"stuck-watched": R372["stuck-watched"].replace("stuck_no_row=0", "stuck_no_row=1")},
                                   "37.2", "2027-01-15")):
            self.assertEqual(1, self.table(lines, api, today=today)[0])
        code, out, _ = self.table(R372, "37.2", sdk="36")
        self.assertEqual(1, code, "the version of the matrix is not the device's")
        code, out, _ = self.table(R372, today="2027-03-03")
        self.assertIn("out of date", out)

    def test_all_judged_says_so_first_and_names_the_entries_not_needed(self):
        code, out, summary = self.table({}, "36", sdk="36")
        self.assertEqual(0, code, out)
        self.assertEqual("**Not judged: 0 of 49 rows**", summary.splitlines()[2])
        self.assertIn("self-look (self-look-untested)", summary)
        self.assertIn("not needed", summary)

    def test_a_row_that_did_not_run_is_red_and_counted(self):
        code, out, summary = self.table({"t3": ""}, "36", sdk="36")
        self.assertEqual(1, code)
        self.assertIn("48 of 49 rows ran", summary)
        self.assertIn("49 of 49 rows ran", self.table({}, "36", sdk="36")[2])


if __name__ == "__main__":
    unittest.main()
