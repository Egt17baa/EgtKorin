#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""One instrumented test fewer than the sources have is red, skipped ones included."""
import contextlib
import io
import re
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_tests_ran as ct  # noqa: E402
from test_smoke_foreign_anr import WORKFLOW, smoke  # noqa: E402

ALL = [t for p in sorted(ct.SOURCES.rglob("*")) if p.suffix in (".kt", ".java")
       for t in ct.tests_in(p.read_text(encoding="utf-8"))]
ROWS = ((34, "emulated"), (36, "none"), (37, "virtualscene"))


def line(what, test):
    cls, name = test.split("#")
    return "01-01 05:00:00.000  4242  4260 I TestRunner: %s: %s(%s%s)\n" % (what, name, ct.PACKAGE, cls)


def check(tests, sdk, camera, more=""):
    with tempfile.TemporaryDirectory() as d:
        log = Path(d) / "log"
        log.write_bytes(b"\xff\x00 noise\n" + "".join(line("started", t) + line("finished", t) for t in tests).encode()
                        + more.encode())
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = ct.main(["--stream", str(log), "--sdk", str(sdk), "--camera", camera])
        return code, out.getvalue()


class TestsRan(unittest.TestCase):
    def test_the_sources_are_read_whole(self):
        raw = sum(len(re.findall(r"^\s*@Test\b", p.read_text(encoding="utf-8"), re.M))
                  for p in ct.SOURCES.rglob("*.kt"))
        self.assertEqual(raw, len(ALL))
        self.assertGreater(raw, 200)

    def test_all_is_green_and_one_fewer_is_red_and_named(self):
        for sdk, camera in ROWS:
            tests = sorted(ct.expected(ALL, sdk, camera))
            self.assertEqual(0, check(tests, sdk, camera)[0])
            for gone in (0, len(tests) // 2, len(tests) - 1):
                code, out = check(tests[:gone] + tests[gone + 1:], sdk, camera)
                self.assertEqual(1, code)
                self.assertIn("%d of %d ran" % (len(tests) - 1, len(tests)), out)
                self.assertIn("did not run: " + tests[gone], out)
        self.assertEqual(1, check([], 34, "emulated")[0])

    def test_a_skipped_one_has_not_run_unless_another_run_did_run_it(self):
        tests = sorted(ct.expected(ALL, 34, "emulated"))
        skipped = line("assumption failed", tests[3])
        self.assertEqual(1, check(tests, 34, "emulated", skipped)[0])
        self.assertEqual(0, check(tests, 34, "emulated", skipped + line("started", tests[3]))[0])
        self.assertEqual(1, check(tests[1:], 34, "emulated", line("ignored", tests[0]))[0])

    def test_each_exception_is_a_test_and_is_expected_where_it_can_run(self):
        whole = {t.removeprefix(ct.PACKAGE) for t in ALL}
        seen = set().union(*(ct.expected(ALL, sdk, camera) for sdk, camera in ROWS))
        out = {t for t in whole if t in ct.ELSEWHERE or t.split("#")[0] in ct.ELSEWHERE}
        self.assertEqual(whole - out, seen)
        with self.assertRaises(ValueError):
            ct.expected([t for t in ALL if "virtual_scene" not in t], 34, "none")

    def test_a_log_or_sources_that_cannot_be_read_are_red(self):
        with contextlib.redirect_stdout(io.StringIO()), tempfile.TemporaryDirectory() as d:
            self.assertEqual(1, ct.main(["--stream", d + "/none", "--sdk", "34", "--camera", "none"]))
            (Path(d) / "log").write_text("")
            self.assertEqual(1, ct.main(["--stream", d + "/log", "--sdk", "34", "--camera", "none", "--sources", d]))
            for name in "ab":
                (Path(d) / (name + ".kt")).write_text("package x\nclass A {\n    @Test\n    fun b() {}\n}\n")
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                self.assertEqual(1, ct.main(["--stream", d + "/log", "--sdk", "34", "--camera", "none", "--sources", d]))
            self.assertIn("one twice", out.getvalue())

    def test_the_smoke_step_asks_after_its_last_test(self):
        script = smoke()
        at = script.index("python3 -I scripts/check_tests_ran.py")
        self.assertGreater(at, script.rindex('\ne2e_run "'))
        self.assertIn('|| fail_check "instrumented tests that ran"', script[at:at + 300])
        self.assertEqual(1, WORKFLOW.read_text(encoding="utf-8").count("check_tests_ran.py"))


if __name__ == "__main__":
    unittest.main()
