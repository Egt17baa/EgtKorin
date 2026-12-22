#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""scripts/engine_smoke.sh is red unless every test of EngineSmokeTest ran and passed (Plan 5c Task 24, decisions-7
§131.3). Run with a stand-in for adb that prints what `am instrument -r` would."""
import os
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "engine_smoke.sh"
KOTLIN = (ROOT / "android" / "app" / "src" / "androidTest" / "kotlin" / "io" / "github" / "egt17baa" / "egtkorin"
          / "EngineSmokeTest.kt")
TESTS = re.findall(r"@Test\n    fun (\w+)\(", KOTLIN.read_text(encoding="utf-8"))


def report(codes, end="INSTRUMENTATION_CODE: -1"):
    lines = []
    for name, code in codes.items():
        for c in (1, code):
            lines += ["INSTRUMENTATION_STATUS: test=%s" % name, "INSTRUMENTATION_STATUS_CODE: %d" % c]
    return "\r\n".join(lines + [end]) + "\r\n"


def run(said):
    """(exit code, stdout, adb's calls) of the script when `am instrument` prints [said]."""
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        (tmp / "said").write_text(said)
        adb = tmp / "adb"
        adb.write_text('#!/bin/sh\necho "$@" >> "%s/calls"\ncase "$*" in *instrument*) cat "%s/said";; esac\n' % (tmp, tmp))
        adb.chmod(0o755)
        env = dict(os.environ, PATH="%s:%s" % (tmp, os.environ["PATH"]))
        done = subprocess.run(["bash", str(SCRIPT), "/apks", str(tmp / "out")], env=env, capture_output=True, text=True)
        return done.returncode, done.stdout, (tmp / "calls").read_text()


class EngineSmoke(unittest.TestCase):
    def test_every_test_passed_is_green(self):
        self.assertEqual(4, len(TESTS))
        rc, out, calls = run(report(dict.fromkeys(TESTS, 0)))
        self.assertEqual(0, rc, out)
        keys = ",".join(p.read_text().strip() for p in sorted((ROOT / "data" / "keys").glob("*.pub")))
        self.assertIn("-e e2eProjectKeys %s " % keys, calls)

    def test_a_test_that_did_not_run_failed_or_was_skipped_is_red(self):
        green = dict.fromkeys(TESTS, 0)
        for name in TESTS:
            for what, codes in {
                "not run": {k: v for k, v in green.items() if k != name},
                "failed": {**green, name: -2},
                "skipped": {**green, name: -4},
            }.items():
                with self.subTest(name=name, what=what):
                    rc, out, _ = run(report(codes))
                    self.assertEqual(1, rc)
                    self.assertIn("::error::EngineSmokeTest#%s did not pass" % name, out)

    def test_a_crash_or_no_output_is_red(self):
        green = dict.fromkeys(TESTS, 0)
        self.assertEqual(1, run(report(green, end="INSTRUMENTATION_RESULT: shortMsg=Process crashed."))[0])
        self.assertEqual(1, run("")[0])


if __name__ == "__main__":
    unittest.main()
