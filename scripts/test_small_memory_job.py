#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""The job of android.yml that measures the analyzer on a phone of 2 GB is red unless the 20 passes ran there, and its
figures are written whatever the test said. The workflow is read as text, as the other workflow tests do; the script runs
under bash with a stand-in for adb."""
import re
import subprocess
import tempfile
import textwrap
import unittest
from pathlib import Path

from test_workflow_needs import job_block

ROOT = Path(__file__).resolve().parent.parent
BLOCK = "\n".join(job_block("android.yml", "small-memory"))
TEST = "analyzer_memory_has_its_limits_and_the_filter_outlives_the_passes"
PEAK = "I EgtKorinE2E: FileScanEndToEndTest analyzer_peak idle=1kB chain=+2kB hostile=+3kB (API 34)\n"
PASSES = "I EgtKorinE2E: FileScanEndToEndTest analyzer_passes idle=1kB; passes=%d deaths=%d\n"
PASSED = "I EgtKorinE2E: FileScanEndToEndTest passed " + TEST + ": idle=1kB; passes=%d deaths=%d (API 34)\n"
GOOD = PEAK + PASSES % (20, 0) + PASSED % (20, 0)


def script():
    at = BLOCK.index("<<'EOF'\n") + len("<<'EOF'\n")
    return textwrap.dedent(BLOCK[at:BLOCK.index("\n          EOF\n", at)] + "\n")


def run(log, said="OK (1 test)", total=2035000, faults=0):
    """(exit status, output, summary) of the job's script, with [log] as the device's."""
    with tempfile.TemporaryDirectory() as d:
        d = Path(d)
        (d / "log").write_text(log)
        (d / "summary").write_text("")
        fake = "\n".join([
            "adb() { case \"$*\" in",
            "  *meminfo*) echo 'MemTotal:  %s kB';;" % total,
            "  logcat\\ -b\\ main\\ -b*) cat %s/log;;" % d,
            "  *am\\ instrument*) printf '%%s\\n' '%s';;" % said,
            "esac; }",
            "timeout() { shift; \"$@\"; }",
            "sleep() { wait; }",
            "python3() { return %d; }" % faults,
        ])
        done = subprocess.run(["bash", "-c", fake + "\n" + script()], capture_output=True, text=True, cwd=ROOT,
                              env={"PATH": "/usr/bin:/bin", "RUNNER_TEMP": str(d), "GITHUB_STEP_SUMMARY": d / "summary"})
        return done.returncode, done.stdout + done.stderr, (d / "summary").read_text()


class SmallMemory(unittest.TestCase):
    def test_it_is_one_phone_of_2_gb_with_no_more_rights_than_the_rest(self):
        self.assertEqual(2, BLOCK.count("          ram-size: 2048M\n"))
        self.assertEqual(2, BLOCK.count('          api-level: "34"\n'))
        # With less than 2560 MB the emulator takes that, unless it is told otherwise; and the kernel is told too.
        asked = re.findall(r"(?m)^          emulator-options: (.*)$", BLOCK)
        self.assertEqual(2, len(asked))
        for options in asked:
            self.assertTrue(options.endswith(" -lowram -qemu -append mem=2048M"), options)
        self.assertNotIn("matrix", BLOCK)
        for more in ("secrets.", "permissions:", "environment:"):
            self.assertNotIn(more, BLOCK)
        self.assertRegex(BLOCK, r"(?m)^    timeout-minutes: \d+$")

    def test_the_figures_are_written_when_it_passes(self):
        code, out, summary = run(GOOD)
        self.assertEqual(0, code, out)
        self.assertIn("analyzer_peak idle=1kB chain=+2kB hostile=+3kB", summary)
        self.assertIn("passes=20 deaths=0", summary)
        self.assertIn("2 GB (2035000 kB), API 34: analyzer_peak", summary)

    def test_a_larger_phone_is_measured_too_and_never_called_one_of_2_gb(self):
        for total, said in (("2534120", "2534120 kB"), ("", "memory not known")):
            with self.subTest(said):
                code, out, summary = run(GOOD, total=total)
                self.assertEqual(0, code, out)
                self.assertIn("::warning::", out)
                self.assertIn("- %s, API 34: analyzer_peak idle=1kB" % said, summary)
                self.assertNotIn("2 GB", summary)
                code, out, _ = run(PEAK, total=total)
                self.assertEqual(1, code, out)
                self.assertNotIn("2 GB", "\n".join(l for l in out.splitlines() if "::error::" in l))
        name = re.search(r"(?m)^    name: (.*)$", BLOCK).group(1)
        self.assertNotIn("2 GB", name)

    def test_it_is_red_when_the_twenty_passes_did_not_end_well_there(self):
        for what, args in (("one pass fewer", {"log": PEAK + PASSED % (19, 0)}),
                           ("a death", {"log": PEAK + PASSED % (20, 1)}),
                           ("skipped", {"log": PEAK}),
                           ("nothing ran", {"log": "", "said": "OK (0 tests)"}),
                           ("a failure", {"log": PEAK, "said": "FAILURES!!!"}),
                           ("a fault of the app", {"log": GOOD, "faults": 1})):
            with self.subTest(what):
                code, out, summary = run(**args)
                self.assertEqual(1, code, out)
                self.assertIn("::error::", out)
                self.assertTrue(summary)


if __name__ == "__main__":
    unittest.main()
