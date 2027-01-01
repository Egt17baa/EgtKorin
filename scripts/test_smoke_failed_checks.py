#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""The emulator smoke step (`smoke.sh`, written by `.github/workflows/android.yml`) runs every check and ends red
naming each one that failed.

Run 50588155448 on API 34, and one before it: one early red ended `smoke.sh`, so
FileScanEndToEndTest, WatchEndToEndTest and operator DNS never ran on that row. A failed check is now recorded and the
step goes on; at its end (the EXIT trap, `on_exit`) every failed check is named and the step is red. The defect this
guards against is a failed check with a green step. The workflow is read as text (no YAML parser), as
test_smoke_foreign_anr.py does; the check functions run under bash with stand-ins for adb and the fault classifier.
"""
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_smoke_foreign_anr import function, smoke  # noqa: E402

OK = "OK (1 test)"
FAILED = "FAILURES!!!\nTests run: 1,  Failures: 1"
CRASHED = "INSTRUMENTATION_RESULT: shortMsg=Process crashed."


def run(body, verdicts=""):
    """BODY after the smoke script's own check functions, under `set -euo pipefail`; the fault classifier stand-in
    answers the verdicts in VERDICTS (one word per call, green once they run out). Returns (rc, stdout, summary,
    fault-check calls)."""
    script = smoke()
    with tempfile.TemporaryDirectory() as tmp:
        summary = os.path.join(tmp, "summary")
        calls = os.path.join(tmp, "faults")
        harness = "\n".join(
            [
                "set -euo pipefail",
                "sdk=34",
                "GITHUB_STEP_SUMMARY=%s" % summary,
                "stub=999999999",
                "stream_pid=999999999",
                "stress=false",
                "buffers_ok=1",
                "step_before=/dev/null",
                "runner=r",
                "sudo() { return 0; }",
                "adb() { :; }",
                "clear_log() { :; }",
                "prepare_step() { :; }",
                "timeout() { shift; \"$@\"; }",
                "dump_failure() { echo dump_failure; }",
                "verdicts=(%s)" % verdicts,
                "faults_verdict() {",
                "  echo \"$3\" >> %s" % calls,
                "  verdict=\"${verdicts[0]:-green}\"",
                "  verdicts=(\"${verdicts[@]:1}\")",
                "}",
                "foreign_anr_count=0",
                'foreign_anr_seen=""',
                "foreign_anr_said=0",
                function(script, "count_foreign_anr"),
                function(script, "foreign_anr_summary"),
                "failed_checks=()",
                # Taken only when present, so that the script before that change runs here too (its red is behaviour).
                *(function(script, f) for f in ("fail_check", "failed_checks_list") if "\n%s() {" % f in script),
                function(script, "on_exit"),
                function(script, "run_passed"),
                function(script, "check_run"),
                function(script, "check_step"),
                function(script, "require_passed"),
                function(script, "killed_run"),
                function(script, "e2e_run"),
                "trap on_exit EXIT",
                body,
                # As the green path ends.
                "foreign_anr_summary",
            ]
        )
        done = subprocess.run(["bash", "-c", harness], capture_output=True, text=True, timeout=60)
        written = open(summary, encoding="utf-8").read() if os.path.exists(summary) else ""
        faults = open(calls, encoding="utf-8").read().split() if os.path.exists(calls) else []
    return done.returncode, done.stdout + done.stderr, written, faults


def errors(out):
    return [line for line in out.splitlines() if line.startswith("::error::")]


class FailedChecksAreCollected(unittest.TestCase):
    def test_a_fake_failing_check_ends_the_step_red_naming_it_and_later_checks_still_run(self):
        rc, out, summary, faults = run(
            "\n".join(
                [
                    'check_step "fake failing check" "$step_before" "%s"' % FAILED.replace("\n", "\\n"),
                    "echo later-check-ran",
                    'check_step "later check" "$step_before" "%s"' % OK,
                ]
            )
        )
        self.assertNotEqual(0, rc, out)
        self.assertIn("later-check-ran", out)
        # The existing message is kept, and the end names the check.
        self.assertIn("::error::fake failing check failed on the emulator", errors(out))
        last = errors(out)[-1]
        self.assertIn("1 failed check", last)
        self.assertIn("fake failing check", last)
        self.assertNotIn("later check", last)
        self.assertIn("fake failing check", summary)
        # The fault check of each step still ran (the next window starts where this one ended).
        self.assertEqual(["push", "push"], faults)

    def test_every_failed_check_is_named_once_at_the_end(self):
        rc, out, _, _ = run(
            "\n".join(
                [
                    'check_step "first red" "$step_before" "%s"' % FAILED.replace("\n", "\\n"),
                    'check_step "a fault after a pass" "$step_before" "%s"' % OK,
                    'e2e_run "third red" "cls#t"',
                    'require_passed SomeTest never_logged',
                    'killed_run "armed run" "phase_a armed" -e class "cls#a"',
                    "echo the-last-check-ran",
                ]
            ),
            verdicts="green red",
        )
        self.assertNotEqual(0, rc, out)
        self.assertIn("the-last-check-ran", out)
        last = errors(out)[-1]
        for name in ("first red", "a fault after a pass", "third red", "SomeTest.never_logged", "armed run"):
            self.assertIn(name, last)
        self.assertIn("5 failed checks", last)
        # Each check's own message as before.
        self.assertIn("::error::SomeTest.never_logged did not log that it passed (skipped or not run)", errors(out))
        self.assertIn("::error::armed run: the armed run did not end with the app's death", errors(out))

    def test_an_expected_death_of_an_armed_run_is_no_failure(self):
        out_line = CRASHED.replace("\n", "\\n")
        rc, out, _, _ = run(
            "adb() { case \"$*\" in *logcat*) echo 'phase_a armed x' ;; *instrument*) echo '%s' ;; esac; }\n"
            'killed_run "armed run" "phase_a armed" -e class "cls#a"' % out_line
        )
        self.assertEqual(0, rc, out)
        self.assertEqual([], errors(out))

    def test_a_hard_exit_still_names_what_failed_before_it(self):
        rc, out, _, _ = run(
            'check_step "early red" "$step_before" "%s"\n'
            'echo "::error::the emulator did not reboot"\nexit 1' % FAILED.replace("\n", "\\n")
        )
        self.assertEqual(1, rc)
        self.assertIn("early red", errors(out)[-1])

    def test_a_failed_run_with_fault_lines_dumps_once_and_names_both(self):
        """Review H-7 m-4: `check_run` dumped already; the fault lines of the same step do not dump again."""
        rc, out, _, _ = run('check_step "crashed run" "$step_before" "%s"' % CRASHED, verdicts="red")
        self.assertNotEqual(0, rc, out)
        self.assertEqual(1, out.splitlines().count("dump_failure"), out)
        self.assertIn("crashed run | crashed run: fault lines", errors(out)[-1])

    def test_fault_lines_after_a_pass_still_dump(self):
        rc, out, _, _ = run('check_step "passed run" "$step_before" "%s"' % OK, verdicts="red")
        self.assertNotEqual(0, rc, out)
        self.assertEqual(1, out.splitlines().count("dump_failure"), out)

    def test_all_green_stays_green(self):
        rc, out, summary, _ = run('check_step "green check" "$step_before" "%s"' % OK)
        self.assertEqual(0, rc, out)
        self.assertEqual([], errors(out))
        self.assertNotIn("failed check", summary)


class NoCheckEndsTheStepAlone(unittest.TestCase):
    def test_the_check_functions_record_instead_of_exiting(self):
        script = smoke()
        for name in ("check_run", "check_step", "require_passed", "require_analyzer_passed", "killed_run", "e2e_run"):
            self.assertNotRegex(function(script, name), r"\bexit\b", name)

    def test_the_reboot_exit_is_in_the_final_list(self):
        """Review H-7 m-1: the one check that still ends the step is named in the final list too."""
        script = smoke()
        reboot = script[script.index('echo "::error::the emulator did not reboot'):]
        reboot = reboot[:reboot.index("exit 1")]
        self.assertIn('fail_check "the emulator did not reboot"', reboot)

    def test_the_sticky_skips_read_their_own_window_and_pidof_cannot_end_the_script(self):
        """Review H-7 m-3: each early return of the sticky restart reads the step's window first, and a gone process
        (pidof fails) is «not one pid», never `set -e`."""
        script = smoke()
        body = function(script, "sticky_restart")
        returns = body.split("return 0")[:-1]
        self.assertEqual(3, len(returns))
        for before in returns:
            self.assertRegex(before.rstrip().splitlines()[-1].strip(), r"^(sticky_window|faults_verdict .*)$")
        self.assertIn('main_pid="$(adb shell pidof "$pkg" | tr -d \'\\r\' || true)"', body)
        self.assertIn("faults_verdict", function(script, "sticky_window"))

    def test_only_the_reboot_and_set_up_exit_once_the_checks_start(self):
        """After the first check, an `exit 1` remains only where nothing after it can run: the stress counts that
        are not numbers (set-up) and an emulator that did not come back from its reboot."""
        script = smoke()
        start = script.index('check_step "app scan end to end')
        left = [line.strip() for line in script[start:].splitlines() if re.search(r"\bexit 1\b", line)]
        self.assertEqual(2, len(left), left)


class MemoryOfTheTable(unittest.TestCase):
    def test_it_runs_alone_once_and_has_to_say_that_it_passed(self):
        script = smoke()
        self.assertIn('memory_test="$pkg.files.FileTableMemoryTest"', script)
        rest = re.search(r'-e notClass "([^"]*)"', script)
        self.assertIn("$memory_test", rest[1].split(","))
        run_it = 'e2e_run "memory of the table of results" "$memory_test"\n'
        self.assertEqual(1, script.count(run_it))
        self.assertEqual("require_passed FileTableMemoryTest peak_with_200000_rows_is_that_of_50000",
                         script.split(run_it)[1].split("\n")[0].strip())


if __name__ == "__main__":
    unittest.main()
