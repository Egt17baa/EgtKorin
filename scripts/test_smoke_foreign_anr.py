#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""The foreign «isn't responding» count reaches the job summary on every exit of the emulator smoke script, and never
changes its rc.

Review-mx2 m3: the smoke script (`smoke.sh`, written by `.github/workflows/android.yml`)
counts the system ANR dialogs of another package that the e2e helper closed, and the rate («more than one run in
three on a version») is read from the job summaries. Most red paths `exit 1` without `dump_failure`, so the line must
come from the EXIT trap. Read as text (no YAML parser); the functions run under bash with a fake `adb`.
"""
import os
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

WORKFLOW = Path(__file__).resolve().parent.parent / ".github" / "workflows" / "android.yml"
HEAD = "cat > \"$RUNNER_TEMP/smoke.sh\" <<'EOF'"
INDENT = 10
LINE = (
    "I EgtKorinE2E: e2e-foreign-anr-dismissed test=delete_x step=the_quarantine_open "
    "packages=com.google.android.apps.nexuslauncher gone=true"
)


def smoke():
    """The smoke script's text, as the workflow writes it."""
    text = WORKFLOW.read_text(encoding="utf-8")
    start = text.index(HEAD)
    end = text.index("\n" + " " * INDENT + "EOF\n", start)
    body = text[start:end].split("\n", 1)[1]
    return "\n".join(l[INDENT:] for l in body.split("\n"))


def function(script, name):
    """One top-level function of [script], from `name() {` to its closing `}`."""
    m = re.search(r"^%s\(\) \{\n.*?^\}\n" % re.escape(name), script, re.S | re.M)
    if m is None:
        raise AssertionError("no function %s() in the smoke script" % name)
    return m.group(0)


class ForeignAnrOnEveryExit(unittest.TestCase):
    def run_exit(self, code, before_exit=""):
        script = smoke()
        with tempfile.TemporaryDirectory() as tmp:
            summary = os.path.join(tmp, "summary")
            harness = "\n".join(
                [
                    "set -euo pipefail",
                    "sdk=35",
                    "GITHUB_STEP_SUMMARY=%s" % summary,
                    "stub=999999999",
                    "stream_pid=999999999",
                    "sudo() { return 0; }",
                    "adb() { printf '%%s\\n' '%s'; }" % LINE,
                    "foreign_anr_count=0",
                    'foreign_anr_seen=""',
                    "foreign_anr_said=0",
                    function(script, "count_foreign_anr"),
                    function(script, "foreign_anr_summary"),
                    function(script, "on_exit"),
                    "trap on_exit EXIT",
                    before_exit,
                    "exit %d" % code,
                ]
            )
            done = subprocess.run(["bash", "-c", harness], capture_output=True, text=True, timeout=60)
            written = Path(summary).read_text(encoding="utf-8") if os.path.exists(summary) else ""
        return done.returncode, written

    def test_a_red_exit_writes_the_count_and_keeps_its_rc(self):
        rc, written = self.run_exit(3)
        self.assertEqual(rc, 3)
        self.assertIn("system ANR dialogs of another package closed and the step retried, API 35: 1", written)

    def test_a_green_exit_stays_green(self):
        # As the real green path runs it (review-mx3 m-d): foreign_anr_summary at the script's end, then the trap.
        rc, written = self.run_exit(0, before_exit="foreign_anr_summary")
        self.assertEqual(rc, 0)
        self.assertEqual(written.count("system ANR dialogs of another package"), 1)

    def test_every_exit_trap_after_the_steps_start_runs_on_exit(self):
        # Each trap set once the log stream runs (the stream is restarted after the reboot) goes through on_exit.
        script = smoke()
        traps = [l.strip() for l in script.splitlines() if re.match(r"\s*trap .* EXIT\s*$", l)]
        first_stream = script.index("stream_pid=$!")
        later = [l for l in script[first_stream:].splitlines() if re.match(r"\s*trap .* EXIT\s*$", l)]
        self.assertTrue(later, traps)
        for line in later:
            self.assertEqual(line.strip(), "trap on_exit EXIT", traps)


if __name__ == "__main__":
    unittest.main()
