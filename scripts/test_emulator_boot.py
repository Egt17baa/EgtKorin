#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""Only the emulator's start is tried twice: what ran on a device and failed is red, and is never run again."""
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

from test_jdk import steps
from test_workflow_needs import WORKFLOWS, job_block

ROOT = Path(__file__).resolve().parent.parent
ACTION = "uses: reactivecircus/android-emulator-runner@"


def key(step, name, indent=8):
    """The value of a key of a step, or None."""
    return next((l.split(": ", 1)[1] for l in step if l.startswith(" " * indent + name + ": ")), None)


def problems(job):
    """Why an emulator step of this job could be run again after a failure on the device, or be red in silence."""
    job = steps(job)
    runs = [i for i, s in enumerate(job) if any(ACTION in l for l in s)]
    if not runs or len(runs) % 2:
        return ["each emulator step has one second try"]
    found = []
    for first, again in zip(runs[::2], runs[1::2]):
        if again != first + 2:
            found.append("the three steps are not together")
            continue
        a, mark, b = job[first:again + 1]
        sid, name = key(a, "id"), a[0].split("name: ", 1)[1]
        script = key(a, "script", 10)
        m = re.match(r"(?:date > (\S+|\$\{\{ runner\.temp \}\}/\S+)) && (.+)$", script)
        if not m or key(b, "script", 10) != m[2]:
            found.append(name + ": the mark is not the first thing it writes, or the second try runs something else")
            continue
        path = m[1].replace("${{ runner.temp }}", "$RUNNER_TEMP")
        if key(a, "continue-on-error") != "true" or key(b, "continue-on-error"):
            found.append(name + ": only the first try may go on")
        if key(mark, "if") != "${{ !cancelled() && steps.%s.outcome == 'failure' }}" % sid \
                or not key(mark, "run").startswith('scripts/emulator_boot.sh "%s" ' % path):
            found.append(name + ": its result is not read")
        if key(b, "if") != "${{ !cancelled() && steps.%s.outputs.again == 'true' }}" % key(mark, "id"):
            found.append(name + ": tried again for another reason")

        def rest(step):
            skip = ("      - name:", "        id:", "        if:", "        continue-on-error:", "          script:")
            return [l for l in step if not l.startswith(skip)]
        if rest(a) != rest(b):
            found.append(name + ": the second try is not the same step")
    return found


class Boot(unittest.TestCase):
    def decide(self, started):
        with tempfile.TemporaryDirectory() as d:
            if started:
                (Path(d) / "mark").write_text("")
            for name in ("out", "summary"):
                (Path(d) / name).write_text("")
            done = subprocess.run(["bash", str(ROOT / "scripts" / "emulator_boot.sh"), d + "/mark", "the step"],
                                  capture_output=True, text=True,
                                  env={"PATH": "/usr/bin:/bin", "GITHUB_OUTPUT": d + "/out",
                                       "GITHUB_STEP_SUMMARY": d + "/summary"})
            return done.returncode, done.stdout, (Path(d) / "out").read_text(), (Path(d) / "summary").read_text()

    def test_a_failure_on_a_device_is_red_and_one_that_never_started_is_tried_again_and_said(self):
        code, said, out, _ = self.decide(True)
        self.assertEqual((1, ""), (code, out))
        self.assertIn("::error::the step", said)
        code, said, out, summary = self.decide(False)
        self.assertEqual((0, "again=true\n"), (code, out))
        self.assertIn("::warning::the step", said)
        self.assertIn("the step: the emulator did not start", summary)

    def test_every_emulator_step_of_the_workflows_is_so(self):
        seen = 0
        for path in sorted(WORKFLOWS.glob("*.yml")):
            text = path.read_text(encoding="utf-8")
            for job in re.findall(r"^  ([a-z][\w-]*):$", text[text.index("\njobs:\n"):], re.M):
                block = job_block(path.name, job)
                if any(ACTION in l for l in block):
                    seen += 1
                    self.assertEqual([], problems(block), (path.name, job))
        self.assertGreaterEqual(seen, 2)

    def test_a_second_try_for_any_other_reason_is_seen(self):
        block = "\n".join(job_block("android.yml", "overdue"))
        self.assertEqual([], problems(block.split("\n")))
        for old, new in (("outputs.again == 'true'", "outputs.again != 'false'"),
                         ("        continue-on-error: true\n", ""), ("date > ", "true || date > "),
                         ("scripts/emulator_boot.sh", "true scripts/emulator_boot.sh"),
                         ("outcome == 'failure'", "outcome == 'cancelled'")):
            self.assertIn(old, block)
            self.assertNotEqual([], problems(block.replace(old, new, 1).split("\n")), old)


if __name__ == "__main__":
    unittest.main()
