#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""Tests for plan_publish.py (what a lists.yml run may sign and publish, and with which baseline)."""
import contextlib
import io
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import plan_publish as pp  # noqa: E402


class PlanTest(unittest.TestCase):
    def test_schedule_on_main_signs_and_publishes(self):
        p = pp.plan("schedule", on_main=True, has_pub=True, dry_run=False)
        self.assertTrue(p["sign"])
        self.assertTrue(p["publish"])

    def test_push_never_signs(self):
        p = pp.plan("push", on_main=True, has_pub=True, dry_run=False)
        self.assertFalse(p["sign"])
        self.assertFalse(p["publish"])
        self.assertIn("push", p["reason"])

    def test_other_branch_never_signs(self):
        p = pp.plan("workflow_dispatch", on_main=False, has_pub=True, dry_run=False)
        self.assertFalse(p["sign"])
        self.assertFalse(p["publish"])

    def test_missing_public_key_never_signs(self):
        p = pp.plan("schedule", on_main=True, has_pub=False, dry_run=False)
        self.assertFalse(p["sign"])
        self.assertFalse(p["publish"])
        self.assertIn("lists.pub", p["reason"])

    def test_dispatch_dry_run_signs_but_does_not_publish(self):
        p = pp.plan("workflow_dispatch", on_main=True, has_pub=True, dry_run=True)
        self.assertTrue(p["sign"])
        self.assertFalse(p["publish"])

    def test_dry_run_input_ignored_outside_dispatch(self):
        p = pp.plan("schedule", on_main=True, has_pub=True, dry_run=True)
        self.assertTrue(p["publish"])


class BaselineTest(unittest.TestCase):
    def test_complete_uses_previous(self):
        for event in ("schedule", "workflow_dispatch"):
            for bootstrap in (False, True):
                action, _ = pp.baseline("complete", event, publish=True, bootstrap=bootstrap)
                self.assertEqual(action, "previous")

    def test_scheduled_publish_without_baseline_fails_closed(self):
        # I3: an interrupted publish or a deleted release must not publish with no --previous.
        for state in ("none", "first", "incomplete"):
            action, msg = pp.baseline(state, "schedule", publish=True, bootstrap=False)
            self.assertEqual(action, "fail", state)
            self.assertIn("bootstrap", msg)

    def test_dispatch_without_bootstrap_fails_closed(self):
        for state in ("none", "first", "incomplete"):
            action, _ = pp.baseline(state, "workflow_dispatch", publish=True, bootstrap=False)
            self.assertEqual(action, "fail", state)

    def test_bootstrap_only_counts_on_dispatch(self):
        for event in ("schedule", "push"):
            action, _ = pp.baseline("incomplete", event, publish=True, bootstrap=True)
            self.assertEqual(action, "fail", event)

    def test_dispatch_with_bootstrap_publishes_without_previous(self):
        for state in ("none", "first", "incomplete"):
            action, msg = pp.baseline(state, "workflow_dispatch", publish=True, bootstrap=True)
            self.assertEqual(action, "none", state)
            self.assertIn("--previous", msg)

    def test_no_publish_builds_without_previous(self):
        for state in ("none", "first", "incomplete"):
            action, _ = pp.baseline(state, "push", publish=False, bootstrap=False)
            self.assertEqual(action, "none", state)

    def test_unknown_state_fails(self):
        for publish in (True, False):
            action, _ = pp.baseline("weird", "workflow_dispatch", publish=publish, bootstrap=True)
            self.assertEqual(action, "fail")


class CliTest(unittest.TestCase):
    def run_main(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = pp.main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_plan_prints_env_lines(self):
        code, out, _ = self.run_main(["plan", "--event", "schedule", "--on-main", "true", "--has-pub", "true",
                                      "--dry-run", ""])
        self.assertEqual(code, 0)
        lines = out.splitlines()
        self.assertIn("SIGN=true", lines)
        self.assertIn("PUBLISH=true", lines)
        self.assertIn("HAS_PUB=true", lines)
        self.assertTrue(any(l.startswith("REASON=") for l in lines))

    def test_only_literal_true_is_true(self):
        code, out, _ = self.run_main(["plan", "--event", "schedule", "--on-main", "TRUE", "--has-pub", "true",
                                      "--dry-run", ""])
        self.assertEqual(code, 0)
        self.assertIn("SIGN=false", out.splitlines())

    def test_baseline_fail_exits_1(self):
        code, out, err = self.run_main(["baseline", "--state", "incomplete", "--event", "schedule",
                                        "--publish", "true", "--bootstrap", ""])
        self.assertEqual(code, 1)
        self.assertEqual(out, "")
        self.assertIn("::error::", err)

    def test_baseline_bootstrap_prints_none(self):
        code, out, _ = self.run_main(["baseline", "--state", "first", "--event", "workflow_dispatch",
                                      "--publish", "true", "--bootstrap", "true"])
        self.assertEqual(code, 0)
        self.assertEqual(out.splitlines()[-1], "none")

    def test_baseline_complete_prints_previous(self):
        code, out, _ = self.run_main(["baseline", "--state", "complete", "--event", "schedule",
                                      "--publish", "true", "--bootstrap", ""])
        self.assertEqual(code, 0)
        self.assertEqual(out.splitlines()[-1], "previous")

    def test_bad_arguments_exit_1(self):
        code, _, _ = self.run_main(["nope"])
        self.assertEqual(code, 1)


if __name__ == "__main__":
    unittest.main()
