#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""Pins job dependencies of the workflows that sign something (read as text: no YAML parser, no new dependency)."""
import re
import unittest
from pathlib import Path

WORKFLOWS = Path(__file__).resolve().parent.parent / ".github" / "workflows"


def job_block(workflow, job):
    """The lines of one top-level job (two-space indent) of a workflow file."""
    lines = (WORKFLOWS / workflow).read_text(encoding="utf-8").splitlines()
    start = lines.index("  %s:" % job)
    end = next((i for i in range(start + 1, len(lines)) if re.match(r"^  [A-Za-z0-9_-]+:\s*$", lines[i])), len(lines))
    return lines[start:end]


def needs(block):
    found = [l for l in block if re.match(r"^    needs:", l)]
    if len(found) != 1:
        raise AssertionError("expected one needs: line, got %r" % found)
    value = found[0].split(":", 1)[1].strip()
    return {x.strip() for x in value.strip("[]").split(",") if x.strip()}


class PruebaSignMain(unittest.TestCase):
    def test_signs_only_after_build_emulator_and_reproducible(self):
        # Audit M3: a red build, emulator or reproducible job must not yield a test-key-signed APK on main.
        block = job_block("android.yml", "prueba-sign-main")
        self.assertTrue({"prueba", "build", "emulator", "reproducible"} <= needs(block), needs(block))

    def test_no_status_function_overrides_success(self):
        block = job_block("android.yml", "prueba-sign-main")
        ifs = [l for l in block if re.match(r"^    if:", l)]
        self.assertEqual(len(ifs), 1)
        for fn in ("always()", "cancelled()", "failure()"):
            self.assertNotIn(fn, ifs[0])


if __name__ == "__main__":
    unittest.main()
