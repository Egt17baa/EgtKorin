#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""Tests for release_version.py (tag -> versionName/versionCode)."""
import subprocess
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import release_version as rv  # noqa: E402

SCRIPT = Path(__file__).resolve().parent / "release_version.py"


class ParseTag(unittest.TestCase):
    def test_valid_tags(self):
        self.assertEqual(rv.parse_tag("v1.2.3"), ("1.2.3", 10203))
        self.assertEqual(rv.parse_tag("v0.1.0"), ("0.1.0", 100))
        self.assertEqual(rv.parse_tag("v0.0.1"), ("0.0.1", 1))
        self.assertEqual(rv.parse_tag("v10.99.99"), ("10.99.99", 109999))
        self.assertEqual(rv.parse_tag("v209999.99.99"), ("209999.99.99", 2099999999))
        self.assertEqual(rv.parse_tag("v210000.0.0"), ("210000.0.0", 2100000000))

    def test_invalid_tags(self):
        for tag in ["", "v", "1.2.3", "v1.2", "v1.2.3.4", "v1.2.3-rc1", "V1.2.3", "v1.100.0", "v1.0.100",
                    "v01.2.3", "v1.02.3", "v1.2.03", "v0.0.0", "v210000.0.1", "v1.2.3\n", " v1.2.3",
                    "v1.2.x", "v١.2.3", "refs/tags/v1.2.3"]:
            with self.subTest(tag=tag):
                with self.assertRaises(ValueError):
                    rv.parse_tag(tag)


class Cli(unittest.TestCase):
    def run_cli(self, tag):
        return subprocess.run([sys.executable, str(SCRIPT), tag], capture_output=True, text=True)

    def test_prints_github_output_lines(self):
        r = self.run_cli("v2.5.7")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout, "version_name=2.5.7\nversion_code=20507\n")

    def test_invalid_tag_exits_1(self):
        r = self.run_cli("v1.2.3-beta")
        self.assertEqual(r.returncode, 1)
        self.assertEqual(r.stdout, "")
        self.assertIn("not a release tag", r.stderr)


if __name__ == "__main__":
    unittest.main()
