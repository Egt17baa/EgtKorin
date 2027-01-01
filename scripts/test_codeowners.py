#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""CODEOWNERS names who looks at a change of the keys, of the release certificate, of a workflow or of what is trusted."""
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OWNERS = ROOT / ".github" / "CODEOWNERS"
# What is asked to be looked at: the keys of the lists, the release certificate (the check that holds its fingerprint
# and the file that publishes it), every workflow, this list included, and whose dependencies are trusted: their sums,
# keys and exceptions, the table of what was checked, and the two scripts that ask for it.
WATCHED = ("/data/keys/", "/scripts/check_apk_cert.py", "/README.md", "/.github/",
           "/android/gradle/verification-metadata.xml", "/android/gradle/dependency-keys.toml",
           "/android/gradle/dependency-signatures.txt", "/scripts/check_dependency_signatures.py",
           "/scripts/release_gate.py")


class CodeOwners(unittest.TestCase):
    def test_keys_certificate_and_workflows_have_an_owner(self):
        rows = [line.split() for line in OWNERS.read_text(encoding="utf-8").splitlines()
                if line.strip() and not line.startswith("#")]
        self.assertEqual(sorted(WATCHED), sorted(row[0] for row in rows))
        for row in rows:
            self.assertEqual(["@Egt17baa"], row[1:], row)

    def test_each_path_is_there(self):
        for path in WATCHED:
            target = ROOT / path.strip("/")
            self.assertTrue(target.is_dir() if path.endswith("/") else target.is_file(), path)


if __name__ == "__main__":
    unittest.main()
