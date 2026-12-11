#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""Tests for check_direct_licenses.py (which licence expressions a direct dependency may have)."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_direct_licenses as cdl  # noqa: E402


class Allowed(unittest.TestCase):
    def test_mit_apache_and_dual(self):
        for lic in ["MIT", "Apache-2.0", "MIT OR Apache-2.0", "Apache-2.0 OR MIT"]:
            self.assertTrue(cdl.allowed(lic), lic)

    def test_disjunction_offering_mit_or_apache(self):
        # rustix, linux-raw-sys: usable under MIT or Apache-2.0, the third option is not needed.
        self.assertTrue(cdl.allowed("Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT"))

    def test_rejected(self):
        for lic in [
            "", "GPL-3.0", "BSD-3-Clause", "Apache-2.0 WITH LLVM-exception", "MIT AND GPL-3.0",
            "(MIT OR Apache-2.0) AND Unicode-3.0", "MPL-2.0 OR GPL-2.0", "MIT-0",
        ]:
            self.assertFalse(cdl.allowed(lic), lic)


if __name__ == "__main__":
    unittest.main()
