#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""Tests for package_certificate.py (docs/formats.md, «Valor de una pareja de paquete y certificado»)."""
import hashlib
import re
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import package_certificate as pc  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
PACKAGE = "com.example.vector"
# (the bytes that stand for the certificate, their SHA-1, the value): the same in Rust, Python and Kotlin.
VECTORS = (
    (b"egtkorin test certificate 1", "9ba9a0d0cbbc7be91ad484176ed38f58d8a339e0",
     "21d5e6f5ac30ab78a7422ad96032e0b49bd2f3234d8554210dcab6102ebde43c"),
    (b"egtkorin test certificate 2", "90097a76c62a20394a45646b996233d16e79e295",
     "80a9c30120f2278d725f9508e6f5fc6a8df8913a45e1f628983ec977ddac1e04"),
)


class PackageCertificate(unittest.TestCase):
    def test_vectors(self):
        for der, sha1, want in VECTORS:
            self.assertEqual(hashlib.sha1(der).hexdigest(), sha1)
            self.assertEqual(pc.value(PACKAGE, sha1), want)
            self.assertEqual(pc.value(PACKAGE, sha1.upper()), want)

    def test_bad_input_has_no_value(self):
        sha1 = VECTORS[0][1]
        for package in ("", "android", "com.example.", ".com.example", "com..example", "com.1example", "com.example\n",
                        "com.exámple", "a." + "b" * 254):
            self.assertIsNone(pc.value(package, sha1), package)
        self.assertIsNotNone(pc.value("a." + "b" * 253, sha1))
        for bad in ("", sha1[:-1], sha1 + "0", "g" + sha1[1:], sha1 + "\n", "٠" * 40):
            self.assertIsNone(pc.value(PACKAGE, bad), bad)

    def test_the_formats_page_and_the_engine_have_the_same_bytes(self):
        formats = (ROOT / "docs" / "formats.md").read_text(encoding="utf-8")
        engine = (ROOT / "core" / "crates" / "korin-core" / "src" / "hashset.rs").read_text(encoding="utf-8")
        self.assertEqual(re.search(r'PACKAGE_CERTIFICATE_PREFIX: &str = "([^"]+)"', engine).group(1), pc.PREFIX)
        self.assertIn("`%s`" % pc.PREFIX, formats)
        for _, sha1, want in VECTORS:
            self.assertIn(sha1, formats)
            self.assertIn(want, formats)


if __name__ == "__main__":
    unittest.main()
