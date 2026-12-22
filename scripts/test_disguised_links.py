#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""disguised_links.py: what core/crates/korin-core/tests/check_generated.rs takes for granted about its output."""
import json
import sys
import unicodedata
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import disguised_links  # noqa: E402


class DisguisedLinks(unittest.TestCase):
    def setUp(self):
        self.head, *self.lines = disguised_links.lines(1, 2000)

    def test_the_first_line_says_the_unicode_version(self):
        self.assertEqual(self.head, f"# Unicode {unicodedata.unidata_version}, seed 1")

    def test_the_same_seed_gives_the_same_texts(self):
        self.assertEqual([self.head, *self.lines], list(disguised_links.lines(1, 2000)))
        self.assertNotEqual(self.lines, list(disguised_links.lines(2, 2000))[1:])

    def test_every_line_has_its_four_fields(self):
        seen = set()
        for line in self.lines:
            kind, cut, host, text = line.split("\t")
            seen.add((kind, cut))
            self.assertTrue(host.isascii() and host.rsplit(".", 1)[1] in ("test", "example", "invalid", "uk"), line)
            self.assertTrue(json.loads(text), line)
        self.assertEqual(seen, {(kind, cut) for kind in ("text", "code") for cut in ("cut", "-")})

    def test_a_host_is_written_as_the_lists_have_it(self):
        self.assertEqual(disguised_links.ascii_host("b\u00fccher\u4e2d.test"), "xn--bcher-kva5449k.test")

    def test_there_is_a_disguise_for_every_letter(self):
        same = disguised_links.written_as()
        self.assertEqual([c for c in disguised_links.ASCII if not same[c]], [])


if __name__ == "__main__":
    unittest.main()
