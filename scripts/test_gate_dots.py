#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""The dots that core/crates/korin-core/src/check/gate.rs looks for are the ones of Unicode's own table."""
import re
import sys
import unicodedata
import unittest
from pathlib import Path

GATE = Path(__file__).resolve().parent.parent / "core/crates/korin-core/src/check/gate.rs"
FULL_STOPS = ".\u3002"


def listed(name):
    """The characters of the string constant `name` of gate.rs."""
    text = re.search(rf'const {name}: &str =\s*"([^"]*)";', GATE.read_text(encoding="utf-8")).group(1)
    return set(re.sub(r"\\u\{([0-9A-Fa-f]+)\}", lambda m: chr(int(m.group(1), 16)), text))


class GateDots(unittest.TestCase):
    def test_the_lists_are_what_nfkc_turns_into_dots(self):
        only, with_text = set(), set()
        for c in map(chr, range(sys.maxunicode + 1)):
            read = unicodedata.normalize("NFKC", c)
            if any(dot in read for dot in FULL_STOPS):
                (with_text if read.strip(FULL_STOPS) else only).add(c)
        self.assertEqual(listed("ONLY_DOTS"), only)
        self.assertEqual(listed("TEXT_WITH_A_DOT"), with_text)


if __name__ == "__main__":
    unittest.main()
