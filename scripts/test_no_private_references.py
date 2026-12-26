#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""No tracked file cites a private document of the project: the reader cannot open it.

A citation that a comment wraps over two lines counts too. The numbered decisions («decisión N», «decision N») may be
cited: docs/android.md says what the numbers are. In docs/legal/ and docs/superpowers/ a bare section number is of the
document itself and the ids of the register of risks (R and a number) are of the tables of those plans, so the two
last patterns do not run there; the word «director» alone, a role, is no citation there either.
"""
import bisect
import re
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
# Temporary: these two are cleaned in their own change, which leaves this tuple empty.
NOT_YET_CLEAN = ("core/", "docs/formats.md")
# This file holds the patterns and the examples, so it finds itself.
ITSELF = "scripts/test_no_private_references.py"
# (path, text of the line): what may stay. The path the test of the camera texts reads, if the checkout has it, and
# the id of a row of docs/superpowers/plans/2026-12-17-pendientes-plan-5b.md.
ALLOWED = (
    ("scripts/test_scan_door.py", 'LEGAL_TEXTS = next((d / ".superpowers"'),
    ("scripts/test_scan_door.py", 'if (d / ".superpowers"'),
    ("scripts/test_docs_lists.py", '+ ["R-116", "DNH-I1", "DNH-I2"]'),
)
EVERYWHERE = tuple(re.compile(p) for p in (
    r"\.superpowers/[\w<{*]|[\"']\.superpowers\b",
    r"\b[Dd]ecisi(?:o|ó)n(?:e)?s-\d",
    r"\b[Dd]irector-decisi",
    r"\b[Dd]irector(?:'s)? (?:[Dd]ecisions?|ruling|orders?) (?:\d|§|[A-Z]\d)",
    r"\b[Dd]ecisiones del director,? (?:\d|§)",
    r"\b[Dd]ecisi(?:ons|ones) \d{1,2}(?:,| §)",
    r"\b[Dd]irector(?:'s)?,? \(?(?:§|[A-Z]\d)",
    r"\bto the director\b",
    r"\blane L,? (?:§|L\.)",
))
OUTSIDE_THE_OLD_DOCUMENTS = tuple(re.compile(p) for p in (
    r"\b(?:[Tt]he|[Dd]el|[Aa]l|[Ee]l) director(?:'s)?\b",
    r"\b[Cc]o(?:ordinator|ntroller)(?:'s)? ruling\b",
    r"\b(?:row8|task-\w+)-report\b|\b(?:re)?review-[\w-]+\.md|\btextos-(?:lane|FP)-",
))
NOT_IN_LEGAL = re.compile(r"\bR-\d{2,3}\b")
# No spec or plan has this many sections; the documents that do are named beside the number.
SECTION = re.compile(r"§\s?(1[4-9]|[2-9]\d|1\d\d)\b")
NAMED = re.compile(r"(?:\.md|[Oo]pinion|[Cc]ounsel|[Dd]ictamen|GPL|round \d)[^;()]{0,30}$")
PREFIX = re.compile(r"^\s*(?:\*(?!/)|//[/!]?|#(?!!)|>)?\s*")


def is_old(path):
    return path.startswith(("docs/superpowers/", "docs/legal/dictamenes/"))


def patterns(path):
    if is_old(path):
        return EVERYWHERE
    if path.startswith("docs/legal/"):
        return EVERYWHERE + OUTSIDE_THE_OLD_DOCUMENTS
    return EVERYWHERE + OUTSIDE_THE_OLD_DOCUMENTS + (NOT_IN_LEGAL,)


def citations(path, text):
    """(line number, line) of each citation in `text`, the file at `path`."""
    lines, starts, parts, at = text.split("\n"), [], [], 0
    for line in lines:
        part = PREFIX.sub("", line, count=1).rstrip() + " "
        starts.append(at)
        parts.append(part)
        at += len(part)
    joined = "".join(parts)
    found = [m.start() for p in patterns(path) for m in p.finditer(joined)]
    if not path.startswith(("docs/superpowers/", "docs/legal/")):
        found += [m.start() for m in SECTION.finditer(joined)
                  if not NAMED.search(joined[max(0, m.start() - 70):m.start()])]
    numbers = sorted({bisect.bisect_right(starts, f) for f in found})
    return [(n, lines[n - 1].strip()) for n in numbers
            if not any(path == p and lines[n - 1].strip().startswith(t) for p, t in ALLOWED)]


def tracked():
    out = subprocess.run(["git", "-C", str(ROOT), "ls-files", "-z"], check=True, capture_output=True).stdout
    return [p for p in out.decode("utf-8").split("\0") if p]


class NoPrivateReferences(unittest.TestCase):
    def test_no_tracked_file_cites_a_private_document(self):
        found, read = [], 0
        for path in tracked():
            if path == ITSELF or path.startswith(NOT_YET_CLEAN) or not (ROOT / path).is_file():
                continue
            try:
                text = (ROOT / path).read_text(encoding="utf-8")
            except UnicodeDecodeError:
                continue  # an image or another binary file
            read += 1
            found += [f"{path}:{n}: {line[:160]}" for n, line in citations(path, text)]
        self.assertGreater(read, 500)
        self.assertEqual([], found, f"{len(found)} citations of private documents:\n" + "\n".join(found))

    def test_every_allowed_line_is_still_there(self):
        for path, start in ALLOWED:
            lines = [ln.strip() for ln in (ROOT / path).read_text(encoding="utf-8").splitlines()]
            self.assertTrue(any(ln.startswith(start) for ln in lines), f"{path}: {start}")

    def test_the_patterns_see_each_form(self):
        # Written in two pieces, so that this file does not cite either.
        code, plan = "scripts/x.py", "docs/superpowers/plans/x.md"
        for path, text in (
                (code, "# Decisions" + "-7 §9.2: x"), (code, "# x (director" + " §131.3)"),
                (code, "# x (director" + "\n# decisions 6 §4.2)"), (code, "# goes to the" + "\n# director"),
                (code, "# x (R" + "-108)"), (code, "# x (§" + "43.2, case 3)"), (code, "# ." + "superpowers/sdd/x"),
                (code, "# x (director" + " N15)"), (plan, "x (decisiones" + " 7 §55.2)"),
                (plan, "`." + "superpowers/director/x.md`"), (plan, "decisiones del" + "\ndirector 6 §18")):
            self.assertTrue(citations(path, text), text)

    def test_the_patterns_leave_what_is_public(self):
        for path, text in (("scripts/x.py", "# the user's decision 3; decision 12; decisión 7"),
                           ("scripts/x.py", "# spec Plan 5b §5.4; dictamen §18.2; GPLv3 §14"),
                           ("scripts/x.py", "# un directorio; directory 6; ." + "superpowers/"),
                           ("docs/superpowers/plans/x.md", "§43.2; R" + "-108; lo decide el director")):
            self.assertEqual([], citations(path, text), text)


if __name__ == "__main__":
    unittest.main()
