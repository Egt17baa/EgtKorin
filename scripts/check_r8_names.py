#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""Fails if R8 puts code of CLASSES, or a lambda of theirs, in a class with a name of another package.

Reads R8's mapping.txt of the release build. `proguard-rules.pro` keeps the names of that package, but a lambda that
is not a class of its own goes to a class of R8's, of any name. Each of CLASSES must be in the map, or the check would
be blind. Exit 0 if clean, 1 otherwise (findings on stderr). Standard library only.
"""
import re
import sys

PACKAGE = "io.github.egt17baa.egtkorin.report."
CLASSES = tuple(PACKAGE + name for name in ("ReportFile", "KeptDocuments", "ReportSaver"))
REMOVED = "R8$$REMOVED$$CLASS$$"
THEIRS = "(?:%s)" % "|".join(map(re.escape, CLASSES))
OWN = re.compile(THEIRS + r"(?:\$.*)?")
LAMBDA = re.compile(r" (%s(?:\$[^.( ]*)?\.[^.( ]*\$lambda\$[^.( ]*)\(" % THEIRS)


def findings(lines):
    """One line for each class of another name with something of CLASSES in it, and for each of CLASSES not seen."""
    found, seen, given = {}, set(), ""
    for line in lines:
        if line.startswith("#"):
            continue
        if not line.startswith(" "):
            original, _, given = line.rstrip().rstrip(":").partition(" -> ")
            seen.add(original)
            lost = OWN.fullmatch(original) and not given.startswith((PACKAGE, REMOVED))
            if lost:
                found.setdefault(given, original)
        elif not given.startswith(PACKAGE) and (match := LAMBDA.search(line)):
            found.setdefault(given, match.group(1))
    missing = ["%s is not in the map" % name for name in CLASSES if name not in seen]
    return missing + ["%s is in the class %s" % (what, where) for where, what in found.items()]


def main(argv):
    if len(argv) != 2:
        sys.exit("usage: check_r8_names.py <mapping.txt>")
    with open(argv[1], encoding="utf-8") as lines:
        found = findings(lines)
    for line in found:
        print("R8 names: " + line, file=sys.stderr)
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
