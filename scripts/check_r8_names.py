#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""Fails if R8 puts code of the package `report` in a class with a name of another package.

Reads R8's mapping.txt of the release build. `proguard-rules.pro` keeps the names of that package, but a lambda that
is not a class of its own, or a method put inside its caller, goes to a class of any name. What fails:
- any method of CALLERS, the classes that call a provider, in a class of another name, but those of ALLOWED, by name;
- a lambda of any other class of the package in a class of another name, but those that report_lambdas.txt names; the
  other methods of those classes may be in one;
- a class of the package, or one inside it, that lost its name, but those that R8 makes to hold a lambda of a class that
  report_lambdas.txt names: which lambdas those have is looked at by ReportFileTest, in what the compiler writes;
- a map that is not whole: its text is not the one that its heading gives the SHA-256 of, or one of the classes named
  here or there is not in it.
Exit 0 if clean, 1 otherwise (findings on stderr). Standard library only.
"""
import hashlib
import re
import sys
from collections import Counter
from pathlib import Path

PACKAGE = "io.github.egt17baa.egtkorin.report."
CALLERS = ("ReportFile", "ReportFileKt", "KeptDocuments", "KeptDocumentsKt", "ReportSaver", "ReportSaverKt")
# No failure of a provider goes through them: the permissions are the system's.
ALLOWED = {"io.github.egt17baa.egtkorin.EgtKorinApplication":
           tuple("KeptDocuments." + name for name in ("<init>", "release", "releaseAll"))}
REMOVED = "R8$$REMOVED$$CLASS$$"
SYNTHETIC = "$$ExternalSynthetic"
METHOD = re.compile(r"\s%s([^ (]+)\(" % re.escape(PACKAGE))
HASH = re.compile(r"# pg_map_hash: SHA-256 ([0-9a-f]{64})")
# Compose names some lambdas by where they are in the file.
COMPOSE_NUMBER = re.compile(r"(?<=get_lambda)_\d+_")


def outermost(name):
    return re.split(r"[$.]", name, maxsplit=1)[0]


def listed():
    """How many methods of each name report_lambdas.txt has, lambdas or named as one."""
    text = Path(__file__).with_name("report_lambdas.txt").read_text(encoding="utf-8")
    return Counter(line.removeprefix("+ ") for line in text.splitlines() if line and not line.startswith("#"))


LAMBDAS = listed()
OTHERS = frozenset(map(outermost, LAMBDAS))
# A file without top-level functions has no class `...Kt`.
EXPECTED = ("ReportFile", "ReportFileKt", "KeptDocuments", "ReportSaver") + tuple(sorted(OTHERS))


def whole(text):
    """Whether what follows the line of the hash is what R8 wrote."""
    head = HASH.search(text)
    return bool(head) and hashlib.sha256(text[head.end() + 1:].encode()).hexdigest() == head.group(1)


def may_lose_its_name(name):
    return outermost(name) in OTHERS and SYNTHETIC in name


def fails(method, host, lambdas):
    """Whether [method], `Class.name`, may not be in [host], a class of another name; [lambdas]: those seen so far."""
    if outermost(method) in CALLERS:
        return method not in ALLOWED.get(host, ())
    if "$lambda$" not in method.rpartition(".")[2]:
        return False
    name = COMPOSE_NUMBER.sub("_N_", method)
    same = lambdas.setdefault(name, set())
    same.add(method)
    return len(same) > LAMBDAS[name]


def findings(text):
    """One line for each class of another name with something in it that may not be, and for what the map lacks."""
    found, seen, lambdas, host, given = {}, set(), {}, "", ""
    for line in text.split("\n"):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if not line[0].isspace():
            host, _, given = line.rstrip().rstrip(":").partition(" -> ")
            if host.startswith(PACKAGE):
                name = host[len(PACKAGE):]
                seen.add(outermost(name))
                if not given.startswith((PACKAGE, REMOVED)) and not may_lose_its_name(name):
                    found.setdefault(given, name)
        elif not given.startswith(PACKAGE):
            match = METHOD.search(line)
            if match and fails(match.group(1), host, lambdas):
                found.setdefault(given, match.group(1))
    missing = [] if whole(text) else ["the map is not whole"]
    missing += ["%s%s is not in the map" % (PACKAGE, name) for name in EXPECTED if name not in seen]
    return missing + ["%s%s is in the class %s" % (PACKAGE, what, where) for where, what in found.items()]


def main(argv):
    if len(argv) != 2:
        sys.exit("usage: check_r8_names.py <mapping.txt>")
    with open(argv[1], encoding="utf-8", newline="") as file:
        found = findings(file.read())
    for line in found:
        print("R8 names: " + line, file=sys.stderr)
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
