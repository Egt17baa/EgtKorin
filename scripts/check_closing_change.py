#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""Checks that the change that closes a version has only data: after the last review and the last CI round no code comes in.

It is, and nothing else: the snapshot of the lists (android/lists-snapshot.lock, its two values, never an older one), the
evidence of docs/release-gate.toml (`closed` and `evidence`, never one opened again nor closed without evidence), and the
date and version of the legal notice and of the privacy policy: their status line, word for word but for the two values,
which are the same in both languages. No date is to come, and none of a text is before FIRST_DATE.
It does not see whether an evidence is a good one, nor whether the version is the one that is released: a person does.

Compares --head with where it left --base, as a pull request does. Needs git and both commits. Exit 0 if it is only that,
1 otherwise, also when there is no change or it cannot be read. Standard library only.
"""
import argparse
import datetime
import re
import subprocess
import sys

LOCK, GATE = "android/lists-snapshot.lock", "docs/release-gate.toml"
TEXTS = ("docs/legal/aviso-legal.md", "docs/legal/privacidad.md")
LOCK_LINES = re.compile(r"^manifest_sha256=([0-9a-f]{64})\ngenerated_at=(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ)$", re.M)
GATE_LINES = re.compile(r'^closed = (true|false)\nevidence = "([^"\\\n]*)"$', re.M)
# The line under the title, in each language: a draft, or its date and version.
DAY, VERSION = r"([0-9]{4}-[0-9]{2}-[0-9]{2})", r"(v[0-9]+\.[0-9]+\.[0-9]+)"
STATUS = (re.compile(r"^\*(?:Borrador\. [^*\n]+|Versión de %s\. Se aplica a EgtKorin desde la versión %s\.)\*$" % (DAY, VERSION), re.M),
          re.compile(r"^\*(?:Draft\. [^*\n]+|Version of %s\. It applies to EgtKorin from version %s\.)\*$" % (DAY, VERSION), re.M))
# No text was in force before this day.
FIRST_DATE = datetime.date(2027, 1, 1)


def today_utc():
    return datetime.datetime.now(datetime.timezone.utc).date()


def is_date_of_a_text(text, today):
    """Whether it is a real day, YYYY-MM-DD, from FIRST_DATE to `today`."""
    try:
        return re.fullmatch(DAY, text) is not None and FIRST_DATE <= datetime.date.fromisoformat(text) <= today
    except ValueError:
        return False


def same_but(patterns, old, new):
    """Whether the two texts are the same but for what the patterns find."""
    for p in patterns:
        old, new = p.sub("", old), p.sub("", new)
    return old == new


def lock_problem(old, new, today):
    was, now = LOCK_LINES.findall(old), LOCK_LINES.findall(new)
    if len(now) != 1 or not same_but([LOCK_LINES], old, new):
        return "more than the snapshot's two values changes"
    if datetime.datetime.strptime(now[0][1], "%Y-%m-%dT%H:%M:%SZ").date() > today:
        return "a snapshot of a day to come"
    return "an older snapshot" if was and now[0][1] < was[0][1] else None


def gate_problem(old, new, today):
    was, now = GATE_LINES.findall(old), GATE_LINES.findall(new)
    if len(was) != len(now) or not same_but([GATE_LINES], old, new):
        return "more than `closed` and `evidence` changes"
    if any(a[0] == "true" and b[0] == "false" for a, b in zip(was, now)):
        return "a condition is opened again"
    return "a condition is closed without evidence" if any(c == "true" and not e.strip() for c, e in now) else None


def text_problem(old, new, today):
    dates = [p.findall(new) for p in STATUS]
    if [len(d) for d in dates] != [1, 1] or not same_but(STATUS, old, new):
        return "more than its date and version changes"
    if dates[0] != dates[1]:
        return "not the same date and version in both languages"
    return None if is_date_of_a_text(dates[0][0][0], today) else "a draft, or a date that is not one, is to come or is too old"


CHECKS = {LOCK: lock_problem, GATE: gate_problem, **{t: text_problem for t in TEXTS}}


def git(repo, *args):
    return subprocess.run(["git", "-C", repo, *args], check=True, capture_output=True).stdout


def problems(repo, base, head, today):
    base, head = (git(repo, "rev-parse", "--verify", c + "^{commit}").decode().strip() for c in (base, head))
    base = git(repo, "merge-base", base, head).decode().strip()
    fields = git(repo, "diff", "--raw", "--no-renames", "--no-ext-diff", "-z", base, head).decode("utf-8", "replace").split("\0")[:-1]
    if not fields:
        return ["nothing changes"]
    out = []
    for raw, name in zip(fields[::2], fields[1::2]):
        modes, why = raw.lstrip(":").split(" "), None
        if name not in CHECKS:
            why = "not part of the change that closes a version"
        elif modes[:2] != ["100644", "100644"] or modes[4] != "M":
            why = "only its content may change"
        else:
            try:
                why = CHECKS[name](*(git(repo, "show", "%s:%s" % (c, name)).decode("utf-8") for c in (base, head)), today)
            except ValueError:
                why = "a date that is not one, or not text"
        if why:
            out.append("%s: %s" % (re.sub(r"[^\x20-\x7e]", "?", name), why))
    return out


def main(argv=None, today=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--repo", default=".")
    ap.add_argument("--base", required=True, help="where it goes (origin/main)")
    ap.add_argument("--head", default="HEAD")
    try:
        args = ap.parse_args(argv)
    except SystemExit as e:
        return 1 if e.code else 0
    try:
        found = problems(args.repo, args.base, args.head, today or today_utc())
    except (OSError, subprocess.CalledProcessError) as e:
        found = ["the change cannot be read (%s)" % type(e).__name__]
    for p in found:
        print("::error::" + p, file=sys.stderr)
    if found:
        return 1
    print("the change has only the snapshot, the evidence and the dates of the legal texts")
    return 0


if __name__ == "__main__":
    sys.exit(main())
