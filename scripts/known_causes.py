#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""The rows of the real-time proof matrix that the emulator could not judge, by scripts/bench_known_causes.toml.

Reads the matrix's rows (data, never run) and prints, with tabs between, for each entry of this version:
  not_judged   <row> <id> <cause>   the row's line is the one of the entry: neither green nor red
  expired      <row> <id>           it is, but the entry is out of date: the row stays red
  superfluous  <row> <id>           the row could be judged and passed: the entry is not needed
Any other row is not named, and stays what it was. A file that is not exactly as expected is an error (exit 2, nothing
printed): then no row is excused.

Usage: known_causes.py --rows rows.txt --api 37.2 [--causes file.toml] [--today 2027-01-31]
"""
import argparse
import datetime
import re
import sys
import tomllib
from pathlib import Path

CAUSES = Path(__file__).resolve().parent / "bench_known_causes.toml"
MAX_DAYS = 60
KEYS = {"id", "rows", "api", "line", "cause", "since", "expires"}
MORE = {"needs"}
BY_FIELD = {"reason", "fields", "path"}
# The one thing that changes in each run: the folder of the case, by its time.
PATH = re.compile(r"Download/egtkorin-look-[a-z_]+-[0-9]{1,20}/dl-[0-9]{1,6}\.txt")
ROW = re.compile(r"[A-Za-z]+Test row=([a-z0-9-]+) (.*)")


class CausesError(Exception):
    """The file of causes is not as expected."""


def load(text):
    """The entries of the file, checked."""
    try:
        doc = tomllib.loads(text)
    except tomllib.TOMLDecodeError as e:
        raise CausesError("not TOML: %s" % e)
    entries = doc.get("cause")
    if set(doc) != {"cause"} or not isinstance(entries, list):
        raise CausesError("only [[cause]] entries are expected")
    seen, claimed = set(), set()
    for e in entries:
        keys = set(e) if isinstance(e, dict) else set()
        name = e.get("id") if keys else None
        by_field = bool(keys & BY_FIELD)
        if not KEYS <= keys or keys - KEYS - MORE - BY_FIELD or (by_field and not BY_FIELD <= keys):
            raise CausesError("%r: missing or unknown keys" % name)
        texts = [name, e["line"], e["cause"], e.get("needs", "x"), e.get("path", "x"), *_strings(e["rows"]),
                 *_strings(e["api"]), *_strings(e.get("fields", {"x": "x"}))]
        if not all(isinstance(t, str) and t and not re.search(r"[\t\r\n]", t) for t in texts):
            raise CausesError("%r: an empty text, or one that is not text" % name)
        if by_field and not (isinstance(e["reason"], list) and len(e["reason"]) == 2
                             and all(isinstance(t, str) for t in e["reason"]) and isinstance(e["fields"], dict)):
            raise CausesError("%r: reason is what goes before the fields and after them" % name)
        if type(e["since"]) is not datetime.date or type(e["expires"]) is not datetime.date:
            raise CausesError("%r: since and expires are dates" % name)
        if not 0 <= (e["expires"] - e["since"]).days <= MAX_DAYS:
            raise CausesError("%r: more than %d days" % (name, MAX_DAYS))
        for claim in ((r, a) for r in e["rows"] for a in e["api"]):
            if claim in claimed:
                raise CausesError("%s on %s is in two entries" % claim)
            claimed.add(claim)
        # What an entry needs is written before it, so there are no circles.
        if name in seen or ("needs" in e and e["needs"] not in seen):
            raise CausesError("%r: repeated, or it needs an entry that is not before it" % name)
        seen.add(name)
    return entries


def _strings(value):
    values = list(value.values()) if isinstance(value, dict) else value
    return values if isinstance(values, list) and values else [None]


def read_rows(text):
    """{row: its verdict's line without the row} of the runs with both triggers; None when it has two that differ."""
    rows = {}
    for line in text.splitlines():
        m = ROW.fullmatch(line.rstrip("\r"))
        if not m or " triggers=both" not in " " + m[2]:
            continue
        rows[m[1]] = m[2] if rows.get(m[1], m[2]) == m[2] else None
    return rows


def matches(entry, line):
    """The line is exactly the one of the entry."""
    if "fields" not in entry:
        return line == entry["line"]
    before, after = entry["reason"]
    head = entry["line"] + " reason=" + before
    if not line.startswith(head) or not line.endswith(after) or len(line) < len(head) + len(after):
        return False
    found = {}
    for part in line[len(head):len(line) - len(after)].split(" "):
        key, equals, value = part.partition("=")
        if not equals or key in found:
            return False
        found[key] = value
    where = found.pop(entry["path"], "")
    return found == entry["fields"] and PATH.fullmatch(where) is not None


def judge(entries, rows, api, today):
    """[(what, row, entry)] for the entries of this version."""
    out, held = [], set()
    for entry in entries:
        if api not in entry["api"]:
            continue
        for row in entry["rows"]:
            line = rows.get(row)
            if line is None:
                continue
            if line.startswith("result=pass "):
                out.append(("superfluous", row, entry))
            elif matches(entry, line) and ("needs" not in entry or entry["needs"] in held):
                if not entry["since"] <= today <= entry["expires"]:
                    out.append(("expired", row, entry))
                    continue
                out.append(("not_judged", row, entry))
                if len(entry["rows"]) == 1:
                    held.add(entry["id"])
    return out


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--rows", required=True)
    parser.add_argument("--api", required=True)
    parser.add_argument("--causes", default=str(CAUSES))
    parser.add_argument("--today", type=datetime.date.fromisoformat,
                        default=datetime.datetime.now(datetime.timezone.utc).date())
    args = parser.parse_args(argv)
    try:
        entries = load(Path(args.causes).read_text(encoding="utf-8"))
        rows = read_rows(Path(args.rows).read_text(encoding="utf-8", errors="replace"))
    except (CausesError, OSError, UnicodeDecodeError) as e:
        print("::error::known causes of the bench: %s" % e, file=sys.stderr)
        return 2
    for what, row, entry in judge(entries, rows, args.api, args.today):
        print("\t".join([what, row, entry["id"]] + ([entry["cause"]] if what == "not_judged" else [])))
    return 0


if __name__ == "__main__":
    sys.exit(main())
