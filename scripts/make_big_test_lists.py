#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""Synthetic lists of the published lists' real size, for CheckCostTest and FilterCostTest (Plan 5c Task 24 Step 4;
director decisions-7 §63.5.3, R-130).

`make_big_test_lists.py --entries <n> --out <dir>` writes `phishing` and `malware` with <n> made-up names each
(`d<i>.big.test`), `ads`, `trackers`, `shorteners` and `hosting` with as many as the dry run of Plan 5c
Task 17 counted, and a made-up `psl`; each compiled with `korin lists compile`, and the manifest signed with the test
key (--secret; without it, a throwaway pair whose public half is written to <dir>/lists.pub). <n> is ceil(1.5 x the
largest list of the published release or of that dry run): `entries_for`.

Prints kinds, counts and sizes. Standard library only.
"""
import argparse
import sys
import tempfile
from pathlib import Path

import make_test_lists as small

DEFAULT_KORIN = small.ROOT / "core" / "target" / "release" / "korin"
# Entries per kind, measured by the lists dry run at 34148a0 (Plan 5c Task 17).
MEASURED = {"ads": 124_867, "trackers": 424_604, "phishing": 130_699, "shorteners": 7_294, "hosting": 3_362}
PREFIXES = {"phishing": "d", "malware": "d", "ads": "a", "trackers": "t", "shorteners": "s", "hosting": "h"}
# About as many rules as the Public Suffix List has.
PSL_RULES = 10_000


def entries_for(counts):
    """ceil(1.5 x the largest of [counts])."""
    return -(-3 * max(counts) // 2)


def names(kind, count):
    return ("%s%d.big.test" % (PREFIXES[kind], i) for i in range(count))


def make(korin, secret, entries, out, counts=None, now=None):
    """The folder of lists; returns ({kind: entries}, {kind: bytes})."""
    counts = dict(MEASURED if counts is None else counts)
    counts["phishing"] = counts["malware"] = entries
    out = Path(out)
    with tempfile.TemporaryDirectory(prefix="big-lists-") as tmp:
        tmp = Path(tmp)
        files = {}
        for kind, count in counts.items():
            files[kind] = tmp / kind
            small.compile_domains(korin, names(kind, count), files[kind])
        files["psl"] = tmp / "psl"
        small.write_psl(["test"] + ["p%d.test" % i for i in range(PSL_RULES - 1)], files["psl"])
        counts["psl"] = PSL_RULES
        if secret is None:
            secret, public = tmp / "test.key", tmp / "lists.pub"
            small.run_korin(korin, "keygen", "--public", public, "--secret", secret)
            sizes = small.write_signed(korin, secret, files, out, now)
            (out / "lists.pub").write_bytes(public.read_bytes())
        else:
            sizes = small.write_signed(korin, secret, files, out, now)
    return counts, sizes


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--entries", type=int, default=entries_for(MEASURED.values()),
                    help="names of phishing and of malware (default: %(default)s)")
    ap.add_argument("--out", required=True, help="the folder to make (new or empty)")
    ap.add_argument("--korin", default=str(DEFAULT_KORIN), help="the korin CLI (default: %(default)s)")
    ap.add_argument("--secret", help="the test key's secret half (default: a throwaway pair)")
    args = ap.parse_args(argv)
    if args.entries < 1:
        ap.error("--entries must be at least 1")
    try:
        counts, sizes = make(args.korin, args.secret, args.entries, args.out)
    except (small.ListsError, OSError) as e:
        print("error: %s" % e, file=sys.stderr)
        return 1
    for kind, size in sizes.items():
        print("list %s: %d entries, %d bytes" % (kind, counts[kind], size))
    return 0


if __name__ == "__main__":
    sys.exit(main())
