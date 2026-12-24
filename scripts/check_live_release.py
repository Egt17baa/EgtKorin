#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""The check of the live release at the start of every run of the lists pipeline (plan 5c Task FP-4; decisions-7
§66.3.6).

`check`: reads the published `lists-current` (the assets the step downloads: manifest.json and the lists, read with
scripts/fp_triage.py's reader) and looks up the day's references in each danger list: never-block and the official
brand domains (rule 3), the public suffixes and the platform apexes (rule 1), the popularity list when there is one
(rule 5) and the canaries. A match goes to the run summary and, through the build's report, to the release notes
(`notes`), as kind, rule and the first 12 hex of the name's SHA-256, never the name (amendment 70, R-143); and a
publishing run replaces the lists (never the dry run, nor a run that fails later: what it prints does not say «this
run», review of FP-4, M-6). It never deletes a published asset, never disables a workflow and never fails the run:
a new switch would be one more thing to attack. A release that cannot be read is said so, and the run goes on.

A KFL2 list keeps only keyed hashes, so the check answers «does this list block this name» for each reference name;
an entry under a popular registrable domain (`login.<popular>`) is not found this way. The exit gate of the build
(cross_check_sources.py) covers that on the new lists.

Standard library only.
"""
import argparse
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cross_check_sources as ccs  # noqa: E402
import fp_triage  # noqa: E402

HIT_LINE = re.compile(r"live-release-hit (phishing|malware) rule=(1|3|5|canary) sha256=[0-9a-f]{12}")


def blocks(parsed, name):
    """The engine's match on a parsed KFL2 danger list: the name or its pair with `www.` as an entry of either kind,
    or a parent (2 to max_labels labels) as a suffix entry."""
    key, max_labels, values = parsed
    if not values:
        return False
    for site in filter(None, (name, ccs.www_pair(name))):
        h = fp_triage.siphash24(key, site.encode())
        if fp_triage._has(values, h | 1) or fp_triage._has(values, h & ~1 & fp_triage.MASK):
            return True
    return any(fp_triage._has(values, fp_triage.siphash24(key, p.encode()) | 1)
               for p, n in fp_triage._parents(name) if n <= max_labels)


def check_live_release(release_dir, references):
    """[(kind, name, why)] for every reference name a danger list of the release blocks; `references` maps a rule
    («1», «3», «5», «canary») to names. None if there is no release to read; fp_triage.Unreadable if it cannot be
    read."""
    if not Path(release_dir, "manifest.json").exists():
        return None
    release = fp_triage.read_release(release_dir)
    if isinstance(release, fp_triage.Unreadable):
        return release
    out = []
    for kind in ccs.DANGER_KINDS:
        if kind not in release.lists:
            continue
        parsed = release.lists[kind][0]
        for why in sorted(references):
            for name in sorted(references[why]):
                if blocks(parsed, name):
                    out.append((kind, name, why))
    return out


def psl_names(psl):
    """The public suffixes of a read PSL that a list could hold: its exact rules of two labels or more."""
    return {n for n in psl.exact if "." in n}


def references_from_args(a):
    read = lambda p: Path(p).read_text(encoding="utf-8")  # noqa: E731
    psl = ccs.read_psl(Path(a.psl).read_bytes())
    platforms = ccs.read_names(read(a.hosting), "hosting") | ccs.read_first_field(read(a.tenancy), "tenancy", 3)
    popularity = None
    if not a.popularity_pending:
        popularity = {h for h, _ in ccs.read_crux(read(a.popularity), int(a.popularity_top))}
    never_block = ccs.read_names(read(a.never_block), "never-block")
    brands = ccs.read_brand_official(read(a.brands))
    registrable = ccs.Rules(psl, platforms, never_block, brands).registrable
    refs = {"1": psl_names(psl) | platforms, "3": never_block | brands,
            "canary": ccs.canaries(popularity, a.canaries, a.regression, registrable)}
    if popularity is not None:
        refs["5"] = popularity
    return refs


def check_main(a, out):
    lines, hits = [], []
    try:
        refs = references_from_args(a)
        result = check_live_release(a.release_dir, refs)
    except (ccs.GateError, OSError, ValueError) as e:
        lines.append("live-release check not done: %s" % (e if isinstance(e, ccs.GateError) else
                                                           e.__class__.__name__))
        result = []
    if result is None:
        lines.append("live-release none")
    elif isinstance(result, fp_triage.Unreadable):
        lines.append("live-release unreadable: %s; a publishing run replaces it" % result.reason)
    else:
        hits = ["live-release-hit %s rule=%s sha256=%s" % (k, why, ccs.sha12(n)) for k, n, why in result]
        lines += hits
        if not lines:
            lines.append("live-release ok")
        elif hits:
            lines.append("live-release: %d match(es); a publishing run replaces the lists" % len(hits))
    Path(a.out).write_text("".join(h + "\n" for h in hits), encoding="ascii")
    for line in lines:
        out(line)
    if a.summary:
        with open(a.summary, "a", encoding="utf-8") as f:
            f.write("".join("- %s\n" % line for line in lines))
    return 0


def notes_main(a, out):
    """Appends the validated hit lines of `check` to the build's report (out/build.out), where publish_lists.py's
    release notes read them. Anything that is not a hit line is dropped."""
    try:
        text = Path(a.hits).read_text(encoding="ascii")
    except (OSError, UnicodeDecodeError):
        text = ""
    hits = [l for l in text.splitlines() if HIT_LINE.fullmatch(l)]
    if hits:
        with open(a.build_out, "a", encoding="ascii") as f:
            f.write("".join(h + "\n" for h in hits))
    out("live-release lines for the release notes: %d" % len(hits))
    return 0


def main(argv=None, out=print):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("check")
    c.add_argument("--release-dir", required=True)
    for flag in ("--psl", "--never-block", "--brands", "--tenancy", "--hosting", "--out"):
        c.add_argument(flag, required=True)
    c.add_argument("--canaries", default=str(ccs.CANARIES_FILE))
    c.add_argument("--regression", default=str(ccs.REGRESSION_FILE))
    c.add_argument("--popularity")
    c.add_argument("--popularity-top")
    c.add_argument("--popularity-pending", action="store_true")
    c.add_argument("--summary")
    n = sub.add_parser("notes")
    n.add_argument("--hits", required=True)
    n.add_argument("--build-out", required=True)
    a = ap.parse_args(argv)
    return check_main(a, out) if a.cmd == "check" else notes_main(a, out)


if __name__ == "__main__":
    sys.exit(main())
