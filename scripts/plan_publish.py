#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""What a lists.yml run may do, and with which baseline (used by .github/workflows/lists.yml).

`plan`: whether the run signs with the production key and publishes. Only on main, never on a push, only
with data/keys/lists.pub; a workflow_dispatch with dry_run signs but does not publish. Prints the
SIGN/HAS_PUB/PUBLISH/REASON lines lists.yml appends to $GITHUB_ENV.

`baseline`: whether `korin lists build` runs with --previous. The state is publish_lists.release_state() of
lists-current, or "none" when the release does not exist. With both manifest assets ("complete") the run
always uses --previous. Without them (a first run, an interrupted publish, assets removed by hand) a
publishing run has no anti-rollback, shrink or missing-kind check, so it is refused (audit I3) unless it is a
workflow_dispatch with the explicit `bootstrap` input: a scheduled run never publishes without a baseline.
A run that does not publish builds without --previous. Prints "previous" or "none" (exit 0), or an
::error:: line on stderr (exit 1). State "nosources" is a release with a verified manifest but no usable build.out.

`stamp`: writes build.out (the `korin lists build` report, first line `manifest-sha256 <hex>` of the manifest it
built). `sources`: checks the published build.out against the verified previous manifest and writes its header line,
its `source` lines and those of the held sources and of each list's last whole day for --previous-sources (exit 0; korin checks the header against the sha256 of --previous), or prints why it is unusable (exit 3: the run treats it as "nosources";
a missing or mismatched build.out never silently drops the per-source shrink check). Only the literal "true" is
true. Standard library only.

`compare`: when the build had no --previous although a verified manifest is published, its lists against those built, as
the build would have: none gone, none under half its size. It says so (kinds and sizes) and stops nothing: such a run
does not publish, or was asked to by hand without that check. The least a source or a list may have is checked by every
build.
"""
import argparse
import hashlib
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import strict_json  # noqa: E402

STATES_WITHOUT_BASELINE = ("none", "first", "incomplete", "nosources")
# build.out: the `korin lists build` report of the published build (its `source <id> entries=<n> skipped=<m>` lines
# feed --previous-sources), first line `manifest-sha256 <hex>` binding it to the manifest.json it was built with.
BUILD_OUT = "build.out"
MAX_BUILD_OUT = 1 << 20
# ` filtered=<k>`: an adblock or suricata-et source (Plan 5c Task 12; docs/formats.md, «Informe»), read back
# by korin.
SOURCE_LINE = re.compile(r"source [A-Za-z0-9._-]+ entries=[0-9]+ skipped=[0-9]+(?: (?:filtered|not_reviewed)=[0-9]+)?")
# What the next build needs of the sources held today and of the lists on their last whole day (docs/formats.md, «Último
# día entero»): only build.out is bound to the manifest, so they are taken from here and never from source-counts.json.
KEPT_LINE = re.compile(r"held [a-z0-9-]{1,32}|held-baseline [a-z0-9-]{1,32} entries=[0-9]+"
                       r"|whole [a-z]{1,16} entries=[1-9][0-9]*(?:(?: only=[a-z0-9-]{1,32}:[0-9]+(?:,[a-z0-9-]{1,32}:[0-9]+)*"
                       r"| from=[a-z0-9-]{1,32}(?:,[a-z0-9-]{1,32})*)(?: joined=[a-z0-9-]{1,32}(?:,[a-z0-9-]{1,32})*)?)?")
MIN_RATIO = 0.5  # as lists.yml gives korin: --min-ratio
LAST_LINE = re.compile(r"publishable (?:true|false)")
HEADER = "manifest-sha256 "


def plan(event, on_main, has_pub, dry_run):
    """Return {"sign", "publish", "reason"} for one run."""
    reasons = []
    sign = True
    if event == "push":
        sign = False
        reasons.append("push event (always a dry run with a throwaway key)")
    elif not on_main:
        sign = False
        reasons.append("not the main branch: the production key is only used on main (dry run with a throwaway key)")
    if not has_pub:
        sign = False
        reasons.append("data/keys/lists.pub is missing")
    publish = sign
    if event == "workflow_dispatch" and dry_run:
        publish = False
        reasons.append("dry_run requested")
    reason = "publishing (if the sign job has the key)" if publish else "; ".join(reasons)
    return {"sign": sign, "publish": publish, "reason": reason}


def baseline(state, event, publish, bootstrap):
    """Return ("previous" | "none" | "fail", message) for the lists-current state of this run."""
    if state == "complete":
        return "previous", "the published manifest is the baseline (--previous)"
    if state not in STATES_WITHOUT_BASELINE:
        return "fail", "unknown lists-current state %r" % state
    what = {"none": "no lists-current release", "first": "lists-current has no manifest and no list",
            "incomplete": "lists-current is incomplete (interrupted publish or assets removed by hand)",
            "nosources": "lists-current has no usable build.out (per-source counts of the published manifest)"}[state]
    if not publish:
        return "none", "%s; this run does not publish, so it builds without --previous" % what
    if event == "workflow_dispatch" and bootstrap:
        return "none", ("%s; bootstrap requested by hand: publishing WITHOUT --previous (no anti-rollback, shrink or "
                        "missing-kind check); review the result (docs/claves.md §1.7)" % what)
    return "fail", ("%s; nothing is published without a baseline. Check the release (docs/claves.md §1.11), then "
                    "run Actions -> lists -> Run workflow with bootstrap checked" % what)


def stamp(report, manifest_bytes):
    """build.out for a build: the manifest's sha256 line, then the report. ValueError if the result is not one
    check_sources accepts (no `source` line, a malformed one, too large, CR): fail before signing, not at publish."""
    out = "%s%s\n%s" % (HEADER, hashlib.sha256(manifest_bytes).hexdigest(), report)
    reason = check_sources(out, manifest_bytes)[1]
    if reason is not None:
        raise ValueError("the korin lists build report is not a usable build.out: %s" % reason)
    return out


def check_sources(text, manifest_bytes):
    """(the --previous-sources file: the manifest-sha256 line, then the source lines and the KEPT_LINE ones; None), or
    (None, reason) when build.out is missing, larger than MAX_BUILD_OUT, not stamped with this manifest's sha256, has a
    malformed or repeated line of those, no `source` line at all, or not the line that ends every report."""
    if text is None:
        return None, "build.out is missing"
    if len(text.encode("utf-8")) > MAX_BUILD_OUT or "\r" in text:
        return None, "build.out is too large or not plain text"
    lines = text.split("\n")
    want = HEADER + hashlib.sha256(manifest_bytes).hexdigest()
    if lines[0] != want:
        return None, "build.out does not belong to the published manifest (sha256 line differs)"
    sources = [l for l in lines[1:] if l.startswith("source")]
    if not sources:
        return None, "build.out has no source line"
    bad = [l for l in sources if not SOURCE_LINE.fullmatch(l)]
    if bad:
        return None, "build.out has a malformed source line: %r" % bad[0][:80]
    kept = [l for l in lines[1:] if l.startswith(("held", "whole"))]
    bad = [l for l in kept if not KEPT_LINE.fullmatch(l)]
    if bad:
        return None, "build.out has a malformed line of a held source or of a whole list: %r" % bad[0][:80]
    what = [l.split(" entries=")[0] for l in sources + kept]
    if len(set(what)) != len(what):
        return None, "build.out has a repeated line of a source or of a whole list"
    # The build's last line (check_live_release.py adds its own after it): without it the report is cut, and a held
    # source without its count would come back short as if it were new.
    if not any(LAST_LINE.fullmatch(l) for l in lines[1:-1]):
        return None, "build.out is cut: it has no `publishable` line"
    # korin (--previous-sources) wants this header first and compares it with the sha256 of --previous.
    return want + "\n" + "".join(l + "\n" for l in sources + kept), None


def build_exit_message(rc):
    """None for success; otherwise the ::error:: text for an exit code of `korin lists build`."""
    if rc == 0:
        return None
    if rc == 2:
        return "korin lists build: a safety check failed (exit 2: shrink, floor, exclusion or skipped bound); do not publish"
    if rc == 1:
        return "korin lists build: usage or input error (exit 1); fix the workflow or its inputs"
    return "korin lists build ended with exit %s; nothing is published" % rc


def compare(last, new):
    """(lines, problems) of the lists of a build against the last publication, both parsed manifests (korin's
    check_previous)."""
    built = {l["kind"]: l["size"] for l in new["lists"]}
    lines, problems = [], []
    if last["generated_at"] >= new["generated_at"]:
        problems.append("the last publication is not older than this one")
    for old in last["lists"]:
        kind, size = old["kind"], old["size"]
        if kind in built:
            lines.append("list %s: %d -> %d bytes" % (kind, size, built[kind]))
            if built[kind] < MIN_RATIO * size:
                problems.append("list %s shrank to less than half" % kind)
        elif kind in new.get("withheld", []):
            lines.append("list %s: %d bytes -> withheld" % (kind, size))
        else:
            lines.append("list %s: %d bytes -> not built" % (kind, size))
            problems.append("list %s was published and is not built" % kind)
    return lines, problems


def _bool(value):
    return value == "true"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("plan")
    p.add_argument("--event", required=True)
    p.add_argument("--on-main", default="")
    p.add_argument("--has-pub", default="")
    p.add_argument("--dry-run", default="")
    s = sub.add_parser("stamp")
    s.add_argument("--report", required=True)
    s.add_argument("--manifest", required=True)
    s.add_argument("--out", required=True)
    c = sub.add_parser("sources")
    c.add_argument("--build-out", required=True)
    c.add_argument("--manifest", required=True)
    c.add_argument("--out", required=True)
    x = sub.add_parser("build-exit")
    x.add_argument("--rc", required=True, type=int)
    m = sub.add_parser("compare")
    m.add_argument("--last", required=True)
    m.add_argument("--manifest", required=True)
    b = sub.add_parser("baseline")
    b.add_argument("--state", required=True)
    b.add_argument("--event", required=True)
    b.add_argument("--publish", default="")
    b.add_argument("--bootstrap", default="")
    try:
        args = parser.parse_args(argv)
    except SystemExit:
        return 1
    if args.cmd == "plan":
        r = plan(args.event, _bool(args.on_main), _bool(args.has_pub), _bool(args.dry_run))
        print("SIGN=%s" % str(r["sign"]).lower())
        print("HAS_PUB=%s" % str(_bool(args.has_pub)).lower())
        print("PUBLISH=%s" % str(r["publish"]).lower())
        print("REASON=%s" % r["reason"])
        return 0
    if args.cmd == "build-exit":
        print(build_exit_message(args.rc) or "korin lists build: ok")
        return 0
    if args.cmd == "compare":
        try:
            lines, problems = compare(*(strict_json.load_manifest(Path(p).read_bytes()) for p in (args.last, args.manifest)))
        except (OSError, ValueError, KeyError, TypeError, AttributeError) as e:
            print("::error::cannot compare with the last publication (%s)" % type(e).__name__, file=sys.stderr)
            return 1
        for line in lines:
            print("- Against the last publication: " + line)
        for problem in problems:
            print("::warning::against the last publication: " + problem)
        return 0
    if args.cmd == "stamp":
        try:
            out = stamp(Path(args.report).read_text(encoding="utf-8"), Path(args.manifest).read_bytes())
            Path(args.out).write_text(out, encoding="utf-8")
        except (OSError, UnicodeDecodeError, ValueError) as e:
            print("::error::cannot write build.out: %s" % e, file=sys.stderr)
            return 1
        return 0
    if args.cmd == "sources":
        try:
            manifest = Path(args.manifest).read_bytes()
        except OSError as e:
            print("::error::cannot read the previous manifest: %s" % e, file=sys.stderr)
            return 1
        try:
            # Read at most MAX_BUILD_OUT + 1 bytes: a larger file is refused by check_sources without being loaded.
            with open(args.build_out, "rb") as f:
                raw = f.read(MAX_BUILD_OUT + 1)
            if len(raw) > MAX_BUILD_OUT:
                print("build.out is too large or not plain text")
                return 3
            text = raw.decode("utf-8")
        except FileNotFoundError:
            text = None
        except (OSError, UnicodeDecodeError):
            text = ""
        lines, reason = check_sources(text, manifest)
        if lines is None:
            print(reason)
            return 3
        Path(args.out).write_text(lines, encoding="utf-8")
        return 0
    action, message = baseline(args.state, args.event, _bool(args.publish), _bool(args.bootstrap))
    if action == "fail":
        print("::error::" + message, file=sys.stderr)
        return 1
    print(message)
    print(action)
    return 0


if __name__ == "__main__":
    sys.exit(main())
