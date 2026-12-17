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
::error:: line on stderr (exit 1). Only the literal "true" is true. Standard library only.
"""
import argparse
import sys

STATES_WITHOUT_BASELINE = ("none", "first", "incomplete")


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
            "incomplete": "lists-current is incomplete (interrupted publish or assets removed by hand)"}[state]
    if not publish:
        return "none", "%s; this run does not publish, so it builds without --previous" % what
    if event == "workflow_dispatch" and bootstrap:
        return "none", ("%s; bootstrap requested by hand: publishing WITHOUT --previous (no anti-rollback, shrink or "
                        "missing-kind check); review the result (docs/claves.md §1.7)" % what)
    return "fail", ("%s; nothing is published without a baseline. Check the release (docs/claves.md §1.11), then "
                    "run Actions -> lists -> Run workflow with bootstrap checked" % what)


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
    action, message = baseline(args.state, args.event, _bool(args.publish), _bool(args.bootstrap))
    if action == "fail":
        print("::error::" + message, file=sys.stderr)
        return 1
    print(message)
    print(action)
    return 0


if __name__ == "__main__":
    sys.exit(main())
