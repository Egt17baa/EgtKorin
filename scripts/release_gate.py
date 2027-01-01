#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""Release gate for a v* tag (used by .github/workflows/release.yml before anything is signed; audit I5).

A tagged commit may be signed and published only if ALL of these hold; anything unknown fails:
(a) the commit is reachable from main: refs/heads/main resolves to a commit SHA M, and GitHub's compare M...SHA
    says "behind" or "identical";
(b) every workflow in REQUIRED_WORKFLOWS (android.yml, core.yml) has, for that exact head SHA, a completed
    `push` run on branch main of this repository (head_repository.full_name) that concluded "success" (a
    pull_request, fork or tag run is never evidence), no run that is not completed yet, and no completed run with
    any conclusion other than success, cancelled or skipped (a failed run is never outweighed by a green one);
(c) the gate file (docs/release-gate.toml) lists every id of REQUIRED_IDS (the «obligatorio antes de la primera
    v*» items of the parked lists), every item has `closed = true` and a non-empty `evidence`, and no id repeats;
(d) android/gradle/verification-metadata.xml, parsed as XML, has exactly one configuration/verify-signatures and
    it says true (Final M6 of Plan 3, DEP-001); and every file it pins has a checked signature or a written
    exception (scripts/check_dependency_signatures.py check).
Any API error, non-200 status, malformed or truncated answer is a failure. Reads GITHUB_TOKEN from the
environment; the token is never printed. Exit 0 when every check passes, 1 otherwise (every problem is
printed as an ::error:: line). Standard library only.
"""
import argparse
import json
import os
import re
import sys
import tomllib
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_dependency_signatures  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_GATE = "docs/release-gate.toml"
DEFAULT_METADATA = "android/gradle/verification-metadata.xml"
API_BASE = "https://api.github.com"
TIMEOUT = 60
USER_AGENT = "EgtKorin-release-gate"
REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
SHA_RE = re.compile(r"^(?:[0-9a-f]{40}|[0-9a-f]{64})$")
MAIN = "main"
REQUIRED_WORKFLOWS = ("android.yml", "core.yml")
# Conclusions that neither prove nor disprove the commit; every other non-success conclusion fails.
IGNORED_CONCLUSIONS = frozenset({"cancelled", "skipped"})
# The «obligatorio antes de la primera v*» items. Removing one from the gate file fails the gate; a new one is
# added both here and in the gate file.
REQUIRED_IDS = (
    "DEP-001",      # verify-signatures=false (= DEP-12-02, DEP-5a-04, general audit A-M8)
    "CRY-002",      # tag ancestor of main; required reviewer in `release` when there is more than one person
    "FINAL3-M6",    # release fails while verify-signatures is false
    "FINAL3-M4",    # aapt2 permission and manifest checks on the release APK
    "CRY-004",      # bundled snapshot anchored and named in the release notes
    "PLAN3-NOTICES",  # third-party notices in the app
    "PLAN3-PRIVACY",  # privacy policy
    "CRY-011",      # CODEOWNERS for keys, check_apk_cert and workflows; multi-key snapshot fetch
    "CRY-013",      # clear-text DNS and private DNS text (general audit A-I7)
    "PLAN4-M9",     # Room schema export and migrations
    "PLAN4-I6",     # the R8 APK has run on a device (general audit A-M9)
    "P6-01",        # check_notice_covers and legal asset comparison on the released APK
    "P6-03",        # a release.yml dry run before the first tag (= plan-4 «Registro (7)», CI-P09)
    "P6-05",        # no release from a commit before Task 7c once Echap is published
    "P6-06",        # the manual device checklist of docs/android.md
    # Plan 5c Task FP-6 Step 5: the V1 gate of the false-positive control.
    "FP6-CONTROL",          # the control runs at the V1 head without --popularity-pending; exit gate 0
    "FP6-LISTS-YML",        # lists.yml stays disabled until the commit that enables it holds the control
    "FP6-LISTS-NEVER-BLOCK",  # lists.yml is enabled only on a head of main with the leaked-password service's exception
    "FP6-FORK-APPROVAL",    # the fork-workflow approval setting is read through the API first
    "FP6-FIRST-REPORT",     # first exercise of the report channel after the merge
    "FP6-FORMAL-ROUTE",     # a test message to FORMAL_ROUTE, seen by the owner
    "FP6-MONTHLY-REVIEW",   # the monthly review starts without the owner
    "FP6-CI-OUTPUT-TESTS",  # the two tests that CI names no domain, green at the V1 head
    "FP6-WITHDRAWAL-NOTE",  # rule m2: no withdrawal note from a head without FP-7 green
    "FP6-SHRINK-FLOOR",     # open question: shrink and floor checks first run on the first real publication
    "P6-PRIVACY-CHECKER",   # the privacy policy carries the camera row and the link checker's paragraph
    "P6-LEGAL-NOTICE",      # the legal notice is published and linked from the README and the app
    # Plan 5c Task 25 Step 4.
    "P5C-SNAPSHOT-KINDS",   # the APK's snapshot holds shorteners, hosting and psl
    "P5C-SOURCE-OFFER",     # the release attaches the source packages of its copyleft lists
    "P5C-QR-LIBS-OSV",      # the QR libraries looked up again in OSV at the V1 head
    "P5C-LISTS-AGE",        # lists published at most 6 days before the release is built
)


class GateError(Exception):
    """A check could not be completed. The message never holds the token."""


class HttpApi:
    """GET-only client for /repos/<repo><path>: any non-200 status, network error or invalid JSON raises GateError."""

    def __init__(self, token, repo, api_base=API_BASE):
        self._token = token
        self._prefix = "%s/repos/%s" % (api_base, repo)

    def get(self, path):
        req = urllib.request.Request(self._prefix + path, method="GET")
        req.add_header("Authorization", "Bearer " + self._token)
        req.add_header("Accept", "application/vnd.github+json")
        req.add_header("User-Agent", USER_AGENT)
        req.add_header("X-GitHub-Api-Version", "2022-11-28")
        label = "GET %s" % urllib.parse.urlsplit(path).path
        try:
            with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
                status, body = resp.status, resp.read()
        except urllib.error.HTTPError as e:
            e.close()  # an error is a response too: left open, Python warns on stderr
            raise GateError("%s: HTTP status %d" % (label, e.code)) from None
        except (urllib.error.URLError, OSError, ValueError) as e:
            raise GateError("%s: network error (%s)" % (label, type(e).__name__)) from None
        if status != 200:
            raise GateError("%s: HTTP status %d" % (label, status))
        try:
            return json.loads(body)
        except ValueError:
            raise GateError("%s: invalid JSON" % label) from None


def parse_gate(text):
    """The [[item]] tables of the gate file. Raises GateError if it is not valid TOML of that shape."""
    try:
        doc = tomllib.loads(text)
    except tomllib.TOMLDecodeError as e:
        raise GateError("gate file is not valid TOML: %s" % e) from None
    items = doc.get("item", [])
    if set(doc) - {"item"} or not isinstance(items, list) or not all(isinstance(i, dict) for i in items):
        raise GateError("gate file must hold only [[item]] tables")
    return items


def check_gate(items):
    """Problems of the parsed gate file (empty list: every required item is present and closed with evidence)."""
    errors = []
    seen = set()
    for it in items:
        ident = it.get("id")
        if not isinstance(ident, str) or not ident:
            errors.append("gate item without an id")
            continue
        if ident in seen:
            errors.append("gate item %s: duplicate id" % ident)
        seen.add(ident)
        evidence = it.get("evidence")
        if it.get("closed") is not True:
            errors.append("gate item %s is not closed: %s" % (ident, it.get("what", "")))
        elif not isinstance(evidence, str) or not evidence.strip():
            errors.append("gate item %s is closed without evidence" % ident)
    for ident in REQUIRED_IDS:
        if ident not in seen:
            errors.append("gate item %s is missing from the gate file" % ident)
    return errors


def _local(tag):
    return tag.rsplit("}", 1)[-1] if isinstance(tag, str) else None


def check_verification_metadata(text):
    """configuration/verify-signatures of the parsed Gradle file must be exactly one element saying `true`.

    Parsed with xml.etree (a commented-out element or one elsewhere in the tree does not count; review m2). The file
    is the repository's own, read from the tagged commit."""
    problem = "%s: verify-signatures must be true exactly once under configuration (Final M6 / DEP-001)" % DEFAULT_METADATA
    try:
        root = ET.fromstring(text)
    except ET.ParseError as e:
        return ["%s: not valid XML (%s)" % (DEFAULT_METADATA, e)]
    if _local(root.tag) != "verification-metadata":
        return [problem + "; the root is not verification-metadata"]
    configs = [c for c in root if _local(c.tag) == "configuration"]
    values = [v for c in configs for v in c if _local(v.tag) == "verify-signatures"]
    if len(configs) != 1 or len(values) != 1 or (values[0].text or "").strip() != "true":
        found = [(v.text or "").strip() for v in values]
        return [problem + " (found %s)" % (found or "nothing")]
    return []


def check_ancestry(api, sha):
    """`api.get(path)` answers GET /repos/<repo><path>. main is resolved to a commit SHA first (refs/heads/main), so a
    tag or other ref called `main` cannot stand in for the branch, then compare <main SHA>...<sha>."""
    try:
        ref = api.get("/git/ref/heads/%s" % MAIN)
    except GateError as e:
        return ["cannot resolve branch %s: %s" % (MAIN, e)]
    obj = ref.get("object") if isinstance(ref, dict) else None
    main_sha = obj.get("sha") if isinstance(obj, dict) else None
    if not isinstance(obj, dict) or obj.get("type") != "commit" or not isinstance(main_sha, str) \
            or not SHA_RE.match(main_sha):
        return ["branch %s did not resolve to a commit SHA (%r)" % (MAIN, obj)]
    try:
        doc = api.get("/compare/%s...%s" % (main_sha, sha))
    except GateError as e:
        return ["cannot tell whether %s is on %s: %s" % (sha, MAIN, e)]
    status = doc.get("status") if isinstance(doc, dict) else None
    if status not in ("behind", "identical"):
        return ["commit %s is not reachable from %s %s (compare status: %r)" % (sha, MAIN, main_sha, status)]
    return []


def check_ci(api, repo, sha):
    """Positive evidence is only a successful `push` run on branch main of `repo` for exactly `sha`; any run on the
    SHA that is not completed, or completed with a conclusion other than success, cancelled or skipped, fails."""
    errors = []
    for wf in REQUIRED_WORKFLOWS:
        path = "/actions/workflows/%s/runs?head_sha=%s&per_page=100" % (wf, sha)
        try:
            doc = api.get(path)
        except GateError as e:
            errors.append("cannot read the %s runs of %s: %s" % (wf, sha, e))
            continue
        runs = doc.get("workflow_runs") if isinstance(doc, dict) else None
        total = doc.get("total_count") if isinstance(doc, dict) else None
        if not isinstance(runs, list) or not all(isinstance(r, dict) for r in runs):
            errors.append("%s: malformed workflow runs answer" % wf)
            continue
        if not isinstance(total, int) or total != len(runs):
            errors.append("%s: the runs listing is incomplete (%r of %r); refusing" % (wf, len(runs), total))
            continue
        mine = [r for r in runs if r.get("head_sha") == sha]
        running = [r for r in mine if r.get("status") != "completed"]
        bad = [r for r in mine if r.get("status") == "completed"
               and r.get("conclusion") != "success" and r.get("conclusion") not in IGNORED_CONCLUSIONS]
        evidence = [r for r in mine if r.get("status") == "completed" and r.get("conclusion") == "success"
                    and r.get("event") == "push" and r.get("head_branch") == MAIN
                    and isinstance(r.get("head_repository"), dict)
                    and r["head_repository"].get("full_name") == repo]
        if running:
            errors.append("%s has a run on %s that is not completed (%s, %s); wait for it"
                          % (wf, sha, running[0].get("status"), running[0].get("html_url", "")))
        if bad:
            errors.append("%s has a run on %s that concluded %s (%s)"
                          % (wf, sha, bad[0].get("conclusion"), bad[0].get("html_url", "")))
        if not evidence:
            errors.append("%s has no successful push run on %s of %s for %s" % (wf, MAIN, repo, sha))
    return errors


def main(argv=None, api=None, environ=None):
    environ = os.environ if environ is None else environ
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--repo", required=True)
    parser.add_argument("--sha", required=True)
    parser.add_argument("--gate", default=str(ROOT / DEFAULT_GATE))
    parser.add_argument("--metadata", default=str(ROOT / DEFAULT_METADATA))
    parser.add_argument("--signatures", default=str(ROOT / check_dependency_signatures.ROWS))
    parser.add_argument("--signing-keys", default=str(ROOT / check_dependency_signatures.KEYS))
    try:
        args = parser.parse_args(argv)
    except SystemExit:
        return 1
    if not REPO_RE.match(args.repo) or not SHA_RE.match(args.sha):
        print("::error::invalid --repo or --sha", file=sys.stderr)
        return 1
    if api is None:
        token = environ.get("GITHUB_TOKEN", "")
        if not token:
            print("::error::GITHUB_TOKEN is not set", file=sys.stderr)
            return 1
        api = HttpApi(token, args.repo)
    errors = []
    try:
        errors += check_gate(parse_gate(Path(args.gate).read_text(encoding="utf-8")))
    except (OSError, UnicodeDecodeError, GateError) as e:
        errors.append("cannot read the gate file %s: %s" % (args.gate, e))
    try:
        errors += check_verification_metadata(Path(args.metadata).read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError) as e:
        errors.append("cannot read %s: %s" % (args.metadata, e))
    try:
        errors += ["dependency signatures: " + p for p in check_dependency_signatures.check(
            *(Path(p).read_text(encoding="utf-8") for p in (args.metadata, args.signatures, args.signing_keys)))]
    except (OSError, UnicodeDecodeError) as e:
        errors.append("cannot read the signatures of the dependencies: %s" % e)
    errors += check_ancestry(api, args.sha)
    errors += check_ci(api, args.repo, args.sha)
    for e in errors:
        print("::error::" + e, file=sys.stderr)
    if errors:
        print("release gate: %d problem(s); nothing may be signed or published" % len(errors), file=sys.stderr)
        return 1
    print("release gate: ok for %s" % args.sha)
    return 0


if __name__ == "__main__":
    sys.exit(main())
