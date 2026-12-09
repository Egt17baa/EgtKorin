#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Known-vulnerability check for the Gradle modules and the workflow Actions, against OSV.

Gradle: every component of android/gradle/verification-metadata.xml that has a `.jar` or `.aar` artifact
(a version with only `.pom`/`.module` lost conflict resolution and never runs) is asked about by its exact
version (OSV `querybatch`, ecosystem Maven). OSV decides whether that version is affected; this script never
compares Maven version ranges itself (OSV gives, e.g., Guava's fix as `33.7.2-android` while we use `-jre`).

Actions: every `uses: owner/repo[/path]@<sha> # vX.Y.Z` line of .github/workflows is checked in the
"GitHub Actions" ecosystem. OSV does not evaluate versions for that ecosystem (a version query returns
nothing even inside an affected range), so the package is queried without a version and each advisory's
ranges are compared here, with plain numeric X.Y.Z versions only; anything else counts as affected.

android/advisory-exceptions.txt lists accepted advisories, one per line:
    ID  MODULE  VERSION  EXPIRY(YYYY-MM-DD)  REASON...
ID may be the OSV id (GHSA-...) or one of its aliases (CVE-...). An exception is valid through its expiry day.

Exit status: 0 clean; 1 an advisory with no valid exception, an expired exception or an exception that
matches nothing; 2 a network or parse failure (a check that could not run must not look green).
Standard library only.
"""
import argparse
import datetime
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
OSV = "https://api.osv.dev/v1"
NS = "{https://schema.gradle.org/dependency-verification}"
MAVEN = "Maven"
ACTIONS = "GitHub Actions"
BATCH = 1000  # OSV's limit of queries per querybatch call

USES = re.compile(r"^\s*(?:-\s+)?uses:\s*([^\s#]+)\s*(?:#\s*(.*?))?\s*$")
PINNED = re.compile(r"^([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)((?:/[A-Za-z0-9_.-]+)*)@([0-9a-f]{40})$")
VERSION_COMMENT = re.compile(r"^v(\d+(?:\.\d+){0,2})(?:\s|$)")
NUMERIC = re.compile(r"^v?(\d+(?:\.\d+)*)$")
EXPIRY = re.compile(r"^\d{4}-\d{2}-\d{2}$")


class CheckError(Exception):
    """A network or parse failure: the check could not run."""


# ---------------------------------------------------------------------------------------------- inputs

def gradle_components(path):
    """(group:name, version) of every component with a .jar or .aar artifact, sorted and unique."""
    try:
        root = ET.parse(path).getroot()
    except (OSError, ET.ParseError) as e:
        raise CheckError("%s: %s" % (path, e))
    if root.tag != NS + "verification-metadata" or root.find(NS + "components") is None:
        raise CheckError("%s: not a Gradle verification-metadata file" % path)
    out = set()
    total = 0
    for c in root.iter(NS + "component"):
        total += 1
        group, name, version = c.get("group"), c.get("name"), c.get("version")
        if not (group and name and version):
            raise CheckError("%s: component without group, name or version" % path)
        if any((a.get("name") or "").endswith((".jar", ".aar")) for a in c.findall(NS + "artifact")):
            out.add(("%s:%s" % (group, name), version))
    if total == 0:
        raise CheckError("%s: no components" % path)
    return sorted(out)


def workflow_actions(paths):
    """Returns (actions, unversioned). actions: sorted unique (action, version); action is
    owner/repo[/path]. unversioned: `file:line action` of SHA-pinned lines with no `# vX.Y.Z` comment.
    A `uses:` that is not pinned to a full commit SHA is a parse failure."""
    actions, unversioned = set(), []
    for path in paths:
        try:
            lines = Path(path).read_text(encoding="utf-8").splitlines()
        except OSError as e:
            raise CheckError("%s: %s" % (path, e))
        for n, line in enumerate(lines, 1):
            m = USES.match(line)
            if not m:
                continue
            ref, comment = m.group(1).strip("'\""), m.group(2) or ""
            if ref.startswith("./") or ref.startswith("docker://"):
                continue
            p = PINNED.match(ref)
            if not p:
                raise CheckError("%s:%d: `uses: %s` is not pinned to a full commit SHA" % (path, n, ref))
            action = p.group(1) + p.group(2)
            v = VERSION_COMMENT.match(comment)
            if v:
                actions.add((action, v.group(1)))
            else:
                unversioned.append("%s:%d %s" % (Path(path).name, n, action))
    return sorted(actions), unversioned


class Exception_:
    def __init__(self, vid, module, version, expiry, reason, line):
        self.id, self.module, self.version, self.expiry, self.reason, self.line = (
            vid, module, version, expiry, reason, line)
        self.used = False


def exceptions(path):
    out, seen = [], set()
    try:
        lines = Path(path).read_text(encoding="utf-8").splitlines()
    except OSError as e:
        raise CheckError("%s: %s" % (path, e))
    for n, raw in enumerate(lines, 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 4)
        if len(parts) < 5 or not EXPIRY.match(parts[3]):
            raise CheckError("%s:%d: expected `ID MODULE VERSION YYYY-MM-DD REASON`" % (path, n))
        try:
            expiry = datetime.date.fromisoformat(parts[3])
        except ValueError:
            raise CheckError("%s:%d: bad expiry date %s" % (path, n, parts[3]))
        key = tuple(parts[:3])
        if key in seen:
            raise CheckError("%s:%d: duplicate exception %s" % (path, n, " ".join(key)))
        seen.add(key)
        out.append(Exception_(parts[0], parts[1], parts[2], expiry, parts[4], n))
    return out


# ------------------------------------------------------------------------------------------------- OSV

def http_transport(method, url, body=None, tries=3):
    """JSON over HTTPS; retries transient failures, then raises CheckError."""
    data = json.dumps(body).encode() if body is not None else None
    last = None
    for attempt in range(tries):
        if attempt:
            time.sleep(2 * attempt)
        req = urllib.request.Request(url, data=data, method=method,
                                     headers={"Content-Type": "application/json",
                                              "User-Agent": "gradle-advisories"})
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
                return json.loads(r.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            last = "HTTP %d" % e.code
            if e.code < 500 and e.code != 429:
                break
        except (urllib.error.URLError, OSError, ValueError) as e:
            last = str(e)
    raise CheckError("%s %s: %s" % (method, url, last))


class Osv:
    def __init__(self, transport=http_transport):
        self.transport = transport
        self.details = {}

    def querybatch(self, queries):
        """One list of vulnerability ids per query, following next_page_token."""
        ids = [[] for _ in queries]
        pending = [(i, dict(q)) for i, q in enumerate(queries)]
        while pending:
            chunk, pending = pending[:BATCH], pending[BATCH:]
            resp = self.transport("POST", OSV + "/querybatch", {"queries": [q for _, q in chunk]})
            results = resp.get("results") if isinstance(resp, dict) else None
            if not isinstance(results, list) or len(results) != len(chunk):
                raise CheckError("querybatch: unexpected answer (%d queries)" % len(chunk))
            for (i, q), res in zip(chunk, results):
                if not isinstance(res, dict):
                    raise CheckError("querybatch: unexpected result for %s" % json.dumps(q))
                for v in res.get("vulns") or []:
                    if not isinstance(v, dict) or not v.get("id"):
                        raise CheckError("querybatch: vulnerability without id for %s" % json.dumps(q))
                    if v["id"] not in ids[i]:
                        ids[i].append(v["id"])
                token = res.get("next_page_token")
                if token:
                    nq = dict(q)
                    nq["page_token"] = token
                    pending.append((i, nq))
        return ids

    def vuln(self, vid):
        if vid not in self.details:
            d = self.transport("GET", OSV + "/vulns/" + urllib.parse.quote(vid, safe=""))
            if not isinstance(d, dict) or d.get("id") != vid:
                raise CheckError("vulns/%s: unexpected answer" % vid)
            self.details[vid] = d
        return self.details[vid]


# ------------------------------------------------------------------------------------------- findings

class Finding:
    def __init__(self, module, version, vuln, ecosystem, note=""):
        self.module, self.version, self.ecosystem, self.note = module, version, ecosystem, note
        self.id = vuln["id"]
        self.aliases = [a for a in vuln.get("aliases") or [] if isinstance(a, str)]
        self.severity = severity(vuln)
        self.fixed = fixed_versions(vuln, ecosystem, module)
        self.exception = None

    def ids(self):
        return [self.id] + self.aliases

    def describe(self):
        ids = self.id + (" (%s)" % ", ".join(self.aliases) if self.aliases else "")
        text = "%s %s  %s  severity %s  fixed: %s" % (
            self.module, self.version, ids, self.severity, ", ".join(self.fixed) or "none")
        return text + ("  [%s]" % self.note if self.note else "")


def severity(vuln):
    s = (vuln.get("database_specific") or {}).get("severity")
    if isinstance(s, str) and s:
        return s
    for entry in vuln.get("severity") or []:
        if isinstance(entry, dict) and entry.get("score"):
            return str(entry["score"])
    return "unknown"


def _affected_entries(vuln, ecosystem, name):
    for a in vuln.get("affected") or []:
        pkg = a.get("package") or {}
        if pkg.get("ecosystem") == ecosystem and pkg.get("name") == name:
            yield a


def fixed_versions(vuln, ecosystem, name):
    names = action_names(name) if ecosystem == ACTIONS else [name]
    out = []
    for n in names:
        for a in _affected_entries(vuln, ecosystem, n):
            for r in a.get("ranges") or []:
                for e in r.get("events") or []:
                    if e.get("fixed") and e["fixed"] not in out:
                        out.append(e["fixed"])
    return out


def action_names(action):
    """OSV package names an action may be filed under: owner/repo, and the full path for a sub-action."""
    owner_repo = "/".join(action.split("/")[:2])
    return [owner_repo] if owner_repo == action else [owner_repo, action]


def _num(v):
    m = NUMERIC.match(v or "")
    if not m:
        return None
    t = [int(x) for x in m.group(1).split(".")]
    while len(t) > 1 and t[-1] == 0:
        t.pop()
    return tuple(t)


def action_affected(vuln, name, version):
    """(affected, note) for an action version against the advisory's entries for `name`. Numeric
    X.Y.Z comparison only; a range that cannot be compared counts as affected."""
    mine = _num(version)
    if mine is None:
        return True, "version not comparable: %s" % version
    hit = False
    for a in _affected_entries(vuln, ACTIONS, name):
        if any(_num(v) == mine for v in a.get("versions") or []):
            return True, ""
        for r in a.get("ranges") or []:
            if r.get("type") not in ("ECOSYSTEM", "SEMVER"):
                continue
            events = r.get("events") or []
            parsed = []
            for e in events:
                kind, value = next(iter(e.items()), (None, None)) if isinstance(e, dict) else (None, None)
                n = (0,) if (kind == "introduced" and value == "0") else _num(value)
                if kind not in ("introduced", "fixed", "last_affected", "limit") or n is None:
                    return True, "range not comparable: %s" % json.dumps(events)
                parsed.append((n, kind))
            # OSV evaluation: events in version order; introduced opens, fixed/last_affected close.
            parsed.sort(key=lambda p: (p[0], p[1] != "introduced"))
            inside = False
            for n, kind in parsed:
                if kind == "introduced":
                    if n <= mine:
                        inside = True
                elif kind == "fixed":
                    if n <= mine:
                        inside = False
                elif kind == "last_affected":
                    if n < mine:
                        inside = False
            if inside:
                hit = True
    return hit, ""


def collect(osv, components, actions):
    """Findings for the Gradle components and the actions (one per module, version and advisory)."""
    findings = []
    maven_q = [{"package": {"ecosystem": MAVEN, "name": m}, "version": v} for m, v in components]
    action_pkgs = sorted({n for a, _ in actions for n in action_names(a)})
    action_q = [{"package": {"ecosystem": ACTIONS, "name": n}} for n in action_pkgs]
    ids = osv.querybatch(maven_q + action_q)
    for (module, version), vids in zip(components, ids[:len(maven_q)]):
        for vid in vids:
            vuln = osv.vuln(vid)
            if vuln.get("withdrawn"):
                print("note: %s for %s %s is withdrawn; ignored" % (vid, module, version))
                continue
            findings.append(Finding(module, version, vuln, MAVEN))
    by_pkg = dict(zip(action_pkgs, ids[len(maven_q):]))
    for action, version in actions:
        seen = set()
        for name in action_names(action):
            for vid in by_pkg.get(name, []):
                if vid in seen:
                    continue
                vuln = osv.vuln(vid)
                if vuln.get("withdrawn"):
                    continue
                affected, note = action_affected(vuln, name, version)
                if affected:
                    seen.add(vid)
                    findings.append(Finding(action, version, vuln, ACTIONS, note))
    return findings


# ------------------------------------------------------------------------------------------------ main

def evaluate(findings, excs, today):
    """Applies the exceptions; returns the list of problems (empty = clean)."""
    problems = []
    for e in excs:
        if e.expiry < today:
            problems.append("exception line %d expired on %s: %s %s %s"
                            % (e.line, e.expiry.isoformat(), e.id, e.module, e.version))
    for f in findings:
        for e in excs:
            if e.module == f.module and e.version == f.version and e.id in f.ids():
                e.used = True
                if e.expiry >= today:
                    f.exception = e
        if f.exception is None:
            problems.append("advisory without exception: " + f.describe())
    for e in excs:
        if not e.used:
            problems.append("exception line %d matches nothing: %s %s %s" % (e.line, e.id, e.module, e.version))
    return problems


def main(argv=None, transport=http_transport):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--metadata", default=str(REPO / "android/gradle/verification-metadata.xml"))
    ap.add_argument("--exceptions", default=str(REPO / "android/advisory-exceptions.txt"))
    ap.add_argument("--workflows", default=str(REPO / ".github/workflows"))
    ap.add_argument("--today", help="YYYY-MM-DD (default: today, UTC)")
    args = ap.parse_args(argv)
    gh = os.environ.get("GITHUB_ACTIONS") == "true"

    def err(msg):
        print(("::error::" if gh else "ERROR: ") + msg)

    try:
        today = (datetime.date.fromisoformat(args.today) if args.today
                 else datetime.datetime.now(datetime.timezone.utc).date())
        components = gradle_components(args.metadata)
        wf = sorted(p for p in Path(args.workflows).glob("*.y*ml") if p.suffix in (".yml", ".yaml"))
        if not wf:
            raise CheckError("%s: no workflow files" % args.workflows)
        actions, unversioned = workflow_actions(wf)
        excs = exceptions(args.exceptions)
        print("Gradle modules with a .jar or .aar: %d (ecosystem %s, exact version)" % (len(components), MAVEN))
        print("Workflow actions with a version comment: %d (ecosystem %s)" % (len(actions), ACTIONS))
        for u in unversioned:
            print(("::notice::" if gh else "note: ") + "not queried (no `# vX.Y.Z` comment): " + u)
        findings = collect(Osv(transport), components, actions)
    except (CheckError, ValueError) as e:
        err("the advisory check could not run: %s" % e)
        return 2

    problems = evaluate(findings, excs, today)
    print("Advisories found: %d" % len(findings))
    for f in findings:
        if f.exception is not None:
            e = f.exception
            print("  excepted until %s (line %d, %s): %s" % (e.expiry.isoformat(), e.line, e.reason, f.describe()))
        else:
            print("  NOT EXCEPTED: " + f.describe())
    for p in problems:
        err(p)
    print("result: %s" % ("FAIL (%d problems)" % len(problems) if problems else "ok"))
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
