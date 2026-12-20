#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""Known-vulnerability check for the Gradle modules and the workflow Actions, against OSV.

Gradle: every component of android/gradle/verification-metadata.xml is asked about by its exact version
(OSV `querybatch`, ecosystem Maven), whatever artifacts are pinned for it. A component with only a `.pom` or
`.module` is not necessarily dead: a Kotlin Multiplatform root (okio, room-runtime, datastore, coroutines...)
is resolved through its module metadata to the `-jvm`/`-android` variant that does run, and an advisory is
often filed only under the root coordinate. A version that truly lost conflict resolution and has an
advisory is reported too; it is accepted with an exception line and its reason (the one place a human
decides that it never runs). OSV decides whether a version is affected; this script never compares Maven
version ranges itself (OSV gives, e.g., Guava's fix as `33.7.2-android` while we use `-jre`).

Actions: every SHA-pinned `uses: owner/repo[/path]@<sha>` line of .github/workflows is checked in the
"GitHub Actions" ecosystem. Without a YAML library the workflows are read by accounting, not by deciding
which lines matter: every occurrence of the key in the raw text (`uses`, an optional closing quote, any
whitespace or line break, `:`), wherever it is (comment, quoted value, flow mapping, continuation), must sit
on a line read in full as one plain `uses: <ref> # comment`, or the check stops with the file and line. The
keys found and the keys read are printed and must be equal. A `\\x`, `\\u` or `\\U` escape (the only way to
spell the key without its letters), an explicit key, an alias used as a key, a docker or local action and a
character YAML and this reader would split lines on differently stop the check too.
Boundary: this reads `uses` keys written as text, every form an honest edit produces. A key reached only
through a YAML anchor and alias, or an explicit key (`{*k:...}`, `{?"u\\<newline>ses":...}`), is not seen.
It is a line reader, not a YAML parser, and no defence against a step hidden on purpose: changes under
.github/ are for a person to review. OSV does not evaluate versions for that ecosystem (a version query returns
nothing even inside an affected range), so the package is queried without a version (as written and in
lower case) and each advisory's ranges are compared here. Only a pin comment that starts with `vX.Y.Z`
(three numeric parts) is compared, and only against numeric ranges or a `versions` list; whatever cannot
be decided counts as affected. Any other pin is "not comparable": every advisory OSV has for its package
counts, under the version text `v4`, `4.1.0`, `v4.1.0-beta`... (the comment's first word) or `unversioned`.
The pin comment is trusted: nothing checks that the SHA is that tag.

The rule of the whole file: what cannot be read is never green. Any OSV answer that is not one JSON document
of the expected shape, a `withdrawn` that is not a past RFC 3339 timestamp, pagination that repeats a token
or runs past MAX_PAGES, and any unexpected failure exit 2; a version, range or entry that cannot be compared
counts as affected.

android/advisory-exceptions.txt lists accepted advisories, one per line:
    ID  MODULE  VERSION  EXPIRY(YYYY-MM-DD)  REASON...
ID may be the OSV id (GHSA-...) or one of its aliases (CVE-...). An exception is valid through its expiry day.

Exit status: 0 clean; 1 an advisory with no valid exception, an expired exception or an exception that
matches nothing; 2 a network or parse failure, or an OSV answer with an unexpected structure (a check
that could not run must not look green).
Standard library only.
"""
import argparse
import datetime
import json
import os
import re
import sys
import time
import traceback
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
MAX_PAGES = 100  # pages of one query; past this the check stops instead of looping

# The one form of `uses` this reads: a plain key, one value (plain, or quoted with matching quotes) and an
# optional comment after a space.
USES = re.compile(r"""^\s*(?:-\s+)?uses:\s+(?:"([^"\s#]+)"|'([^'\s#]+)'|([^\s#'"]+))(?:\s+#\s*(.*?))?\s*\Z""",
                  re.ASCII)
# Every occurrence of the key in the raw text of a workflow, in any letter case: `uses`, an optional closing
# quote, any whitespace (every Unicode space and line break), `:`. Each must be the key of a USES line.
USES_KEY = re.compile(r"(?<![A-Za-z0-9_-])uses[\"']?\s*:", re.IGNORECASE)
# What could spell the key without those letters in a row: a `\x`/`\u`/`\U` escape (anywhere in the file),
# an explicit key (`? ...`, whose `:` may be lines away) and an alias used as a key.
YAML_ESCAPE = re.compile(r"\\[xuU]")
EXPLICIT_KEY = re.compile(r"^\s*(?:-\s+)*\?(?:\s|$)|[\[{,]\s*\?(?:\s|$)")
ALIAS_KEY = re.compile(r"(?:^|[\s\[{,?-])\*[^\s,\[\]{}]+\s*:(?:\s|$)")
# Characters YAML and str.splitlines() treat differently (or that YAML forbids): the lines this reads would
# not be YAML's lines. A byte order mark is accepted only at the start of the file.
SPLIT_APART = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\x85\u2028\u2029\ufeff]")
PINNED = re.compile(r"^([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)((?:/[A-Za-z0-9_.-]+)*)@([0-9a-f]{40})$")
LOCAL_WORKFLOW = re.compile(r"^\./\.github/workflows/[A-Za-z0-9_.-]+\.ya?ml$")
COMPARABLE_COMMENT = re.compile(r"^v(\d+\.\d+\.\d+)(?:\s|$)", re.ASCII)
VERSION_WORD = re.compile(r"^v?\d", re.ASCII)
UNVERSIONED = "unversioned"
CONTROL = re.compile(r"[\x00-\x1f\x7f]")
NUMERIC = re.compile(r"v?(\d+(?:\.\d+)*)", re.ASCII)  # fullmatch only
EXPIRY = re.compile(r"^\d{4}-\d{2}-\d{2}$", re.ASCII)
RFC3339 = re.compile(r"(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(\.\d+)?(Z|([+-])(\d{2}):(\d{2}))",
                     re.ASCII | re.IGNORECASE)  # fullmatch only


class CheckError(Exception):
    """A network or parse failure: the check could not run."""


def _opt(obj, key, default):
    """obj[key] when present; `default` only when the key is absent or null. Never a truthiness test: a
    value of the wrong type has already been rejected by check_vuln, whatever it is (`{}`, `""`, `0`...)."""
    v = obj.get(key)
    return default if v is None else v


def _items(v):
    """The elements of an already type-checked list field; absent or null has none."""
    return () if v is None else v


def _timestamp(text):
    """An RFC 3339 date-time (`2026-11-01T00:00:00Z`, `...T01:00:00.5+01:00`) as an aware datetime, or None."""
    m = RFC3339.fullmatch(text)
    if not m:
        return None
    y, mo, d, h, mi, sec = (int(m.group(k)) for k in range(1, 7))
    offset = datetime.timedelta(0)
    if m.group(9):
        oh, om = int(m.group(10)), int(m.group(11))
        if oh > 23 or om > 59:
            return None
        offset = (1 if m.group(9) == "+" else -1) * datetime.timedelta(hours=oh, minutes=om)
    try:
        return datetime.datetime(y, mo, d, h, mi, sec, tzinfo=datetime.timezone(offset))
    except ValueError:
        return None


def is_withdrawn(vuln, today):
    """The only reader of `withdrawn` (check_vuln has made it absent, null or an RFC 3339 timestamp). A
    withdrawal dated after today has not happened: data this script cannot read, so CheckError."""
    w = vuln.get("withdrawn")
    if w is None:
        return False
    if _timestamp(w).astimezone(datetime.timezone.utc).date() > today:
        raise CheckError("advisory %s: malformed field (withdrawn is in the future)" % vuln.get("id"))
    return True


def check_vuln(vuln):
    """Type-checks every OSV field this script reads from one advisory, before any default is applied.
    Absent or null is the only case that takes a default; any other value of the wrong type, whatever it
    is (including `{}`, `""`, `0` and `false`), is data this script cannot read: CheckError, exit 2, so
    the check never answers "not affected" (or "no advisory") on data it did not understand.
    Fields: id, aliases[], withdrawn, database_specific.severity, severity[].score, affected[] with
    package.ecosystem, package.name, versions[], ranges[].type, ranges[].events[] and each event's value."""
    vid = vuln.get("id") if isinstance(vuln, dict) else None

    def bad(what):
        raise CheckError("advisory %s: malformed field (%s)" % (vid, what))

    def want(obj, key, kind, noun):
        v = obj.get(key)
        if v is not None and (not isinstance(v, kind) or isinstance(v, bool)):
            bad("%s is not %s" % (key, noun))
        return v

    if not isinstance(vuln, dict):
        raise CheckError("advisory is not an object")
    want(vuln, "id", str, "a string")
    w = want(vuln, "withdrawn", str, "a string")
    if w is not None and w.strip() == "":
        bad("withdrawn is empty")  # neither withdrawn nor not withdrawn: data this script cannot read
    if w is not None and _timestamp(w) is None:
        bad("withdrawn is not an RFC 3339 timestamp")
    for alias in _items(want(vuln, "aliases", list, "a list")):
        if not isinstance(alias, str):
            bad("an alias is not a string")
    ds = want(vuln, "database_specific", dict, "an object")
    if ds is not None:
        want(ds, "severity", str, "a string")
    for entry in _items(want(vuln, "severity", list, "a list")):
        if not isinstance(entry, dict):
            bad("a severity entry is not an object")
        want(entry, "score", str, "a string")
    for a in _items(want(vuln, "affected", list, "a list")):
        if not isinstance(a, dict):
            bad("an affected entry is not an object")
        pkg = want(a, "package", dict, "an object")
        if pkg is not None:
            want(pkg, "ecosystem", str, "a string")
            want(pkg, "name", str, "a string")
        for v in _items(want(a, "versions", list, "a list")):
            if not isinstance(v, str):
                bad("a version is not a string")
        for r in _items(want(a, "ranges", list, "a list")):
            if not isinstance(r, dict):
                bad("a range is not an object")
            want(r, "type", str, "a string")
            for e in _items(want(r, "events", list, "a list")):
                if not isinstance(e, dict):
                    bad("an event is not an object")
                for value in e.values():
                    if not isinstance(value, str):
                        bad("an event value is not a string")


# ---------------------------------------------------------------------------------------------- inputs

def gradle_components(path):
    """(group:name, version) of every component, sorted and unique. The artifacts pinned for it do not
    matter: a KMP root has only a .module and .pom, and its advisories are filed under its own coordinate."""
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
        out.add(("%s:%s" % (group, name), version))
    if total == 0:
        raise CheckError("%s: no components" % path)
    return sorted(out)


def workflow_actions(paths):
    """Returns (actions, notices, keys found, keys read). actions: sorted unique (action, version text, comparable); action is
    owner/repo[/path]. Every SHA-pinned line is an action to check. Only a comment that starts with
    `vX.Y.Z` (three numeric parts) gives a comparable version; for any other line the version text is the
    first word of the comment if it starts with a digit or `v` and a digit, else `unversioned`, and any
    advisory for the package counts. notices: one `file:line action (version)` per such line.
    Parse failures (CheckError with file and line): a `uses:` that is not pinned to a full commit SHA, a
    docker action or a local action other than a workflow of this directory (neither is checked here), and
    any `uses` key found in the raw text that is not the key of a USES line (or could be spelled without
    its letters). Also returns the number of keys found and of keys read; they are equal."""
    actions, notices = set(), []
    keys_found = keys_read = 0
    for path in paths:
        try:
            text = Path(path).read_text(encoding="utf-8-sig")
        except (OSError, ValueError) as e:
            raise CheckError("%s: %s" % (path, e))
        bad_char = SPLIT_APART.search(text)
        if bad_char:
            raise CheckError("%s:%d: character U+%04X, which YAML and this check would read differently"
                             % (path, text.count("\n", 0, bad_char.start()) + 1, ord(bad_char.group())))
        escape = YAML_ESCAPE.search(text)
        if escape:
            raise CheckError("%s:%d: escape %s, which could spell a `uses` key this check cannot see"
                             % (path, text.count("\n", 0, escape.start()) + 1, escape.group()))
        lines = text.splitlines()
        starts = [0]  # offset of each line in `text` (no line break other than \n is left, see SPLIT_APART)
        for line in lines:
            starts.append(starts[-1] + len(line) + 1)
        # Step 1, over the raw text: every key, as (line, column). Nothing is skipped or classified first.
        found = set()
        for k in USES_KEY.finditer(text):
            n = text.count("\n", 0, k.start()) + 1
            found.add((n, k.start() - starts[n - 1]))
        # Step 2: the lines read in full. Each yields the column of its key.
        read = {}
        for n, line in enumerate(lines, 1):
            why = ("explicit YAML key" if EXPLICIT_KEY.search(line) else
                   "alias used as a YAML key" if ALIAS_KEY.search(line) else None)
            if why:
                raise CheckError("%s:%d: %s" % (path, n, why))
            m = USES.match(line)
            if m:
                read[(n, line.index("uses"))] = m
        for n, col in sorted(found - set(read)):
            raise CheckError("%s:%d: `uses` key in a form this check does not read (it reads one "
                             "`uses: owner/repo@<sha>` per line)" % (path, n))
        # Step 4: the keys read are the keys found, one for one.
        if len(read) != len(found):
            raise CheckError("%s: %d `uses` keys found, %d read" % (path, len(found), len(read)))
        keys_found += len(found)
        keys_read += len(read)
        for (n, _), m in sorted(read.items()):
            ref, comment = m.group(1) or m.group(2) or m.group(3), m.group(4) or ""
            if LOCAL_WORKFLOW.match(ref):
                continue  # a reusable workflow of this directory: read as one of `paths`
            if ref.startswith("./") or ref.startswith("docker://"):
                raise CheckError("%s:%d: `uses: %s` is not checked by this script" % (path, n, ref))
            p = PINNED.match(ref)
            if not p:
                raise CheckError("%s:%d: `uses: %s` is not pinned to a full commit SHA" % (path, n, ref))
            action = p.group(1) + p.group(2)
            v = COMPARABLE_COMMENT.match(comment)
            if v:
                actions.add((action, v.group(1), True))
                continue
            words = comment.split()
            version_text = words[0] if words and VERSION_WORD.match(words[0]) else UNVERSIONED
            actions.add((action, version_text, False))
            notices.append("%s:%d %s (%s)" % (Path(path).name, n, action, version_text))
    return sorted(actions), notices, keys_found, keys_read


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

def _unique_keys(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise ValueError("duplicate key %s in an OSV answer" % json.dumps(k))
        out[k] = v
    return out


def _not_json(name):
    raise ValueError("%s in an OSV answer is not JSON" % name)


def parse_json(raw):
    """One JSON document, all of it: invalid UTF-8, a second document, a duplicate key (which value would
    count?) and NaN/Infinity are ValueError."""
    return json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_keys, parse_constant=_not_json)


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
                return parse_json(r.read())
        except urllib.error.HTTPError as e:
            e.close()  # an error is a response too: left open, Python warns on stderr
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
        # (query index, query, page tokens already followed for it, pages read before this one)
        pending = [(i, dict(q), frozenset(), 0) for i, q in enumerate(queries)]
        while pending:
            chunk, pending = pending[:BATCH], pending[BATCH:]
            resp = self.transport("POST", OSV + "/querybatch", {"queries": [c[1] for c in chunk]})
            results = resp.get("results") if isinstance(resp, dict) else None
            if not isinstance(results, list) or len(results) != len(chunk):
                raise CheckError("querybatch: unexpected answer (%d queries)" % len(chunk))
            for (i, q, seen, pages), res in zip(chunk, results):
                if not isinstance(res, dict):
                    raise CheckError("querybatch: unexpected result for %s" % json.dumps(q))
                vulns = _opt(res, "vulns", [])
                if not isinstance(vulns, list):
                    raise CheckError("querybatch: vulns is not a list for %s" % json.dumps(q))
                for v in vulns:
                    if not isinstance(v, dict) or not isinstance(v.get("id"), str) or v["id"] == "":
                        raise CheckError("querybatch: vulnerability without id for %s" % json.dumps(q))
                    if v["id"] not in ids[i]:
                        ids[i].append(v["id"])
                token = _opt(res, "next_page_token", "")
                if not isinstance(token, str):
                    raise CheckError("querybatch: next_page_token is not a string for %s" % json.dumps(q))
                if token != "":
                    query = json.dumps(queries[i])
                    if token in seen:
                        raise CheckError("querybatch: next_page_token %s repeated for %s" % (token, query))
                    if pages + 1 >= MAX_PAGES:
                        raise CheckError("querybatch: more than %d pages for %s" % (MAX_PAGES, query))
                    nq = dict(q)
                    nq["page_token"] = token
                    pending.append((i, nq, seen | {token}, pages + 1))
        return ids

    def vuln(self, vid):
        if vid not in self.details:
            d = self.transport("GET", OSV + "/vulns/" + urllib.parse.quote(vid, safe=""))
            if not isinstance(d, dict) or d.get("id") != vid:
                raise CheckError("vulns/%s: unexpected answer" % vid)
            check_vuln(d)
            self.details[vid] = d
        return self.details[vid]


# ------------------------------------------------------------------------------------------- findings

class Finding:
    def __init__(self, module, version, vuln, ecosystem, note=""):
        self.module, self.version, self.ecosystem, self.note = module, version, ecosystem, note
        self.id = str(vuln["id"])
        self.aliases = list(_opt(vuln, "aliases", []))
        self.severity = str(severity(vuln))
        self.fixed = [str(f) for f in fixed_versions(vuln, ecosystem, module)]
        self.exception = None

    def ids(self):
        return [self.id] + self.aliases

    def describe(self):
        ids = self.id + (" (%s)" % ", ".join(self.aliases) if self.aliases else "")
        text = "%s %s  %s  severity %s  fixed: %s" % (
            self.module, self.version, ids, self.severity, ", ".join(self.fixed) or "none")
        return text + ("  [%s]" % self.note if self.note else "")


def severity(vuln):
    s = _opt(_opt(vuln, "database_specific", {}), "severity", "")
    if s != "":
        return s
    for entry in _opt(vuln, "severity", []):
        if _opt(entry, "score", "") != "":
            return str(entry["score"])
    return "unknown"


def _affected_entries(vuln, ecosystem, names):
    """Entries of `affected` for one of `names`; for GitHub Actions the names match in any letter case."""
    fold = (lambda x: x.lower() if isinstance(x, str) else x) if ecosystem == ACTIONS else (lambda x: x)
    wanted = {fold(n) for n in names}
    for a in _opt(vuln, "affected", []):
        pkg = _opt(a, "package", {})
        if pkg.get("ecosystem") == ecosystem and fold(pkg.get("name")) in wanted:
            yield a


def fixed_versions(vuln, ecosystem, name):
    names = action_names(name) if ecosystem == ACTIONS else [name]
    out = []
    for a in _affected_entries(vuln, ecosystem, names):
        for r in _opt(a, "ranges", []):
            for e in _opt(r, "events", []):
                if _opt(e, "fixed", "") != "" and e["fixed"] not in out:
                    out.append(e["fixed"])
    return out


def action_names(action):
    """OSV package names an action is queried under: owner/repo and, for a sub-action, the full path,
    each as written and, if different, in lower case."""
    owner_repo = "/".join(action.split("/")[:2])
    out = []
    for n in (owner_repo, action, owner_repo.lower(), action.lower()):
        if n not in out:
            out.append(n)
    return out


def _num(v):
    """The numeric tuple of `1.2.3`/`v1.2.3` (trailing zeros dropped), None for any other string. Anything
    but a string is a CheckError: no default stands in for a value of the wrong type."""
    if not isinstance(v, str):
        raise CheckError("version is not a string: %r" % (v,))
    m = NUMERIC.fullmatch(v)
    if not m:
        return None
    t = [int(x) for x in m.group(1).split(".")]
    while len(t) > 1 and t[-1] == 0:
        t.pop()
    return tuple(t)


def _event(e):
    """(kind, version tuple) of a range event, or None if it cannot be compared."""
    if not isinstance(e, dict) or len(e) != 1:
        return None
    (kind, value), = e.items()
    if kind not in ("introduced", "fixed", "last_affected", "limit"):
        return None
    n = (0,) if (kind == "introduced" and value == "0") else _num(value)
    return None if n is None else (n, kind)


def _entry_affected(a, mine):
    """(affected, note) for one `affected` entry; anything this cannot decide counts as affected."""
    versions = _opt(a, "versions", [])
    parsed = [_num(v) for v in versions]
    if mine in parsed:
        return True, ""
    unreadable = [v for v, n in zip(versions, parsed) if n is None]
    if unreadable:
        # An item this cannot read may be our version.
        return True, "versions entry not comparable: %s" % ", ".join(json.dumps(v) for v in unreadable)
    all_ranges = _opt(a, "ranges", [])
    ranges = [r for r in all_ranges
              if r.get("type") in ("ECOSYSTEM", "SEMVER") and len(_opt(r, "events", [])) > 0]
    if len(ranges) != len(all_ranges):
        # A GIT range (or any other kind, or one with no events) is the data that would cover a pin by SHA,
        # and this script cannot compare it: a `versions` list that lacks ours does not make it unaffected.
        return True, "range not comparable: %s" % json.dumps(
            [r.get("type") for r in all_ranges if r not in ranges])
    if len(ranges) == 0:
        if len(versions) > 0:
            return False, ""
        return True, "no comparable range or versions list"
    hit = False
    for r in ranges:
        events = r.get("events")
        parsed = [_event(e) for e in events]
        if any(p is None for p in parsed):
            return True, "range not comparable: %s" % json.dumps(events)
        if not any(kind == "introduced" for _, kind in parsed):
            return True, "range has no introduced event: %s" % json.dumps(events)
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


def action_affected(vuln, action, version):
    """(affected, note) for an action at `version` ("X.Y.Z", or None when not comparable) against an
    advisory OSV returned for its package. Only a numeric range or a `versions` list can answer "not
    affected"; whatever cannot be decided counts as affected."""
    if version is None:
        return True, "version not comparable"
    mine = _num(version)
    if mine is None:
        return True, "version not comparable: %s" % version
    check_vuln(vuln)
    for a in _opt(vuln, "affected", []):
        pkg = _opt(a, "package", {})
        if any(pkg.get(k) is None or pkg[k].strip() == "" for k in ("ecosystem", "name")):
            # It may be ours (a GIT-only entry has no package): the other entries cannot decide alone.
            return True, "entry without a package"
    entries = list(_affected_entries(vuln, ACTIONS, action_names(action)))
    if not entries:
        return True, "no affected entry for the package"
    for a in entries:
        affected, note = _entry_affected(a, mine)
        if affected:
            return True, note
    return False, ""


def collect(osv, components, actions, today):
    """Findings for the Gradle components and the actions (one per module, version and advisory)."""
    findings = []
    maven_q = [{"package": {"ecosystem": MAVEN, "name": m}, "version": v} for m, v in components]
    action_pkgs = sorted({n for a, _, _ in actions for n in action_names(a)})
    action_q = [{"package": {"ecosystem": ACTIONS, "name": n}} for n in action_pkgs]
    ids = osv.querybatch(maven_q + action_q)
    for (module, version), vids in zip(components, ids[:len(maven_q)]):
        for vid in vids:
            vuln = osv.vuln(vid)
            if is_withdrawn(vuln, today):
                emit("note: %s for %s %s is withdrawn; ignored" % (vid, module, version))
                continue
            findings.append(Finding(module, version, vuln, MAVEN))
    by_pkg = dict(zip(action_pkgs, ids[len(maven_q):]))
    for action, version, comparable in actions:
        vids = []
        for name in action_names(action):
            vids += [v for v in by_pkg.get(name, []) if v not in vids]
        for vid in vids:
            vuln = osv.vuln(vid)
            if is_withdrawn(vuln, today):
                continue
            affected, note = action_affected(vuln, action, version if comparable else None)
            if affected:
                findings.append(Finding(action, version, vuln, ACTIONS, note))
    return findings


def emit(line):
    """The only output: control characters (below U+0020, and U+007F) become spaces, so text from OSV
    cannot start a line or a workflow command of its own. Whatever the output encoding cannot carry (a
    lone surrogate from OSV, a character outside a legacy code page) is written as a backslash escape,
    so this never raises for a str."""
    line = CONTROL.sub(" ", line)
    enc = getattr(sys.stdout, "encoding", None) or "utf-8"
    print(line.encode(enc, "backslashreplace").decode(enc))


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
        emit(("::error::" if gh else "ERROR: ") + msg)

    try:
        return check(args, transport, gh, err)
    except Exception as e:  # whatever went wrong, a check that did not finish is never green
        if not isinstance(e, CheckError):
            traceback.print_exc()  # to stderr: an unexpected failure is a bug to see in the log
        err("the advisory check could not run: %s: %s" % (type(e).__name__, e))
        return 2


def check(args, transport, gh, err):
    """The whole check; main turns any exception it raises into exit 2."""
    today = (datetime.date.fromisoformat(args.today) if args.today
             else datetime.datetime.now(datetime.timezone.utc).date())
    components = gradle_components(args.metadata)
    try:
        wf = sorted(p for p in Path(args.workflows).iterdir() if p.suffix.lower() in (".yml", ".yaml"))
    except OSError as e:
        raise CheckError("%s: %s" % (args.workflows, e))
    if not wf:
        raise CheckError("%s: no workflow files" % args.workflows)
    actions, notices, found, read = workflow_actions(wf)
    excs = exceptions(args.exceptions)
    emit("Gradle components queried: %d (ecosystem %s, exact version)" % (len(components), MAVEN))
    emit("Workflow `uses` keys found: %d, read: %d" % (found, read))
    emit("Workflow actions checked: %d (ecosystem %s)" % (len(actions), ACTIONS))
    for u in notices:
        emit(("::notice::" if gh else "note: ") + "version not comparable (no `# vX.Y.Z` comment), "
             "any advisory for the package counts: " + u)
    findings = collect(Osv(transport), components, actions, today)

    problems = evaluate(findings, excs, today)
    emit("Advisories found: %d" % len(findings))
    for f in findings:
        if f.exception is not None:
            e = f.exception
            emit("  excepted until %s (line %d, %s): %s" % (e.expiry.isoformat(), e.line, e.reason, f.describe()))
        else:
            emit("  NOT EXCEPTED: " + f.describe())
    for p in problems:
        err(p)
    emit("result: %s" % ("FAIL (%d problems)" % len(problems) if problems else "ok"))
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
