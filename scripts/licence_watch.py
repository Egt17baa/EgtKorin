#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""Licence watch of the data sources (Plan 5c Task 18; spec §13.2 with the owner's decision O2 of 2026-12-20;
director §63.3, §64.1).

Every source of data/sources.json has at least one fingerprint in docs/legal/huellas-de-licencias.json: the SHA-256
of its licence document, whole or of a section between two literal markers. A fingerprint that changed, or a
document that is gone (HTTP 404/410), holds the source (`korin lists build --hold <id>:licence|gone`) until counsel
approves the new fingerprint in a commit. A network failure (three attempts) is not a change: it only warns while the
last good check of that source is at most HOLD_AFTER_DAYS days old; after that the source is held
(`<id>:unverified`) until a good check or counsel's approval in a commit (an `approved` date newer than the last good
check counts as one). The last good checks come from the previous release's licence-check.json; that file absent,
unreadable, not valid or dated after today makes every source count as never verified (no days of grace).

Subcommands:
- gate (lists.yml, every day, before the build): adds the holds to --holds-out (one `<id>:<reason>` per line, the
  file fetch_sources.py wrote; never printed nor uploaded) and writes --check-out (published as licence-check.json).
  On a publishing run (--publish true) a fingerprint still waiting for counsel's approval fails the run.
- watch (licence-watch.yml, weekly): exit 2 when a source needs review (changed, gone or held), and writes the held
  ids to --held-out for the issue; a network failure within the days is a warning (exit 0).
- issue: the title and body of the watch's issue from --held.

What it prints is public (Actions logs): totals only, never a source id nor why it is held (counsel's T-HOLD,
condition (a)); --details prints both, for a local run only. Standard library only.
"""
import argparse
import datetime
import hashlib
import http.client
import json
import re
import sys
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import fetch_sources  # noqa: E402
import strict_json  # noqa: E402

# Fixed by the director (§64.1): the number of the owner's question and of the opinion (§2.6, §5.2.6); no lawyer round.
HOLD_AFTER_DAYS = 14
ATTEMPTS = 3
TIMEOUT = 60
MAX_DOC_BYTES = 4 << 20
MAX_CHECK_BYTES = 1 << 20
LICENCE_CHECK = "licence-check.json"
ID_RE = re.compile(r"^[a-z0-9-]{1,32}$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
# The hold reasons this watch gives `korin lists build --hold` (all of the class «permission or decay»: a kind they
# take under its floor is withheld, amendment 67).
REASON_CHANGED = "licence"
REASON_GONE = "gone"
REASON_UNVERIFIED = "unverified"
GONE_STATUSES = (404, 410)
# Counsel's T-HOLD-LOG (textos-FP-3 §1), literal: the one public line on a held source, also in an issue.
HOLD_LOG_LINE = fetch_sources.HOLD_LOG_LINE
# The title of the watch's issue: counsel has not written it yet (Plan 5c Task 18). Until then the issue step fails
# (the red run is the signal) rather than publish a text counsel has not read.
ISSUE_TITLE = None
ISSUE_TITLE_PENDING = "the issue title is counsel's text and is still pending; no issue written"
PENDING_BY = "pending: counsel"


class WatchError(Exception):
    """Bad input: the prints file, the sources file or an argument. The message never holds a URL."""


class Gone(Exception):
    """The document answers 404 or 410."""


class Unreachable(Exception):
    """The document could not be fetched after ATTEMPTS attempts (network, other HTTP status, too large)."""


def fingerprint(doc, extract):
    """SHA-256 (hex) of `doc` whole ("whole") or of its first section from the literal `start` marker to the first
    `end` marker after it, both included ({"start": ..., "end": ...}). ValueError when a marker is not found: the
    document no longer has the section, which the caller counts as a change."""
    if extract == "whole":
        return hashlib.sha256(doc).hexdigest()
    start, end = extract["start"].encode("utf-8"), extract["end"].encode("utf-8")
    i = doc.find(start)
    if i < 0:
        raise ValueError("start marker not found")
    j = doc.find(end, i + len(start))
    if j < 0:
        raise ValueError("end marker not found")
    return hashlib.sha256(doc[i:j + len(end)]).hexdigest()


def _date(value):
    if not isinstance(value, str) or not DATE_RE.match(value):
        return None
    try:
        return datetime.date.fromisoformat(value)
    except ValueError:
        return None


def last_verified(check_json, today):
    """id -> date of its last good check, from the previous release's licence-check.json ({"version": 1,
    "last_verified": {id: "YYYY-MM-DD"}}). None for a source the file does not name (never verified). The file
    absent (None), unreadable, not valid, or with any date after `today` gives no date at all: every source then
    counts as never verified."""
    if check_json is None or len(check_json) > MAX_CHECK_BYTES:
        return {}
    try:
        doc = strict_json.loads(check_json, allow_bool=False)
        if not isinstance(doc, dict) or set(doc) != {"version", "last_verified"} or doc["version"] != 1:
            return {}
        rows = doc["last_verified"]
        if not isinstance(rows, dict):
            return {}
        out = {}
        for sid, value in rows.items():
            day = _date(value)
            if not ID_RE.match(sid) or day is None or day > today:
                return {}
            out[sid] = day
        return out
    except (ValueError, TypeError, KeyError):
        return {}


def check_json_bytes(verified):
    """licence-check.json for {id: date}."""
    doc = {"version": 1, "last_verified": {k: v.isoformat() for k, v in sorted(verified.items())}}
    return (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode("utf-8")


def load_prints(raw):
    """{id: [print]} of huellas-de-licencias.json ({"version": 1, "sources": {id: [{"url", "extract", "sha256",
    "approved", "by"}]}}). `approved` is "YYYY-MM-DD" or null while counsel has not approved the fingerprint, with
    `by` then exactly PENDING_BY. WatchError when anything is malformed."""
    try:
        doc = strict_json.loads(raw, allow_bool=False)
    except ValueError:
        raise WatchError("the fingerprints file is not valid JSON")
    if not isinstance(doc, dict) or set(doc) != {"version", "sources"} or doc["version"] != 1 \
            or not isinstance(doc["sources"], dict):
        raise WatchError("the fingerprints file must be {\"version\": 1, \"sources\": {...}}")
    out = {}
    for sid, rows in doc["sources"].items():
        if not ID_RE.match(sid) or not isinstance(rows, list) or not rows:
            raise WatchError("fingerprints of %r: an id with a non-empty list" % sid)
        for row in rows:
            if not isinstance(row, dict) or set(row) != {"url", "extract", "sha256", "approved", "by"}:
                raise WatchError("fingerprints of %s: each one has url, extract, sha256, approved and by" % sid)
            if not isinstance(row["url"], str) or not fetch_sources.url_allowed(row["url"], False):
                raise WatchError("fingerprints of %s: the url must be https" % sid)
            ex = row["extract"]
            if ex != "whole" and not (isinstance(ex, dict) and set(ex) == {"start", "end"}
                                      and all(isinstance(v, str) and v for v in ex.values())):
                raise WatchError("fingerprints of %s: extract is \"whole\" or {\"start\", \"end\"}" % sid)
            if not isinstance(row["sha256"], str) or not SHA256_RE.match(row["sha256"]):
                raise WatchError("fingerprints of %s: sha256 must be 64 lowercase hex" % sid)
            if row["approved"] is None:
                if row["by"] != PENDING_BY:
                    raise WatchError("fingerprints of %s: a pending approval has by %r" % (sid, PENDING_BY))
            elif _date(row["approved"]) is None or not isinstance(row["by"], str) or not row["by"].strip() \
                    or row["by"] == PENDING_BY:
                raise WatchError("fingerprints of %s: approved is a date with the opinion in by, or null" % sid)
        out[sid] = rows
    return out


def pending(prints):
    """The ids with a fingerprint counsel has not approved yet."""
    return sorted(sid for sid, rows in prints.items() if any(r["approved"] is None for r in rows))


def source_ids(sources_raw):
    """The ids of data/sources.json (bytes)."""
    try:
        doc = strict_json.loads(sources_raw)
        ids = [s["id"] for s in doc["sources"]]
    except (ValueError, KeyError, TypeError):
        raise WatchError("the sources file cannot be read")
    if not all(isinstance(i, str) and ID_RE.match(i) for i in ids):
        raise WatchError("the sources file has a malformed id")
    return ids


@dataclass
class Report:
    """What check() found. Each list holds (id, why); `why` is for a local run and never printed in CI."""
    changed: list = field(default_factory=list)
    missing: list = field(default_factory=list)
    unreachable: list = field(default_factory=list)
    held: dict = field(default_factory=dict)  # id -> hold reason (licence | gone | unverified)
    verified: dict = field(default_factory=dict)  # id -> date of the last good check (licence-check.json)
    documents: int = 0

    def needs_review(self):
        return bool(self.changed or self.missing or self.held)


def check(sources, prints, fetch, today, last_verified):
    """Checks every fingerprint of every source in `sources` (ids, or entries with an "id"). `fetch(url)` returns the
    document's bytes, raises Gone (404/410) or Unreachable (after its attempts). `last_verified`: id -> date | None.
    A source is held for `gone` when a document is gone, else for `licence` when a fingerprint changed (or its
    section is no longer there), else for `unverified` when a document is unreachable and its effective last good
    check (the later of `last_verified` and counsel's latest approval of its fingerprints, never after today) is
    missing or more than HOLD_AFTER_DAYS days old. A source without fingerprints is WatchError: nothing is built."""
    report = Report()
    cache = {}
    for entry in sources:
        sid = entry["id"] if isinstance(entry, dict) else entry
        rows = prints.get(sid)
        if not rows:
            raise WatchError("source %s has no licence fingerprint" % sid)
        gone = changed = unreachable = False
        for row in rows:
            url = row["url"]
            if url not in cache:
                try:
                    cache[url] = ("ok", fetch(url))
                except Gone:
                    cache[url] = ("gone", None)
                except Unreachable:
                    cache[url] = ("unreachable", None)
                report.documents += 1
            state, doc = cache[url]
            if state == "gone":
                gone = True
                report.missing.append((sid, "document gone (HTTP 404/410): %s" % url))
            elif state == "unreachable":
                unreachable = True
                report.unreachable.append((sid, "document unreachable after %d attempts: %s" % (ATTEMPTS, url)))
            else:
                try:
                    same = fingerprint(doc, row["extract"]) == row["sha256"]
                except ValueError as e:
                    same = False
                    report.changed.append((sid, "%s: %s" % (e, url)))
                else:
                    if not same:
                        report.changed.append((sid, "fingerprint changed: %s" % url))
                if not same:
                    changed = True
        approvals = [d for d in (_date(r["approved"]) for r in rows) if d is not None and d <= today]
        known = [d for d in [last_verified.get(sid)] + approvals if d is not None]
        effective = max(known) if known else None
        if gone:
            report.held[sid] = REASON_GONE
        elif changed:
            report.held[sid] = REASON_CHANGED
        elif unreachable:
            if effective is None or (today - effective).days > HOLD_AFTER_DAYS:
                report.held[sid] = REASON_UNVERIFIED
        if not (gone or changed or unreachable):
            report.verified[sid] = today
        elif last_verified.get(sid) is not None:
            report.verified[sid] = last_verified[sid]
    return report


def http_fetcher(opener=None, sleep=time.sleep, attempts=ATTEMPTS, allow_insecure_localhost=False):
    """fetch(url) for check(): GET through fetch_sources' opener (https only, redirects checked), at most
    MAX_DOC_BYTES. 404/410 is Gone at once; anything else that fails is retried and then Unreachable."""
    opener = opener or fetch_sources.build_opener(allow_insecure_localhost)

    def fetch(url):
        for attempt in range(attempts):
            try:
                with opener.open(url, timeout=TIMEOUT) as resp:
                    body = resp.read(MAX_DOC_BYTES + 1)
                if len(body) > MAX_DOC_BYTES:
                    raise Unreachable()
                return body
            except urllib.error.HTTPError as e:
                if e.code in GONE_STATUSES:
                    raise Gone()
            except (urllib.error.URLError, OSError, http.client.HTTPException, ValueError,
                    fetch_sources.FetchError):
                pass
            if attempt + 1 < attempts:
                sleep(attempt + 1)
        raise Unreachable()
    return fetch


def merge_holds(existing_text, held):
    """The holds file with this watch's holds added: one `<id>:<reason>` per line, sorted. A source already held
    (fetch_sources.py) keeps its first reason: the build then decides by that one, and a suspicion stays a
    suspicion."""
    rows = {}
    for line in existing_text.splitlines():
        if line:
            sid, _, reason = line.partition(":")
            rows[sid] = reason
    for sid, reason in held.items():
        rows.setdefault(sid, reason)
    return "".join("%s:%s\n" % kv for kv in sorted(rows.items()))


def issue_text(held_ids):
    """(title, body) of the watch's issue: one counsel's T-HOLD-LOG line per held source, never why. WatchError
    while counsel's title is pending."""
    ids = sorted(set(held_ids))
    if not all(ID_RE.match(i) for i in ids):
        raise WatchError("a held id is malformed")
    if ISSUE_TITLE is None:
        raise WatchError(ISSUE_TITLE_PENDING)
    return ISSUE_TITLE, "".join("- %s\n" % (HOLD_LOG_LINE % i) for i in ids)


def _read_optional(path):
    if not path:
        return None
    try:
        return Path(path).read_bytes()
    except OSError:
        return None


def _today(value):
    if value is None:
        return datetime.datetime.now(datetime.timezone.utc).date()
    day = _date(value)
    if day is None:
        raise WatchError("--today must be YYYY-MM-DD")
    return day


def _run(args, fetch):
    today = _today(args.today)
    prints = load_prints(Path(args.prints).read_bytes())
    ids = source_ids(Path(args.sources).read_bytes())
    report = check(ids, prints, fetch, today, last_verified(_read_optional(args.previous_check), today))
    return prints, report


def _details(report):
    for name in ("changed", "missing", "unreachable"):
        for sid, why in getattr(report, name):
            print("%s %s: %s" % (name, sid, why))
    for sid, reason in sorted(report.held.items()):
        print("held %s:%s" % (sid, reason))


def main(argv=None, fetch=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("gate", "watch"):
        p = sub.add_parser(name)
        p.add_argument("--sources", required=True)
        p.add_argument("--prints", required=True)
        p.add_argument("--previous-check", help="the previous release's licence-check.json (absent: never verified)")
        p.add_argument("--today", help=argparse.SUPPRESS)
        p.add_argument("--details", action="store_true", help="print ids and reasons (a local run only, never CI)")
    gate, watch = sub.choices["gate"], sub.choices["watch"]
    gate.add_argument("--holds-out", required=True, help="the holds file of fetch_sources.py; holds are added")
    gate.add_argument("--check-out", required=True, help="write licence-check.json here")
    gate.add_argument("--publish", required=True, choices=("true", "false"))
    watch.add_argument("--held-out", required=True, help="write the held ids here, one per line (never printed)")
    issue = sub.add_parser("issue")
    issue.add_argument("--held", required=True)
    issue.add_argument("--title-out", required=True)
    issue.add_argument("--body-out", required=True)
    args = ap.parse_args(argv)
    try:
        if args.cmd == "issue":
            title, body = issue_text(Path(args.held).read_text(encoding="utf-8").split())
            Path(args.title_out).write_text(title, encoding="utf-8")
            Path(args.body_out).write_text(body, encoding="utf-8")
            return 0
        prints, report = _run(args, fetch or http_fetcher())
        # Totals of the check only: no count of holds either, which next to the build's `held` lines would tell
        # which of them this watch made (counsel's T-HOLD, condition (a)).
        print("licence watch: %d documents checked for %d sources" % (report.documents, len(prints)))
        if args.details:
            _details(report)
        if args.cmd == "gate":
            waiting = pending(prints)
            if args.publish == "true" and waiting:
                raise WatchError("%d source(s) have a fingerprint counsel has not approved yet; nothing is published"
                                 % len(waiting))
            holds = Path(args.holds_out)
            existing = holds.read_text(encoding="utf-8") if holds.exists() else ""
            holds.write_text(merge_holds(existing, report.held), encoding="utf-8")
            Path(args.check_out).write_bytes(check_json_bytes(report.verified))
            return 0
        Path(args.held_out).write_text("".join("%s\n" % s for s in sorted(report.held)), encoding="utf-8")
        return 2 if report.needs_review() else 0
    except (WatchError, OSError, UnicodeDecodeError) as e:
        print("error: %s" % (e if isinstance(e, WatchError) else "cannot read or write a file (%s)"
                             % type(e).__name__), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
