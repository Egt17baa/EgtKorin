#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""Licence watch of the data sources (Plan 5c Task 18; spec §13.2 with the owner's decision O2 of 2026-12-20;
director §63.3, §64.1).

Every source of data/sources.json has at least one fingerprint in docs/legal/huellas-de-licencias.json: the SHA-256
of its licence document, whole or of a section between two literal markers. A fingerprint that changed, or a
document that is gone (HTTP 404/410), holds the source (`korin lists build --hold <id>:licence|gone`) until counsel
approves the new fingerprint in a commit. A network failure (three attempts) is not a change: it only warns (a
`::warning::` with totals) while the last good check of that source is at most HOLD_AFTER_DAYS days old; after that
the source is held (`<id>:unverified`) until a good check or counsel's approval in a commit (an `approved` date of
that very fingerprint newer than the last good check counts as one, but only next to a valid state).

The state (licence-check.json, {id: date of the last good check}) is never published (director §119 (b)): every
checking run (lists.yml's daily build, licence-watch.yml) restores it from the Actions cache, checks, and writes it
back for the cache. The state absent, unreadable, not valid or dated after today makes every source count as never
verified: no days of grace, and no approval counts as a good check either, so a check that fails that day after its
three attempts holds the source that day.

Subcommands:
- gate (lists.yml, every day, before the build): adds the holds to --holds-out (one `<id>:<reason>` per line, the
  file fetch_sources.py wrote; never printed nor uploaded) and writes the new state to --check-out. On a publishing
  run (--publish true) a fingerprint still waiting for counsel's approval, or counsel's issue title still pending,
  fails the run.
- watch (licence-watch.yml, twice a week): the same check and state; exit 2 when a source needs review (changed, gone or
  held); a network failure within the days is a warning (exit 0).
- issue: the title and body of the watch's issue. It names no source (director §119 (a)): the details are only in a
  local run with --details.

What it prints is public (Actions logs, summary): totals only, never a source id nor why it is held (counsel's
T-HOLD, condition (a)); --details prints both, for a local run only. Standard library only.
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
# The title of the watch's issue: counsel's text (lote 5c final, point 2.1). Were it None again, the issue step would
# fail (the red run is the signal) rather than publish a text counsel has not read, and no publishing run goes on (m-1).
ISSUE_TITLE = "Data sources check needs review"
ISSUE_TITLE_PENDING = "the issue title is counsel's text and is still pending; no issue written"
# The body of the watch's issue: no id, no count, no reason (director §119 (a)); counsel's text (lote 5c final, 2.2).
ISSUE_BODY = ("The scheduled check of the data sources needs a review by the maintainers. This issue names no source "
              "and gives no reason, and it is not an assessment of any source, of its maintainers or of its data. The "
              "details are not published: they are only shown by a local run (see README.md).\n")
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
    """id -> date of its last good check, from the state the previous run left in the Actions cache
    (licence-check.json: {"version": 1, "last_verified": {id: "YYYY-MM-DD"}}); a source it does not name was never
    verified. None (no valid state) when the file is absent (None), unreadable, not valid, or has any date after
    `today`: every source then counts as never verified, and check() lets no approval stand for a good check."""
    if check_json is None or len(check_json) > MAX_CHECK_BYTES:
        return None
    try:
        doc = strict_json.loads(check_json, allow_bool=False)
        if not isinstance(doc, dict) or set(doc) != {"version", "last_verified"} or doc["version"] != 1:
            return None
        rows = doc["last_verified"]
        if not isinstance(rows, dict):
            return None
        out = {}
        for sid, value in rows.items():
            day = _date(value)
            if not ID_RE.match(sid) or day is None or day > today:
                return None
            out[sid] = day
        return out
    except (ValueError, TypeError, KeyError):
        return None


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
    verified: dict = field(default_factory=dict)  # id -> date of the last good check (the new state)
    documents: int = 0
    never_checked: int = 0  # sources with no last good check in the state this run started from
    grace: set = field(default_factory=set)  # URLs unreachable today of sources not held (within the days)

    def needs_review(self):
        return bool(self.changed or self.missing or self.held)


def check(sources, prints, fetch, today, last_verified):
    """Checks every fingerprint of every source in `sources` (ids, or entries with an "id"). `fetch(url)` returns the
    document's bytes, raises Gone (404/410) or Unreachable (after its attempts). `last_verified`: the state (id ->
    date), or None when there is no valid state. A source is held for `gone` when a document is gone, else for
    `licence` when a fingerprint changed (or its section is no longer there; no approval of another fingerprint
    excuses it), else for `unverified` when a document is unreachable and the effective last good check of that
    fingerprint is missing or more than HOLD_AFTER_DAYS days old. The effective last good check is the source's date
    in the state, or counsel's approval of that same fingerprint (never after today) if later, and the approval
    counts only next to a valid state (director §119, m-2). A source without fingerprints is WatchError: nothing is
    built."""
    state_valid = last_verified is not None
    last_verified = last_verified or {}
    report = Report()
    cache = {}
    for entry in sources:
        sid = entry["id"] if isinstance(entry, dict) else entry
        rows = prints.get(sid)
        if not rows:
            raise WatchError("source %s has no licence fingerprint" % sid)
        if last_verified.get(sid) is None:
            report.never_checked += 1
        gone = changed = unreachable = stale = False
        urls = []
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
                urls.append(url)
                report.unreachable.append((sid, "document unreachable after %d attempts: %s" % (ATTEMPTS, url)))
                known = [last_verified.get(sid)]
                approved = _date(row["approved"])
                if state_valid and approved is not None and approved <= today:
                    known.append(approved)
                known = [d for d in known if d is not None]
                if not known or (today - max(known)).days > HOLD_AFTER_DAYS:
                    stale = True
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
        if gone:
            report.held[sid] = REASON_GONE
        elif changed:
            report.held[sid] = REASON_CHANGED
        elif stale:
            report.held[sid] = REASON_UNVERIFIED
        elif unreachable:
            report.grace.update(urls)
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
                e.close()  # an error is a response too: left open, Python warns on stderr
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


def issue_text():
    """(title, body) of the watch's issue: no source id, no count, no reason (director §119 (a)). WatchError while
    counsel's title is pending."""
    if ISSUE_TITLE is None:
        raise WatchError(ISSUE_TITLE_PENDING)
    return ISSUE_TITLE, ISSUE_BODY


def _read_optional(path):
    """The state file's bytes (at most one byte over the limit, which last_verified refuses), or None."""
    if not path:
        return None
    try:
        with open(path, "rb") as f:
            return f.read(MAX_CHECK_BYTES + 1)
    except OSError:
        return None


def totals(report, sources):
    """The public lines of a run: totals only (no id, no reason)."""
    lines = ["licence watch: %d documents checked for %d sources" % (report.documents, sources),
             "licence watch: %d sources never checked before this run" % report.never_checked]
    if report.grace:
        lines.append("::warning::%d licence document(s) could not be fetched; a source is held after %d days "
                     "without a good check" % (len(report.grace), HOLD_AFTER_DAYS))
    return lines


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
        p.add_argument("--previous-check", help="the state restored from the cache (absent: never verified)")
        p.add_argument("--check-out", required=True, help="write the new state here (saved to the cache)")
        p.add_argument("--summary", help="append the totals to this file (the run summary)")
        p.add_argument("--today", help=argparse.SUPPRESS)
        p.add_argument("--details", action="store_true", help="print ids and reasons (a local run only, never CI)")
    gate, watch = sub.choices["gate"], sub.choices["watch"]
    gate.add_argument("--holds-out", required=True, help="the holds file of fetch_sources.py; holds are added")
    gate.add_argument("--publish", required=True, choices=("true", "false"))
    issue = sub.add_parser("issue")
    issue.add_argument("--title-out", required=True)
    issue.add_argument("--body-out", required=True)
    args = ap.parse_args(argv)
    try:
        if args.cmd == "issue":
            title, body = issue_text()
            Path(args.title_out).write_text(title, encoding="utf-8")
            Path(args.body_out).write_text(body, encoding="utf-8")
            return 0
        prints, report = _run(args, fetch or http_fetcher())
        # Totals of the check only: no count of holds either, which next to the build's `held` lines would tell
        # which of them this watch made (counsel's T-HOLD, condition (a)); the warning counts only documents of
        # sources it does not hold.
        lines = totals(report, len(prints))
        for line in lines:
            print(line)
        if args.summary:
            with open(args.summary, "a", encoding="utf-8") as f:
                f.write("".join("- %s\n" % line.replace("::warning::", "") for line in lines))
        if args.details:
            _details(report)
        if args.cmd == "gate" and args.publish == "true":
            waiting = pending(prints)
            if waiting:
                raise WatchError("%d source(s) have a fingerprint counsel has not approved yet; nothing is published"
                                 % len(waiting))
            if ISSUE_TITLE is None:
                raise WatchError("%s; nothing is published" % ISSUE_TITLE_PENDING)
        state = Path(args.check_out)
        state.parent.mkdir(parents=True, exist_ok=True)
        state.write_bytes(check_json_bytes(report.verified))
        if args.cmd == "gate":
            holds = Path(args.holds_out)
            existing = holds.read_text(encoding="utf-8") if holds.exists() else ""
            holds.write_text(merge_holds(existing, report.held), encoding="utf-8")
            return 0
        return 2 if report.needs_review() else 0
    except (WatchError, OSError, UnicodeDecodeError) as e:
        print("error: %s" % (e if isinstance(e, WatchError) else "cannot read or write a file (%s)"
                             % type(e).__name__), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
