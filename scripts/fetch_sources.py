#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""Download the approved blocklist sources listed in sources.json.

Writes <out>/<id> for every source (zip archives are unpacked to one text file).
Exit 0 if all sources were fetched, 1 otherwise; on failure every file written by
this run is removed. Standard library only. Never prints URLs, queries or secrets.

With --upstream-out (plan 5c Task FP-2; decisions-7 §64.6, §65.4) it also writes, for every danger source
(phishing, malware), the date its upstream last changed: the GitHub or Codeberg commits API for the file's path,
else the Last-Modified header; when that lookup fails, the date --previous-counts (the previous release's
source-counts.json) recorded; with neither, exit 1 (nothing is built). A date after today plus
FUTURE_MARGIN_DAYS is never trusted (a failed lookup; dropped from --previous-counts). A source with no API and no Last-Modified
is "no_date". A source unchanged for more than STALE_SOURCE_DAYS days, or "no_date", is held (holds()); until
Task FP-3 passes holds to `korin lists build --hold`, a held source makes this run exit 1.
"""
import datetime
import email.utils
import json
import argparse
import fnmatch
import hashlib
import http.client
import os
import re
import stat
import sys
import tempfile
import time
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
import zipfile
import zlib
from dataclasses import dataclass
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import strict_json  # noqa: E402

TIMEOUT = 60
DEADLINE = 300
ATTEMPTS = 3
USER_AGENT = "EgtKorin-lists"
CHUNK = 64 * 1024
LOCAL_HOSTS = {"127.0.0.1"}
REQUIRED = {"id", "kind", "format", "url", "archive", "auth", "max_bytes", "name", "license", "legal"}
# max_skipped_ratio and min_entries are build bounds: korin lists build checks them, the fetcher only accepts them.
# attribution_url (Plan 5c Task 13): the https page NOTICE cites for the source (check_notice_covers.py); required for a
# source whose download host is not GitHub, which test_data_files checks on data/sources.json.
# confidence, copies, c02b_basis, max_entry_age_days (Plan 5c Task FP-2): the false-positive control's fields of a
# danger source, checked by validate_source() as `korin lists build` checks them.
OPTIONAL = {"members", "exclude", "column", "max_skipped_ratio", "min_entries", "attribution_url",
            "confidence", "copies", "c02b_basis", "max_entry_age_days"}
# Fields that must be non-empty strings (id is checked against ID_RE, url and column on their own).
STRINGS = {"kind", "format", "url", "name", "license", "legal"}
U64_MAX = (1 << 64) - 1
COLUMN_MAX_BYTES = 64
ID_RE = re.compile(r"^[a-z0-9-]{1,32}$")
# The one URL the Public Suffix List is downloaded from (dictamen 2026-12-11-ampliacion-de-fuentes §3.4; never a
# mirror or a crate): a source of kind "psl" with any other URL is refused.
PSL_URL = "https://publicsuffix.org/list/public_suffix_list.dat"
DANGER_KINDS = {"phishing", "malware"}
C02B_FIELDS = {"via", "date", "ref", "definition_sha256", "measured"}
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
# A danger source whose upstream has not changed for more than this many days is held (decisions-7 §64.6).
STALE_SOURCE_DAYS = 180
FUTURE_MARGIN_DAYS = 1
GITHUB_API = "https://api.github.com"
CODEBERG_API = "https://codeberg.org/api/v1"


class FetchError(Exception):
    """A source cannot be fetched or validated. The message never holds a URL."""


@dataclass(frozen=True)
class Source:
    id: str
    url: str
    archive: object
    members: object
    max_bytes: int


def url_allowed(url, allow_insecure_localhost):
    try:
        parts = urllib.parse.urlsplit(url)
        host = parts.hostname
    except ValueError:
        return False
    if not host or parts.username is not None or any(c.isspace() or ord(c) < 32 for c in url):
        return False
    if parts.scheme == "https":
        return True
    return parts.scheme == "http" and allow_insecure_localhost and host in LOCAL_HOSTS


def _valid_column(column):
    if not isinstance(column, str):
        return False
    try:
        size = len(column.encode("utf-8"))
    except UnicodeEncodeError:  # a lone surrogate from a JSON escape
        return False
    return 0 < size <= COLUMN_MAX_BYTES and not any(unicodedata.category(c) == "Cc" for c in column)


def _uint(value, low):
    """An integer (not bool, not float) from `low` to u64::MAX, as `korin lists build` reads one."""
    return type(value) is int and low <= value <= U64_MAX


def _date(value):
    """A real YYYY-MM-DD date, or None."""
    if not isinstance(value, str) or not DATE_RE.match(value):
        return None
    try:
        return datetime.date.fromisoformat(value)
    except ValueError:
        return None


def validate_source(entry):
    """The false-positive control's fields of one source (Plan 5c Task FP-2; decisions-7 §64.3, §64.6, §66.3.4;
    amendment 70), as `korin lists build` reads them: the list of problems, empty when the entry is valid. A
    danger source (phishing, malware) needs confidence (confirmed or community; heuristic never enters a DNS
    kind), copies (distinct ids of other sources) and c02b_basis (via source-filter or channel, never one-by-one;
    date; ref; definition_sha256; measured; nothing more); any other kind has none of them. max_entry_age_days
    needs a format with a date per entry, and none of today's formats has one. Whether a copies id names a source
    of the file is checked by load_sources."""
    sid = entry.get("id", "?")
    problems = []
    if "max_entry_age_days" in entry:
        problems.append("source %s: max_entry_age_days needs a format with a date per entry" % sid)
    fields = [k for k in ("confidence", "copies", "c02b_basis") if k in entry]
    if entry.get("kind") not in DANGER_KINDS:
        problems.extend("source %s: %s is for the danger kinds (phishing, malware) only" % (sid, k) for k in fields)
        return problems
    confidence = entry.get("confidence")
    if confidence == "heuristic":
        problems.append('source %s: confidence "heuristic" never enters a DNS list' % sid)
    elif confidence not in ("confirmed", "community"):
        problems.append('source %s: a danger source needs confidence "confirmed" or "community"' % sid)
    copies = entry.get("copies")
    if not (isinstance(copies, list) and all(isinstance(c, str) and c for c in copies)
            and len(set(copies)) == len(copies) and sid not in copies):
        problems.append("source %s: copies must be an array of distinct ids of other sources" % sid)
    basis = entry.get("c02b_basis")
    if not isinstance(basis, dict):
        problems.append("source %s: a danger source needs its c02b_basis object" % sid)
        return problems
    if set(basis) != C02B_FIELDS:
        problems.append("source %s: c02b_basis has exactly the fields %s" % (sid, ", ".join(sorted(C02B_FIELDS))))
    if basis.get("via") == "one-by-one":
        problems.append('source %s: c02b_basis via "one-by-one" is not a basis (amendment 70)' % sid)
    elif basis.get("via") not in ("source-filter", "channel"):
        problems.append('source %s: c02b_basis via must be "source-filter" or "channel"' % sid)
    if _date(basis.get("date")) is None:
        problems.append("source %s: c02b_basis date must be YYYY-MM-DD" % sid)
    if not all(isinstance(basis.get(k), str) and basis.get(k) for k in ("ref", "measured")):
        problems.append("source %s: c02b_basis ref and measured must be non-empty strings" % sid)
    if not (isinstance(basis.get("definition_sha256"), str) and SHA256_RE.match(basis["definition_sha256"])):
        problems.append("source %s: c02b_basis definition_sha256 must be 64 lowercase hex digits" % sid)
    return problems


def definition_sha256(entry):
    """SHA-256 of a source's definition (decisions-7 §66.3.4): its entry of data/sources.json without c02b_basis, as
    canonical JSON (keys sorted, no spaces, UTF-8). A definition changed without a new measurement no longer matches
    the c02b_basis it carries."""
    rest = {k: v for k, v in entry.items() if k != "c02b_basis"}
    text = json.dumps(rest, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def load_sources(path, allow_insecure_localhost=False):
    # Read as `korin lists build` reads it (decisions-7 §18.4, fixtures/json/sources/): UTF-8 without BOM, no
    # repeated key, no NaN or Infinity, no number out of a double's range, no lone surrogate (strict_json).
    try:
        doc = strict_json.loads(Path(path).read_bytes())
    except (OSError, ValueError) as e:
        raise FetchError("cannot read sources file: %s" % type(e).__name__)
    if (not isinstance(doc, dict) or set(doc) != {"version", "sources"} or not _uint(doc["version"], 1)
            or doc["version"] != 1 or not isinstance(doc["sources"], list)):
        raise FetchError("sources file: bad structure or version")
    out, seen, excludes, copies, raws = [], set(), [], [], []
    for raw in doc["sources"]:
        if not isinstance(raw, dict):
            raise FetchError("source entry is not an object")
        keys = set(raw)
        sid = raw.get("id")
        label = sid if isinstance(sid, str) and ID_RE.match(sid) else "?"
        if not REQUIRED <= keys or not keys <= REQUIRED | OPTIONAL:
            raise FetchError("source %s: unknown or missing fields" % label)
        if label == "?" or sid in seen:
            raise FetchError("source %s: invalid or duplicate id" % label)
        seen.add(sid)
        if not all(isinstance(raw[k], str) and raw[k] for k in STRINGS):
            raise FetchError("source %s: %s must be non-empty strings" % (sid, ", ".join(sorted(STRINGS))))
        if raw["auth"] is not None:
            raise FetchError("source %s: auth is not supported (must be null)" % sid)
        url = raw["url"]
        if not isinstance(url, str) or not url_allowed(url, allow_insecure_localhost):
            raise FetchError("source %s: url must be https" % sid)
        if raw["kind"] == "psl" and url != PSL_URL:
            raise FetchError("source %s: a psl source is downloaded only from publicsuffix.org" % sid)
        if "attribution_url" in raw and not (isinstance(raw["attribution_url"], str)
                                             and url_allowed(raw["attribution_url"], False)):
            raise FetchError("source %s: attribution_url must be an https url" % sid)
        if raw["archive"] not in (None, "zip"):
            raise FetchError("source %s: archive must be null or zip" % sid)
        members = raw.get("members")
        if "members" in raw and (raw["archive"] != "zip" or not isinstance(members, str) or not members):
            raise FetchError("source %s: members needs archive zip and a non-empty pattern" % sid)
        # `column` (Plan 5b Task 7c): present exactly when format is "hashes-csv"; a non-empty string of at
        # most 64 bytes (UTF-8) without control characters. kind <-> format is checked by korin lists build.
        if ("column" in raw) != (raw["format"] == "hashes-csv"):
            raise FetchError("source %s: column is required with format hashes-csv and allowed with no other" % sid)
        if "column" in raw and not _valid_column(raw["column"]):
            raise FetchError("source %s: column must be a non-empty string of at most %d bytes without control "
                             "characters" % (sid, COLUMN_MAX_BYTES))
        mb = raw["max_bytes"]
        if not _uint(mb, 1):
            raise FetchError("source %s: max_bytes must be a positive integer" % sid)
        # The build bounds are judged by korin lists build; here only their types, as it reads them.
        ratio = raw.get("max_skipped_ratio", 0)
        if type(ratio) not in (int, float):
            raise FetchError("source %s: max_skipped_ratio must be a number" % sid)
        if not _uint(raw.get("min_entries", 1), 1):
            raise FetchError("source %s: min_entries must be a positive integer" % sid)
        exclude = raw.get("exclude", [])
        if "exclude" in raw and not (isinstance(exclude, list) and exclude
                                     and all(isinstance(e, str) and e for e in exclude)
                                     and len(set(exclude)) == len(exclude) and sid not in exclude):
            raise FetchError("source %s: exclude must be a non-empty list of other source ids" % sid)
        problems = validate_source(raw)
        if problems:
            raise FetchError(problems[0])
        excludes.append((sid, exclude))
        copies.append((sid, raw.get("copies", [])))
        raws.append(raw)
        out.append(Source(sid, url, raw["archive"], members, mb))
    # Every excluded id is another source of this file (downloaded too, so the
    # build can subtract it).
    for sid, exclude in excludes:
        if any(e not in seen for e in exclude):
            raise FetchError("source %s: exclude names an unknown source" % sid)
    for sid, ids in copies:
        if any(c not in seen for c in ids):
            raise FetchError("source %s: copies names an unknown source" % sid)
    if sum(1 for r in raws if r["kind"] == "psl") > 1:
        raise FetchError("only one source may have kind psl")
    return out


def load_entries(path):
    """The raw entries of a sources file load_sources accepted (for the upstream dates)."""
    return strict_json.loads(Path(path).read_bytes())["sources"]


def _commits_api(url):
    """The commits API URL that dates the file of a GitHub or Codeberg download URL, or None for any other host."""
    parts = urllib.parse.urlsplit(url)
    segs = [urllib.parse.unquote(p) for p in parts.path.split("/") if p]
    q = urllib.parse.quote
    if parts.hostname == "raw.githubusercontent.com" and len(segs) >= 4:
        owner, repo, ref, path = segs[0], segs[1], segs[2], "/".join(segs[3:])
        return "%s/repos/%s/%s/commits?sha=%s&path=%s&per_page=1" % (
            GITHUB_API, q(owner), q(repo), q(ref, safe=""), q(path))
    if parts.hostname == "github.com" and len(segs) >= 6 and segs[2:5] == ["archive", "refs", "heads"]:
        ref = "/".join(segs[5:])
        ref = ref[:-len(".zip")] if ref.endswith(".zip") else ref
        return "%s/repos/%s/%s/commits?sha=%s&per_page=1" % (GITHUB_API, q(segs[0]), q(segs[1]), q(ref, safe=""))
    if parts.hostname == "codeberg.org" and len(segs) >= 6 and segs[2:4] == ["raw", "branch"]:
        return "%s/repos/%s/%s/commits?sha=%s&path=%s&limit=1" % (
            CODEBERG_API, q(segs[0]), q(segs[1]), q(segs[4], safe=""), q("/".join(segs[5:])))
    return None


def _commit_date(body):
    """The committer date (UTC day) of the first commit of a commits API answer, or None."""
    try:
        doc = json.loads(body)
        stamp = doc[0]["commit"]["committer"]["date"]
        return datetime.datetime.fromisoformat(stamp.replace("Z", "+00:00")).astimezone(datetime.timezone.utc).date()
    except (ValueError, KeyError, IndexError, TypeError, AttributeError):
        return None


def _future(day, today):
    """True for a date after `today` plus FUTURE_MARGIN_DAYS (time zones): a server clock or a committer date
    can say anything, and a future date would never become stale (review of FP-2, I-1)."""
    return (day - today).days > FUTURE_MARGIN_DAYS


def upstream_changed_at(entry, fetch, previous, today):
    """The day the upstream of `entry` last changed (decisions-7 §64.6 and §65.4, decision (d) as changed):
    the commits API for a GitHub or Codeberg file, else the Last-Modified header of the URL. `fetch(url, head)`
    returns (headers, body) or raises. When the lookup fails, the date `previous` (id -> date, from the previous
    release's source-counts.json) holds for this id, and None without one: the build then fails, nothing is
    published. A date after `today` (plus FUTURE_MARGIN_DAYS) is not trusted: it counts as a failed lookup.
    "no_date" only for a source whose host has no commits API and whose answer has no Last-Modified."""
    sid, url = entry["id"], entry["url"]
    api = _commits_api(url)
    try:
        if api is not None:
            day = _commit_date(fetch(api, False)[1])
        else:
            headers = {k.lower(): v for k, v in fetch(url, True)[0].items()}
            if "last-modified" not in headers:
                return "no_date"
            parsed = email.utils.parsedate_to_datetime(headers["last-modified"])
            day = parsed.astimezone(datetime.timezone.utc).date() if parsed.tzinfo else None
    except Exception:  # any failed lookup: the previous release's date, or the build fails
        day = None
    if day is not None and not _future(day, today):
        return day
    day = previous.get(sid)
    return None if day is None or _future(day, today) else day


def holds(sources, fetched, today):
    """id -> "stale" | "no_date" for every danger source held today: unchanged upstream for more than
    STALE_SOURCE_DAYS days or dated in the future ("stale"), or without any possible date (decisions-7 §64.6; §65.4). `fetched`: id -> date or
    "no_date" (upstream_changed_at, never None: a source without a date fails the build first). Consumed by Task
    FP-3's `korin lists build --hold`."""
    out = {}
    for entry in sources:
        if entry.get("kind") not in DANGER_KINDS:
            continue
        sid = entry["id"]
        day = fetched.get(sid)
        if day == "no_date":
            out[sid] = "no_date"
        elif day is None or _future(day, today) or (today - day).days > STALE_SOURCE_DAYS:
            out[sid] = "stale"
    return out


def read_previous_counts(path, today):
    """id -> date from the previous release's source-counts.json ({"version": 1, "sources": {id:
    {"upstream_changed_at": "YYYY-MM-DD" | "no_date"}}}); an absent, unreadable or malformed file gives none, and
    a date after `today` (plus FUTURE_MARGIN_DAYS) is dropped."""
    try:
        doc = strict_json.loads(Path(path).read_bytes())
        out = {}
        for sid, row in doc["sources"].items():
            day = _date(row.get("upstream_changed_at")) if isinstance(row, dict) else None
            if day is not None and not _future(day, today):
                out[sid] = day
        return out
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return {}


def api_fetcher(opener, token=None):
    """fetch(url, head) for upstream_changed_at: HEAD or GET through `opener`, at most 1 MiB of body. The GitHub
    token, when given, goes only to api.github.com and is never printed."""
    def fetch(url, head):
        req = urllib.request.Request(url, method="HEAD" if head else "GET")
        if token and urllib.parse.urlsplit(url).hostname == "api.github.com":
            req.add_header("Authorization", "Bearer " + token)
        with opener.open(req, timeout=TIMEOUT) as resp:
            return dict(resp.headers.items()), b"" if head else resp.read(1 << 20)
    return fetch


def write_upstream(sources_path, out_path, previous_path, fetch, today):
    """Dates every danger source and writes --upstream-out ({"version": 1, "upstream_changed_at": {id: date |
    "no_date"}, "url": {id: url}}: publish_lists.py checks every danger source of the manifest is dated).
    FetchError when a source has no date at all, or when a source is held (until Task FP-3 passes holds to
    `korin lists build --hold`, nothing is built with a held source)."""
    entries = load_entries(sources_path)
    previous = read_previous_counts(previous_path, today) if previous_path else {}
    fetched = {}
    for entry in entries:
        if entry["kind"] not in DANGER_KINDS:
            continue
        day = upstream_changed_at(entry, fetch, previous, today)
        if day is None:
            raise FetchError("source %s: its upstream date cannot be read today and the previous release recorded "
                             "none; nothing is built" % entry["id"])
        fetched[entry["id"]] = day
    urls = {e["id"]: e["url"] for e in entries}
    doc = {"version": 1, "upstream_changed_at": {
        k: (v if v == "no_date" else v.isoformat()) for k, v in sorted(fetched.items())},
        "url": {k: urls[k] for k in sorted(fetched)}}
    Path(out_path).write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    held = holds(entries, fetched, today)
    if held:
        raise FetchError("held: %s (Task FP-3 passes holds to the build; until then nothing is built)"
                         % ", ".join("%s %s" % kv for kv in sorted(held.items())))
    return fetched


def build_opener(allow_insecure_localhost=False):
    class Redirects(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            if not url_allowed(urllib.parse.urljoin(req.full_url, newurl), allow_insecure_localhost):
                raise FetchError("redirect to a non-https url refused")
            return super().redirect_request(req, fp, code, msg, headers, newurl)

    opener = urllib.request.build_opener(Redirects)
    opener.addheaders = [("User-Agent", USER_AGENT)]
    return opener


def _download(source, opener, dest, sleep, deadline_at, clock):
    """Stream the body to dest, at most max_bytes. Retry network errors and 5xx."""
    for attempt in range(ATTEMPTS):
        try:
            with opener.open(source.url, timeout=TIMEOUT) as resp, open(dest, "wb") as f:
                total = 0
                while True:
                    if clock() > deadline_at:
                        raise FetchError("download deadline exceeded")
                    chunk = resp.read1(min(CHUNK, source.max_bytes + 1 - total))
                    if not chunk:
                        return
                    total += len(chunk)
                    if total > source.max_bytes:
                        raise FetchError("download exceeds max_bytes")
                    f.write(chunk)
        except FetchError:
            raise
        except urllib.error.HTTPError as e:
            if e.code < 500:
                raise FetchError("HTTP status %d" % e.code)
            reason = "HTTP status %d" % e.code
        except (urllib.error.URLError, OSError, http.client.HTTPException, ValueError) as e:
            reason = "network error (%s)" % type(e).__name__
        if clock() > deadline_at:
            raise FetchError("download deadline exceeded")
        if attempt + 1 < ATTEMPTS:
            sleep(attempt + 1)
    raise FetchError("%s after %d attempts" % (reason, ATTEMPTS))


def _safe_name(name):
    parts = name.replace("\\", "/").split("/")
    return not name.startswith(("/", "\\")) and ".." not in parts and not re.match(r"^[A-Za-z]:", name)


def _read_limited(zf, info, budget):
    data = bytearray()
    try:
        with zf.open(info) as f:
            while True:
                chunk = f.read(min(CHUNK, budget + 1 - len(data)))
                if not chunk:
                    return bytes(data)
                data += chunk
                if len(data) > budget:
                    raise FetchError("decompressed size exceeds max_bytes")
    except (zipfile.BadZipFile, RuntimeError, NotImplementedError, zlib.error, EOFError, OSError):
        raise FetchError("corrupt or unsupported zip member")


def _unzip(source, archive_path):
    try:
        zf = zipfile.ZipFile(archive_path)
    except (zipfile.BadZipFile, OSError):
        raise FetchError("not a valid zip archive")
    with zf:
        infos = [i for i in zf.infolist() if not i.is_dir()]
        for i in infos:
            if not _safe_name(i.filename):
                raise FetchError("zip member name refused")
        # Symlink entries are ignored: their target text must never become list content.
        infos = [i for i in infos if not stat.S_ISLNK(i.external_attr >> 16)]
        if source.members is None:
            if len(infos) != 1:
                raise FetchError("zip must hold exactly one member without 'members'")
            chosen = infos
        else:
            chosen = sorted((i for i in infos if fnmatch.fnmatchcase(i.filename, source.members)),
                            key=lambda i: i.filename)
            if not chosen:
                raise FetchError("no zip member matches 'members'")
        parts, used = [], 0
        for i in chosen:
            budget = source.max_bytes - used - (1 if parts else 0)
            if budget < 0:
                raise FetchError("decompressed size exceeds max_bytes")
            data = _read_limited(zf, i, budget)
            used += len(data) + (1 if parts else 0)
            parts.append(data)
        return b"\n".join(parts)


def fetch(source, out_dir, opener, sleep=time.sleep, deadline=DEADLINE, clock=time.monotonic):
    """Download one source to <out_dir>/<id>; returns the path. Raises FetchError."""
    out_dir = Path(out_dir)
    fd, raw = tempfile.mkstemp(prefix=".%s." % source.id, suffix=".part", dir=out_dir)
    os.close(fd)
    tmp = Path(raw)
    try:
        _download(source, opener, tmp, sleep, clock() + deadline, clock)
        if source.archive == "zip":
            try:
                data = _unzip(source, tmp)
                tmp.write_bytes(data)
            except OSError:
                raise FetchError("cannot write unpacked file")
        final = out_dir / source.id
        os.replace(tmp, final)
        return final
    finally:
        tmp.unlink(missing_ok=True)


def main(argv=None, sleep=time.sleep, deadline=DEADLINE):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--sources", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--allow-insecure-localhost", action="store_true")
    ap.add_argument("--upstream-out", help="write the upstream date of each danger source here (Plan 5c FP-2)")
    ap.add_argument("--previous-counts", help="the previous release's source-counts.json (fallback dates)")
    args = ap.parse_args(argv)
    out = Path(args.out)
    try:
        sources = load_sources(args.sources, args.allow_insecure_localhost)
        if out.exists():
            if not out.is_dir():
                raise FetchError("--out must not exist or be an empty directory")
            entries = list(out.iterdir())
            # A killed earlier run can leave temp files (.<id>.*.part); they do not count.
            if any(not (e.is_file() and e.name.startswith(".") and e.name.endswith(".part")) for e in entries):
                raise FetchError("--out must not exist or be an empty directory")
            for e in entries:
                e.unlink()
    except (FetchError, OSError) as e:
        print("error: %s" % (e if isinstance(e, FetchError) else "cannot prepare --out"), file=sys.stderr)
        return 1
    created = not out.exists()
    ok = False
    try:
        current = "?"
        try:
            out.mkdir(parents=True, exist_ok=True)
            opener = build_opener(args.allow_insecure_localhost)
            for s in sources:
                current = s.id
                p = fetch(s, out, opener, sleep=sleep, deadline=deadline)
                print("%s ok bytes=%d" % (s.id, p.stat().st_size))
            if args.upstream_out:
                current = "upstream dates"
                fetched = write_upstream(args.sources, args.upstream_out, args.previous_counts,
                                         api_fetcher(opener, os.environ.get("GITHUB_TOKEN")),
                                         datetime.datetime.now(datetime.timezone.utc).date())
                for sid, day in sorted(fetched.items()):
                    print("%s upstream_changed_at=%s" % (sid, day if day == "no_date" else day.isoformat()))
            ok = True
        except FetchError as e:
            print("error: %s: %s" % (current, e), file=sys.stderr)
        except Exception as e:  # any other failure must still end cleanly with exit 1
            print("error: %s: unexpected %s" % (current, type(e).__name__), file=sys.stderr)
    finally:
        if not ok:
            for p in out.glob("*") if out.is_dir() else []:
                p.unlink(missing_ok=True)
            for p in out.glob(".*.part") if out.is_dir() else []:
                p.unlink(missing_ok=True)
            if created:
                try:
                    out.rmdir()
                except OSError:
                    pass
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
