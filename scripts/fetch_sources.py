#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""Download the approved blocklist sources listed in sources.json.

Writes <out>/<id> for every source (zip archives are unpacked to one text file).
Exit 0 if all sources were fetched, 1 otherwise; on failure every file written by
this run is removed. Standard library only. Never prints URLs, queries or secrets.

With --upstream-out (plan 5c Task FP-2) it also writes, for every danger source
(phishing, malware), the date its upstream last changed: the GitHub or Codeberg commits API for the file's path,
else the Last-Modified header; when that lookup fails, the date --previous-counts (the previous release's
source-counts.json) recorded; with neither, exit 1 (nothing is built). A date after today plus
FUTURE_MARGIN_DAYS is never trusted (a failed lookup; dropped from --previous-counts). A source with no API and no Last-Modified
is "no_date". A source unchanged for more than STALE_SOURCE_DAYS days ("stale"), or "no_date" ("stale_unknown"), is
held (holds()).

A hashes-csv source with exclude_apps (plan 5c Task FP-3) also gets <out>/<id>.apps: the
app names read from its names_from file (Echap's watchware.yaml) by a fixed line reader (read_watchware_names), one
per line; `korin lists build` drops every row of those apps and of names_also. If it also has pair_columns, <out>/
<id>.packages has the packages of the same file (read_watchware_packages), whose rows are dropped too. A names file that
cannot be downloaded or read whole, or that has fewer than min_names names or (with pair_columns) min_packages
packages, holds the source ("exclude_unreadable").

A source that cannot be downloaded fails the run, except where may_be_held() says that it is a hold ("unreachable"):
in a kind that stands apart, when it was already out of the previous publication, or when that publication
(--previous-manifest, --previous-sources) is MAX_SILENT_DAYS days old or more. Never the public suffix list nor the
popularity list, which check all the others: a day without network publishes nothing.

With carry_lists.WRITE_CARRIED on, one that was in a list of the last publication is a hold from its first day too: its
whole kind keeps the list already published, with its date, for 7 days at most (may_be_kept(), carry_lists.py).

With --holds-out every hold of this run is written there, one "<id>:<reason>" per line (the workflow passes each
to `korin lists build --hold`), and the run goes on; without it a held source makes this run exit 1.

The source of kind "popularity" (format "crux-csv"; plan 5c Task FP-2 Step 6, fuentes-de-datos.md §10.2) is rule 5's
list, never a list of its own: its url is a GitHub directory (https://raw.githubusercontent.com/<owner>/<repo>/<ref>/
<dir>/), whose listing (the contents API, with GITHUB_TOKEN when set) gives the newest AAAAMM.csv.gz (decision (i):
the data month comes from the file name, never from the download date; current.csv.gz has none). The file is
downloaded (at most max_bytes), decompressed (at most max_bytes) and written as <out>/<id>-<AAAAMM>.csv; with
--popularity-env the lines POPULARITY=<path> and POPULARITY_MONTH=<AAAA-MM> are appended there (the workflow passes
$GITHUB_ENV). `korin lists build --popularity` checks its month, age, size and canaries and fails closed. The file
never leaves the run: --out is outside every uploaded folder, and nothing here prints a row of it.
"""
import datetime
import email.utils
import json
import argparse
import fnmatch
import gzip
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
import carry_lists  # noqa: E402
import package_certificate  # noqa: E402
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
            "confidence", "copies", "c02b_basis", "max_entry_age_days",
            "growth_alarm", "fp_alarm", "exclude_apps", "pair_columns", "reviewed_names"}
# Fields that must be non-empty strings (id is checked against ID_RE, url and column on their own).
STRINGS = {"kind", "format", "url", "name", "license", "legal"}
U64_MAX = (1 << 64) - 1
COLUMN_MAX_BYTES = 64
ID_RE = re.compile(r"^[a-z0-9-]{1,32}$")
# The one URL the Public Suffix List is downloaded from (docs/legal/fuentes-de-datos.md §11, `publicsuffix-list`; never
# a mirror or a crate): a source of kind "psl" with any other URL is refused.
PSL_URL = "https://publicsuffix.org/list/public_suffix_list.dat"
DANGER_KINDS = {"phishing", "malware"}
STALKERWARE_KIND = "stalkerware"
# The kinds whose sources never stop another list, whatever happens to them (build.rs stands_apart).
KINDS_APART = ("stalkerware",)
# With a publication this old, a source that was in it and cannot be downloaded no longer stops the others.
MAX_SILENT_DAYS = 3
# The source formats `korin lists build` reads (docs/formats.md, «Reglas de las listas de origen»); echap-websites,
# suricata-et and hashes-text since Plan 5c Task 12. json-array (ScamSniffer, out of the V1) has no reader, and a
# source in any format the build cannot read is never downloaded. kind <-> format is checked by korin lists build.
# The longest max_entry_age_days of a suricata-et source: the shortest 18 months (formats.rs ET_MAX_ENTRY_AGE_DAYS).
ET_MAX_ENTRY_AGE_DAYS = 546
FORMATS = {"hosts", "domains", "adblock", "echap-websites", "suricata-et", "hashes", "hashes-csv", "hashes-text",
           "psl", "crux-csv"}
# Rule 5's list (plan 5c Task FP-2 Step 6): kind "popularity" <-> format "crux-csv", one source at most, never
# published. Its url is a GitHub directory; the month files of a CrUX dump are AAAAMM.csv.gz.
POPULARITY_KIND = "popularity"
POPULARITY_FORMAT = "crux-csv"
CRUX_MONTH_FILE = re.compile(r"^(\d{4})(0[1-9]|1[0-2])\.csv\.gz$")
LISTING_MAX_BYTES = 1 << 20
GROUP_C_KINDS = {"ads", "trackers", "shorteners"}
GROUP_RE = re.compile(r"^[a-z0-9-]{1,32}$")
# The names file of an exclude_apps source (watchware.yaml) is read up to this size.
NAMES_MAX_BYTES = 1 << 20
C02B_FIELDS = {"via", "date", "ref", "definition_sha256", "measured"}
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
# A danger source whose upstream has not changed for more than this many days is held.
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
    names_from: object = None
    packages: bool = False  # names_from also gives <id>.packages (a source with pair_columns)
    min_names: int = 1  # the fewest names and packages of names_from the source is used with
    min_packages: int = 1
    popularity: bool = False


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
    """The false-positive control's fields of one source (Plan 5c Task FP-2;
    amendment 70), as `korin lists build` reads them: the list of problems, empty when the entry is valid. A
    danger source (phishing, malware) needs confidence (confirmed or community; heuristic never enters a DNS
    kind), copies (distinct ids of other sources) and c02b_basis (via source-filter or channel, never one-by-one;
    date; ref; definition_sha256; measured; nothing more); any other kind has none of them. max_entry_age_days
    needs a format with a date per entry, which only suricata-et has, and only shortens its 18-month window: a whole
    number from 1 to ET_MAX_ENTRY_AGE_DAYS (I-2). Whether a copies id names a source
    of the file is checked by load_sources."""
    sid = entry.get("id", "?")
    problems = []
    if "max_entry_age_days" in entry:
        age = entry["max_entry_age_days"]
        if entry.get("format") != "suricata-et":
            problems.append("source %s: max_entry_age_days needs a format with a date per entry (only suricata-et)"
                            % sid)
        elif not (_uint(age, 1) and age <= ET_MAX_ENTRY_AGE_DAYS):
            problems.append("source %s: max_entry_age_days must be a whole number from 1 to %d"
                            % (sid, ET_MAX_ENTRY_AGE_DAYS))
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


def _number(value):
    """A JSON number (int or float, never bool), as serde_json's as_f64 reads one."""
    return type(value) in (int, float)


def app_name_hash(name):
    """What stands for an app's name in data/sources.json: the SHA-256 of its exact text, in UTF-8."""
    return hashlib.sha256(name.encode("utf-8")).hexdigest()


def _name_hashes(value):
    """Whether it is a list of names as app_name_hash gives them, sorted and without repeats."""
    return (isinstance(value, list) and all(isinstance(v, str) and re.fullmatch(r"[0-9a-f]{64}", v) for v in value)
            and value == sorted(set(value)))


def validate_alarms(entry):
    """growth_alarm, fp_alarm, exclude_apps, pair_columns and reviewed_names of one source (plan 5c Task FP-3),
as `korin lists build` reads them: the list of problems, empty when valid. Whether the
    sources of one growth_alarm group share its limits is checked by load_sources."""
    sid, kind = entry.get("id", "?"), entry.get("kind")
    problems = []
    if "growth_alarm" in entry:
        g = entry["growth_alarm"]
        if kind not in DANGER_KINDS | GROUP_C_KINDS | {"hosting", STALKERWARE_KIND}:
            problems.append("source %s: growth_alarm is for group (c) (ads, trackers, shorteners), hosting, "
                            "stalkerware and the danger kinds" % sid)
        elif not (isinstance(g, dict) and set(g) == {"group", "max_entries", "max_growth"}):
            problems.append("source %s: growth_alarm has exactly the fields group, max_entries, max_growth" % sid)
        elif not (isinstance(g["group"], str) and GROUP_RE.match(g["group"])):
            problems.append("source %s: growth_alarm group must match [a-z0-9-]{1,32}" % sid)
        elif not _uint(g["max_entries"], 1):
            problems.append("source %s: growth_alarm max_entries must be a positive integer" % sid)
        elif not (_number(g["max_growth"]) and 0 < g["max_growth"] <= 10):
            problems.append("source %s: growth_alarm max_growth must be a number above 0, at most 10" % sid)
    if "fp_alarm" in entry:
        a = entry["fp_alarm"]
        if kind not in DANGER_KINDS:
            problems.append("source %s: fp_alarm is for the danger kinds (phishing, malware) only" % sid)
        elif not (isinstance(a, dict) and set(a) == {"max_removed_top10k", "max_removed_share"}):
            problems.append("source %s: fp_alarm has exactly the fields max_removed_top10k, max_removed_share" % sid)
        elif not _uint(a["max_removed_top10k"], 0):
            problems.append("source %s: fp_alarm max_removed_top10k must be a whole number" % sid)
        elif not (_number(a["max_removed_share"]) and 0 <= a["max_removed_share"] <= 1):
            problems.append("source %s: fp_alarm max_removed_share must be a number from 0 to 1" % sid)
    if "exclude_apps" in entry:
        e = entry["exclude_apps"]
        also = e.get("names_also") if isinstance(e, dict) else None
        if entry.get("format") != "hashes-csv":
            problems.append('source %s: exclude_apps only applies to format "hashes-csv"' % sid)
        elif not (isinstance(e, dict)
                  and set(e) == {"column", "names_from", "names_also", "min_names", "min_packages"}):
            problems.append("source %s: exclude_apps has exactly the fields column, names_from, names_also, min_names, "
                            "min_packages" % sid)
        elif not (_uint(e["min_names"], 1) and _uint(e["min_packages"], 1)):
            problems.append("source %s: exclude_apps min_names and min_packages must be positive integers" % sid)
        elif not _valid_column(e["column"]) or e["column"] == entry.get("column"):
            problems.append("source %s: exclude_apps column must be a valid column other than the hash column" % sid)
        elif not (isinstance(e["names_from"], str) and url_allowed(e["names_from"], False)):
            problems.append("source %s: exclude_apps names_from must be an https url" % sid)
        elif not _name_hashes(also):
            problems.append("source %s: exclude_apps names_also must be the SHA-256 of names, in lowercase hex, sorted and "
                            "without repeats" % sid)
    if kind == STALKERWARE_KIND:
        if entry.get("format") != "hashes-csv":
            problems.append('source %s: kind "stalkerware" requires format "hashes-csv"' % sid)
        problems.extend('source %s: kind "stalkerware" needs %s' % (sid, k)
                        for k in ("exclude_apps", "pair_columns", "reviewed_names") if k not in entry)
        if not problems:
            p = entry["pair_columns"]
            if not (isinstance(p, dict) and set(p) == {"package", "certificate"}):
                problems.append("source %s: pair_columns has exactly the fields package, certificate" % sid)
            elif not all(map(_valid_column, p.values())):
                problems.append("source %s: pair_columns package and certificate must be valid columns" % sid)
            elif len({*p.values(), entry.get("column"), entry["exclude_apps"]["column"]}) != 4:
                problems.append("source %s: the package, the certificate, the hash and the app are four different "
                                "columns" % sid)
            names = entry["reviewed_names"]
            if not _name_hashes(names) or not names:
                problems.append("source %s: reviewed_names must be the SHA-256 of names, in lowercase hex, sorted and "
                                "without repeats, with at least one" % sid)
            elif not set(names).isdisjoint(entry["exclude_apps"]["names_also"]):
                problems.append("source %s: a name of reviewed_names is in names_also too" % sid)
    else:
        problems.extend('source %s: %s is for kind "stalkerware" only' % (sid, k)
                        for k in ("pair_columns", "reviewed_names") if k in entry)
    return problems


def read_watchware_names(text):
    """The app names of Echap's watchware.yaml (plan 5c Task FP-3), by a fixed line reader, never a YAML module: the
    value of `name:` and every item of `names:` of each entry of the top-level list. In order of first appearance,
    without repeats (case kept). A form it does not know is a FetchError, never a shorter list."""
    return _read_watchware(text, "name", "names", _is_app_name)


def read_watchware_packages(text):
    """The package names of the same file, by the same reader: every item of `packages:` of each entry, whatever the
    entry is called."""
    return _read_watchware(text, None, "packages", package_certificate.is_package)


def _is_app_name(name):
    """Not empty, and with nothing in it that is not seen and would make it differ from the name of a row: only single
    plain spaces, and no control or format character."""
    return name != "" and "  " not in name and all(c == " " or unicodedata.category(c)[0] not in "CZ" for c in name)


QUOTED = re.compile(r"""(?:"([^"\\]*)"|'([^']*)')(?:[ \t]+#.*)?""")
# The start of a plain value that is something else in YAML (a list, a reference, a block of text...).
NOT_PLAIN = tuple("[]{}&*!|>%@`\"'#,?-:")


def _scalar(text):
    """The value written after a `name:` or a `- `; FetchError for any form but plain or simply quoted text."""
    text = text.strip(" \t")
    quoted = QUOTED.fullmatch(text)
    if quoted:
        text = quoted.group(quoted.lastindex)
    else:
        text = re.sub(r"[ \t]#.*", "", text)
        if text.startswith(NOT_PLAIN) or ": " in text or text.rstrip().endswith(":"):
            raise FetchError("names file: a value that cannot be read")
    return unicodedata.normalize("NFC", text.strip(" \t"))


def _read_watchware(text, single, block, valid):
    """The value of the key `single` (None: of no key) and the items of the key `block` of each entry. An entry is a
    `- ` at the start of a line, and its keys are in the column of its first one; an item is a `- X` in that column or
    deeper. FetchError when a value is not `valid` or is written in another form, when a `block` has no item, and when
    a second count of the keys and of the items does not agree (_count_watchware)."""
    found, keys, items = [], 0, 0
    column = 0       # of the keys of the entry; 0 before the first one
    open_key = None  # the `single` or `block` whose value may still go on
    empty = False    # whether it is a `block` with no item yet
    for line in text.split("\n"):
        line = line.rstrip(" \t\r")
        if not line or line.lstrip().startswith("#"):
            continue
        indent = len(line) - len(line.lstrip(" "))
        entry = re.match(r"- +", line)
        if entry:
            column = indent = len(entry.group(0))
        elif open_key == block and column and indent >= column and line.startswith("- ", indent):
            found.append(_scalar(line[indent + 2:]))
            items, empty = items + 1, False
            continue
        key = re.match(r"([\w-]+):(?: +(.*))?$", line[column:]) if column and indent == column else None
        if open_key and (empty or not key):
            raise FetchError("names file: a list or a value that cannot be read")
        open_key = key.group(1) if key and key.group(1) in (single, block) else None
        if open_key:
            keys, empty = keys + 1, open_key == block
            if not empty:
                found.append(_scalar(key.group(2) or ""))
            elif key.group(2):
                raise FetchError("names file: a list in a form that cannot be read")
    if empty or (keys, items) != _count_watchware(text, single, block) or not all(map(valid, found)):
        raise FetchError("names file: a name or a package was not read")
    return list(dict.fromkeys(found))


def _count_watchware(text, single, block):
    """(keys, items) of _read_watchware, counted without looking at what is an entry: every mention of the keys, in
    whatever place and form, and every line that starts with spaces and a dash after one of `block`."""
    mention = re.compile(r"""(?<![^\s{,"'-])(?:%s)["']?[ \t]*:""" % "|".join(k for k in (single, block) if k))
    keys, items, inside = 0, 0, False
    for line in text.splitlines():
        line = re.sub(r"(?:^|[ \t])#.*", "", line).rstrip()
        keys += len(mention.findall(line))
        if inside and re.match(r"\s+-", line):
            items += 1
        elif line:
            inside = line.lstrip(" -") == block + ":"
    return keys, items


def definition_sha256(entry):
    """SHA-256 of a source's definition: its entry of data/sources.json without c02b_basis, as
    canonical JSON (keys sorted, no spaces, UTF-8). A definition changed without a new measurement no longer matches
    the c02b_basis it carries."""
    rest = {k: v for k, v in entry.items() if k != "c02b_basis"}
    text = json.dumps(rest, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def load_sources(path, allow_insecure_localhost=False):
    # Read as `korin lists build` reads it (fixtures/json/sources/): UTF-8 without BOM, no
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
        if raw["format"] not in FORMATS:
            raise FetchError("source %s: unknown format" % sid)
        if raw["auth"] is not None:
            raise FetchError("source %s: auth is not supported (must be null)" % sid)
        url = raw["url"]
        if not isinstance(url, str) or not url_allowed(url, allow_insecure_localhost):
            raise FetchError("source %s: url must be https" % sid)
        if raw["kind"] == "psl" and url != PSL_URL:
            raise FetchError("source %s: a psl source is downloaded only from publicsuffix.org" % sid)
        if (raw["kind"] == POPULARITY_KIND) != (raw["format"] == POPULARITY_FORMAT):
            raise FetchError('source %s: kind "popularity" requires format "crux-csv" and vice versa' % sid)
        if raw["kind"] == POPULARITY_KIND and (raw["archive"] is not None or _listing_api(url) is None):
            raise FetchError("source %s: a popularity source is a GitHub directory "
                             "(raw.githubusercontent.com/<owner>/<repo>/<ref>/<dir>/) with archive null" % sid)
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
        problems = validate_source(raw) + validate_alarms(raw)
        if problems:
            raise FetchError(problems[0])
        excludes.append((sid, exclude))
        copies.append((sid, raw.get("copies", [])))
        raws.append(raw)
        names = raw.get("exclude_apps", {})
        out.append(Source(sid, url, raw["archive"], members, mb, names.get("names_from"), "pair_columns" in raw,
                          names.get("min_names", 1), names.get("min_packages", 1), raw["kind"] == POPULARITY_KIND))
    # Every excluded id is another source of this file (downloaded too, so the
    # build can subtract it).
    for sid, exclude in excludes:
        if any(e not in seen for e in exclude):
            raise FetchError("source %s: exclude names an unknown source" % sid)
    for sid, ids in copies:
        if any(c not in seen for c in ids):
            raise FetchError("source %s: copies names an unknown source" % sid)
    groups, group_kinds = {}, {}
    for r in raws:
        if "growth_alarm" in r:
            g = r["growth_alarm"]
            apart = r["kind"] if r["kind"] in KINDS_APART else None
            if group_kinds.setdefault(g["group"], apart) != apart:
                raise FetchError("source %s: growth_alarm group %s is in a kind that stands apart and in another"
                                 % (r["id"], g["group"]))
            limits = (g["max_entries"], g["max_growth"])
            if groups.setdefault(g["group"], (r["id"], limits))[1] != limits:
                raise FetchError("sources %s and %s: growth_alarm group %s with different limits"
                                 % (groups[g["group"]][0], r["id"], g["group"]))
    if sum(1 for r in raws if r["kind"] == "psl") > 1:
        raise FetchError("only one source may have kind psl")
    if sum(1 for r in raws if r["kind"] == POPULARITY_KIND) > 1:
        raise FetchError("only one source may have kind popularity")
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


def _listing_api(url):
    """The contents API URL that lists the GitHub directory `url` names (https://raw.githubusercontent.com/<owner>/
    <repo>/<ref>/<dir>/, ending in a slash), or None for any other URL."""
    parts = urllib.parse.urlsplit(url)
    segs = [urllib.parse.unquote(p) for p in parts.path.split("/") if p]
    if (parts.scheme != "https" or parts.hostname != "raw.githubusercontent.com" or parts.port is not None
            or parts.query or parts.fragment or not parts.path.endswith("/") or len(segs) < 4
            or any(s in (".", "..") for s in segs)):
        return None
    q = urllib.parse.quote
    return "%s/repos/%s/%s/contents/%s?ref=%s" % (GITHUB_API, q(segs[0], safe=""), q(segs[1], safe=""),
                                                  q("/".join(segs[3:])), q(segs[2], safe=""))


def newest_crux_month(listing):
    """The newest AAAAMM.csv.gz file name of a contents API listing (bytes), with its month as AAAA-MM. FetchError
    when the listing is not a JSON array of entries or names no such file (a dump that changed its layout is never
    guessed at)."""
    try:
        doc = json.loads(listing)
    except ValueError:
        raise FetchError("the popularity directory listing is not JSON")
    if not isinstance(doc, list):
        raise FetchError("the popularity directory listing is not an array")
    names = sorted(e["name"] for e in doc if isinstance(e, dict) and e.get("type") == "file"
                   and isinstance(e.get("name"), str) and CRUX_MONTH_FILE.match(e["name"]))
    if not names:
        raise FetchError("the popularity directory lists no AAAAMM.csv.gz file")
    m = CRUX_MONTH_FILE.match(names[-1])
    return names[-1], "%s-%s" % (m.group(1), m.group(2))


def _gunzip(src, dest, max_bytes):
    """Decompresses the gzip file `src` into `dest`, at most `max_bytes`. FetchError when it is not gzip, is
    truncated or is larger."""
    total = 0
    try:
        with gzip.open(src, "rb") as g, open(dest, "wb") as f:
            while True:
                chunk = g.read(CHUNK)
                if not chunk:
                    return
                total += len(chunk)
                if total > max_bytes:
                    raise FetchError("decompressed size exceeds max_bytes")
                f.write(chunk)
    except (OSError, EOFError, zlib.error):
        raise FetchError("not a valid gzip file")


def fetch_popularity(source, out_dir, opener, token=None, sleep=time.sleep, deadline=DEADLINE, clock=time.monotonic):
    """Downloads the newest month of the popularity source (its directory's listing, then AAAAMM.csv.gz) and writes
    it decompressed as <out_dir>/<id>-<AAAAMM>.csv. Returns (path, "AAAA-MM"). Raises FetchError. The GitHub token,
    when given, goes only to the listing on api.github.com."""
    out_dir = Path(out_dir)
    deadline_at = clock() + deadline
    listing_url = _listing_api(source.url)
    if listing_url is None:
        raise FetchError("not a GitHub directory")
    headers = {"Accept": "application/vnd.github+json"}
    if token and urllib.parse.urlsplit(listing_url).hostname == "api.github.com":
        headers["Authorization"] = "Bearer " + token
    paths = []
    try:
        fd, raw = tempfile.mkstemp(prefix=".%s." % source.id, suffix=".part", dir=out_dir)
        os.close(fd)
        paths.append(Path(raw))
        _download(Source(source.id, listing_url, None, None, LISTING_MAX_BYTES), opener, paths[-1], sleep,
                  deadline_at, clock, headers)
        name, month = newest_crux_month(paths[-1].read_bytes())
        fd, raw = tempfile.mkstemp(prefix=".%s." % source.id, suffix=".part", dir=out_dir)
        os.close(fd)
        paths.append(Path(raw))
        _download(Source(source.id, source.url + name, None, None, source.max_bytes), opener, paths[-1], sleep,
                  deadline_at, clock)
        fd, raw = tempfile.mkstemp(prefix=".%s." % source.id, suffix=".part", dir=out_dir)
        os.close(fd)
        paths.append(Path(raw))
        _gunzip(paths[-2], paths[-1], source.max_bytes)
        final = out_dir / ("%s-%s.csv" % (source.id, month.replace("-", "")))
        os.replace(paths[-1], final)
        return final, month
    finally:
        for p in paths:
            p.unlink(missing_ok=True)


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
    """The day the upstream of `entry` last changed (decision (d) as changed):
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
    """id -> "stale" | "stale_unknown" for every danger source held today: unchanged upstream for more than
    STALE_SOURCE_DAYS days or dated in the future ("stale"), or without any possible date ("stale_unknown", the plan's
    name). `fetched`: id -> date or
    "no_date" (upstream_changed_at, never None: a source without a date fails the build first). Consumed by Task
    FP-3's `korin lists build --hold`."""
    out = {}
    for entry in sources:
        if entry.get("kind") not in DANGER_KINDS:
            continue
        sid = entry["id"]
        day = fetched.get(sid)
        if day == "no_date":
            out[sid] = "stale_unknown"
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
    token, when given, goes only to api.github.com and is never printed; `opener` must be build_opener()'s, whose
    redirects drop it when they leave that host."""
    def fetch(url, head):
        req = urllib.request.Request(url, method="HEAD" if head else "GET")
        if token and urllib.parse.urlsplit(url).hostname == "api.github.com":
            req.add_header("Authorization", "Bearer " + token)
        with opener.open(req, timeout=TIMEOUT) as resp:
            body = b"" if head else resp.read(1 << 20)
            if not head:
                check_whole(resp)
            return dict(resp.headers.items()), body
    return fetch


@dataclass(frozen=True)
class Previous:
    """The previous publication: the date of the data of each of its lists (`carried`: older than the manifest), the
    sources its build knew, and those of them in its lists."""
    dates: dict
    known: frozenset
    published: frozenset


def read_previous(manifest_path, sources_path, entries):
    """Previous from the manifest korin verified in this run and the lines that `plan_publish.py sources` took from its
    build.out. A source is in its lists unless it was held or its kind had no list. FetchError when they cannot be
    read."""
    try:
        doc = strict_json.load_manifest(Path(manifest_path).read_bytes())
        carry_lists.parse_time(doc["generated_at"])
        kinds = {l["kind"]: carry_lists.parse_time(carry_lists.date_of(doc, l["kind"])) for l in doc["lists"]}
        lines = Path(sources_path).read_text(encoding="utf-8").splitlines()
    except (OSError, ValueError, KeyError, TypeError):
        raise FetchError("the previous publication cannot be read")
    built = {l.split(" ")[1] for l in lines if l.startswith("source ")}
    held = {l.split(" ")[1] for l in lines if l.startswith("held ")}
    listed = {e["id"] for e in entries if e["kind"] in kinds}
    return Previous(kinds, frozenset(built | held),
                    frozenset((built - held) & listed))


def may_be_held(entry, entries, previous, now):
    """Whether a source that cannot be downloaded today is held, and the others go on without it. `previous`: the
    previous publication, or None."""
    sid, kind = entry["id"], entry["kind"]
    # Controls of all the others, and sources that others subtract: nothing goes out unchecked.
    if kind in ("psl", POPULARITY_KIND, "exclude") or any(sid in e.get("exclude", []) for e in entries):
        return False
    if kind in KINDS_APART:
        return True
    # Without a line in the previous build it is new today: a wrong entry of sources.json must be seen.
    if previous is None or sid not in previous.known:
        return False
    return (sid not in previous.published
            or now - previous.dates[kind] >= datetime.timedelta(days=MAX_SILENT_DAYS))


def may_be_kept(entry, entries, previous):
    """Whether the kind of a source that cannot be downloaded today may keep the list already published
    (carry_lists.apply decides, with its age and what changed since)."""
    sid, kind = entry["id"], entry["kind"]
    return (carry_lists.WRITE_CARRIED and kind in carry_lists.KEPT_KINDS
            and not any(sid in e.get("exclude", []) for e in entries)
            and previous is not None and sid in previous.published)


def write_upstream(sources_path, out_path, previous_path, fetch, today, held_ok=False, unreachable=()):
    """Dates every danger source and writes --upstream-out ({"version": 1, "upstream_changed_at": {id: date |
    "no_date"}, "url": {id: url}}: publish_lists.py checks every danger source of the manifest is dated).
    FetchError when a source has no date at all. Returns (dates, holds); a held source is a FetchError unless
    `held_ok` (--holds-out: the build gets the holds with --hold). One of `unreachable`, already held, needs no
    date: it keeps its last known one, if any."""
    entries = load_entries(sources_path)
    previous = read_previous_counts(previous_path, today) if previous_path else {}
    fetched = {}
    for entry in entries:
        if entry["kind"] not in DANGER_KINDS:
            continue
        day = upstream_changed_at(entry, fetch, previous, today)
        if day is None and entry["id"] in unreachable:
            continue
        if day is None:
            raise FetchError("source %s: its upstream date cannot be read today and the previous release recorded "
                             "none; nothing is built" % entry["id"])
        fetched[entry["id"]] = day
    urls = {e["id"]: e["url"] for e in entries}
    doc = {"version": 1, "upstream_changed_at": {
        k: (v if v == "no_date" else v.isoformat()) for k, v in sorted(fetched.items())},
        "url": {k: urls[k] for k in sorted(fetched)}}
    Path(out_path).write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    held = holds([e for e in entries if e["id"] not in unreachable], fetched, today)
    if held and not held_ok:
        raise FetchError("held: %s (without --holds-out nothing is built with a held source)"
                         % ", ".join("%s %s" % kv for kv in sorted(held.items())))
    return fetched, held


def fetch_app_names(source, out_dir, opener, sleep=time.sleep, deadline=DEADLINE, clock=time.monotonic):
    """Downloads the names file of an exclude_apps source and writes <out_dir>/<id>.apps, one name per line, and, for a
    source with pair_columns, <out_dir>/<id>.packages. FetchError when it cannot be downloaded or read whole, or has fewer
    than min_names names or, where they are needed, min_packages packages (the caller holds the source:
    exclude_unreadable)."""
    names_src = Source(source.id + ".names", source.names_from, None, None, NAMES_MAX_BYTES)
    out_dir = Path(out_dir)
    fd, raw = tempfile.mkstemp(prefix=".%s." % source.id, suffix=".part", dir=out_dir)
    os.close(fd)
    tmp = Path(raw)
    try:
        _download(names_src, opener, tmp, sleep, clock() + deadline, clock)
        try:
            text = tmp.read_bytes().decode("utf-8")
        except (OSError, UnicodeDecodeError):
            raise FetchError("names file unreadable")
        names, packages = read_watchware_names(text), read_watchware_packages(text) if source.packages else ()
        if len(names) < source.min_names or source.packages and len(packages) < source.min_packages:
            raise FetchError("names file with fewer names or packages than the source needs")
        for suffix, lines in ((".apps", names), (".packages", packages)):
            if lines:
                (out_dir / (source.id + suffix)).write_text("".join(n + "\n" for n in lines), encoding="utf-8")
        return names
    finally:
        tmp.unlink(missing_ok=True)


def build_opener(allow_insecure_localhost=False):
    class Redirects(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            newurl = urllib.parse.urljoin(req.full_url, newurl)
            if not url_allowed(newurl, allow_insecure_localhost):
                raise FetchError("redirect to a non-https url refused")
            new = super().redirect_request(req, fp, code, msg, headers, newurl)
            # The GitHub token goes only to api.github.com: a redirect that leaves the host drops it (the same
            # form as publish_lists.py _Redirects; review of FP-2 Step 6, m-1).
            if new is not None and urllib.parse.urlsplit(newurl).netloc != urllib.parse.urlsplit(req.full_url).netloc:
                new.headers.pop("Authorization", None)
                new.unredirected_hdrs.pop("Authorization", None)
            return new

    opener = urllib.request.build_opener(Redirects)
    opener.addheaders = [("User-Agent", USER_AGENT)]
    return opener


def check_whole(resp):
    """IncompleteRead, a failed download that is tried again, when the connection was closed before the body was as long as
    its Content-Length: http.client gives what came as if it were all, except to a read() without a size. It checks a cut
    chunked body by itself. Call it once the body has been read."""
    if resp.length:
        raise http.client.IncompleteRead(b"", resp.length)


def _download(source, opener, dest, sleep, deadline_at, clock, headers=None):
    """Stream the body to dest, at most max_bytes. Retry network errors and 5xx. `headers` (the popularity
    listing's) go with the request; never printed."""
    for attempt in range(ATTEMPTS):
        try:
            req = urllib.request.Request(source.url, headers=headers) if headers else source.url
            with opener.open(req, timeout=TIMEOUT) as resp, open(dest, "wb") as f:
                total = 0
                while True:
                    if clock() > deadline_at:
                        raise FetchError("download deadline exceeded")
                    chunk = resp.read1(min(CHUNK, source.max_bytes + 1 - total))
                    if not chunk:
                        check_whole(resp)
                        return
                    total += len(chunk)
                    if total > source.max_bytes:
                        raise FetchError("download exceeds max_bytes")
                    f.write(chunk)
        except FetchError:
            raise
        except urllib.error.HTTPError as e:
            e.close()  # an error is a response too: left open, Python warns on stderr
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


def main(argv=None, sleep=time.sleep, deadline=DEADLINE, now=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--sources", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--allow-insecure-localhost", action="store_true")
    ap.add_argument("--upstream-out", help="write the upstream date of each danger source here (Plan 5c FP-2)")
    ap.add_argument("--previous-counts", help="the previous release's source-counts.json (fallback dates)")
    ap.add_argument("--holds-out", help="write every hold of this run here, one <id>:<reason> per line (Plan 5c "
                                        "FP-3), and go on; without it a held source fails the run")
    ap.add_argument("--popularity-env", help="append POPULARITY=<path> and POPULARITY_MONTH=<AAAA-MM> of the popularity "
                                             "source here (Plan 5c FP-2 Step 6; the workflow passes $GITHUB_ENV)")
    ap.add_argument("--previous-manifest", help="the previous release's manifest.json, already verified")
    ap.add_argument("--previous-sources", help="the lines of its build.out (plan_publish.py sources)")
    args = ap.parse_args(argv)
    if bool(args.previous_manifest) != bool(args.previous_sources):
        ap.error("--previous-manifest and --previous-sources go together")
    now = now or datetime.datetime.now(datetime.timezone.utc)
    out = Path(args.out)
    try:
        sources = load_sources(args.sources, args.allow_insecure_localhost)
        by_id = {e["id"]: e for e in load_entries(args.sources)}
        previous = read_previous(args.previous_manifest, args.previous_sources, by_id.values()) \
            if args.previous_manifest else None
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
            popularity_env = []
            held = {}
            for s in sources:
                current = s.id
                if s.popularity:
                    p, month = fetch_popularity(s, out, opener, os.environ.get("GITHUB_TOKEN"), sleep=sleep,
                                                deadline=deadline)
                    print("%s ok bytes=%d month=%s" % (s.id, p.stat().st_size, month))
                    popularity_env = ["POPULARITY=%s\n" % p.resolve(), "POPULARITY_MONTH=%s\n" % month]
                    continue
                try:
                    p = fetch(s, out, opener, sleep=sleep, deadline=deadline)
                except FetchError:
                    down = by_id[s.id], by_id.values(), previous
                    if not (args.holds_out and (may_be_held(*down, now) or may_be_kept(*down))):
                        raise
                    held[s.id] = "unreachable"
                    continue
                # With holds, a source without this line would tell the log which hold is of its download.
                if not args.holds_out:
                    print("%s ok bytes=%d" % (s.id, p.stat().st_size))
            for s in sources:
                if s.names_from is None or s.id in held:
                    continue
                current = s.id + " app names"
                try:
                    # No line about the names file, read or not, so the log never tells a hold apart.
                    fetch_app_names(s, out, opener, sleep=sleep, deadline=deadline)
                except FetchError as e:
                    if not args.holds_out:
                        raise
                    held[s.id] = "exclude_unreadable"
            if args.upstream_out:
                current = "upstream dates"
                fetched, dated = write_upstream(args.sources, args.upstream_out, args.previous_counts,
                                                api_fetcher(opener, os.environ.get("GITHUB_TOKEN")),
                                                now.date(), held_ok=bool(args.holds_out), unreachable=frozenset(held))
                for sid, day in sorted(fetched.items()):
                    print("%s upstream_changed_at=%s" % (sid, day if day == "no_date" else day.isoformat()))
                for sid, reason in dated.items():
                    held.setdefault(sid, reason)
            if args.popularity_env and popularity_env:
                current = "popularity env"
                with open(args.popularity_env, "a", encoding="utf-8") as f:
                    f.write("".join(popularity_env))
            if args.holds_out:
                current = "holds"
                Path(args.holds_out).write_text("".join("%s:%s\n" % kv for kv in sorted(held.items())),
                                                encoding="utf-8")
                # Nothing printed: the reasons are only in --holds-out, which the CI neither
                # uploads nor prints, and the build alone names each held source (counsel's T-HOLD-LOG), once and
                # the same whatever the reason, so no line here tells which holds came from this fetch.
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
