#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""Download the approved blocklist sources listed in sources.json.

Writes <out>/<id> for every source (zip archives are unpacked to one text file).
Exit 0 if all sources were fetched, 1 otherwise; on failure every file written by
this run is removed. Standard library only. Never prints URLs, queries or secrets.
"""
import argparse
import fnmatch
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
OPTIONAL = {"members", "exclude", "column", "max_skipped_ratio", "min_entries", "attribution_url"}
# Fields that must be non-empty strings (id is checked against ID_RE, url and column on their own).
STRINGS = {"kind", "format", "url", "name", "license", "legal"}
U64_MAX = (1 << 64) - 1
COLUMN_MAX_BYTES = 64
ID_RE = re.compile(r"^[a-z0-9-]{1,32}$")
# The one URL the Public Suffix List is downloaded from (dictamen 2026-12-11-ampliacion-de-fuentes §3.4; never a
# mirror or a crate): a source of kind "psl" with any other URL is refused.
PSL_URL = "https://publicsuffix.org/list/public_suffix_list.dat"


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
    out, seen, excludes = [], set(), []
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
        excludes.append((sid, exclude))
        out.append(Source(sid, url, raw["archive"], members, mb))
    # Every excluded id is another source of this file (downloaded too, so the
    # build can subtract it).
    for sid, exclude in excludes:
        if any(e not in seen for e in exclude):
            raise FetchError("source %s: exclude names an unknown source" % sid)
    return out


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
