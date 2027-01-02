#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""Publish the built and signed lists to the `lists-current` GitHub release.

Input --dir holds manifest.json, manifest.sig, build.out (the build's per-source report, stamped with
the manifest's sha256 by plan_publish.py stamp, read by the next run for --previous-sources), the list
files the manifest references and, for each list whose output licence is copyleft (output_licence), its source
asset source-<kind>-<16 hex>.tar.gz (written by `publish_lists.py sources` in the build job); --notice (default: the
repository's NOTICE) is attached as NOTICE.txt, and list-licences.json (the output licence of each list and its
source asset; information, not signed) is written from the manifest.
Before any write, --expect-live (the sha256 of the live manifest.json the build saw, or none) must still
match the release, or this run's own manifest must be live; otherwise «stale run».
Order: (1) create the release if missing, (2) upload new list files and source assets (a published source asset
with the same contents but for BUILD.json is kept), then NOTICE.txt if it changed, (3) replace build.out, then the
signature, then the manifest, each upload right after its delete; then list-licences.json if it changed and the
release notes if they changed (they describe the new lists, so never before their manifest), (4) delete list files referenced by neither the new manifest nor the
previous one given as --previous-manifest (the manifest korin verified in this run), and the source assets of the
list files that go; without it, nothing is deleted. Reads GITHUB_TOKEN from the environment; the token is never
printed.

`publish_lists.py sources --dir <out> --downloads <dir> --sources data/sources.json --own data/lists --korin-version
<v> --commit <sha>` (build job, before anything leaves it) writes into <out> the source asset of each copyleft list of
<out>/manifest.json: entries-<kind>.txt (the list's own entries, checked against every value of the compiled file),
the downloaded files of its copyleft sources and BUILD.json; it prints names and counts only, never an entry.
Exit 0 on success, 1 on any failure. Standard library only.
"""
import argparse
import datetime
import gzip
import hashlib
import http.client
import io
import json
import os
import re
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

import carry_lists
import plan_publish
import strict_json

TAG = "lists-current"
BUILD_OUT = plan_publish.BUILD_OUT
MANIFEST = "manifest.json"
SIGNATURE = "manifest.sig"
NOTICE_ASSET = "NOTICE.txt"
DEFAULT_NOTICE = Path(__file__).resolve().parent.parent / "NOTICE"
API_BASE = "https://api.github.com"
UPLOAD_BASE = "https://uploads.github.com"
TIMEOUT = 120
ATTEMPTS = 3
USER_AGENT = "EgtKorin-lists"
REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
# The list kinds of the signed manifest this version knows (docs/formats.md): the blocking ones and, since Plan 5c
# Task 11, the caution kinds of the link checker (shorteners, hosting, psl); and `stalkerware`, a list of its own. A
# manifest entry of any other kind is ignored whole.
LIST_KINDS = ("ads", "trackers", "phishing", "malware", "hashes", "shorteners", "hosting", "psl", "stalkerware")
# <kind>-<16 hex>.kfl|.khs|.kps (docs/formats.md); also the only names step 4 may delete. Which extension goes with
# which kind is korin's to check (`korin manifest check`), but for `stalkerware`, which is only ever KHS1.
FILE_RE = re.compile(r"^(?!stalkerware-[0-9a-f]{16}\.(?!khs$))(%s)-[0-9a-f]{16}\.(kfl|khs|kps)$" % "|".join(LIST_KINDS))
SHA_RE = re.compile(r"^[0-9a-f]{64}$")
# The source asset of a copyleft list (Plan 5c Task 13): its kind and the 16 hex of its list file, so it goes when that
# list file goes (step 4). Also the only source names step 4 may delete.
SOURCE_RE = re.compile(r"^source-([a-z]{1,16})-([0-9a-f]{16})\.tar\.gz$")
LIST_LICENCES = "list-licences.json"
# Plan 5c Task FP-2: the upstream date of each danger source (fetch_sources.py --upstream-out, copied into --dir as
# upstream.json) is published as source-counts.json; the next run reads it when a date lookup fails (decision (d)).
UPSTREAM = "upstream.json"
SOURCE_COUNTS = "source-counts.json"
DANGER_KINDS = ("phishing", "malware")  # the kinds whose sources fetch_sources.py dates (--upstream-out)
# The last line of `korin lists build`'s report: only a build that ran every rule of the false-positive control says
# `publishable true` (a --popularity-pending build says `publishable false`; decision (a) of the plan's notes).
PUBLISHABLE_LINE = "publishable true"
NOT_PUBLISHABLE = ("build.out does not say `publishable true` (a build without rule 5, --popularity-pending, or an "
                   "older report): nothing is published")
KORIN_VERSION_RE = re.compile(r"^[\x21-\x7e][\x20-\x7e]{0,99}$")
COMMIT_RE = re.compile(r"^[0-9a-f]{40}(?:[0-9a-f]{24})?$")


CC_BY_SENTENCE = ("Lists are modified versions of the listed sources (normalised, deduplicated, filtered and "
                  "merged); see NOTICE.")
CC_BY_LICENCE = "CC-BY-4.0"


def manifest_licences(manifest):
    """The `license` of every lists[].sources[] entry of a parsed manifest (anything malformed adds nothing)."""
    found = set()
    lists = manifest.get("lists") if isinstance(manifest, dict) else None
    for item in lists if isinstance(lists, list) else ():
        sources = item.get("sources") if isinstance(item, dict) else None
        for source in sources if isinstance(sources, list) else ():
            licence = source.get("license") if isinstance(source, dict) else None
            if isinstance(licence, str):
                found.add(licence)
    return frozenset(found)


# Counsel's note for a publication without a malware list, literal: both paragraphs, ES and EN, each on one line. Not
# one character may change without counsel reading it again; test_publish_lists.py holds the same literal. It goes in
# the notes of every publication whose manifest has no malware list, and of no other.
MALWARE_WITHDRAWAL_NOTE = (
    "**Lista `malware`.** Esta publicación no incluye una lista de la categoría `malware`, y la app lo indica. "
    "Que una categoría no tenga lista no es una valoración de ninguna fuente, de quienes la mantienen ni de "
    "ningún dominio. La publicación incluye la lista de `phishing` (CERT Polska Warning List)."
    "\n\n"
    "**`malware` list.** This publication does not include a list for the `malware` category, and the app says "
    "so. A category without a list is not an assessment of any source, of its maintainers or of any domain. "
    "The publication includes the `phishing` list (CERT Polska Warning List)."
)
# The variant of the note when the phishing list is withheld: its last sentence gives way to a pointer to the
# paragraph below; the rest is the note above, letter by letter. Counsel's literal as well.
MALWARE_WITHDRAWAL_NOTE_NO_PHISHING = (
    "**Lista `malware`.** Esta publicación no incluye una lista de la categoría `malware`, y la app lo indica. "
    "Que una categoría no tenga lista no es una valoración de ninguna fuente, de quienes la mantienen ni de "
    "ningún dominio. Esta publicación tampoco incluye la lista de `phishing` (ver más abajo)."
    "\n\n"
    "**`malware` list.** This publication does not include a list for the `malware` category, and the app says "
    "so. A category without a list is not an assessment of any source, of its maintainers or of any domain. "
    "This publication does not include the `phishing` list either (see below)."
)
# Counsel's texts for FP-3 (2026-12-20), literal: not one character may change without counsel reading them again.
# §1: one text for every reason, so that no reason can be read from it (condition (a): the reason is in no public
# text). T-HOLD-3, T-HOLD-1, T-HOLD-2 and T-HOLD-LOG.
HOLD_NOTE_HEADER = "Not included in this publication:"
HOLD_SOURCE_LINE = "- source %s: not used in this publication"
HOLD_NOTE_SENTENCE = (
    "Sources and lists are left out of a publication under the project's own publication rules. Leaving one out "
    "is not an assessment of the source, of its maintainers or of its data, and says nothing about any particular "
    "entry.")
HOLD_LOG_LINE = ("source %s: not used in this publication (project publication rules; not an assessment of the "
                 "source or its data)")
# §2, T-WITHHELD-1 (condition (d): true only because the same run deletes the kind's files from the live release;
# condition (e): the copy the app of FP-7 keeps, and its 7 days, counsel's opinion on lot 5c
# point 9 (a): the app's stale threshold `ListsAge.STALE_AFTER_SECONDS`, tied by ListsUpdaterTest; if it changes, the
# text goes back to counsel).
WITHHELD_KIND_LINE = (
    "- list %(kind)s: not included in this publication. The previous %(kind)s list is no longer offered for "
    "download here; a device that already has one may keep using the copy it downloaded for up to 7 days after "
    "that copy's date. A later publication may include the list again.")
# A list published without an important part (the manifest's `incomplete`). Counsel's words, literal: no amount, no
# reason, and no tie to a source: on its own before HOLD_NOTE_HEADER, since the list is included; HOLD_NOTE_SENTENCE
# closes both.
INCOMPLETE_KIND_LINE = ("- list %(kind)s: published incomplete. It may miss entries that another version of the list "
                        "includes.")
# A list kept from an earlier publication (`carried`): its own date, and nothing of why.
KEPT_KIND_LINE = "- list %(kind)s: the one published on %(date)s, unchanged."
# Its phishing sentence names CERT Polska alone: a manifest without malware whose phishing list is not exactly
# these sources (for example with et-open-phishing active) fails the publication until the text is adjusted and the
# lawyer has read it again (§6.4, the lawyer's note under it).
WITHDRAWAL_PHISHING_URLS = frozenset({"https://hole.cert.pl/domains/v2/domains.txt"})


def manifest_list_sources(manifest):
    """{list id: [source url, ...]} of a parsed manifest (anything malformed adds nothing)."""
    found = {}
    lists = manifest.get("lists") if isinstance(manifest, dict) else None
    for item in lists if isinstance(lists, list) else ():
        lid = item.get("id") if isinstance(item, dict) else None
        if not isinstance(lid, str):
            continue
        sources = item.get("sources")
        found.setdefault(lid, []).extend(
            s.get("url") for s in (sources if isinstance(sources, list) else ()) if isinstance(s, dict))
    return found


def release_body(repo, licences=frozenset(), withdrawal=False, lists=(), date=None):
    """Release notes: attribution pointers for people who download only the release assets.

    With a CC-BY-4.0 source among `licences` the notes also say that the lists are modified versions (CC-BY-4.0
    asks to indicate changes); with `lists` (list_rows) they name the output licence of each list and its source
    asset, then the modification sentence of each copyleft licence among them, dated `date`; with `withdrawal` they
    end with MALWARE_WITHDRAWAL_NOTE (or with `withdrawal` itself when it is a text: its variant). Without any, the
    text is exactly the one this release has always had.
    """
    base = "https://github.com/%s/blob/main" % repo
    body = ("Signed EgtKorin lists (automatic). Not an app release.\n\n"
            "The lists derive from third-party sources, each under its own licence. "
            "Attribution and licence notices: %s/NOTICE (also attached here as %s). "
            "Source-by-source licence review: %s/docs/legal/fuentes-de-datos.md" % (base, NOTICE_ASSET, base))
    if CC_BY_LICENCE in licences:
        body += "\n\n" + CC_BY_SENTENCE
    if lists:
        body += "\n\nLicence of each list:"
        for kind, name, licence, source in lists:
            body += "\n- %s (%s): %s" % (kind, name, licence)
            if source is not None:
                body += "; source attached as %s" % source
        for licence in sorted({row[2] for row in lists} & COPYLEFT_OUTPUT):
            body += "\n\n" + modification_sentence(licence, date)
    if withdrawal:
        body += "\n\n" + (withdrawal if isinstance(withdrawal, str) else MALWARE_WITHDRAWAL_NOTE)
    return body


class PublishError(Exception):
    """Publishing failed. The message never holds the token or request headers."""


# --- Licence of each compiled list (Plan 5c Task 13; docs/legal/fuentes-de-datos.md §10.8) -------------------------

# Source licences whose data the project compiles under Apache-2.0, with each source's notice in NOTICE (M-9b). The
# CERT Polska list is used under its data usage policy, which needs no notice (check_notice_covers.NO_NOTICE_LICENCES).
PERMISSIVE_SOURCES = frozenset({"MIT", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "ISC", "CC0-1.0", "Unlicense",
                                "CC-BY-4.0", "LicenseRef-CERT-Polska-Warning-List"})
GPL_SOURCES = frozenset({"GPL-3.0-only", "GPL-3.0-or-later"})
# Source licences whose downloaded files go into the source asset.
COPYLEFT_SOURCES = GPL_SOURCES | {"CC-BY-SA-4.0", "MPL-2.0"}
# Output licences that need the source asset in the same release (GPLv3 §6(d); CC BY-SA 4.0 §3(b); MPL-2.0 §3.2).
COPYLEFT_OUTPUT = frozenset({"CC-BY-SA-4.0", "GPL-3.0-only", "MPL-2.0"})
PSL_KIND = "psl"


def output_licence(source_licences, kind):
    """The licence a compiled list of `kind` is published under, from the licences of its sources (table of §5):
    permissive only (or none) -> Apache-2.0; any GPL-3.0(-or-later) -> GPL-3.0-only; CC-BY-SA-4.0 and no GPL ->
    CC-BY-SA-4.0; MPL-2.0 only as the `psl` list, alone (a separate file, never merged). ValueError for anything else:
    an unknown licence, CC BY-SA 3.0 or earlier, NC or ND, MPL-2.0 in another kind, or `psl` from other data."""
    licences = set(source_licences)
    unknown = sorted(repr(x) for x in licences if x not in PERMISSIVE_SOURCES | COPYLEFT_SOURCES)
    if unknown:
        raise ValueError("list %s: licence %s is not in the table of output licences" % (kind, ", ".join(unknown)))
    if kind == PSL_KIND or "MPL-2.0" in licences:
        if kind != PSL_KIND or licences != {"MPL-2.0"}:
            raise ValueError("list %s: MPL-2.0 data is only the psl list, alone (never merged)" % kind)
        return "MPL-2.0"
    if licences & GPL_SOURCES:
        return "GPL-3.0-only"
    if "CC-BY-SA-4.0" in licences:
        return "CC-BY-SA-4.0"
    return "Apache-2.0"


# The modification sentences of §10.8 of docs/legal/fuentes-de-datos.md, literal (test_publish_lists.py compares them
# with it); AAAA-MM-DD is the publication date. They go in the release notes and in BUILD.json of the source asset.
MODIFICATION_SENTENCES = {
    "CC-BY-SA-4.0": (
        "Lists are modified versions of the listed sources (normalised, deduplicated, filtered and merged) by "
        "EgtKorin, published on AAAA-MM-DD; see NOTICE. Lists that include CC BY-SA 4.0 data are licensed under "
        "CC BY-SA 4.0 (https://creativecommons.org/licenses/by-sa/4.0/); their source (the list as text, the "
        "downloaded files of its copyleft sources, and BUILD.json, which gives the commit of "
        "https://github.com/Egt17baa/EgtKorin that holds the build scripts and the project's own data) is attached "
        "to this release."),
    "GPL-3.0-only": (
        "Lists are modified versions of the listed sources (normalised, deduplicated, filtered and merged) by "
        "EgtKorin, published on AAAA-MM-DD; see NOTICE. Lists that include GPL data are licensed under the GNU "
        "General Public License, version 3 only (https://www.gnu.org/licenses/gpl-3.0.html); their Corresponding "
        "Source (the list as text, the downloaded files of its copyleft sources, and BUILD.json, which gives the "
        "commit of https://github.com/Egt17baa/EgtKorin that holds the build scripts and the project's own data) is "
        "attached to this release."),
    "MPL-2.0": (
        "This file is the Public Suffix List (https://publicsuffix.org/), Mozilla Foundation and contributors, "
        "licensed under the Mozilla Public License 2.0 (https://mozilla.org/MPL/2.0/). Modified by EgtKorin on "
        "AAAA-MM-DD: the comment lines of the list body (section notes and contributors' names and e-mail "
        "addresses) were removed and the list was converted to the EgtKorin format; the licence notice at the top "
        "of the original file is kept unchanged in this file. Its Source Code Form is attached to this release."),
}
_DATE_RE = re.compile(r"^([0-9]{4}-[0-9]{2}-[0-9]{2})T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$")


def publication_date(manifest):
    """YYYY-MM-DD of the manifest's generated_at, or PublishError."""
    at = manifest.get("generated_at") if isinstance(manifest, dict) else None
    m = _DATE_RE.match(at) if isinstance(at, str) else None
    try:
        if m is None:
            raise ValueError
        datetime.date.fromisoformat(m.group(1))
    except ValueError:
        raise PublishError("%s: generated_at is not a valid UTC time" % MANIFEST)
    return m.group(1)


def modification_sentence(licence, date):
    return MODIFICATION_SENTENCES[licence].replace("AAAA-MM-DD", date)


def source_asset_name(list_file):
    """source-<kind>-<16 hex>.tar.gz of a list file <kind>-<16 hex>.<ext>."""
    stem = list_file.rsplit(".", 1)[0]
    kind, _, hexa = stem.rpartition("-")
    return "source-%s-%s.tar.gz" % (kind, hexa)


def list_rows(manifest):
    """[(kind, file, output licence, source asset name or None)] of a parsed manifest, in its order. PublishError if
    a list is malformed, a kind repeats, or its licences are outside the table."""
    rows, kinds = [], set()
    lists = manifest.get("lists") if isinstance(manifest, dict) else None
    for item in lists if isinstance(lists, list) else ():
        kind, name = (item.get("kind"), item.get("file")) if isinstance(item, dict) else (None, None)
        sources = item.get("sources") if isinstance(item, dict) else None
        if not isinstance(kind, str) or not isinstance(name, str) or not isinstance(sources, list) or kind in kinds:
            raise PublishError("%s: every list needs a kind of its own, a file and sources" % MANIFEST)
        kinds.add(kind)
        licences = {s.get("license") if isinstance(s, dict) else None for s in sources}
        try:
            licence = output_licence(licences, kind)
        except ValueError as e:
            raise PublishError("%s; nothing published" % e)
        rows.append((kind, name, licence, source_asset_name(name) if licence in COPYLEFT_OUTPUT else None))
    return rows


def list_licences_json(rows, bundles):
    """list-licences.json: per kind, its list file, output licence and source asset (name and SHA-256) or null."""
    doc = {"format": 1, "lists": {}}
    for kind, name, licence, source in rows:
        doc["lists"][kind] = {"file": name, "license": licence,
                              "source": None if source is None else {"name": source,
                                                                     "sha256": hashlib.sha256(bundles[source]).hexdigest()}}
    return (json.dumps(doc, indent=2, sort_keys=True, ensure_ascii=True) + "\n").encode()


# --- Source asset of a copyleft list -------------------------------------------------------------------------------

BUILD_JSON = "BUILD.json"


def source_bundle(kind, inputs, build_info):
    """A deterministic tar.gz of `inputs` (each by its file name; entries-<kind>.txt among them) and BUILD.json (from
    build_info): members sorted by name, mtime 0, owner 0 with no names, mode 0644, gzip header without time or name.
    ValueError if entries-<kind>.txt is missing or two members share a name."""
    entries = "entries-%s.txt" % kind
    members = {BUILD_JSON: (json.dumps(build_info, indent=2, sort_keys=True, ensure_ascii=True) + "\n").encode()}
    for path in inputs:
        path = Path(path)
        if path.name in members:
            raise ValueError("two members of the source asset are named %s" % path.name)
        members[path.name] = path.read_bytes()
    if entries not in members:
        raise ValueError("the source asset of %s needs %s" % (kind, entries))
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.USTAR_FORMAT) as tf:
        for name in sorted(members):
            info = tarfile.TarInfo(name)
            info.size, info.mtime, info.mode = len(members[name]), 0, 0o644
            info.uid = info.gid = 0
            info.uname = info.gname = ""
            tf.addfile(info, io.BytesIO(members[name]))
    out = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=out, mtime=0) as gz:
        gz.write(raw.getvalue())
    return out.getvalue()


def check_bundle(kind, data, listed=None):
    """PublishError unless `data` is a readable tar.gz with entries-<kind>.txt and BUILD.json; with `listed`, the bytes
    of the compiled list, also unless that text is exactly its entries."""
    entries = b""
    try:
        # Whole first, to its checksum: tarfile stops reading before the end.
        with tarfile.open(fileobj=io.BytesIO(gzip.decompress(data)), mode="r:") as tf:
            names = {m.name for m in tf.getmembers() if m.isfile()}
            if "entries-%s.txt" % kind in names:
                entries = tf.extractfile("entries-%s.txt" % kind).read()
    except (tarfile.TarError, OSError, EOFError, zlib_error()):
        raise PublishError("source-%s: the source asset is not a readable tar.gz" % kind)
    if not {"entries-%s.txt" % kind, BUILD_JSON} <= names:
        raise PublishError("source-%s: the source asset lacks entries-%s.txt or %s" % (kind, kind, BUILD_JSON))
    if listed is None:
        return
    try:
        text = entries.decode("utf-8")
        same = entries_text(listed, [text]) == text
    except ValueError:
        same = False
    if not same:
        raise PublishError("source-%s: the source asset is not of that list" % kind)


def bundle_contents(data):
    """{member name: bytes} of a source asset without BUILD.json (whose dates and commit change on every build), or
    None if it is not a readable tar.gz: two bundles with the same contents are the same source of the same list."""
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tf:
            return {m.name: tf.extractfile(m).read() for m in tf.getmembers() if m.isfile() and m.name != BUILD_JSON}
    except (tarfile.TarError, OSError, EOFError, zlib_error()):
        return None


def zlib_error():
    import zlib
    return zlib.error


_M64 = (1 << 64) - 1


def _rotl(x, b):
    return ((x << b) | (x >> (64 - b))) & _M64


def siphash24(key, msg):
    """SipHash-2-4 of `msg` under the 16-byte `key` (k0 = key[:8], k1 = key[8:], little-endian), as in KFL2."""
    k0, k1 = int.from_bytes(key[:8], "little"), int.from_bytes(key[8:16], "little")
    v0, v1, v2, v3 = k0 ^ 0x736f6d6570736575, k1 ^ 0x646f72616e646f6d, k0 ^ 0x6c7967656e657261, k1 ^ 0x7465646279746573

    def rounds(n):
        nonlocal v0, v1, v2, v3
        for _ in range(n):
            v0 = (v0 + v1) & _M64
            v1 = _rotl(v1, 13) ^ v0
            v0 = _rotl(v0, 32)
            v2 = (v2 + v3) & _M64
            v3 = _rotl(v3, 16) ^ v2
            v0 = (v0 + v3) & _M64
            v3 = _rotl(v3, 21) ^ v0
            v2 = (v2 + v1) & _M64
            v1 = _rotl(v1, 17) ^ v2
            v2 = _rotl(v2, 32)

    end = len(msg) - len(msg) % 8
    for i in range(0, end, 8):
        m = int.from_bytes(msg[i:i + 8], "little")
        v3 ^= m
        rounds(2)
        v0 ^= m
    b = ((len(msg) & 0xff) << 56) | int.from_bytes(msg[end:], "little")
    v3 ^= b
    rounds(2)
    v0 ^= b
    v2 ^= 0xff
    rounds(4)
    return v0 ^ v1 ^ v2 ^ v3


_TOKEN = re.compile(r"[A-Za-z0-9_.-]+")
_LABEL = re.compile(r"^[a-z0-9_-]{1,63}$")


def _normalised(token):
    """A token as a KFL2 entry name (docs/formats.md, «Valor de cada entrada»), or None."""
    name = token.lower()
    if name.endswith("."):
        name = name[:-1]
    if not name or len(name) > 253 or not all(_LABEL.match(label) for label in name.split(".")):
        return None
    return name


def entries_text(list_bytes, texts):
    """The entries of a compiled list as text, one per line, sorted: a KFL2 list's names (`name` exact, `||name^`
    suffix), found among the tokens of `texts` (the inputs it was built from) and checked against every value of the
    file; a KHS1 list's hashes in hex; a KPS1 list's rules. ValueError if the file is malformed or one of its entries
    is not among the inputs (never a partial text)."""
    data = bytes(list_bytes)
    if data[:4] == b"KPS1":
        lines = data.decode("ascii").split("\n")
        if lines[0] != "KPS1" or lines[-1] != "" or len(lines) < 3:
            raise ValueError("malformed KPS1 list")
        return "".join(line + "\n" for line in lines[1:-1])
    if data[:4] == b"KHS1":
        if len(data) < 12:
            raise ValueError("malformed KHS1 list")
        count = int.from_bytes(data[8:12], "little")
        if len(data) != 12 + 32 * count:
            raise ValueError("malformed KHS1 list")
        return "".join(data[12 + 32 * i:44 + 32 * i].hex() + "\n" for i in range(count))
    if data[:4] != b"KFL2" or len(data) < 36:
        raise ValueError("not a KFL2, KHS1 or KPS1 list")
    count = int.from_bytes(data[8:12], "little")
    if len(data) != 36 + 8 * count:
        raise ValueError("malformed KFL2 list")
    key = data[12:28]
    values = {int.from_bytes(data[36 + 8 * i:44 + 8 * i], "little") for i in range(count)}
    found = {}
    for text in texts:
        for token in _TOKEN.findall(text):
            name = _normalised(token)
            if name is None or name in found:
                continue
            h = siphash24(key, name.encode("ascii")) & ~1 & _M64
            forms = [form for form, v in (("%s", h), ("||%s^", h | 1)) if v in values]
            found[name] = forms
    lines = sorted((name, form % name) for name, forms in found.items() for form in forms)
    if len(lines) != len(values):
        raise ValueError("%d entries of the list are not among its inputs" % (len(values) - len(lines)))
    return "".join(line + "\n" for _, line in lines)


def _utc(ts):
    return datetime.datetime.fromtimestamp(int(ts), datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def manifest_source_names(item):
    """{(name, url)} of the sources of one list of the manifest."""
    return {(s.get("name"), s.get("url")) for s in item["sources"] if isinstance(s, dict)}


def make_sources(directory, downloads, sources_path, own, korin_version, commit, out=print):
    """Write into `directory` the source asset of each copyleft list of its manifest.json; returns their names. Only
    of the sources the manifest names for the list: one held today gave it nothing, and may have no download.
    That of a list kept from an earlier publication is the one it had, already there. PublishError (and nothing written)
    on any problem."""
    d, downloads, own = Path(directory), Path(downloads), Path(own)
    manifest = read_manifest((d / MANIFEST).read_bytes())
    try:
        sources = strict_json.loads(Path(sources_path).read_bytes())["sources"]
    except (OSError, ValueError, KeyError, TypeError):
        raise PublishError("cannot read the sources file")
    date, kept = None, [i.get("kind") for i in manifest.get("carried", []) if isinstance(i, dict)]
    written = {}
    for kind, name, licence, source in list_rows(manifest):
        if source is None:
            continue
        if kind in kept:
            if not (d / source).is_file():
                raise PublishError("%s: a kept list without its source asset" % name)
            continue
        date = date or publication_date(manifest)
        named = next(manifest_source_names(i) for i in manifest["lists"] if i["kind"] == kind)
        mine = [s for s in sources if isinstance(s, dict) and s.get("kind") == kind
                and (s.get("name"), s.get("url")) in named]
        try:
            texts, rows, included = [], [], []
            for s in mine:
                path = downloads / s["id"]
                raw = path.read_bytes()
                texts.append(raw.decode("utf-8", "replace"))
                copyleft = s.get("license") in COPYLEFT_SOURCES
                if copyleft:
                    included.append(path)
                rows.append({"id": s["id"], "url": s["url"], "license": s.get("license"),
                             "sha256": hashlib.sha256(raw).hexdigest(), "size": len(raw),
                             "fetched_at": _utc(path.stat().st_mtime), "included": copyleft})
            own_file = own / ("%s.txt" % kind)
            if own_file.is_file():
                texts.append(own_file.read_text(encoding="utf-8"))
            text = entries_text((d / name).read_bytes(), texts)
        except (OSError, KeyError, ValueError, UnicodeDecodeError) as e:
            raise PublishError("%s: cannot write its source asset (%s)" % (name, e if isinstance(e, ValueError)
                                                                           else type(e).__name__))
        info = {"kind": kind, "list": name, "licence": licence, "modification": modification_sentence(licence, date),
                "generated_at": manifest.get("generated_at"), "korin": korin_version, "commit": commit,
                "sources": sorted(rows, key=lambda r: r["id"])}
        with tempfile.TemporaryDirectory() as tmp:
            entries = Path(tmp) / ("entries-%s.txt" % kind)
            entries.write_text(text, encoding="utf-8")
            try:
                written[source] = source_bundle(kind, [entries] + included, info)
            except ValueError as e:
                raise PublishError("%s: %s" % (name, e))
        out("%s entries=%d files=%d" % (source, text.count("\n"), len(included)))
    for source, data in written.items():
        (d / source).write_bytes(data)
    return sorted(written)


HOLD_LINE = re.compile(r"held ([a-z0-9-]{1,32})")
WITHHELD_LINE = re.compile(r"kind_withheld ([a-z]{1,16}) held=[a-z0-9,-]+ entries=[0-9]+ floor=[0-9]+")
# ` filtered=<k>`: the well-formed rules an adblock or suricata-et source's policy left out (Plan 5c Task 12),
# kept in source-counts.json next to "entries"; never in the skipped ratio.
# ` not_reviewed=<k>`: the rows of kind `stalkerware` whose app nobody has looked at; it stays in the report.
BUILD_SOURCE_LINE = re.compile(r"source ([a-z0-9-]{1,32}) entries=([0-9]+) skipped=[0-9]+"
                               r"(?: filtered=([0-9]+)| not_reviewed=[0-9]+)?")
HELD_BASELINE_LINE = re.compile(r"held-baseline ([a-z0-9-]{1,32}) entries=([0-9]+)")
# Plan 5c Task FP-5c (docs/formats.md, «Recuentos de la regla 7»; shared vectors scripts/testdata/retirada_counts.tsv):
# the three rule-7 lines of the build's report, written at the first level of source-counts.json. Totals and one
# date, never a name.
RETIRADA_FIELDS = ("retirada_lines", "retirada_relisted", "retirada_relisted_since")
RETIRADA_LINE = re.compile(r"(retirada_lines|retirada_relisted) (0|[1-9][0-9]{0,9})|"
                           r"(retirada_relisted_since) (none|[0-9]{4}-[0-9]{2}-[0-9]{2})")
NO_GROWTH_BASELINE = "growth-baseline none"


def holds_of(build_out):
    """(held ids, withheld kinds, whether the growth alarm had no previous counts) from the report of
    `korin lists build` (plan 5c Task FP-3: `held <id>`, `kind_withheld <kind> ...`, `growth-baseline none`). Ids
    and kinds only: the report never names a domain nor why a source is held (counsel's T-HOLD-RAW)."""
    lines = build_out.decode("utf-8", "replace").split("\n") if isinstance(build_out, bytes) else \
        (build_out or "").split("\n")
    held = [m.group(1) for m in map(HOLD_LINE.fullmatch, lines) if m]
    withheld = [m.group(1) for m in map(WITHHELD_LINE.fullmatch, lines) if m]
    return held, withheld, NO_GROWTH_BASELINE in lines


def hold_log_line(sid):
    """Counsel's T-HOLD-LOG: the one public line on a held source (run summary, Actions log, daily issue)."""
    return HOLD_LOG_LINE % sid


def holds_note(build_out, withheld=(), incomplete=()):
    """The paragraphs of the release notes on this publication's holds (plan 5c Task FP-3;
counsel's texts for FP-3, §1-§2): each kind of the manifest's `incomplete` (INCOMPLETE_KIND_LINE); under T-HOLD-3, each
    held source (T-HOLD-1, the same for every reason) and each kind of the manifest's `withheld` (T-WITHHELD-1: the same
    run deletes its files from the live release); then T-HOLD-2 once; and apart, whether the growth alarm had only its
    absolute cap. Empty without any."""
    held, _, no_baseline = holds_of(build_out)
    lines = [HOLD_SOURCE_LINE % sid for sid in held] + [WITHHELD_KIND_LINE % {"kind": k} for k in withheld]
    parts = ["\n".join(INCOMPLETE_KIND_LINE % {"kind": k} for k in incomplete)] if incomplete else []
    if lines:
        parts.append(HOLD_NOTE_HEADER + "\n" + "\n".join(lines))
    if parts:
        parts.append(HOLD_NOTE_SENTENCE)
    if no_baseline:
        parts.append("- growth alarm: no previous source counts; only the absolute cap of each source applied")
    return "\n\n".join(parts)


# Plan 5c Task FP-4: the lines scripts/check_live_release.py adds to the build's report when a
# danger list of the previous publication blocked a reference name; kind, rule and truncated hash, never the name.
LIVE_HIT_LINE = re.compile(r"live-release-hit (phishing|malware) rule=(1|3|5|canary) sha256=([0-9a-f]{12})")
LIVE_NOTE_HEADER = ("Check of the previous publication at the start of this run: its lists below blocked a name the "
                    "project's publication rules keep out of them; this publication replaces or removes those lists. Each "
                    "match as list, rule and the first 12 hex of the name's SHA-256 (the name is not published):")


def live_note(build_out):
    """The paragraph of the release notes on the live check's matches (empty without any)."""
    lines = build_out.decode("utf-8", "replace").split("\n") if isinstance(build_out, bytes) else \
        (build_out or "").split("\n")
    hits = [m.groups() for m in map(LIVE_HIT_LINE.fullmatch, lines) if m]
    if not hits:
        return ""
    return LIVE_NOTE_HEADER + "\n" + "\n".join("- %s rule=%s sha256=%s" % h for h in hits)


def kept_note(manifest):
    """The paragraph of the release notes on the lists kept from an earlier publication (empty without any)."""
    try:
        carried = carry_lists.carried_dates(manifest)
    except ValueError:
        raise PublishError("%s: carried is malformed; nothing published" % MANIFEST)
    return "\n".join(KEPT_KIND_LINE % {"kind": k, "date": at[:10]} for k, at in carried.items())


def manifest_withheld(manifest, field="withheld"):
    """The kinds a parsed manifest names in `withheld` (plan 5c Task FP-3), or in `field`; anything malformed adds
    nothing."""
    w = manifest.get(field) if isinstance(manifest, dict) else None
    return [k for k in w if isinstance(k, str)] if isinstance(w, list) else []


def release_notes(repo, manifest, build_out=None):
    """The release notes for a parsed manifest: release_body with its licences, and with the withdrawal note when
    the manifest has no malware list: the note in force while its phishing list is exactly CERT Polska's, its
    variant while phishing is withheld (counsel's rule); PublishError otherwise (the note's phishing
    sentence would not match the manifest). Then the paragraph on this publication's holds (holds_note), from
    `build_out` (the build's report) and the manifest's `withheld` and `incomplete`."""
    lists = manifest_list_sources(manifest)
    withheld = manifest_withheld(manifest)
    withdrawal = "malware" not in lists
    phishing = lists.get("phishing", [])
    exact = len(phishing) == len(WITHDRAWAL_PHISHING_URLS) and set(phishing) == WITHDRAWAL_PHISHING_URLS
    if withdrawal and "phishing" in withheld:
        withdrawal = MALWARE_WITHDRAWAL_NOTE_NO_PHISHING
    elif withdrawal and not exact:
        raise PublishError("the malware withdrawal note names CERT Polska as the only phishing source, but the "
                           "phishing list of %s does not match it: adjust the note and have the lawyer read it "
                           "again; nothing published" % MANIFEST)
    rows = list_rows(manifest)
    date = publication_date(manifest) if any(row[3] for row in rows) else None
    body = release_body(repo, manifest_licences(manifest), withdrawal, rows, date)
    notes = [n for n in (kept_note(manifest), holds_note(build_out, withheld, manifest_withheld(manifest, "incomplete")), live_note(build_out)) if n]
    return "\n\n".join([body] + notes)


class ApiError(PublishError):
    def __init__(self, message, status=None):
        super().__init__(message)
        self.status = status


class _Redirects(urllib.request.HTTPRedirectHandler):
    """Drop the Authorization header when a redirect leaves the original host."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        new = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new is not None and urllib.parse.urlsplit(newurl).netloc != urllib.parse.urlsplit(req.full_url).netloc:
            new.headers.pop("Authorization", None)
            new.unredirected_hdrs.pop("Authorization", None)
        return new


class GitHubApi:
    def __init__(self, repo, token, sleep=time.sleep, api_base=API_BASE, upload_base=UPLOAD_BASE):
        self.repo = repo
        self._token = token
        self._sleep = sleep
        self._api = api_base
        self._up = upload_base
        self._opener = urllib.request.build_opener(_Redirects)

    def _request(self, method, url, data=None, content_type=None, accept="application/vnd.github+json"):
        """Return (status, body). Retries network errors and 5xx; other 4xx raise at once."""
        label = "%s %s" % (method, urllib.parse.urlsplit(url).path)
        reason = ""
        for attempt in range(ATTEMPTS):
            req = urllib.request.Request(url, data=data, method=method)
            req.add_header("Authorization", "Bearer " + self._token)
            req.add_header("Accept", accept)
            req.add_header("User-Agent", USER_AGENT)
            req.add_header("X-GitHub-Api-Version", "2022-11-28")
            if content_type:
                req.add_header("Content-Type", content_type)
            try:
                with self._opener.open(req, timeout=TIMEOUT) as resp:
                    return resp.status, resp.read()
            except urllib.error.HTTPError as e:
                e.close()  # an error is a response too: left open, Python warns on stderr
                if e.code < 500:
                    if e.code == 404 and method == "GET":
                        return 404, b""
                    raise ApiError("%s: HTTP status %d" % (label, e.code), e.code)
                reason = "HTTP status %d" % e.code
            except (urllib.error.URLError, OSError, http.client.HTTPException, ValueError) as e:
                reason = "network error (%s)" % type(e).__name__
            if attempt + 1 < ATTEMPTS:
                self._sleep(attempt + 1)
        raise ApiError("%s: %s after %d attempts" % (label, reason, ATTEMPTS))

    def _json(self, status, body, label):
        try:
            return json.loads(body)
        except ValueError:
            raise ApiError("%s: invalid JSON in response (status %d)" % (label, status))

    def get_release_by_tag(self, tag):
        url = "%s/repos/%s/releases/tags/%s" % (self._api, self.repo, urllib.parse.quote(tag, safe=""))
        status, body = self._request("GET", url)
        return None if status == 404 else self._json(status, body, "release")

    def create_release(self, tag, body):
        payload = {"tag_name": tag, "name": tag, "prerelease": True, "draft": False, "make_latest": "false",
                   "body": body}
        status, resp = self._request("POST", "%s/repos/%s/releases" % (self._api, self.repo),
                                     json.dumps(payload).encode(), "application/json")
        return self._json(status, resp, "create release")

    def update_release_body(self, release_id, body):
        self._request("PATCH", "%s/repos/%s/releases/%d" % (self._api, self.repo, release_id),
                      json.dumps({"body": body}).encode(), "application/json")

    def list_assets(self, release_id):
        out, page = [], 1
        while True:
            url = "%s/repos/%s/releases/%d/assets?per_page=100&page=%d" % (self._api, self.repo, release_id, page)
            status, body = self._request("GET", url)
            items = self._json(status, body, "list assets")
            if not isinstance(items, list):
                raise ApiError("list assets: unexpected response")
            out += items
            if len(items) < 100:
                return out
            page += 1

    def sources_of_apks(self):
        """The names of the source assets that the releases with an APK have attached. ApiError if they cannot all be
        read."""
        out = set()
        for page in range(1, MAX_RELEASE_PAGES + 1):
            status, body = self._request("GET", "%s/repos/%s/releases?per_page=100&page=%d" % (self._api, self.repo, page))
            items = self._json(status, body, "list releases")
            try:
                for release in items if isinstance(items, list) else [None]:
                    names = {a["name"] for a in release["assets"]}
                    if any(n.endswith(".apk") for n in names):
                        out |= {n for n in names if SOURCE_RE.match(n)}
            except (TypeError, KeyError, AttributeError):
                raise ApiError("list releases: unexpected response")
            if len(items) < 100:
                return out
        raise ApiError("list releases: too many")

    def upload_asset(self, release_id, name, data):
        url = "%s/repos/%s/releases/%d/assets?name=%s" % (self._up, self.repo, release_id,
                                                          urllib.parse.quote(name, safe=""))
        self._request("POST", url, data, "application/octet-stream")

    def delete_asset(self, asset_id):
        self._request("DELETE", "%s/repos/%s/releases/assets/%d" % (self._api, self.repo, asset_id))

    def download_asset(self, asset_id):
        url = "%s/repos/%s/releases/assets/%d" % (self._api, self.repo, asset_id)
        status, body = self._request("GET", url, accept="application/octet-stream")
        if status == 404:
            raise ApiError("GET asset: HTTP status 404", 404)
        return body


def _manifest_files(doc):
    """Return the set of file names a parsed manifest references, or None if malformed."""
    lists = doc.get("lists") if isinstance(doc, dict) else None
    if not isinstance(lists, list):
        return None
    names = set()
    for item in lists:
        f = item.get("file") if isinstance(item, dict) else None
        if not isinstance(f, str) or not FILE_RE.match(f):
            return None
        names.add(f)
    return names


def release_state(names):
    """State of the published release, from its asset names (used by lists.yml).

    "complete": manifest.json and manifest.sig are both present (they must then verify).
    "first": neither is present and no list file either.
    "incomplete": anything else, i.e. what an interrupted publish leaves behind.
    """
    names = set(names)
    has_manifest, has_sig = MANIFEST in names, SIGNATURE in names
    if has_manifest and has_sig:
        return "complete"
    if not has_manifest and not has_sig and not any(FILE_RE.match(n) for n in names):
        return "first"
    return "incomplete"


def load_local(directory):
    """Validate --dir. Returns (manifest_bytes, sig_bytes, {name: bytes}, build_out_bytes). Raises PublishError.

    build.out must be the report of this very build: stamped with the manifest's sha256 and with valid `source`
    lines (plan_publish.check_sources), or nothing is published (the next run needs it for --previous-sources)."""
    d = Path(directory)
    try:
        manifest = (d / MANIFEST).read_bytes()
        sig = (d / SIGNATURE).read_bytes()
    except OSError:
        raise PublishError("--dir must hold readable %s and %s" % (MANIFEST, SIGNATURE))
    if len(sig) != 64:
        raise PublishError("%s must be exactly 64 bytes" % SIGNATURE)
    doc = read_manifest(manifest)
    lists = doc.get("lists") if isinstance(doc, dict) else None
    if not isinstance(lists, list) or not lists:
        raise PublishError("%s has no lists" % MANIFEST)
    files = {}
    for item in lists:
        name = item.get("file") if isinstance(item, dict) else None
        if not isinstance(name, str) or not FILE_RE.match(name) or name in (MANIFEST, SIGNATURE):
            raise PublishError("manifest file name is not a plain basename")
        size, digest = item.get("size"), item.get("sha256")
        if not isinstance(size, int) or isinstance(size, bool) or not isinstance(digest, str) or not SHA_RE.match(digest):
            raise PublishError("%s: bad size or sha256 in manifest" % name)
        try:
            data = (d / name).read_bytes()
        except OSError:
            raise PublishError("%s: referenced file is missing or unreadable" % name)
        if len(data) != size or hashlib.sha256(data).hexdigest() != digest:
            raise PublishError("%s: size or sha256 does not match the manifest" % name)
        files[name] = data
    try:
        build_out = (d / BUILD_OUT).read_bytes()
        text = build_out.decode("utf-8")
    except FileNotFoundError:
        build_out, text = None, None
    except (OSError, UnicodeDecodeError):
        raise PublishError("%s is unreadable or not UTF-8" % BUILD_OUT)
    if plan_publish.check_sources(text, manifest)[0] is None:
        raise PublishError("%s: %s" % (BUILD_OUT, plan_publish.check_sources(text, manifest)[1]))
    return manifest, sig, files, build_out


def is_publishable(build_out):
    """The build's report (build.out bytes) has the line `publishable true` and no other `publishable` line."""
    if build_out is None:
        return False
    try:
        lines = build_out.decode("utf-8").split("\n")
    except UnicodeDecodeError:
        return False
    marks = [l for l in lines if l.startswith("publishable")]
    return marks == [PUBLISHABLE_LINE]


def danger_source_urls(manifest):
    """The source URLs of the danger lists (phishing, malware) of a parsed manifest."""
    lists = manifest.get("lists") if isinstance(manifest, dict) else None
    urls = set()
    for item in lists if isinstance(lists, list) else ():
        if isinstance(item, dict) and item.get("kind") in DANGER_KINDS and isinstance(item.get("sources"), list):
            urls.update(s.get("url") for s in item["sources"] if isinstance(s, dict))
    return urls


def load_source_counts(directory, manifest, build_out=None):
    """source-counts.json for --dir/upstream.json ({"version": 1, "upstream_changed_at": {id: date | "no_date"},
    "url": {id: url}}, fetch_sources.py --upstream-out): {"version": 1, "sources": {id: {"upstream_changed_at":
    "YYYY-MM-DD" | "no_date"}}}. Publishes nothing when upstream.json is missing or malformed (review of FP-2, m-6:
    the dates are never dropped in silence; every publishable manifest has a danger list, release_notes), dates no
    source, or leaves out a danger source the manifest names (r1-m3: a source-counts.json without them would leave
    the next run without its fallback dates). Plan 5c Task FP-3: each source line of `build_out` (the build's report)
    adds that source's "entries", the baseline of the next run's growth alarm (`korin lists build
    --previous-counts`); a held source's is its `held-baseline` (its previous count), or none. An adblock or
    suricata-et source's line also adds its "filtered" (Plan 5c Task 12), a count that no run reads back. The
    lists' last whole days are not here: the next build reads them in build.out, which is bound to the manifest."""
    path = Path(directory) / UPSTREAM
    if not path.exists():
        raise PublishError("%s is missing; nothing published" % UPSTREAM)
    try:
        doc = strict_json.loads(path.read_bytes())
        dates, urls = doc["upstream_changed_at"], doc["url"]
        if (set(doc) != {"version", "upstream_changed_at", "url"} or doc["version"] != 1
                or not isinstance(dates, dict) or not isinstance(urls, dict) or set(urls) != set(dates)
                or not all(isinstance(u, str) for u in urls.values())):
            raise ValueError
        rows = {}
        for sid, day in dates.items():
            if not (isinstance(sid, str) and re.match(r"^[a-z0-9-]{1,32}$", sid)):
                raise ValueError
            if day != "no_date":
                datetime.date.fromisoformat(day)
                if not re.match(r"^\d{4}-\d{2}-\d{2}$", day):
                    raise ValueError
            rows[sid] = {"upstream_changed_at": day}
    except (OSError, ValueError, KeyError, TypeError):
        raise PublishError("%s is unreadable or malformed; nothing published" % UPSTREAM)
    if not rows:
        raise PublishError("%s dates no source; nothing published" % UPSTREAM)
    undated = danger_source_urls(manifest) - set(urls.values())
    if undated:
        raise PublishError("%s has no date for the danger source(s) %s of %s; nothing published"
                           % (UPSTREAM, ", ".join(sorted(map(str, undated))), MANIFEST))
    text = build_out.decode("utf-8", "replace") if isinstance(build_out, bytes) else (build_out or "")
    return source_counts_json(rows, text.split("\n"))


def source_counts_json(rows, lines):
    """source-counts.json: `rows` ({id: {"upstream_changed_at": day}}) with the counts of the build's report."""
    # Review of FP-3, I-1: a held source keeps its previous count (`held-baseline`), never today's, or the growth
    # alarm would hold it for one day only; a held source with no previous count gets none.
    held = {m.group(1) for m in map(HOLD_LINE.fullmatch, lines) if m}
    for m in map(BUILD_SOURCE_LINE.fullmatch, lines):
        if m and m.group(3) is not None:
            rows.setdefault(m.group(1), {})["filtered"] = int(m.group(3))
        if m and m.group(1) not in held:
            rows.setdefault(m.group(1), {})["entries"] = int(m.group(2))
    for m in map(HELD_BASELINE_LINE.fullmatch, lines):
        if m and m.group(1) in held:
            rows.setdefault(m.group(1), {})["entries"] = int(m.group(2))
    doc = {"version": 1, "sources": rows}
    doc.update(retirada_counts(lines))
    return (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode("utf-8")


def published_defects(directory, body, repo, notice_path=DEFAULT_NOTICE):
    """What is missing from a publication, or is not of it, one name for each: [] when it is whole. `directory`: every
    asset of lists-current, downloaded, with the signature already verified; `body`: its notes. A publish that is cut
    after the manifest leaves the licences, the counts or the notes of the one before, and the manifest does not say it.
    Limit: of source-counts.json the counts are checked, and not the dates, which are nowhere else."""
    d = Path(directory)

    def same(name, data):
        try:
            return (d / name).read_bytes() == data
        except OSError:
            return False
    try:
        manifest, _, _, build_out = load_local(d)
        doc = read_manifest(manifest)
        rows = list_rows(doc)
        notes = release_notes(repo, doc, build_out)
        licences = list_licences_json(rows, load_sources_named(d, rows))
    except PublishError:
        return ["the lists, their sources or the report of the build"]
    out = [] if same(LIST_LICENCES, licences) else [LIST_LICENCES]
    try:
        counts = strict_json.loads((d / SOURCE_COUNTS).read_bytes())["sources"]
        dates = {sid: {"upstream_changed_at": row["upstream_changed_at"]} for sid, row in counts.items() if "upstream_changed_at" in row}
        if not dates or not same(SOURCE_COUNTS, source_counts_json(dates, build_out.decode("utf-8").split("\n"))):
            out.append(SOURCE_COUNTS)
    except (OSError, ValueError, KeyError, TypeError, AttributeError, PublishError):
        out.append(SOURCE_COUNTS)
    if not same(NOTICE_ASSET, load_notice(notice_path)):
        out.append(NOTICE_ASSET)
    if not isinstance(body, str) or body.replace("\r\n", "\n").strip() != notes.strip():
        out.append("the notes")
    return out


def retirada_counts(lines):
    """The rule-7 counts of the build's report lines (Plan 5c Task FP-5c): {"retirada_lines": n, "retirada_relisted":
    n, "retirada_relisted_since": "YYYY-MM-DD" | None}. PublishError (nothing published) unless each of the three
    lines is there once and well formed, and they agree (a date exactly when some name is re-listed, never more
    re-listed names than lines): a build that did not count is never published as if nothing were re-listed."""
    found = {}
    for line in lines:
        if not line.startswith("retirada_"):
            continue
        m = RETIRADA_LINE.fullmatch(line)
        if not m:
            raise PublishError("build.out has a malformed retirada line; nothing published")
        key, value = (m.group(1), int(m.group(2))) if m.group(1) else (m.group(3), m.group(4))
        if key in found:
            raise PublishError("build.out gives %s twice; nothing published" % key)
        if value == "none":
            value = None
        elif isinstance(value, str):
            try:
                datetime.date.fromisoformat(value)
            except ValueError:
                raise PublishError("build.out has a retirada_relisted_since that is not a date; nothing published")
        found[key] = value
    missing = [k for k in RETIRADA_FIELDS if k not in found]
    if missing:
        raise PublishError("build.out lacks %s (the rule-7 counts); nothing published" % ", ".join(missing))
    relisted, since = found["retirada_relisted"], found["retirada_relisted_since"]
    if (relisted > 0) != (since is not None) or relisted > found["retirada_lines"]:
        raise PublishError("build.out's retirada counts disagree; nothing published")
    return found


def load_sources_assets(directory, rows):
    """The source assets of --dir ({name: bytes}): exactly one for each copyleft list (rows: list_rows), readable,
    with that kind's entries text, and none for any other list. PublishError otherwise (nothing published)."""
    d = Path(directory)
    found = {p.name for p in d.iterdir() if p.name.startswith("source-")}
    want = {row[3]: row[0] for row in rows if row[3] is not None}
    extra = sorted(found - set(want))
    if extra:
        raise PublishError("%s: a source asset for a list whose licence is not copyleft; nothing published" % extra[0])
    return load_sources_named(d, rows)


def load_sources_named(directory, rows):
    """{name: bytes} of the source asset of each copyleft list; PublishError if one is missing or is not of its kind."""
    d, bundles = Path(directory), {}
    want = {row[3]: row[0] for row in rows if row[3] is not None}
    for name, kind in sorted(want.items()):
        try:
            data = (d / name).read_bytes()
        except OSError:
            raise PublishError("%s: the copyleft list %s has no source asset; nothing published" % (name, kind))
        check_bundle(kind, data)
        bundles[name] = data
    return bundles


def read_manifest(raw):
    """A manifest's bytes as JSON, read as korin reads it (strict_json.load_manifest), or PublishError. The field
    rules are korin's (`korin manifest verify`); this is the JSON level only."""
    try:
        return strict_json.load_manifest(raw)
    except ValueError:
        raise PublishError("%s is not valid JSON" % MANIFEST)


KEPT_NO_PREVIOUS = "old list files kept: no previous manifest verified in this run"


def previous_files(path, warn):
    """File names of the previous manifest korin verified in this run (`--previous-manifest`: lists.yml passes
    the very bytes it verified, never a second download); None = unknown, and then nothing is deleted.
"""
    if path is None:
        return None
    try:
        names = _manifest_files(read_manifest(Path(path).read_bytes()))
    except (OSError, PublishError):
        names = None
    if names is None:
        warn("warning: previous manifest unreadable; no assets will be deleted")
    return names


def stale_files(asset_names, new_names, prev, withheld=()):
    """Step 4's deletion set: list files neither the new manifest nor the verified previous one names. With no
    verified previous manifest (prev None) it is empty; a file the new manifest names is never in it, nor a file of
    a kind the new manifest withholds (those go right after the new manifest: withheld_assets).
"""
    if prev is None:
        return []
    return sorted(n for n in set(asset_names) if FILE_RE.match(n) and n not in new_names and n not in prev
                  and FILE_RE.match(n).group(1) not in withheld)


def stale_sources(asset_names, new_names, prev, withheld=()):
    """Step 4 for source assets: those whose list file goes (neither the new manifest nor the verified previous one
    names it, as stale_files decides). Empty without a verified previous manifest; never one of a withheld kind
    (withheld_assets deletes those)."""
    if prev is None:
        return []
    out = []
    for n in set(asset_names):
        m = SOURCE_RE.match(n)
        if m is None or m.group(1) in withheld:
            continue
        keep = {f for f in set(new_names) | set(prev) if source_asset_name(f) == n}
        if not keep:
            out.append(n)
    return sorted(out)


def load_notice(path):
    try:
        data = Path(path).read_bytes()
    except OSError:
        raise PublishError("NOTICE file is missing or unreadable")
    if not data:
        raise PublishError("NOTICE file is empty")
    return data


MAX_RELEASE_PAGES = 10  # of 100 releases each
EXPECT_RE = re.compile(r"^([0-9a-f]{64}|none)$")


def withheld_assets(asset_names, withheld):
    """The assets of the withheld kinds (their list files and the source assets that hold the
    attached copy of their sources), sorted."""
    out = set()
    for n in set(asset_names):
        m = FILE_RE.match(n) or SOURCE_RE.match(n)
        if m and m.group(1) in withheld:
            out.add(n)
    return sorted(out)


def served_defects(manifest, assets):
    """What a release must never be: a file of a kind the (parsed) manifest withholds still
    downloadable, or a file the manifest names that is not an uploaded asset. Sorted; empty when sound."""
    uploaded = {a.get("name") for a in assets if a.get("state") == "uploaded"}
    lists = manifest.get("lists") if isinstance(manifest, dict) else None
    files = {i.get("file") for i in (lists if isinstance(lists, list) else ()) if isinstance(i, dict)}
    missing = ["%s (named by the manifest, not in the release)" % f for f in files if isinstance(f, str)
               and f not in uploaded]
    return sorted(missing + withheld_assets({a.get("name") for a in assets if isinstance(a.get("name"), str)},
                                            manifest_withheld(manifest)))


def start_check(live_manifest, assets, out):
    """The start of a run names what an earlier run left wrong in the live release (a file
    of a withheld kind still served, or a file its manifest names that is missing); this run then deletes the
    first and its end check fails while either remains."""
    try:
        doc = strict_json.loads(live_manifest) if live_manifest is not None else None
    except ValueError:
        return
    bad = served_defects(doc, assets) if isinstance(doc, dict) else []
    served = [n for n in bad if not n.endswith(")")]
    missing = [n for n in bad if n.endswith(")")]
    if served:
        out("start check: the live release still serves a withheld kind: %s" % ", ".join(served))
    if missing:
        out("start check: the live release lacks: %s" % ", ".join(missing))


def check_live(api, assets, expected, own_manifest):
    """Before any upload or delete, the release's live manifest.json (the uploaded assets of that
    name; bytes only, never parsed) must be the one this run's build saw (`expected`: its sha256, verified or
    not, or "none"), or this run's own new manifest (a cut publish being finished), or absent with "none"
    expected. Anything else is a stale run (a re-run after a newer publish would roll the release back and
    delete the files of the live manifest): PublishError, nothing uploaded, nothing deleted."""
    live = set()
    raw = None
    for a in assets:
        if a.get("name") == MANIFEST and a.get("state") == "uploaded":
            try:
                raw = api.download_asset(a["id"])
                live.add(hashlib.sha256(raw).hexdigest())
            except (PublishError, KeyError):
                raise PublishError("cannot read the live %s; nothing uploaded or deleted" % MANIFEST)
    own = hashlib.sha256(own_manifest).hexdigest()
    if not live:
        ok = expected == "none"
    else:
        ok = len(live) == 1 and live <= {expected, own}
    if not ok:
        raise PublishError("stale run: the release's live %s is not the one this run's build saw (expected %s); "
                           "nothing uploaded or deleted" % (MANIFEST, expected))
    return raw


def check_carried(manifest, previous, build_out):
    """PublishError if a list says it is of an earlier publication and that cannot be seen in the previous manifest
    (`previous`: its path), or the other way round (carry_lists.problems)."""
    try:
        before = None if previous is None else read_manifest(Path(previous).read_bytes())
    except (OSError, PublishError):
        before = None
    bad = carry_lists.problems(manifest, before, (build_out or b"").decode("utf-8", "replace"))
    if bad:
        raise PublishError("%s; nothing published" % "; ".join(bad))


def publish(api, directory, dry_run, repo, notice_path=DEFAULT_NOTICE, out=print, previous=None,
            expect_live=None):
    manifest, sig, files, build_out = load_local(directory)
    if not is_publishable(build_out):
        if not dry_run:
            raise PublishError(NOT_PUBLISHABLE)
        out("not publishable: %s; a real run stops here" % NOT_PUBLISHABLE)
    notice = load_notice(notice_path)
    doc = read_manifest(manifest)
    check_carried(doc, previous, build_out)
    body = release_notes(repo, doc, build_out)
    rows = list_rows(doc)
    source_counts = load_source_counts(directory, doc, build_out)
    withheld = manifest_withheld(doc)
    bundles = load_sources_assets(directory, rows)
    new_names = set(files)
    verb = "would " if dry_run else ""
    if api is not None and (expect_live is None or not EXPECT_RE.match(expect_live)):
        raise PublishError("--expect-live must be the sha256 of the live manifest.json the build saw, or none")
    release = api.get_release_by_tag(TAG) if api else None
    if api is not None:  # no API: a dry run without a token, which reads and writes nothing
        live_assets = api.list_assets(release.get("id")) if release and release.get("id") is not None else []
        start_check(check_live(api, live_assets, expect_live, manifest), live_assets, out)
    notes_stale = release is not None and release.get("body") != body  # a new release is created with them
    if release is None:
        out("%screate release %s (prerelease)" % (verb, TAG))
        if dry_run:
            release = {"id": None}
        else:
            release = api.create_release(TAG, body)
    # The notes and list-licences.json describe the new lists: they change only after the new manifest (step 3), so
    # an interruption before it leaves them describing the live one (review 13 m-1).
    rid = release.get("id")
    assets = api.list_assets(rid) if api and rid is not None else []
    by_name = {}
    for a in assets:
        by_name.setdefault(a["name"], []).append(a)
    prev = previous_files(previous, lambda m: print(m, file=sys.stderr))

    def intact(a, data):
        """An uploaded asset of the right size whose bytes hash to `data`'s sha256 (audit M2: never name and size
        alone). An uploaded asset of the right size that cannot be downloaded fails the run (rereview-trk-2 m-2):
        the live manifest may name it, so it is never deleted on a transient error."""
        if a.get("state") != "uploaded" or a.get("size") != len(data):
            return False
        try:
            return hashlib.sha256(api.download_asset(a["id"])).digest() == hashlib.sha256(data).digest()
        except PublishError:
            raise PublishError("%s: cannot check the published asset; nothing of it deleted" % a.get("name"))

    def upload(name, data):
        out("%supload %s" % (verb, name))
        if dry_run:
            return
        try:
            api.upload_asset(rid, name, data)
        except ApiError as e:
            # A retried upload whose first attempt really landed answers 422 already_exists.
            if e.status != 422 or not any(intact(a, data) for a in api.list_assets(rid) if a["name"] == name):
                raise

    def delete(name):
        for a in by_name.get(name, []):
            out("%sdelete %s" % (verb, name))
            if not dry_run:
                api.delete_asset(a["id"])

    def same_source(a, data):
        """A published source asset with the same contents as `data` but for BUILD.json (review 13 m-2): its bytes,
        kept so that the name never changes its bytes while the list does not change; else None."""
        if a.get("state") != "uploaded":
            return None
        try:
            published = api.download_asset(a["id"])
        except PublishError:
            raise PublishError("%s: cannot check the published asset; nothing of it deleted" % a.get("name"))
        new = bundle_contents(data)
        return published if new is not None and bundle_contents(published) == new else None

    # Step 2: list files carry their hash, never overwritten; then the source asset of each copyleft list.
    for name, data in sorted(files.items()) + sorted(bundles.items()):
        if any(intact(a, data) for a in by_name.get(name, [])):
            out("keep %s (already published)" % name)
            continue
        kept = None
        if name in bundles and api is not None and len(by_name.get(name, [])) == 1:
            kept = same_source(by_name[name][0], data)
        if kept is not None:
            out("keep %s (same source, published by an earlier build)" % name)
            bundles[name] = kept
        else:
            delete(name)  # a partial or wrong-size leftover with the same name (or an older build's source asset)
            upload(name, data)
    licences_json = list_licences_json(rows, bundles)
    # NOTICE.txt: replaced only when its bytes differ (attribution for release-only downloaders).
    old_notice = by_name.get(NOTICE_ASSET, [])
    if len(old_notice) == 1 and intact(old_notice[0], notice):
        out("keep %s (unchanged)" % NOTICE_ASSET)
    else:
        delete(NOTICE_ASSET)
        upload(NOTICE_ASSET, notice)
    # Step 3, signature first. Each upload follows its delete with no other call in between, so
    # the window in which an interruption leaves the release without a matching pair stays as
    # short as possible; lists.yml refuses to publish from such a state unless run by hand
    # with bootstrap (scripts/plan_publish.py).
    # build.out first: it carries the new manifest's sha256, so an interruption anywhere in this step leaves a
    # build.out the next run refuses (state "nosources") instead of counts of one build beside another's manifest.
    for name, data in ((BUILD_OUT, build_out), (SIGNATURE, sig), (MANIFEST, manifest)):
        delete(name)
        upload(name, data)
    # With the new manifest and signature live, no file of a withheld kind stays downloadable:
    # its list files and the source assets holding the attached copy of its sources go now (checked at the end).
    for name in withheld_assets(by_name, withheld):
        delete(name)
    # Right after the manifest: list-licences.json (legal information for the app's snapshot and for readers; not
    # signed: fetch_snapshot.py checks it against the manifest), replaced only when its bytes differ, then the notes.
    old_licences = by_name.get(LIST_LICENCES, [])
    if len(old_licences) == 1 and intact(old_licences[0], licences_json):
        out("keep %s (unchanged)" % LIST_LICENCES)
    else:
        delete(LIST_LICENCES)
        upload(LIST_LICENCES, licences_json)
    old_counts = by_name.get(SOURCE_COUNTS, [])
    if len(old_counts) == 1 and intact(old_counts[0], source_counts):
        out("keep %s (unchanged)" % SOURCE_COUNTS)
    else:
        delete(SOURCE_COUNTS)
        upload(SOURCE_COUNTS, source_counts)
    if notes_stale:
        out("%supdate release notes" % verb)
        if not dry_run:
            api.update_release_body(rid, body)
    # Step 4: only list files neither manifest references, and the source assets of those list files; anything else
    # is left alone.
    # The source of a list that the APK of a release carries stays while that release is there.
    sources = stale_sources(by_name, new_names, prev, withheld)
    if sources:
        try:
            in_an_apk = api.sources_of_apks()
        except ApiError:
            in_an_apk = set(sources)
            out("old source assets kept: cannot read which ones the published APKs need")
        sources = [n for n in sources if n not in in_an_apk]
    for name in stale_files(by_name, new_names, prev, withheld) + sources:
        delete(name)
    # The release listed again; a file of a withheld kind still served, or a file the new
    # manifest names that is missing, is a red run (the next run's start check names it too).
    if api is not None and not dry_run and rid is not None:
        bad = served_defects(doc, api.list_assets(rid))
        if bad:
            raise PublishError("the live release is not what %s says: %s (a withheld kind must not be served)"
                               % (MANIFEST, ", ".join(bad)))
    if prev is None:
        out(KEPT_NO_PREVIOUS)
    return 0


def sources_main(argv):
    ap = argparse.ArgumentParser(prog="publish_lists.py sources", description="Write the source asset of each "
                                 "copyleft list into --dir.")
    ap.add_argument("--dir", required=True)
    ap.add_argument("--downloads", required=True)
    ap.add_argument("--sources", required=True)
    ap.add_argument("--own", required=True)
    ap.add_argument("--korin-version", required=True)
    ap.add_argument("--commit", required=True)
    args = ap.parse_args(argv)
    # BUILD.json names them as part of the source (I-4 (3)): an empty `$("$KORIN" --version)` or a short commit is a
    # failed step, not a value (review 13 m-3). The repository is SHA-256, so 64 hex; 40 for SHA-1.
    if not KORIN_VERSION_RE.match(args.korin_version) or not COMMIT_RE.match(args.commit):
        print("error: --korin-version must be a printable version and --commit a full commit id", file=sys.stderr)
        return 1
    try:
        names = make_sources(args.dir, args.downloads, args.sources, args.own, args.korin_version, args.commit)
    except PublishError as e:
        print("error: %s" % e, file=sys.stderr)
        return 1
    except Exception as e:  # any other failure must still end cleanly with exit 1
        print("error: unexpected %s" % type(e).__name__, file=sys.stderr)
        return 1
    print("source assets written: %d" % len(names))
    return 0


def main(argv=None, sleep=time.sleep, environ=None, api=None, api_base=API_BASE, upload_base=UPLOAD_BASE):
    argv = sys.argv[1:] if argv is None else argv
    if argv[:1] == ["sources"]:
        return sources_main(argv[1:])
    environ = os.environ if environ is None else environ
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--repo", required=True)
    ap.add_argument("--dir", required=True)
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--notice", default=str(DEFAULT_NOTICE), help="attached as NOTICE.txt (default: repo NOTICE)")
    ap.add_argument("--expect-live", help="sha256 of the live manifest.json this run's build saw, verified or "
                    "not, or none; required with an API")
    ap.add_argument("--previous-manifest",
                    help="the previous manifest.json korin verified in this run (the same bytes); "
                    "without it no old list file is deleted")
    args = ap.parse_args(argv)
    try:
        if not REPO_RE.match(args.repo):
            raise PublishError("--repo must look like owner/name")
        if api is None:
            token = environ.get("GITHUB_TOKEN")
            if token:
                api = GitHubApi(args.repo, token, sleep, api_base, upload_base)
            elif not args.dry_run:
                raise PublishError("GITHUB_TOKEN is not set")
        return publish(api, args.dir, args.dry_run, args.repo, notice_path=args.notice, previous=args.previous_manifest,
                       expect_live=args.expect_live)
    except PublishError as e:
        print("error: %s" % e, file=sys.stderr)
    except Exception as e:  # any other failure must still end cleanly with exit 1
        print("error: unexpected %s" % type(e).__name__, file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
