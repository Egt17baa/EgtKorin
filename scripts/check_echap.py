#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""The «Echap source» step of lists.yml and lists-dry-run.yml: what is published of Echap stalkerware-indicators
(CC-BY-4.0), as its card says (docs/legal/fuentes-de-datos.md, condition (c)).

It is found by the prefix of its download URL, never by its name (its credit may be removed on request, §4.3).
- No Echap source in data/sources.json: the manifest names none and has no list `stalkerware`. The rest is published.
- One, of kind `stalkerware` (any other kind, or two sources, is an error), that the build did not hold: it is the only
  source of the list `stalkerware`, under CC-BY-4.0, and is in no other list; the build's line for it says entries > 0;
  `stalkerware_in_hashes` is 0; the release notes publish_lists.py would write carry CC_BY_SENTENCE; NOTICE names its
  page; and no value of a row that is left out is in the built list. This last check is a second reading of the download
  and of its filter (<id>.apps, <id>.packages), apart from korin's: the rows of an excluded app or package, by file hash
  and by pair, and the pairs of the rows signed with a public test certificate.
- One that the build held (`held <id>`, never why): the manifest names it nowhere and says that the list `stalkerware` is
  withheld. The rest is published.

Skipped rows of its CSV are only a warning. Prints ids, kinds and counts, never a value of a list, a package, a
certificate nor the name of an app. Exit 0 if every check passes, 1 otherwise. Standard library only.
"""
import argparse
import csv
import re
import struct
import sys
from pathlib import Path

# Run with `python3 -I`, which leaves the script's own folder off sys.path: put it back for the modules below.
sys.path.insert(0, str(Path(__file__).resolve().parent))
import package_certificate  # noqa: E402
import publish_lists  # noqa: E402
import strict_json  # noqa: E402

PREFIX = "https://raw.githubusercontent.com/AssoEchap/stalkerware-indicators/master/"
PAGE = re.compile(r"https://github\.com/AssoEchap/stalkerware-indicators(?![A-Za-z0-9._-])")
KIND = "stalkerware"
# ` filtered=<k>` only follows an adblock or suricata-et source (Plan 5c Task 12); never an Echap one.
SOURCE_LINE = re.compile(r"source (\S+) entries=(\d+) skipped=(\d+)(?: filtered=\d+)?")
HELD_LINE = re.compile(r"held ([a-z0-9-]{1,32})")
IN_HASHES = "stalkerware_in_hashes"


def echap_sources(sources):
    return [s for s in sources if isinstance(s, dict) and isinstance(s.get("url"), str) and s["url"].startswith(PREFIX)]


def has_id(s):
    return isinstance(s.get("id"), str) and s["id"] != ""


def source_lines(build_out, sid):
    """The `source <sid> entries=N skipped=M` lines of the build report, as match objects."""
    return [m for m in map(SOURCE_LINE.fullmatch, build_out.splitlines()) if m and m.group(1) == sid]


def data_lines(path):
    """The lines of a filter file, without blank ones and comments; ValueError if there is none."""
    lines = [x.strip() for x in Path(path).read_text(encoding="utf-8").splitlines()]
    lines = [x for x in lines if x and not x.startswith("#")]
    if not lines:
        raise ValueError("empty filter")
    return lines


def list_values(path):
    """The values of a KHS1 file, in hex; ValueError if it is not one."""
    data = Path(path).read_bytes()
    if len(data) < 12 or data[:4] != b"KHS1" or len(data) != 12 + 32 * struct.unpack("<I", data[8:12])[0]:
        raise ValueError("not a KHS1 file")
    return {data[i:i + 32].hex() for i in range(12, len(data), 32)}


def left_out_values(source, downloads, certificates):
    """The values of the download of `source` that its list may not have. OSError or ValueError if they cannot be
    known."""
    downloads = Path(downloads)
    apps = {x.casefold() for x in data_lines(downloads / (source["id"] + ".apps"))}
    apps |= {x.casefold() for x in source["exclude_apps"]["names_also"]}
    packages = set(data_lines(downloads / (source["id"] + ".packages")))
    public = {x.lower() for x in data_lines(certificates)}
    columns = (source["column"], source["pair_columns"]["package"], source["pair_columns"]["certificate"],
               source["exclude_apps"]["column"])
    out = set()
    with open(downloads / source["id"], encoding="utf-8-sig", newline="") as f:
        rows = csv.DictReader(f)
        if not set(columns) <= set(rows.fieldnames or ()):
            raise ValueError("a column is missing")
        for row in rows:
            sha256, package, certificate, app = ((row[c] or "").strip() for c in columns)
            pair = package_certificate.value(package, certificate)
            if app.casefold() in apps or package in packages:
                out |= {sha256.lower(), pair}
            elif certificate.lower() in public:
                out.add(pair)
    return out - {None}


def check_echap(sources, manifest, build_out, notes, notice, count_left_out):
    """The errors (an empty list if none) for `sources` (the entries of data/sources.json), the parsed `manifest`, the
    text of the build report `build_out`, the release notes `notes` and the text of NOTICE. `count_left_out(source,
    item)` says how many values that must be left out are in the list `item` of the manifest."""
    errors = []
    lists = [item for item in manifest["lists"] if isinstance(item, dict)]
    own = [item for item in lists if item.get("kind") == KIND]
    # (kind of the list, source) of every Echap source the manifest names.
    named = [(item.get("kind"), s) for item in lists for s in echap_sources(item.get("sources") or [])]
    echap = echap_sources(sources)
    if not echap:
        if named or own:
            errors.append("manifest: it names an Echap source or a list stalkerware, and data/sources.json has no Echap "
                          "source")
        return errors
    if not all(map(has_id, echap)):
        errors.append("data/sources.json: an Echap source without an id (found by its URL prefix)")
        return errors
    for s in echap:
        if s.get("kind") != KIND:
            errors.append("data/sources.json: the Echap source %s is of kind %s; Echap goes only in the list %s"
                          % (s["id"], s.get("kind"), KIND))
    if len(echap) != 1:
        errors.append("data/sources.json: expected at most one Echap source, got %d" % len(echap))
    if errors:
        return errors
    source = echap[0]
    sid = source["id"]
    if sid in (m.group(1) for m in map(HELD_LINE.fullmatch, build_out.splitlines()) if m):
        if named or own:
            errors.append("manifest: the Echap source %s was held by the build but the manifest names it" % sid)
        elif KIND not in (manifest.get("withheld") or []):
            errors.append("manifest: the Echap source %s was held by the build but the list %s is not said to be withheld"
                          % (sid, KIND))
        return errors
    if (len(own) != 1 or [k for k, _ in named] != [KIND] or len(own[0].get("sources") or []) != 1
            or named[0][1]["url"] != source["url"] or named[0][1].get("license") != publish_lists.CC_BY_LICENCE):
        errors.append("manifest: the Echap source %s must be the only source of the list %s, under %s, and be in no other "
                      "list" % (sid, KIND, publish_lists.CC_BY_LICENCE))
    else:
        try:
            left = count_left_out(source, own[0])
        except (OSError, ValueError, KeyError, TypeError, csv.Error) as e:
            errors.append("cannot check that the list %s has no excluded app (%s)" % (KIND, type(e).__name__))
        else:
            if left:
                errors.append("the list %s has excluded data: %d value(s)" % (KIND, left))
    line = source_lines(build_out, sid)
    if len(line) != 1 or int(line[0].group(2)) == 0:
        errors.append("korin lists build: no entries from %s" % sid)
    if [x for x in build_out.splitlines() if x.split(" ")[0] == IN_HASHES] != [IN_HASHES + " 0"]:
        errors.append("korin lists build: %s is not 0: the same file is in the malware hashes; look at it before "
                      "anything is published" % IN_HASHES)
    if publish_lists.CC_BY_SENTENCE not in notes:
        errors.append("the release notes lack CC_BY_SENTENCE although the Echap source is CC-BY-4.0")
    if not PAGE.search(notice):
        errors.append("NOTICE does not name the page of the Echap source")
    return errors


def echap_warnings(sources, build_out):
    """Warnings that never stop the build: CSV rows of the Echap source that korin skipped."""
    out = []
    for s in filter(has_id, echap_sources(sources)):
        line = source_lines(build_out, s["id"])
        if len(line) == 1 and int(line[0].group(3)) > 0:
            out.append("%s: %s CSV rows skipped (shape drift upstream?)" % (s["id"], line[0].group(3)))
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    ap.add_argument("--sources", required=True, help="data/sources.json")
    ap.add_argument("--manifest", required=True, help="the built manifest.json, beside its lists")
    ap.add_argument("--build-out", required=True, help="the output of korin lists build")
    ap.add_argument("--downloads", required=True, help="the folder fetch_sources.py wrote")
    ap.add_argument("--notice", required=True, help="the NOTICE of the release")
    ap.add_argument("--public-test-certificates", required=True, help="the file given to korin lists build")
    args = ap.parse_args(argv)
    try:
        sources = strict_json.loads(Path(args.sources).read_bytes())["sources"]
        manifest = strict_json.load_manifest(Path(args.manifest).read_bytes())
        build_out = Path(args.build_out).read_text(encoding="utf-8")
        if not isinstance(sources, list) or not isinstance(manifest, dict) or not isinstance(manifest.get("lists"),
                                                                                              list):
            raise ValueError("unexpected shape")
    except (OSError, ValueError, KeyError, TypeError) as e:
        print("::error::cannot read the inputs (%s); no Echap data is published" % type(e).__name__)
        return 1
    errors = []
    try:
        notice = Path(args.notice).read_text(encoding="utf-8")
    except (OSError, ValueError):
        notice = ""
    try:
        notes = publish_lists.release_notes("o/r", manifest)
    except publish_lists.PublishError as e:
        errors.append("release notes: %s" % e)
        notes = ""

    def count_left_out(source, item):
        if not publish_lists.FILE_RE.match(item["file"]):
            raise ValueError("not a list file name")
        return len(left_out_values(source, args.downloads, args.public_test_certificates)
                   & list_values(Path(args.manifest).parent / item["file"]))

    for s in echap_sources(sources):
        for m in source_lines(build_out, s.get("id")):
            print("source %s entries=%s skipped=%s" % m.groups())
    for w in echap_warnings(sources, build_out):
        print("::warning::" + w)
    errors += check_echap(sources, manifest, build_out, notes, notice, count_left_out)
    for e in errors:
        print("::error::" + e)
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
