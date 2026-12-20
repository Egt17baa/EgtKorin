#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""The «Echap hashes source» step of lists.yml and lists-dry-run.yml (Plan 5b Task 7c; Plan 5c Task FP-R, amendment
70; decisions-7 §80.2.3, §81.3.2).

Echap stalkerware-indicators (CC-BY-4.0) is found by the prefix of its download URL, never by its name (its credit
may be removed on request, docs/legal/fuentes-de-datos.md §4.3). It is a hashes-only source. Fails closed, so that no
Echap data is published, unless: data/sources.json has exactly one Echap source and it is of kind `hashes` (an Echap
source of any other kind, or none, is an error); the manifest names it in the `hashes` list under CC-BY-4.0; the
build's line for it says entries > 0; and the release notes publish_lists.py would write for this manifest carry
CC_BY_SENTENCE. Skipped rows of the Echap CSV are only a warning: stopping the build would stop the update of every
list. Suspending Echap (removing it from data/sources.json) needs the step changed too. Plan 5c Task FP-3: a build
that held the Echap source (`held <id>`, never why: e.g. its app names could not be read) passes
only when the manifest names no Echap source at all: nothing of Echap is published, and the rest is.

Reads data/sources.json, the manifest and the build report only: no downloaded file and no built list, and it prints
ids, kinds and counts, never a list entry (R-143). Exit 0 if every check passes, 1 otherwise. Standard library only.
"""
import argparse
import re
import sys
from pathlib import Path

# Run with `python3 -I`, which leaves the script's own folder off sys.path: put it back for the two modules below.
sys.path.insert(0, str(Path(__file__).resolve().parent))
import publish_lists  # noqa: E402
import strict_json  # noqa: E402

PREFIX = "https://raw.githubusercontent.com/AssoEchap/stalkerware-indicators/master/"
# ` filtered=<k>` only follows an adblock or suricata-et source (Plan 5c Task 12, §123); never an Echap one.
SOURCE_LINE = re.compile(r"source (\S+) entries=(\d+) skipped=(\d+)(?: filtered=\d+)?")
HELD_LINE = re.compile(r"held ([a-z0-9-]{1,32})")


def echap_sources(sources):
    return [s for s in sources if isinstance(s, dict) and isinstance(s.get("url"), str) and s["url"].startswith(PREFIX)]


def has_id(s):
    return isinstance(s.get("id"), str) and s["id"] != ""


def source_lines(build_out, sid):
    """The `source <sid> entries=N skipped=M` lines of the build report, as match objects."""
    return [m for m in map(SOURCE_LINE.fullmatch, build_out.splitlines()) if m and m.group(1) == sid]


def check_echap(sources, manifest, build_out, notes):
    """The errors (an empty list if none) for `sources` (the entries of data/sources.json), the parsed `manifest`,
    the text of the build report `build_out` and the release notes `notes`."""
    errors = []
    echap = echap_sources(sources)
    if any(not has_id(s) for s in echap):
        errors.append("data/sources.json: an Echap source without an id (found by its URL prefix)")
        echap = [s for s in echap if has_id(s)]
    for s in echap:
        if s.get("kind") != "hashes":
            errors.append("data/sources.json: the Echap source %s is of kind %s; Echap is a hashes-only source"
                          % (s.get("id"), s.get("kind")))
    hashes = [s for s in echap if s.get("kind") == "hashes"]
    if len(hashes) != 1:
        errors.append("data/sources.json: expected exactly one Echap source of kind hashes, got %d" % len(hashes))
    for s in hashes[:1] if len(hashes) == 1 else ():
        if any(m and m.group(1) == s["id"] for m in map(HELD_LINE.fullmatch, build_out.splitlines())):
            named = [x for item in manifest.get("lists", []) if isinstance(item, dict)
                     for x in item.get("sources", []) if isinstance(x, dict) and x.get("url") == s["url"]]
            if named:
                errors.append("manifest: the Echap source %s was held by the build but the manifest names it"
                              % s["id"])
            return errors
        lists = [item for item in manifest.get("lists", []) if isinstance(item, dict) and item.get("id") == "hashes"]
        found = [x for item in lists for x in item.get("sources", [])
                 if isinstance(x, dict) and x.get("url") == s["url"]]
        if len(found) != 1 or found[0].get("license") != publish_lists.CC_BY_LICENCE:
            errors.append("manifest: list hashes lacks the Echap source %s under %s"
                          % (s["id"], publish_lists.CC_BY_LICENCE))
        line = source_lines(build_out, s["id"])
        if len(line) != 1 or int(line[0].group(2)) == 0:
            errors.append("korin lists build: no entries from %s" % s["id"])
    if publish_lists.CC_BY_SENTENCE not in notes:
        errors.append("the release notes lack CC_BY_SENTENCE although the Echap source (CC-BY-4.0) is required")
    return errors


def echap_warnings(sources, build_out):
    """Warnings that never stop the build: CSV rows of the Echap hashes source that korin skipped."""
    out = []
    for s in filter(has_id, echap_sources(sources)):
        line = source_lines(build_out, s["id"])
        if s.get("kind") == "hashes" and len(line) == 1 and int(line[0].group(3)) > 0:
            out.append("%s: %s CSV rows skipped (shape drift upstream?)" % (s["id"], line[0].group(3)))
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    ap.add_argument("--sources", required=True, help="data/sources.json")
    ap.add_argument("--manifest", required=True, help="the built manifest.json")
    ap.add_argument("--build-out", required=True, help="the output of korin lists build")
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
        notes = publish_lists.release_notes("o/r", manifest)
    except publish_lists.PublishError as e:
        errors.append("release notes: %s" % e)
        notes = ""
    for s in echap_sources(sources):
        for m in source_lines(build_out, s.get("id")):
            print("source %s entries=%s skipped=%s" % m.groups())
    for w in echap_warnings(sources, build_out):
        print("::warning::" + w)
    errors += check_echap(sources, manifest, build_out, notes)
    for e in errors:
        print("::error::" + e)
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
