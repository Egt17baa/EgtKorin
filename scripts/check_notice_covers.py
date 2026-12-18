#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""Checks that NOTICE attributes every source of a lists manifest whose licence requires a notice.

For each lists[].sources[] entry whose `license` is in ATTRIBUTION_LICENCES, NOTICE must contain the source's
repository URL (https://github.com/<owner>/<repo>, worked out from its download URL) and, for a licence in
LICENCE_TEXT_MARKERS, the licence's permission text (MIT, BSD, ISC) or its pointer (Apache-2.0). A licence in
NO_NOTICE_LICENCES needs nothing. Anything else fails: a source whose repository cannot be worked out, a CC BY
licence spelt another way, and a licence this check does not know (never «needs no notice» by default). Exit 0 if
every source is covered, 1 otherwise (director ruling N15, Plan 5b Task 7c; audit M1: android.yml, lists.yml and
release.yml run it). Standard library only.
"""
import argparse
import re
import sys
import urllib.parse
from pathlib import Path

# Run with `python3 -I`, which leaves the script's own folder off sys.path: put it back for strict_json alone.
sys.path.insert(0, str(Path(__file__).resolve().parent))
import strict_json  # noqa: E402

# The one place where the licences that require a notice in NOTICE are listed (docs/legal/fuentes-de-datos.md:
# MIT, BSD-2/3-Clause and ISC keep their copyright and permission notice, CC-BY-4.0 its attribution; the
# Unlicense and Apache-2.0 sources are credited by repository, Apache-2.0's text is LICENSES/Apache-2.0.txt).
ATTRIBUTION_LICENCES = frozenset({"CC-BY-4.0", "MIT", "BSD-2-Clause", "BSD-3-Clause", "ISC", "Unlicense", "Apache-2.0"})
# Licences of published sources that need no NOTICE line (CC0: public domain; CERT Polska: its usage policy).
NO_NOTICE_LICENCES = frozenset({"CC0-1.0", "LicenseRef-CERT-Polska-Warning-List"})
# Text NOTICE must contain once for a licence (whitespace-insensitive): the permission notice that must
# accompany copies, or for Apache-2.0 the licence name (its text is in LICENSES/Apache-2.0.txt).
LICENCE_TEXT_MARKERS = {
    "MIT": "Permission is hereby granted, free of charge, to any person obtaining a copy",
    "BSD-2-Clause": "Redistribution and use in source and binary forms, with or without",
    "BSD-3-Clause": "Neither the name of the copyright holder nor the names of its",
    "ISC": "Permission to use, copy, modify, and/or distribute this software for any",
    "Apache-2.0": "Apache License, Version 2.0",
}
# Any spelling of a Creative Commons Attribution licence ("CC BY 4.0", "cc-by-4.0", "CC-BY-SA-4.0"...). One that is
# not written exactly as a key of ATTRIBUTION_LICENCES is an error, never a source that needs no attribution
# (7c review m4).
_CC_BY_LIKE = re.compile(r"(?<![a-z0-9])cc[\s_-]*by(?![a-z])", re.IGNORECASE)


def looks_like_cc_by(licence):
    """Whether `licence` names a Creative Commons Attribution licence, however it is spelt."""
    return isinstance(licence, str) and _CC_BY_LIKE.search(licence) is not None

_NAME = re.compile(r"^[A-Za-z0-9._-]+$")
_MAX_BYTES = 1 << 20


def repo_url(download_url):
    """https://github.com/<owner>/<repo> of a GitHub download URL; ValueError if it cannot be worked out.

    Accepted shapes: https://raw.githubusercontent.com/<owner>/<repo>/<ref>/<path> and
    https://github.com/<owner>/<repo>[/...].
    """
    if not isinstance(download_url, str) or any(c.isspace() or ord(c) < 32 for c in download_url):
        raise ValueError("not a plain URL string")
    parts = urllib.parse.urlsplit(download_url)
    if parts.scheme != "https" or parts.netloc not in ("raw.githubusercontent.com", "github.com"):
        raise ValueError("not an https GitHub URL: %r" % download_url)
    segments = parts.path.split("/")[1:]
    need = 3 if parts.netloc == "raw.githubusercontent.com" else 2
    if len(segments) < need or not all(segments[:2]):
        raise ValueError("no owner/repo in %r" % download_url)
    owner, repo = segments[0], segments[1]
    if not all(_NAME.match(x) and x not in (".", "..") for x in (owner, repo)):
        raise ValueError("invalid owner/repo in %r" % download_url)
    return "https://github.com/%s/%s" % (owner, repo)


def _sources(manifest):
    if not isinstance(manifest, dict) or not isinstance(manifest.get("lists"), list):
        raise ValueError("manifest: lists must be an array")
    for lst in manifest["lists"]:
        if not isinstance(lst, dict) or not isinstance(lst.get("sources"), list):
            raise ValueError("manifest: every list needs a sources array")
        for s in lst["sources"]:
            if not (isinstance(s, dict) and all(isinstance(s.get(k), str) for k in ("name", "url", "license"))):
                raise ValueError("manifest: every source needs string name, url and license")
            yield s


def _squash(text):
    return " ".join(text.split())


def missing(manifest, notice):
    """One message per problem: a notice-licence source whose repository URL or licence text is not in `notice`.

    Each source is reported once even if several lists name it. ValueError if the manifest is malformed.
    """
    out, seen = [], set()
    squashed = _squash(notice)
    for s in _sources(manifest):
        key = (s["name"], s["url"], s["license"])
        if key in seen:
            continue
        seen.add(key)
        if s["license"] not in ATTRIBUTION_LICENCES:
            if looks_like_cc_by(s["license"]):
                out.append("%s (%r): a CC BY licence that is not the canonical CC-BY-4.0" % (s["name"], s["license"]))
            elif s["license"] not in NO_NOTICE_LICENCES:
                out.append("%s (%r): a licence this check does not know; add it to ATTRIBUTION_LICENCES or "
                           "NO_NOTICE_LICENCES after the legal review" % (s["name"], s["license"]))
            continue
        marker = LICENCE_TEXT_MARKERS.get(s["license"])
        if marker is not None and _squash(marker) not in squashed:
            out.append("%s (%s): the %s licence text is not in NOTICE" % (s["name"], s["license"], s["license"]))
        try:
            repo = repo_url(s["url"])
        except ValueError:
            out.append("%s (%s): cannot work out its repository from the download URL" % (s["name"], s["license"]))
            continue
        # The repository URL as a whole: not a prefix of a longer repository name.
        if not re.search(re.escape(repo) + r"(?![A-Za-z0-9_-])", notice):
            out.append("%s (%s): %s is not in NOTICE" % (s["name"], s["license"], repo))
    return out


def load_manifest(path):
    """The manifest at `path`, read JSON-strict (strict_json.load_manifest), or OSError/ValueError."""
    return strict_json.load_manifest(Path(path).read_bytes())


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--manifest", required=True)
    ap.add_argument("--notice", required=True)
    args = ap.parse_args(argv)
    try:
        for p in (args.manifest, args.notice):
            if Path(p).stat().st_size > _MAX_BYTES:
                raise ValueError("%s is larger than 1 MiB" % p)
        manifest = load_manifest(args.manifest)
        notice = Path(args.notice).read_text(encoding="utf-8")
        problems = missing(manifest, notice)
    except (OSError, ValueError) as e:  # json.JSONDecodeError and UnicodeDecodeError are ValueErrors
        print("error: %s" % e, file=sys.stderr)
        return 1
    for p in problems:
        print("error: NOTICE does not attribute %s" % p, file=sys.stderr)
    if problems:
        return 1
    print("ok: NOTICE attributes every source under %s" % ", ".join(sorted(ATTRIBUTION_LICENCES)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
