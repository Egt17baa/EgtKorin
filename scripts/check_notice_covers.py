#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""Checks that NOTICE attributes every source of a lists manifest whose licence requires attribution.

For each lists[].sources[] entry whose `license` is in ATTRIBUTION_LICENCES, NOTICE must contain the source's
repository URL (https://github.com/<owner>/<repo>, worked out from its download URL). A source whose repository
cannot be worked out fails too, and so does one whose licence is a CC BY licence spelt another way. Exit 0 if every such source is covered, 1 otherwise (director ruling N15, Plan 5b
Task 7c: android.yml runs it on the lists snapshot the APK ships). Standard library only.
"""
import argparse
import json
import re
import sys
import urllib.parse
from pathlib import Path

# The one place where the licences that require attribution are listed.
ATTRIBUTION_LICENCES = frozenset({"CC-BY-4.0"})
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


def missing(manifest, notice):
    """One message per attribution-licence source whose repository URL is not in `notice` (or cannot be found).

    Each source is reported once even if several lists name it. ValueError if the manifest is malformed.
    """
    out, seen = [], set()
    for s in _sources(manifest):
        key = (s["name"], s["url"], s["license"])
        if key in seen:
            continue
        if s["license"] not in ATTRIBUTION_LICENCES:
            if looks_like_cc_by(s["license"]):
                seen.add(key)
                out.append("%s (%r): a CC BY licence that is not the canonical %s"
                           % (s["name"], s["license"], " or ".join(sorted(ATTRIBUTION_LICENCES))))
            continue
        seen.add(key)
        try:
            repo = repo_url(s["url"])
        except ValueError:
            out.append("%s (%s): cannot work out its repository from the download URL" % (s["name"], s["license"]))
            continue
        # The repository URL as a whole: not a prefix of a longer repository name.
        if not re.search(re.escape(repo) + r"(?![A-Za-z0-9_-])", notice):
            out.append("%s (%s): %s is not in NOTICE" % (s["name"], s["license"], repo))
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--manifest", required=True)
    ap.add_argument("--notice", required=True)
    args = ap.parse_args(argv)
    try:
        for p in (args.manifest, args.notice):
            if Path(p).stat().st_size > _MAX_BYTES:
                raise ValueError("%s is larger than 1 MiB" % p)
        manifest = json.loads(Path(args.manifest).read_text(encoding="utf-8"))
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
