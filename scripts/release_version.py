#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""Turn a release tag vX.Y.Z into the app's versionName and versionCode.

versionName = the tag without the `v`; versionCode = major*10000 + minor*100 + patch.
Accepted: ^v[0-9]+\\.[0-9]+\\.[0-9]+$ with no leading zeros, minor and patch <= 99, and a versionCode
in 1..2100000000 (Google Play's limit). Prints `version_name=...` and `version_code=...` lines (the
$GITHUB_OUTPUT format) and exits 0; anything else is not a release tag: message on stderr, exit 1.
Standard library only.
"""
import re
import sys

TAG_RE = re.compile(r"v(0|[1-9][0-9]*)\.(0|[1-9][0-9]?)\.(0|[1-9][0-9]?)", re.ASCII)
MAX_VERSION_CODE = 2_100_000_000


def parse_tag(tag):
    """Return (versionName, versionCode) for a release tag; raise ValueError otherwise."""
    m = TAG_RE.fullmatch(tag)
    if m is None:
        raise ValueError("not a release tag (expected vX.Y.Z, minor and patch 0-99, no leading zeros)")
    major, minor, patch = (int(g) for g in m.groups())
    code = major * 10000 + minor * 100 + patch
    if not 1 <= code <= MAX_VERSION_CODE:
        raise ValueError("not a release tag: versionCode %d is outside 1..%d" % (code, MAX_VERSION_CODE))
    return tag[1:], code


def main(argv):
    if len(argv) != 2:
        print("usage: release_version.py vX.Y.Z", file=sys.stderr)
        return 1
    try:
        name, code = parse_tag(argv[1])
    except ValueError as e:
        print("error: %r is %s" % (argv[1], e), file=sys.stderr)
        return 1
    print("version_name=%s" % name)
    print("version_code=%d" % code)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
