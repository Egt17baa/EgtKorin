#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""What the release of an APK attaches about its lists (release.yml): list-licences.json and the source of each copyleft
list (source-<kind>-<16 hex>.tar.gz), as fetch_snapshot.py --legal-out leaves them.

The folder has to hold exactly those files, and list-licences.json has to be the one of the manifest inside the APK: the
licence of each list, its file, and the SHA-256 of its source. Without it there is no release, not even with no copyleft
list: the app says where the licences are.
Exit 0 if it is so, 1 otherwise. Standard library only; no network.
"""
import argparse
import sys
import tempfile
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import fetch_snapshot as fs  # noqa: E402

MANIFEST = "assets/lists/manifest.json"


def check(apk, folder):
    folder = Path(folder)
    with tempfile.TemporaryDirectory() as tmp, zipfile.ZipFile(apk) as z:
        manifest = Path(tmp) / "manifest.json"
        manifest.write_bytes(z.read(MANIFEST))
        doc = fs._load(manifest)
    sources = dict(fs._list_licences(folder / fs.LIST_LICENCES, doc))
    if any(p.is_symlink() or not p.is_file() for p in folder.iterdir()) \
            or {p.name for p in folder.iterdir()} != {fs.LIST_LICENCES, *sources}:
        raise fs.SnapshotError("not %s and the sources it names alone" % fs.LIST_LICENCES)
    for name, sha in sources.items():
        if fs._sha256(folder / name) != sha:
            raise fs.SnapshotError("%s: not the one of %s" % (name, fs.LIST_LICENCES))
    return len(sources)


def main(argv=None, out=print):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--apk", required=True)
    ap.add_argument("--dir", required=True)
    args = ap.parse_args(argv)
    try:
        out("sources of copyleft lists: %d" % check(args.apk, args.dir))
        return 0
    except (fs.SnapshotError, OSError, KeyError, ValueError, TypeError, AttributeError, zipfile.BadZipFile) as e:
        out("::error::the licences and sources of the lists of this APK are not there as they must be (%s)"
            % (e if isinstance(e, fs.SnapshotError) else type(e).__name__))
        return 1


if __name__ == "__main__":
    sys.exit(main())
