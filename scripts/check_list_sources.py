#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""What the release of an APK attaches about its lists (release.yml): list-licences.json and the source of each copyleft
list (source-<kind>-<16 hex>.tar.gz), as fetch_snapshot.py --legal-out leaves them.

The folder has to hold exactly those files, and list-licences.json has to be the one of the manifest inside the APK: the
licence of each list, its file, and the SHA-256 of its source. Each source opens, and its text is exactly the entries of
the list in the APK. Without it there is no release, not even with no copyleft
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
import publish_lists  # noqa: E402

LISTS = "assets/lists/"
MANIFEST = LISTS + "manifest.json"


def check(apk, folder):
    folder = Path(folder)
    with tempfile.TemporaryDirectory() as tmp, zipfile.ZipFile(apk) as z:
        manifest = Path(tmp) / "manifest.json"
        manifest.write_bytes(z.read(MANIFEST))
        doc = fs._load(manifest)
        lists = {source: (kind, z.read(LISTS + name)) for kind, name, _, source in publish_lists.list_rows(doc) if source}
    sources = dict(fs._list_licences(folder / fs.LIST_LICENCES, doc))
    if any(p.is_symlink() or not p.is_file() for p in folder.iterdir()) \
            or {p.name for p in folder.iterdir()} != {fs.LIST_LICENCES, *sources}:
        raise fs.SnapshotError("not %s and the sources it names alone" % fs.LIST_LICENCES)
    for name, sha in sources.items():
        if fs._sha256(folder / name) != sha:
            raise fs.SnapshotError("%s: not the one of %s" % (name, fs.LIST_LICENCES))
        kind, listed = lists[name]
        publish_lists.check_bundle(kind, (folder / name).read_bytes(), listed)
    return len(sources)


def main(argv=None, out=print):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--apk", required=True)
    ap.add_argument("--dir", required=True)
    args = ap.parse_args(argv)
    try:
        out("sources of copyleft lists: %d" % check(args.apk, args.dir))
        return 0
    except (fs.SnapshotError, publish_lists.PublishError, OSError, KeyError, ValueError, TypeError, AttributeError, zipfile.BadZipFile) as e:
        out("::error::the licences and sources of the lists of this APK are not there as they must be (%s)"
            % (e if isinstance(e, (fs.SnapshotError, publish_lists.PublishError)) else type(e).__name__))
        return 1


if __name__ == "__main__":
    sys.exit(main())
