#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""The age of the lists in the APK of a release (release.yml): MAX_AGE at most when it is built and
again right before it is published, and never to come.

The app says that lists over 7 days are out of date: whoever installs it must not start there. The oldest date counts: a
list kept from an earlier publication is as old as the `carried` of the manifest says.
Exit 0 if it is so, 1 otherwise, also when it cannot be read. Standard library only.
"""
import argparse
import datetime
import sys
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import carry_lists  # noqa: E402
import strict_json  # noqa: E402

MAX_AGE = datetime.timedelta(days=6)
MANIFEST = "assets/lists/manifest.json"


def main(argv=None, now=None, out=print):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("apk")
    args = ap.parse_args(argv)
    now = now or datetime.datetime.now(datetime.timezone.utc)
    try:
        with zipfile.ZipFile(args.apk) as apk:
            manifest = strict_json.load_manifest(apk.read(MANIFEST))
        dates = [carry_lists.parse_time(t) for t in
                 [manifest["generated_at"], *carry_lists.carried_dates(manifest).values()]]
    except (OSError, KeyError, ValueError, TypeError, AttributeError, zipfile.BadZipFile) as e:
        out("::error::cannot read the date of the bundled lists (%s)" % type(e).__name__)
        return 1
    oldest = min(dates).strftime("%Y-%m-%dT%H:%M:%SZ")
    if max(dates) > now:
        out("::error::the bundled lists have a date in the future")
        return 1
    if now - min(dates) > MAX_AGE:
        out("::error::the bundled lists are of %s: over %d days; publish them again first" % (oldest, MAX_AGE.days))
        return 1
    out("bundled lists of %s: %d days at most" % (oldest, MAX_AGE.days))
    return 0


if __name__ == "__main__":
    sys.exit(main())
