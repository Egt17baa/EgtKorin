#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""That one APK can be installed over another: the same package and a higher versionCode. That both carry the same key
is for who signs them (scripts/sign_throwaway.sh).

Usage: check_update_pair.py --aapt2 AAPT2 OLDER.apk NEWER.apk
"""
import argparse
import re
import subprocess
import sys

PACKAGE = re.compile(r"^package: name='([^']+)' versionCode='(\d+)' ", re.M)


def read(aapt2, apk):
    """(package, versionCode) of an APK; None when they cannot be read."""
    try:
        said = subprocess.run([aapt2, "dump", "badging", apk], capture_output=True, text=True, timeout=120)
    except (OSError, subprocess.TimeoutExpired):
        return None
    found = PACKAGE.match(said.stdout)
    return (found[1], int(found[2])) if said.returncode == 0 and found else None


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--aapt2", required=True)
    parser.add_argument("older")
    parser.add_argument("newer")
    args = parser.parse_args(argv)
    older, newer = read(args.aapt2, args.older), read(args.aapt2, args.newer)
    if older is None or newer is None:
        print("::error::the package and version of %s cannot be read" % (args.older if older is None else args.newer))
        return 1
    if older[0] != newer[0] or older[1] >= newer[1]:
        print("::error::%s %d does not install over %s %d" % (newer + older))
        return 1
    print("ok: %s %d installs over %d" % (newer + older[1:]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
