#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""Fails unless a built APK carries the repository's legal texts byte by byte and none of the test hooks.

Legal texts: assets/NOTICE, assets/LICENSE and every file of LICENSES/ are the repository's, and assets/LICENSES/
holds nothing else (the «Licencias» screen shows them whole; GPLv3 and the licences of the libraries ask for it).

Test hooks: the analyzer's crash and hang hooks (cargo feature test-hooks) leave LIB_MARKER in libkorin_jni.so; the
app's fault points, the app scan's hold, the worker's, the boot's and the watch's traces and the debug-only receiver
leave DEX_MARKERS in a DEX. Both belong to the debug build alone. With --control DEBUG_APK every marker must be found
there, so that a marker renamed in the code cannot leave this check blind.

An entry that is missing, empty, repeated or unreadable is a failure. Exit 0 if clean, 1 otherwise (reasons on
stderr), 2 on wrong usage. Standard library only.
Usage: check_apk_contents.py [--repo DIR] [--control DEBUG_APK] APK
"""
import argparse
import re
import sys
import zipfile
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LIB = "libkorin_jni.so"
ABIS = ("arm64-v8a", "armeabi-v7a", "x86_64")
LIB_MARKER = "egtkorin-test-hook"
DEX_MARKERS = ("test-hooks", "app-scan-hold", "foreground entered", "E2eAppScanReceiver", "boot watch: ",
               "boot receiver: ", "watch offer: ")
DEX = re.compile(r"classes\d*\.dex")
NATIVE = re.compile(r"lib/.+\.so")


def read_all(apk, wanted):
    """({name: bytes} of the entries of [apk] that [wanted] takes, problems)."""
    found, errors = {}, []
    try:
        with zipfile.ZipFile(apk) as z:
            for info in z.infolist():
                if not wanted(info.filename):
                    continue
                if info.filename in found:
                    errors.append("%s is there twice" % info.filename)
                found[info.filename] = z.read(info)
    except (OSError, ValueError, NotImplementedError, RuntimeError, EOFError, zipfile.BadZipFile, zlib.error) as e:
        errors.append("cannot be read (%s)" % type(e).__name__)
    return found, errors


def is_legal(name):
    return name in ("assets/NOTICE", "assets/LICENSE") or name.startswith("assets/LICENSES/") and name[-1] != "/"


def check_legal(content, repo):
    """Problems of the legal texts in [content] against the ones of [repo]."""
    errors, repo = [], Path(repo)
    names = ["NOTICE", "LICENSE"] + sorted(
        p.relative_to(repo).as_posix() for p in (repo / "LICENSES").rglob("*") if p.is_file())
    if len(names) == 2:
        errors.append("the repository has no LICENSES/")
    for name in names:
        data = content.get("assets/" + name)
        try:
            wanted = (repo / name).read_bytes()
        except OSError:
            errors.append("the repository has no readable %s" % name)
            continue
        if data is None:
            errors.append("no assets/%s" % name)
        elif data != wanted or not data:
            errors.append("assets/%s differs from %s" % (name, name))
    extra = sorted(n for n in content if is_legal(n) and n[len("assets/"):] not in names)
    return errors + ["%s is not in the repository" % n for n in extra]


def parts(content):
    """(DEX files, native libraries, problems) of [content]: what the hooks are looked for in."""
    dex = {n: d for n, d in content.items() if DEX.fullmatch(n)}
    libs = {n: d for n, d in content.items() if NATIVE.fullmatch(n)}
    errors = [] if dex else ["no classes*.dex"]
    errors += ["no lib/%s/%s" % (abi, LIB) for abi in ABIS if "lib/%s/%s" % (abi, LIB) not in libs]
    errors += ["%s is empty" % n for n, d in sorted({**dex, **libs}.items()) if not d]
    return dex, libs, errors


def check_no_hooks(content):
    dex, libs, errors = parts(content)
    for name, data in sorted(dex.items()):
        errors += ["%s names %s (the app's test hooks)" % (name, m) for m in DEX_MARKERS if m.encode() in data]
    errors += ["%s contains the analyzer's test hooks" % n for n, d in sorted(libs.items()) if LIB_MARKER.encode() in d]
    return errors


def check_control(content):
    """Problems of the debug APK as the proof that the markers can be seen."""
    dex, libs, errors = parts(content)
    errors += ["no DEX names %s: the check would be blind" % m for m in DEX_MARKERS
               if not any(m.encode() in d for d in dex.values())]
    errors += ["lib/%s/%s lacks the test hooks: the check would be blind" % (abi, LIB) for abi in ABIS
               if LIB_MARKER.encode() not in libs.get("lib/%s/%s" % (abi, LIB), LIB_MARKER.encode())]
    return errors


def check(apk, repo, control=None):
    content, errors = read_all(apk, lambda n: is_legal(n) or DEX.fullmatch(n) or NATIVE.fullmatch(n))
    errors = ["%s: %s" % (apk, e) for e in errors + check_legal(content, repo) + check_no_hooks(content)]
    if control is not None:
        content, unread = read_all(control, lambda n: DEX.fullmatch(n) or NATIVE.fullmatch(n))
        errors += ["%s: %s" % (control, e) for e in unread + check_control(content)]
    return errors


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("--repo", default=str(ROOT))
    parser.add_argument("--control", help="the debug APK, where every marker must be seen")
    parser.add_argument("apk")
    args = parser.parse_args(argv)
    errors = check(args.apk, args.repo, args.control)
    for error in errors:
        print("::error::" + error, file=sys.stderr)
    if not errors:
        print("ok %s: legal texts byte by byte, no test hooks" % args.apk)
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
