#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""Engine gate for a built APK: the packaged libkorin_jni.so is the plain build, not a test variant.

Two modes (both exit 0 on success, 1 on any failure with the reasons on stderr; standard library only):

  --objcopy TOOL --apk APK --plain DIR --heap DIR
      For every ABI directory in DIR (DIR/<abi>/libkorin_jni.so): the code (.text) and constants (.rodata)
      of the library packaged in APK must be those of the plain cargo-ndk build in --plain, and must differ
      from the ones of the `heap-stats` build in --heap (the counting global allocator, a debug-APK-only
      variant: CRY-012, M9). Sections, not whole files: the packager strips symbols, which does not touch
      them. If the two builds have the same sections the check could not tell them apart and fails.

  --apk SIGNED --same-libs-as UNSIGNED
      Every lib/*/*.so of SIGNED is byte for byte the one of UNSIGNED (signing and alignment only add or
      rewrite the zip around them), and neither has one the other lacks.
"""
import argparse
import hashlib
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

LIB = "libkorin_jni.so"
SECTIONS = (".text", ".rodata")


def dump_section(objcopy, so_path, section):
    """Bytes of [section] in the ELF file [so_path] (llvm-objcopy --dump-section), or None if it has none."""
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp) / "section.bin"
        result = subprocess.run(
            [objcopy, "--dump-section", "%s=%s" % (section, out), str(so_path), "/dev/null"],
            capture_output=True,
            text=True,
        )
        if result.returncode != 0 or not out.exists():
            return None
        return out.read_bytes()


def digests(objcopy, so_path, dump):
    """{section: sha256 hex or None} of the sections that identify a build."""
    result = {}
    for section in SECTIONS:
        data = dump(objcopy, so_path, section)
        result[section] = None if data is None else hashlib.sha256(data).hexdigest()
    return result


def abis_in(directory):
    return sorted(p.name for p in Path(directory).iterdir() if (p / LIB).is_file())


def check_variant(objcopy, apk, plain_dir, heap_dir, dump=dump_section):
    """Problems found comparing the engine packaged in [apk] with the plain and heap-stats builds."""
    errors = []
    abis = abis_in(plain_dir)
    if not abis:
        return ["no %s found under %s" % (LIB, plain_dir)]
    with zipfile.ZipFile(apk) as z, tempfile.TemporaryDirectory() as tmp:
        for abi in abis:
            entry = "lib/%s/%s" % (abi, LIB)
            if entry not in z.namelist():
                errors.append("%s has no %s" % (apk, entry))
                continue
            packaged = Path(tmp) / ("%s.so" % abi)
            packaged.write_bytes(z.read(entry))
            errors += compare_abi(objcopy, abi, packaged, Path(plain_dir) / abi / LIB, Path(heap_dir) / abi / LIB, dump)
    return errors


def compare_abi(objcopy, abi, packaged, plain, heap, dump):
    got = digests(objcopy, packaged, dump)
    want = digests(objcopy, plain, dump)
    heap_sections = digests(objcopy, heap, dump)
    for section in SECTIONS:
        if got[section] is None or want[section] is None:
            return ["%s: no %s section in the packaged or the plain library" % (abi, section)]
    errors = []
    if got != want:
        errors.append("%s: the packaged %s differs from the plain build (is it the heap-stats variant?)" % (abi, LIB))
    if want == heap_sections:
        errors.append("%s: the plain and heap-stats builds are alike, so this check cannot tell them apart" % abi)
    return errors


def libs_of(path):
    with zipfile.ZipFile(path) as z:
        names = [n for n in z.namelist() if n.startswith("lib/") and n.endswith(".so")]
        return {n: hashlib.sha256(z.read(n)).hexdigest() for n in names}


def check_same_libs(signed, unsigned):
    """Problems between the native libraries of the signed and the unsigned APK."""
    a, b = libs_of(signed), libs_of(unsigned)
    errors = []
    for name in sorted(set(a) | set(b)):
        if name not in a:
            errors.append("%s is in the unsigned APK but not in the signed one" % name)
        elif name not in b:
            errors.append("%s is in the signed APK but not in the unsigned one" % name)
        elif a[name] != b[name]:
            errors.append("%s differs between the signed and the unsigned APK" % name)
    return errors


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--apk", required=True)
    p.add_argument("--objcopy")
    p.add_argument("--plain")
    p.add_argument("--heap")
    p.add_argument("--same-libs-as")
    args = p.parse_args(argv)
    if args.same_libs_as:
        errors = check_same_libs(args.apk, args.same_libs_as)
    elif args.objcopy and args.plain and args.heap:
        errors = check_variant(args.objcopy, args.apk, args.plain, args.heap)
    else:
        p.error("give --same-libs-as, or --objcopy with --plain and --heap")
    for e in errors:
        print("error: %s" % e, file=sys.stderr)
    if not errors:
        print("ok: %s" % args.apk)
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
