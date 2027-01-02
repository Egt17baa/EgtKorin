#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""Checks in an APK that the app and its native library find each other by name, which R8 could change.

In each of the three architectures, every function that libkorin_jni.so gives to Java has its `native` method in the DEX
files, and every `native` method of the app's own classes has its function, which no other has. And the class KorinException
is there with its name, as a RuntimeException, and with the constructor (String, String), which the engine calls to say that
it refuses something: without it the app would get an error that it does not expect, and only then.

It compares names. It does not see a native method that has other parameters, returns something else or is static: the
library does not say what its functions take. Nor whether they work: the tests of the app on a device call them. Exit 0 if clean, 1 otherwise, also with a file that cannot be read whole. Standard
library only.
"""
import argparse
import re
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from check_apk_contents import ABIS, DEX, LIB, NATIVE, parts, read_all  # noqa: E402

OWN = "Lio/github/egt17baa/egtkorin/"
EXCEPTION = OWN + "core/KorinException;"
CONSTRUCTOR = ("<init>", "(Ljava/lang/String;Ljava/lang/String;)V")
PARENT = "Ljava/lang/RuntimeException;"
ACC_NATIVE = 0x100
NO_INDEX = 0xFFFFFFFF
SHT_DYNSYM = 11


def uleb(data, at):
    value = shift = 0
    while True:
        byte = data[at]
        at, value, shift = at + 1, value | (byte & 127) << shift, shift + 7
        if byte < 128:
            return value, at
        if shift > 28:
            raise ValueError("a number too long")


def dex_methods(data):
    """([(class, method, signature, flags)], {class: what it extends}) of what a DEX file defines."""
    if not re.match(rb"dex\n0(?:3[5-9]|40)\0", data):  # the later ones are laid out in another way
        raise ValueError("not a DEX file of a known version")

    def table(at):
        return struct.unpack_from("<II", data, at)

    (_, strings), (_, types), (_, protos), (_, methods), (classes, class_defs) = map(table, (0x38, 0x40, 0x48, 0x58, 0x60))

    def string(i):
        _, at = uleb(data, struct.unpack_from("<I", data, strings + 4 * i)[0])
        return data[at:data.index(b"\0", at)].decode("utf-8", "replace")

    def type_name(i):
        return string(struct.unpack_from("<I", data, types + 4 * i)[0])

    def signature(i):
        _, returns, given = struct.unpack_from("<III", data, protos + 12 * i)
        params = struct.unpack_from("<%dH" % struct.unpack_from("<I", data, given), data, given + 4) if given else ()
        return "(%s)%s" % ("".join(map(type_name, params)), type_name(returns))

    out, parents = [], {}
    for n in range(classes):
        fields = struct.unpack_from("<8I", data, class_defs + 32 * n)
        name, at = type_name(fields[0]), fields[6]
        parents[name] = type_name(fields[2]) if fields[2] != NO_INDEX else ""
        if not at:
            out.append((name, "", "", 0))
            continue
        counts = []
        for _ in range(4):
            count, at = uleb(data, at)
            counts.append(count)
        for _ in range(2 * (counts[0] + counts[1])):
            _, at = uleb(data, at)
        for count in counts[2:]:
            method = 0
            for _ in range(count):
                step, at = uleb(data, at)
                flags, at = uleb(data, at)
                _, at = uleb(data, at)
                method += step
                _, proto, called = struct.unpack_from("<HHI", data, methods + 8 * method)
                out.append((name, string(called), signature(proto), flags))
    return out, parents


def exported(data):
    """The names of the functions that a library gives to Java."""
    if data[:4] != b"\x7fELF" or data[4] not in (1, 2) or data[5] != 1:
        raise ValueError("not a little-endian ELF file")
    wide = data[4] == 2
    at, = struct.unpack_from("<Q" if wide else "<I", data, 0x28 if wide else 0x20)
    size, count = struct.unpack_from("<HH", data, 0x3A if wide else 0x2E)
    sections = [struct.unpack_from("<IIQQQQIIQQ" if wide else "<10I", data, at + size * n) for n in range(count)]
    tables = [s for s in sections if s[1] == SHT_DYNSYM]
    if len(tables) != 1:
        raise ValueError("no table of its functions")
    _, _, _, _, symbols, length, link, _, _, step = tables[0]
    names = sections[link][4]
    out = set()
    for n in range(length // step):
        if wide:
            name, _, _, where = struct.unpack_from("<IBBH", data, symbols + step * n)
        else:
            name, _, _, _, _, where = struct.unpack_from("<IIIBBH", data, symbols + step * n)
        if where and data[names + name:names + name + 5] == b"Java_":  # 0: one that it asks for
            out.add(data[names + name:data.index(b"\0", names + name)].decode("ascii"))
    return out


def jni_name(cls, method):
    """The name that Java looks for (without the long form of the overloaded ones, which the engine has none of)."""
    def escape(text):
        plain = {"/": "_", "_": "_1", ";": "_2", "[": "_3"}
        return "".join(plain.get(c, c if c.isascii() and c.isalnum() else "_0%04x" % ord(c)) for c in text)
    return "Java_%s_%s" % (escape(cls[1:-1]), escape(method))


def check(apk):
    content, errors = read_all(apk, lambda n: DEX.fullmatch(n) or NATIVE.fullmatch(n))
    dex, libs, missing = parts(content)
    errors += missing
    methods, parents = [], {}
    for name, data in sorted(dex.items()):
        try:
            more, extends = dex_methods(data)
            methods += more
            parents.update(extends)
        except (ValueError, IndexError, struct.error) as e:
            errors.append("%s cannot be read (%s)" % (name, type(e).__name__))
    native = {jni_name(c, m) for c, m, _, flags in methods if flags & ACC_NATIVE}
    mine = [jni_name(c, m) for c, m, _, flags in methods if flags & ACC_NATIVE and c.startswith(OWN)]
    own = set(mine)
    errors += ["%s is more than one native method" % n for n in sorted(own) if mine.count(n) > 1]
    if not own:
        errors.append("the app has no native method")
    if (EXCEPTION,) + CONSTRUCTOR not in {m[:3] for m in methods}:
        errors.append("no class KorinException with its name and its constructor (String, String)")
    elif parents.get(EXCEPTION) != PARENT:
        errors.append("KorinException is not a RuntimeException")
    for abi in ABIS:
        lib = "lib/%s/%s" % (abi, LIB)
        try:
            given = exported(libs.get(lib, b""))
        except (ValueError, IndexError, ZeroDivisionError, struct.error) as e:
            errors.append("%s cannot be read (%s)" % (lib, type(e).__name__))
            continue
        errors += ["%s: %s has no native method in the app" % (abi, n) for n in sorted(given - native)]
        errors += ["%s: %s is not in the library" % (abi, n) for n in sorted(own - given)]
    return errors, len(own)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("apk")
    apk = parser.parse_args(argv).apk
    errors, count = check(apk)
    for error in errors:
        print("::error::%s: %s" % (apk, error), file=sys.stderr)
    if not errors:
        print("ok %s: %d native functions, the same in the app and in the library; KorinException" % (apk, count))
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
