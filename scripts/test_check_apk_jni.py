#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""Tests for check_apk_jni.py, with small DEX and ELF files made here; and where release.yml runs it."""
import contextlib
import io
import struct
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_apk_jni as caj  # noqa: E402

NATIVE_CLASS = caj.OWN + "core/KorinNative;"
TEXT = "Ljava/lang/String;"
PUBLIC, NATIVE = 1, 0x101
# class: [(method, parameters, flags)]; what every method returns is V.
APP = {caj.EXCEPTION: [("<init>", (TEXT,), PUBLIC), ("<init>", (TEXT, TEXT), PUBLIC)],
       NATIVE_CLASS: [("<init>", (), PUBLIC), ("nativeScan", (TEXT,), NATIVE), ("native_x", (), NATIVE)],
       "Landroidx/other/Lib;": [("nativeOther", (), NATIVE)]}
PREFIX = "Java_io_github_egt17baa_egtkorin_core_KorinNative_"
GIVEN = (PREFIX + "nativeScan", PREFIX + "native_1x")


def uleb(n):
    out = bytearray()
    while n > 127:
        out.append(n & 127 | 128)
        n >>= 7
    return bytes(out + bytes([n]))


def dex(classes, version=b"039", parents=None):
    """A DEX file with what check_apk_jni.py reads of one; `parents`: {class: what it extends}, None for nothing."""
    parents = {c: "Ljava/lang/RuntimeException;" for c in classes} | (parents or {})
    protos = sorted({p for ms in classes.values() for _, p, _ in ms})
    strings = sorted({"V", *classes, *filter(None, parents.values()), *(x for ms in classes.values() for m, p, _ in ms for x in (m, *p))})
    types = [s for s in strings if s == "V" or s.endswith(";")]
    methods = [(c, m, p) for c, ms in classes.items() for m, p, _ in ms]
    sizes = [4 * len(strings), 4 * len(types), 12 * len(protos), 0, 8 * len(methods), 32 * len(classes)]
    at = [0x70]
    for s in sizes:
        at.append(at[-1] + s)
    tail, tables = bytearray(), [b""] * 6

    def put(data):
        while (at[-1] + len(tail)) % 4:
            tail.append(0)
        tail.extend(data)
        return at[-1] + len(tail) - len(data)
    tables[0] = b"".join(struct.pack("<I", put(uleb(len(s)) + s.encode() + b"\0")) for s in strings)
    tables[1] = b"".join(struct.pack("<I", strings.index(t)) for t in types)
    tables[2] = b"".join(struct.pack("<III", 0, types.index("V"), put(struct.pack("<I%dH" % len(p), len(p), *map(types.index, p)))
                                     if p else 0) for p in protos)
    tables[4] = b"".join(struct.pack("<HHI", types.index(c), protos.index(p), strings.index(m)) for c, m, p in methods)
    first = 0
    for c, ms in classes.items():
        body = uleb(1) + uleb(0) + uleb(len(ms)) + uleb(0) + uleb(0) + uleb(1)  # a field, to be passed over
        for n, (_, _, flags) in enumerate(ms):
            body += uleb(first if n == 0 else 1) + uleb(flags) + uleb(0)
        first += len(ms)
        tables[5] += struct.pack("<8I", types.index(c), 1, types.index(parents[c]) if parents[c] else 0xFFFFFFFF, 0, 0, 0, put(body) if ms else 0, 0)
    counts = (len(strings), len(types), len(protos), 0, len(methods), len(classes))
    head = b"dex\n" + version + b"\0" + bytes(0x38 - 8) + b"".join(struct.pack("<II", n, o) for n, o in zip(counts, at))
    return head.ljust(0x70, b"\0") + b"".join(tables) + bytes(tail)


def elf(names, wide=True, asked=()):
    """An ELF file with a table of functions: [names] in it, [asked] taken from others."""
    texts, symbols = b"\0", bytes(24 if wide else 16)
    for name, where in [(n, 7) for n in names] + [(n, 0) for n in asked]:
        symbols += (struct.pack("<IBBHQQ", len(texts), 0x12, 0, where, 0, 0) if wide
                    else struct.pack("<IIIBBH", len(texts), 0, 0, 0x12, 0, where))
        texts += name.encode() + b"\0"
    start = 64
    rows = [(0,) * 10, (0, 11, 0, 0, start, len(symbols), 2, 0, 8, 24 if wide else 16),
            (0, 3, 0, 0, start + len(symbols), len(texts), 0, 0, 1, 0)]
    sections = b"".join(struct.pack("<IIQQQQIIQQ" if wide else "<10I", *r) for r in rows)
    head = bytearray(64)
    head[:6] = b"\x7fELF" + bytes([2 if wide else 1, 1])
    struct.pack_into("<Q" if wide else "<I", head, 0x28 if wide else 0x20, start + len(symbols) + len(texts))
    struct.pack_into("<HH", head, 0x3A if wide else 0x2E, 64 if wide else 40, 3)
    return bytes(head) + symbols + texts + sections


class Names(unittest.TestCase):
    def run_on(self, dexes, libs=None):
        good = {abi: elf(GIVEN, abi != "armeabi-v7a", ["Java_asked_for"]) for abi in caj.ABIS}
        with tempfile.TemporaryDirectory() as d:
            apk = Path(d) / "a.apk"
            with zipfile.ZipFile(apk, "w") as z:
                for n, data in enumerate(dexes):
                    z.writestr("classes%s.dex" % (n + 1 if n else ""), data)
                for abi, data in {**good, **(libs or {})}.items():
                    if data is not None:
                        z.writestr("lib/%s/libkorin_jni.so" % abi, data)
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = caj.main([str(apk)])
        self.assertEqual(code, 1 if err.getvalue() else 0)
        return code, out.getvalue(), err.getvalue()

    def test_a_good_one(self):
        code, out, err = self.run_on([dex(APP)])
        self.assertEqual((code, err), (0, ""))
        self.assertIn("2 native functions", out)
        # In more than one DEX file.
        self.assertEqual(self.run_on([dex({c: APP[c]}) for c in APP])[0], 0)

    def without(self, cls, *method):
        return {**APP, cls: [m for m in APP[cls] if m[:2] != method]}

    def test_what_r8_could_do(self):
        renamed = {("La/a;" if c == NATIVE_CLASS else c): ms for c, ms in APP.items()}
        cases = {
            "a native method gone": (self.without(NATIVE_CLASS, "nativeScan", (TEXT,)), "nativeScan has no native method", 3),
            "its class with another name": (renamed, "has no native method", 7),
            "the exception with another name": ({("La/b;" if c == caj.EXCEPTION else c): m for c, m in APP.items()}, "KorinException", 1),
            "the exception without its constructor": (self.without(caj.EXCEPTION, "<init>", (TEXT, TEXT)), "KorinException", 1),
            "a method that is no longer native": ({**APP, NATIVE_CLASS: [(m, p, PUBLIC) if m == "nativeScan" else (m, p, f)
                                                                         for m, p, f in APP[NATIVE_CLASS]]}, "nativeScan has no", 3),
        }
        for what, (classes, said, lines) in cases.items():
            with self.subTest(what):
                code, _, err = self.run_on([dex(classes)])
                self.assertEqual((code, err.count("\n")), (1, lines), err)
                self.assertIn(said, err)

    def test_what_the_exception_is(self):
        for parent in ("Ljava/lang/Exception;", "Ljava/lang/Object;", "La/b;", None):
            code, _, err = self.run_on([dex(APP, parents={caj.EXCEPTION: parent})])
            self.assertEqual(code, 1)
            self.assertIn("KorinException is not a RuntimeException", err)
        # Of any other class it does not matter.
        self.assertEqual(self.run_on([dex(APP, parents={NATIVE_CLASS: None})])[0], 0)

    def test_two_native_methods_with_one_name(self):
        # Java would give both the same function, whatever their parameters.
        code, _, err = self.run_on([dex({**APP, NATIVE_CLASS: APP[NATIVE_CLASS] + [("nativeScan", (), NATIVE)]})])
        self.assertEqual((code, err.count("\n")), (1, 1), err)
        self.assertIn("nativeScan is more than one native method", err)

    def test_one_architecture_is_enough_to_fail(self):
        for abi in caj.ABIS:
            wide = abi != "armeabi-v7a"
            for what, lib in (("a function less", elf(GIVEN[:1], wide)), ("one more", elf(GIVEN + (PREFIX + "nativeNew",), wide)),
                              ("only asked for", elf(GIVEN[:1], wide, GIVEN[1:])), ("no library", None), ("empty", b""),
                              ("not a library", b"x" * 200), ("cut", elf(GIVEN, wide)[:-50])):
                with self.subTest(abi=abi, what=what):
                    code, _, err = self.run_on([dex(APP)], {abi: lib})
                    self.assertEqual(code, 1)
                    self.assertIn(abi, err)

    def test_a_dex_that_cannot_be_read(self):
        good = dex(APP)
        for data in (b"", b"x" * 300, good[:0x80], good[:-20], dex(APP, b"041")):
            self.assertEqual(self.run_on([data])[0], 1)
            # Nor beside a good one: what it has is not known.
            self.assertEqual(self.run_on([good, data])[0], 1)

    def test_what_is_not_an_apk(self):
        with tempfile.NamedTemporaryFile() as f, contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(caj.main([f.name]), 1)
            self.assertEqual(caj.main(["/nothing"]), 1)


class Workflow(unittest.TestCase):
    def test_both_jobs_look_at_the_signed_apk(self):
        from test_jdk import steps
        from test_workflow_needs import job_block
        for job in ("verify-signed", "verify-signed-dry-run"):
            names = [s[0].split("name: ", 1)[-1] for s in steps(job_block("release.yml", job))]
            at = names.index("the app and its native library find each other (signed APK)")
            self.assertLess(names.index("the APK is the one that was signed"), at, job)
            step = "\n".join(steps(job_block("release.yml", job))[at])
            self.assertIn('python3 -I scripts/check_apk_jni.py "$RUNNER_TEMP/signed/EgtKorin-$VERSION_NAME.apk"', step)
            self.assertIn("VERSION_NAME: ${{ needs.build.outputs.version_name }}", step)
            self.assertNotIn("continue-on-error", step)

    def test_the_build_looks_at_the_release_apk_as_r8_leaves_it(self):
        from test_jdk import steps
        from test_workflow_needs import job_block
        found = ["\n".join(s) for s in steps(job_block("android.yml", "build"))]
        at = next(i for i, s in enumerate(found) if "check_apk_jni.py" in s)
        self.assertIn("python3 -I scripts/check_apk_jni.py android/app/build/outputs/apk/release/app-release-unsigned.apk",
                      found[at])
        self.assertLess(next(i for i, s in enumerate(found) if ":app:assembleRelease" in s), at)
        for how in ("continue-on-error", "        if:"):
            self.assertNotIn(how, found[at])


if __name__ == "__main__":
    unittest.main()
