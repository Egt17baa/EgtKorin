#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""Tests for check_apk_engine.py. The section dump (llvm-objcopy) is replaced by a stand-in that reads
fake libraries ("section=content" lines); the real tool runs on the release APK in the release workflow."""
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_apk_engine as ce  # noqa: E402

ABIS = ("arm64-v8a", "armeabi-v7a", "x86_64")


def fake_so(text=".text=code\n.rodata=data\n"):
    return text.encode()


def fake_dump(_objcopy, so_path, section):
    """Stand-in for `llvm-objcopy --dump-section`: the content of `section=...` in a fake library."""
    for line in Path(so_path).read_text().splitlines():
        name, _, value = line.partition("=")
        if name == section:
            return value.encode()
    return None


def make_apk(path, libs):
    with zipfile.ZipFile(path, "w") as z:
        z.writestr("classes.dex", b"dex")
        for abi, content in libs.items():
            z.writestr("lib/%s/libkorin_jni.so" % abi, content)
    return path


def make_dir(root, content):
    for abi in ABIS:
        d = Path(root) / abi
        d.mkdir(parents=True)
        (d / "libkorin_jni.so").write_bytes(content)
    return root


class EngineVariantTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.plain = fake_so(".text=plain code\n.rodata=data\n.symtab=symbols\n")
        self.heap = fake_so(".text=counting allocator code\n.rodata=data\n.symtab=symbols\n")
        self.stripped = fake_so(".text=plain code\n.rodata=data\n")  # what the packager keeps

    def check(self, apk_lib, plain=None, heap=None):
        apk = make_apk(self.tmp / "app.apk", {abi: apk_lib for abi in ABIS})
        plain_dir = make_dir(self.tmp / "plain", plain or self.plain)
        heap_dir = make_dir(self.tmp / "heap", heap or self.heap)
        return ce.check_variant("objcopy", apk, plain_dir, heap_dir, dump=fake_dump)

    def test_the_plain_engine_passes_even_when_stripped(self):
        self.assertEqual([], self.check(self.stripped))

    def test_the_counting_allocator_build_is_refused(self):
        errors = self.check(self.heap)
        self.assertEqual(3, len(errors))  # one per ABI
        self.assertIn("differs from the plain build", errors[0])

    def test_a_library_that_is_neither_is_refused(self):
        errors = self.check(fake_so(".text=something else\n.rodata=data\n"))
        self.assertTrue(any("differs from the plain build" in e for e in errors))

    def test_a_heap_build_identical_to_the_plain_one_means_the_check_is_blind(self):
        errors = self.check(self.stripped, heap=self.plain)
        self.assertTrue(any("cannot tell" in e for e in errors))

    def test_a_missing_abi_in_the_apk_is_refused(self):
        apk = make_apk(self.tmp / "app.apk", {"arm64-v8a": self.stripped})
        errors = ce.check_variant(
            "objcopy", apk, make_dir(self.tmp / "p", self.plain), make_dir(self.tmp / "h", self.heap), dump=fake_dump
        )
        self.assertEqual(2, len(errors))
        self.assertIn("no lib/armeabi-v7a/libkorin_jni.so", errors[0])

    def test_a_section_missing_from_a_library_is_refused(self):
        errors = self.check(fake_so(".rodata=data\n"))
        self.assertTrue(any("no .text section" in e for e in errors))


class SameLibsTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())

    def apks(self, signed_libs):
        a = make_apk(self.tmp / "unsigned.apk", {abi: b"engine" for abi in ABIS})
        b = make_apk(self.tmp / "signed.apk", signed_libs)
        return a, b

    def test_identical_libraries_pass(self):
        unsigned, signed = self.apks({abi: b"engine" for abi in ABIS})
        self.assertEqual([], ce.check_same_libs(signed, unsigned))

    def test_a_swapped_library_is_refused(self):
        libs = {abi: b"engine" for abi in ABIS}
        libs["x86_64"] = b"other"
        unsigned, signed = self.apks(libs)
        errors = ce.check_same_libs(signed, unsigned)
        self.assertEqual(1, len(errors))
        self.assertIn("lib/x86_64/libkorin_jni.so", errors[0])

    def test_an_added_library_is_refused(self):
        libs = {abi: b"engine" for abi in ABIS}
        libs["riscv64"] = b"engine"
        unsigned, signed = self.apks(libs)
        self.assertTrue(ce.check_same_libs(signed, unsigned))


if __name__ == "__main__":
    unittest.main()
