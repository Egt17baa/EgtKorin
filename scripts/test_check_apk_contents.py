#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""Tests for check_apk_contents.py and for the jobs that must run it (the workflows are read as text)."""
import subprocess
import sys
import tempfile
import unittest
import warnings
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_apk_contents as cc  # noqa: E402
from test_workflow_needs import job_block, needs  # noqa: E402

SCRIPT = Path(__file__).resolve().parent / "check_apk_contents.py"
TEXTS = {"NOTICE": b"notice\n", "LICENSE": b"gpl\n", "LICENSES/A.txt": b"a\n", "LICENSES/B.txt": b"b\n"}


def entries(hooks=False):
    """The entries of a made-up APK; with the test hooks of a debug build if [hooks]."""
    dex = b"dex\n" + (b"\0".join(m.encode() for m in cc.DEX_MARKERS) if hooks else b"")
    so = b"\x7fELF" + (cc.LIB_MARKER.encode() if hooks else b"")
    made = {"classes.dex": b"dex\n", "classes2.dex": dex}
    made.update({"lib/%s/%s" % (abi, cc.LIB): so for abi in cc.ABIS})
    made.update({"assets/" + name: data for name, data in TEXTS.items()})
    return made


def write(path, content, twice=None):
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in content.items():
            z.writestr(name, data)
        if twice:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                z.writestr(twice, content[twice])
    return path


class Contents(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.repo = self.tmp / "repo"
        for name, data in TEXTS.items():
            (self.repo / name).parent.mkdir(parents=True, exist_ok=True)
            (self.repo / name).write_bytes(data)

    def apk(self, change=(), drop=(), hooks=False, twice=None):
        content = entries(hooks)
        content.update(dict(change))
        for name in drop:
            del content[name]
        return write(self.tmp / ("debug.apk" if hooks else "app.apk"), content, twice)

    def errors(self, **kw):
        return cc.check(self.apk(**kw), self.repo)

    def test_a_good_apk_passes(self):
        self.assertEqual([], self.errors())

    def test_one_changed_byte_of_any_legal_text_is_red(self):
        for name, data in TEXTS.items():
            found = self.errors(change={"assets/" + name: data[:-1] + b"!"}.items())
            self.assertEqual(1, len(found), name)
            self.assertIn(name, found[0])

    def test_a_missing_or_an_extra_legal_text_is_red(self):
        for name in TEXTS:
            self.assertEqual(1, len(self.errors(drop=["assets/" + name])), name)
        self.assertEqual(1, len(self.errors(change={"assets/LICENSES/C.txt": b"c"}.items())))
        (self.repo / "LICENSES" / "D.txt").write_bytes(b"d")
        self.assertEqual(1, len(self.errors()))

    def test_a_repository_without_its_texts_is_red(self):
        for name in TEXTS:
            (self.repo / name).unlink()
        self.assertTrue(any("LICENSES" in e for e in self.errors()))

    def test_each_app_hook_in_any_dex_is_red(self):
        for marker in cc.DEX_MARKERS:
            for dex in ("classes.dex", "classes2.dex", "classes3.dex"):
                found = self.errors(change={dex: b"x" + marker.encode() + b"y"}.items())
                self.assertEqual(1, len(found), (marker, dex))
                self.assertIn(marker, found[0])

    def test_the_analyzer_hook_in_any_library_is_red(self):
        for name in ["lib/%s/%s" % (abi, cc.LIB) for abi in cc.ABIS] + ["lib/x86_64/libother.so"]:
            self.assertEqual(1, len(self.errors(change={name: cc.LIB_MARKER.encode()}.items())), name)

    def test_what_cannot_be_looked_at_is_red(self):
        self.assertTrue(self.errors(drop=["classes.dex", "classes2.dex"]))
        for abi in cc.ABIS:
            self.assertEqual(1, len(self.errors(drop=["lib/%s/%s" % (abi, cc.LIB)])), abi)
        self.assertTrue(self.errors(change={"classes.dex": b""}.items()))
        self.assertEqual(1, len(self.errors(twice="assets/NOTICE")))
        for data in (b"", b"not a zip", self.apk().read_bytes()[:200]):
            (self.tmp / "bad.apk").write_bytes(data)
            self.assertTrue(cc.check(self.tmp / "bad.apk", self.repo))
        self.assertTrue(cc.check(self.tmp / "absent.apk", self.repo))

    def test_a_marker_the_control_does_not_show_is_red(self):
        good = self.apk()
        self.assertEqual([], cc.check(good, self.repo, self.apk(hooks=True)))
        blind = entries(hooks=True)
        blind["classes2.dex"] = blind["classes2.dex"].replace(cc.DEX_MARKERS[0].encode(), b"")
        found = cc.check(good, self.repo, write(self.tmp / "blind.apk", blind))
        self.assertEqual(1, len(found))
        self.assertIn(cc.DEX_MARKERS[0], found[0])
        blind = entries(hooks=True)
        blind["lib/x86_64/" + cc.LIB] = b"\x7fELF"
        self.assertEqual(1, len(cc.check(good, self.repo, write(self.tmp / "blind.apk", blind))))

    def test_the_command_says_it_with_its_exit_code(self):
        def run(*args):
            return subprocess.run([sys.executable, "-I", str(SCRIPT), "--repo", str(self.repo), *map(str, args)],
                                  capture_output=True, text=True)
        self.assertEqual(0, run(self.apk()).returncode)
        done = run(self.apk(change={"assets/NOTICE": b"x"}.items()))
        self.assertEqual(1, done.returncode)
        self.assertIn("::error::", done.stderr)
        self.assertEqual(2, run().returncode)


class TheJobsThatRunIt(unittest.TestCase):
    def command(self, workflow, job):
        code = "\n".join(l for l in job_block(workflow, job) if not l.lstrip().startswith("#")).replace("\\\n", " ")
        found = [l for l in code.splitlines() if "check_apk_contents.py" in l]
        self.assertEqual(1, len(found), (workflow, job))
        return found[0]

    def test_the_release_looks_at_the_signed_apk_before_it_publishes(self):
        for job in ("verify-signed", "verify-signed-dry-run"):
            self.assertIn('"$RUNNER_TEMP"/signed/*.apk', self.command("release.yml", job))
            self.assertNotIn("continue-on-error", "\n".join(job_block("release.yml", job)))
        self.assertIn("verify-signed", needs(job_block("release.yml", "publish")))

    def test_android_looks_at_both_with_the_debug_apk_as_control(self):
        build = self.command("android.yml", "build")
        self.assertIn("--control android/app/build/outputs/apk/debug/app-debug.apk", build)
        self.assertIn("release/app-release-unsigned.apk", build)
        self.assertIn("prueba/app-prueba-unsigned.apk", self.command("android.yml", "prueba"))


if __name__ == "__main__":
    unittest.main()
