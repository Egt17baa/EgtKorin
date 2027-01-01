#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""What a job makes and another one signs, runs or publishes is the same file: the sum goes from job to job as an output,
never only inside the artifact, and it is compared before anything else is done with the file."""
import hashlib
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

from test_jdk import steps
from test_workflow_needs import WORKFLOWS, job_block, needs

SCRIPT = Path(__file__).resolve().parent / "artifact_sum.sh"
# (workflow, artifact): the job that makes it, its output and the file. The signed APK and the source have a step of their
# own, which also looks at what else comes with them (test_gates_hold.py).
TIED = {
    ("release.yml", "app-release-unsigned"): ("build", "unsigned_sha256", "app-release-unsigned.apk"),
    ("android.yml", "app-prueba-unsigned"): ("prueba", "unsigned_sha256", "app-prueba-unsigned.apk"),
    ("android.yml", "app-prueba-older-unsigned"): ("prueba", "older_sha256", "app-prueba-unsigned.apk"),
    ("release.yml", "release-lists-legal"): ("build", "lists_legal_sha256", "lists-legal"),
    ("lists.yml", "lists-manifest"): ("build", "manifest_sha256", "manifest.json"),
    ("lists.yml", "lists-unsigned"): ("build", "unsigned_sha256", "out"),
    ("lists.yml", "lists-previous"): ("build", "previous_sha256", "previous"),
    ("android.yml", "app-debug"): ("build", "app_sha256", "app-debug.apk"),
    ("android.yml", "app-debug-androidtest"): ("build", "tests_sha256", "app-debug-androidTest.apk"),
}
OWN_STEP = {("release.yml", "app-release-signed"): "the APK is the one that was signed",
            ("release.yml", "app-release-signed-dry-run"): "the APK is the one that was signed",
            ("release.yml", "release-source"): "the source is the one that was built"}
# lists.yml, after the signature: the step of `publish` that looks at it with the public key of the lists.
SIGNED = {("lists.yml", "lists-signature"): "verify signature"}


def field(step, key):
    return next((l.split(":", 1)[1].strip() for l in step if re.match(r"\s+(?:- )?%s:" % key, l)), "")


def condition(step):
    return next((l.split("if:", 1)[1].strip() for l in step if l.startswith("        if:")), "")


def downloads(workflow):
    """(job, steps of the job, place of the download, artifact)"""
    text = (WORKFLOWS / workflow).read_text(encoding="utf-8")
    for job in re.findall(r"^  ([a-z][\w-]*):$", text[text.index("\njobs:\n"):], re.M):
        found = steps(job_block(workflow, job))
        for at, step in enumerate(found):
            if "actions/download-artifact@" in "\n".join(step):
                yield job, found, at, next(l.split("name:", 1)[1].strip() for l in step if l.startswith("          name:"))


class Artifacts(unittest.TestCase):
    def test_every_artifact_is_tied_to_the_job_that_made_it(self):
        seen = set()
        for workflow in sorted({w for w, _ in [*TIED, *SIGNED]}):
            for job, found, at, artifact in downloads(workflow):
                where = (workflow, artifact)
                seen.add(where)
                # Only other downloads may come between.
                after = next(s for s in found[at + 1:] if "actions/download-artifact@" not in "\n".join(s))
                text = "\n".join(after)
                if where in OWN_STEP:
                    self.assertIn("- name: " + OWN_STEP[where], text, (job, artifact))
                    continue
                if where in SIGNED:
                    names = [field(s, "name") for s in found]
                    check = names.index(SIGNED[where])
                    self.assertTrue(at < check < names.index("publish"), (job, artifact))
                    self.assertIn('"$KORIN" manifest verify --public data/keys/lists.pub --sig', "\n".join(found[check]))
                    continue
                maker, output, file = TIED[where]
                env = re.search(r"^          ([A-Z]+): \$\{\{ needs\.%s\.outputs\.%s \}\}$" % (maker, output), text, re.M)
                self.assertTrue(env, (workflow, job, artifact))
                self.assertRegex(text, r'(?m)^ +(run: )?scripts/artifact_sum\.sh "[^"]*/%s" "\$%s"$' % (re.escape(file), env[1]))
                self.assertEqual(condition(found[at]), condition(after), (job, "the same condition as the download"))
                self.assertNotIn("continue-on-error", text)
                self.assertIn(maker, needs(job_block(workflow, job)))
        self.assertEqual(set(TIED) | set(OWN_STEP) | set(SIGNED), seen)

    def test_the_sum_is_an_output_of_the_job_taken_right_before_the_upload(self):
        for (workflow, artifact), (maker, output, file) in TIED.items():
            block = job_block(workflow, maker)
            found = steps(block)
            made = next(i for i, s in enumerate(found) if '%s=' % output in "\n".join(s) and "GITHUB_OUTPUT" in "\n".join(s))
            self.assertIn("      %s: ${{ steps.%s.outputs.%s }}" % (output, field(found[made], "id"), output), block)
            self.assertIn(file, "\n".join(found[made]))
            up = next(i for i, s in enumerate(found) if "          name: " + artifact in s)
            self.assertTrue(all("upload-artifact@" in "\n".join(s) for s in found[made + 1:up]), (workflow, artifact))
            uploaded = field(found[up], "path")
            self.assertIn(uploaded.replace("${{ runner.temp }}", "$RUNNER_TEMP"), "\n".join(found[made]))

    def test_no_key_is_there_before_the_file_is_the_right_one(self):
        for workflow, job, key in (("release.yml", "sign", "write keystore"), ("android.yml", "prueba-sign-main", "write keystore"),
                                   ("release.yml", "sign-dry-run", "throwaway keystore, sign, fingerprint gate"), ("lists.yml", "sign", "sign")):
            text = "\n".join(job_block(workflow, job))
            self.assertLess(text.index("artifact_sum.sh"), text.index("- name: " + key + "\n"), job)


class Sum(unittest.TestCase):
    def run_it(self, *args):
        done = subprocess.run([str(SCRIPT), *map(str, args)], capture_output=True, text=True)
        return done.returncode, done.stdout.strip()

    def test_a_file(self):
        with tempfile.TemporaryDirectory() as d:
            file = Path(d) / "a b"
            file.write_bytes(b"x")
            good = hashlib.sha256(b"x").hexdigest()
            self.assertEqual((0, good), self.run_it(file))
            self.assertEqual(0, self.run_it(file, good)[0])
            for bad in ("", "0" * 64, good[:-1], good.upper()):
                self.assertNotEqual(0, self.run_it(file, bad)[0], bad)
            link = Path(d) / "link"
            link.symlink_to(file)
            # A folder has the sum of its names and files, whatever the order; nothing but files may be in it.
            self.assertNotEqual(0, self.run_it(d)[0])
            folder = Path(d) / "folder"
            folder.mkdir()
            self.assertEqual((1, ""), self.run_it(folder))
            (folder / "b").write_bytes(b"1")
            (folder / ".a").write_bytes(b"2")
            listing = "".join("%s  %s\n" % (hashlib.sha256(data).hexdigest(), name) for name, data in ((".a", b"2"), ("b", b"1")))
            whole = hashlib.sha256(listing.encode()).hexdigest()
            self.assertEqual((0, whole), self.run_it(folder))
            self.assertEqual(0, self.run_it(str(folder) + "/", whole)[0])
            for change in (lambda: (folder / "b").write_bytes(b"3"), lambda: (folder / "b").rename(folder / "c"),
                           lambda: (folder / "d").write_bytes(b""), (folder / ".a").unlink):
                change()
                self.assertNotEqual(0, self.run_it(folder, whole)[0])
            (folder / "in").mkdir()
            self.assertEqual((1, ""), self.run_it(folder))
            (folder / "in").rmdir()
            (folder / "bad\nname").write_bytes(b"")
            self.assertEqual((1, ""), self.run_it(folder))
            for none in (link, Path(d) / "none", d):
                self.assertEqual((1, ""), self.run_it(none), none)
                self.assertNotEqual(0, self.run_it(none, good)[0])
            self.assertEqual(2, self.run_it()[0])


if __name__ == "__main__":
    unittest.main()
