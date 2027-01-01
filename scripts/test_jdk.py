#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""scripts/jdk.sh installs only the pinned JDK, and the jobs that build or sign a release use no other one."""
import hashlib
import io
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_workflow_needs import WORKFLOWS, job_block  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "jdk.sh"
PROPERTIES = ROOT / "android" / "sdk-versions.properties"
STEP = ['      - name: JDK (pinned, checked before use)', '        run: scripts/jdk.sh "$RUNNER_TEMP/jdk"']
# What runs on Java in these workflows; android-sdk.sh and build-tools.sh bring tools of it and
# the emulator action runs sdkmanager.
ON_JAVA = re.compile(r"gradlew|keytool|apksigner|bin/java\b|(?<![\w/.])java\b|JAVA_HOME|android-sdk\.sh|build-tools\.sh"
                     r"|android-emulator-runner")
OTHER_JDK = re.compile(r"setup-java|JAVA_HOME|java-version|temurin|openjdk|\bjdk-?\d|sdkman", re.I)


def archive(version="21.0.1+2", top="jdk-21.0.1+2", extra=None):
    """A made-up JDK: a java that says its version, in one folder."""
    out = io.BytesIO()
    java = '#!/bin/sh\necho "OpenJDK Runtime Environment (build %s-LTS)" >&2\n' % version
    files = {"bin/java": java, "bin/keytool": "#!/bin/sh\n", "release": 'JAVA_RUNTIME_VERSION="%s-LTS"\n' % version}
    with tarfile.open(fileobj=out, mode="w:gz") as tar:
        for name, text in [(top + "/" + n, t) for n, t in files.items()] + ([(extra, "x")] if extra else []):
            info = tarfile.TarInfo(name)
            info.size, info.mode = len(text), 0o755
            tar.addfile(info, io.BytesIO(text.encode()))
    return out.getvalue()


class Install(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        (self.tmp / "repo" / "scripts").mkdir(parents=True)
        (self.tmp / "repo" / "android").mkdir()
        shutil.copy(SCRIPT, self.tmp / "repo" / "scripts" / "jdk.sh")

    def install(self, served, pinned=None, version="21.0.1+2"):
        """(exit code, what it wrote for the next steps, the java installed or None)."""
        (self.tmp / "served").write_bytes(served)
        sha = hashlib.sha256(served if pinned is None else pinned).hexdigest()
        (self.tmp / "repo" / "android" / "sdk-versions.properties").write_text(
            "jdk=%s\njdkUrl=https://example.test/jdk.tar.gz\njdkSha256=%s\n" % (version, sha))
        curl = self.tmp / "bin" / "curl"
        curl.parent.mkdir(exist_ok=True)
        curl.write_text('#!/bin/sh\nwhile [ "$1" != -o ]; do shift; done\ncp "%s/served" "$2"\n' % self.tmp)
        curl.chmod(0o755)
        for name in ("env", "path"):
            (self.tmp / name).write_text("")
        done = subprocess.run([str(self.tmp / "repo" / "scripts" / "jdk.sh"), str(self.tmp / "out")],
                              capture_output=True, text=True,
                              env={"PATH": "%s:%s" % (curl.parent, os.environ["PATH"]),
                                   "GITHUB_ENV": str(self.tmp / "env"), "GITHUB_PATH": str(self.tmp / "path")})
        java = self.tmp / "out" / "jdk" / "bin" / "java"
        return done.returncode, (self.tmp / "env").read_text() + (self.tmp / "path").read_text(), java.is_file()

    def test_the_pinned_one_is_installed_and_given_to_the_next_steps(self):
        home = str(self.tmp / "out" / "jdk")
        code, given, there = self.install(archive())
        self.assertEqual((0, True), (code, there))
        self.assertEqual(["JAVA_HOME=" + home, "JAVA_HOME_21_X64=" + home, home + "/bin"], given.splitlines())

    def test_one_changed_byte_is_red_and_leaves_nothing_to_use(self):
        good = archive()
        for at in (0, len(good) // 2, len(good) - 1):
            bad = bytearray(good)
            bad[at] ^= 1
            code, given, there = self.install(bytes(bad), pinned=good)
            self.assertNotEqual(0, code, at)
            self.assertEqual(("", False), (given, there))

    def test_another_good_archive_of_the_same_version_is_red_and_is_never_run(self):
        ran = self.tmp / "ran"
        other = archive(version='21.0.1+2-LTS)"; touch "%s"; echo "' % ran)
        self.assertEqual(0, self.install(other)[0], "it would do but for its sum")
        self.assertTrue(ran.is_file())
        ran.unlink()
        shutil.rmtree(self.tmp / "out")
        code, given, there = self.install(other, pinned=archive())
        self.assertNotEqual(0, code)
        self.assertEqual(("", False, False), (given, there, ran.exists()))

    def test_another_version_or_another_shape_is_red(self):
        for served in (archive(version="21.0.1+3"), archive(extra="other/file"), b"not an archive"):
            code, given, there = self.install(served)
            self.assertNotEqual(0, code)
            self.assertEqual(("", False), (given, there))


class Pin(unittest.TestCase):
    def test_the_exact_version_and_its_sum_are_pinned(self):
        rows = dict(l.split("=", 1) for l in PROPERTIES.read_text(encoding="utf-8").splitlines()
                    if "=" in l and not l.startswith("#"))
        self.assertRegex(rows["jdk"], r"^21(\.\d+){2,3}\+\d+$")
        self.assertRegex(rows["jdkSha256"], r"^[0-9a-f]{64}$")
        self.assertTrue(rows["jdkUrl"].startswith("https://github.com/adoptium/temurin21-binaries/releases/download/"))
        self.assertIn("jdk-%s/" % rows["jdk"].replace("+", "%2B"), rows["jdkUrl"])
        self.assertIn(rows["jdk"].replace("+", "_"), rows["jdkUrl"])


def steps(lines):
    """The steps of a job: lists of lines, without comments."""
    code = [l for l in lines if l.strip() and not l.lstrip().startswith("#")]
    found = [[]]
    for line in code:
        if line.startswith("      - "):
            found.append([])
        found[-1].append(line)
    return found[1:]


def condition(step):
    """The `if:` of a step without its `${{ }}`, or "" if it has none."""
    return next((re.sub(r"^\$\{\{\s*|\s*\}\}$", "", l.split("if:", 1)[1].strip())
                 for l in step if l.startswith("        if:")), "")


def problems(lines):
    """Why a job could run Java that is not the pinned one: [] if it cannot."""
    found, pinned = [], None
    for step in steps(lines):
        when = condition(step)
        if [l for l in step if not l.startswith("        if:")] == STEP:
            found += ["installed twice"] if pinned is not None else []
            pinned = when
            continue
        found += [l.strip() for l in step if OTHER_JDK.search(l)]
        # A condition on the JDK is good only if what needs it has the same one, alone or with more.
        if any(ON_JAVA.search(l) for l in step):
            if pinned is None:
                found.append("Java before the pinned JDK: " + step[0].strip())
            elif pinned and not (when == pinned or when.endswith(" && " + pinned)):
                found.append("Java without the condition of the JDK: " + step[0].strip())
    return found


class Jobs(unittest.TestCase):
    def jobs(self, workflow):
        text = (WORKFLOWS / workflow).read_text(encoding="utf-8")
        return re.findall(r"^  ([a-z][\w-]*):$", text[text.index("\njobs:\n"):], re.M)

    def test_no_job_of_these_workflows_has_another_jdk(self):
        for workflow, at_least in (("release.yml", 7), ("android.yml", 8), ("verification-metadata.yml", 1)):
            jobs = self.jobs(workflow)
            self.assertGreaterEqual(len(jobs), at_least)
            for job in jobs:
                self.assertEqual([], problems(job_block(workflow, job)), job)
        for workflow, job in [("release.yml", j) for j in ("build", "sign", "verify-signed", "sign-dry-run",
                                                           "verify-signed-dry-run")] \
                + [("android.yml", j) for j in ("gradle-deps", "build", "reproducible", "emulator", "overdue",
                                                "prueba", "prueba-sign-main", "prueba-sign-throwaway")] \
                + [("verification-metadata.yml", "regenerate")]:
            self.assertIn(STEP[1], job_block(workflow, job), job)

    def test_another_jdk_or_a_step_that_may_be_skipped_is_seen(self):
        block = job_block("release.yml", "sign")
        at = block.index(STEP[0])
        for bad in (block[:at] + block[at + 2:],
                    block[:at + 2] + ["        if: false"] + block[at + 2:],
                    block[:at + 2] + ["        continue-on-error: true"] + block[at + 2:],
                    block[:at] + block[at + 2:] + STEP,
                    block + ["      - uses: actions/setup-java@0"],
                    block + ['          export JAVA_HOME="$JAVA_HOME_21_X64"'],
                    block + ["          java-version: '21'"]):
            self.assertNotEqual([], problems(bad))

    def test_a_condition_on_the_jdk_is_good_only_if_what_needs_it_has_it_too(self):
        jdk = [STEP[0], "        if: steps.a.outputs.b == 'true'", STEP[1]]
        use = ["      - name: use", "        if: always() && steps.a.outputs.b == 'true'", "        run: ./gradlew"]
        self.assertEqual([], problems(jdk + use))
        self.assertNotEqual([], problems(jdk + [use[0], use[2]]))
        self.assertNotEqual([], problems(jdk + [use[0], "        if: always() || steps.a.outputs.b == 'true'", use[2]]))


if __name__ == "__main__":
    unittest.main()
