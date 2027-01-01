#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""The APK as published runs before it is published: each thing that does not work is red (on a stand-in for the phone),
and the workflows cannot publish without it."""
import contextlib
import io
import re
import sys
import unittest
import zlib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_release_runs as cr  # noqa: E402
import device_ui  # noqa: E402
import qr_image  # noqa: E402
from test_device_ui import SCREEN, Phone  # noqa: E402
from test_workflow_needs import WORKFLOWS, job_block, needs  # noqa: E402

APP = "com.example.app"
TEXTS = device_ui.strings()
NODE = '<node text="%s" bounds="[0,%d][900,%d]"/>'
START = "01-01 05:00:01.000 600 700 I ActivityManager: Start proc 4242:%s/u0a200 for top-activity" % APP
CRASH = "01-01 05:00:09.000 4242 4242 E AndroidRuntime: Process: %s, PID: 4242" % APP


class Released(Phone):
    """The phone of test_device_ui.py with the app's share screen on it."""

    def __init__(self, analyses=True, reads=True, link=qr_image.LINK, answers=True, log=(START,), installs=True, grants=True, **kw):
        super().__init__(**kw)
        self.analyses, self.reads, self.answers, self.log = analyses, reads, answers, log
        self.link = link
        self.installs, self.grants, self.sharing, self.pushed = installs, grants, None, {}

    def page(self, *texts):
        return SCREEN % "".join(NODE % (t, 100 * i, 100 * i + 90) for i, t in enumerate(texts, 1))

    def run(self, *args, timeout=60, check=True):
        if args[0] == "install" and not self.installs:
            raise device_ui.DeviceError("adb install ended with 1")
        if args[0] == "push":
            self.pushed[args[2].rsplit("/", 1)[1]] = Path(args[1]).read_bytes()
            return ""
        if args[0] == "logcat":
            return "\n".join(self.log)
        if args[0] != "shell":
            return ""
        command = args[1]
        if command == "dumpsys activity permissions":
            return "  * UID 10200 holds:\n    UriPermission{content://media/external/file/7}\n"
        if command.startswith("content query"):
            return "Row: 0 _id=7\n" if self.answers else "No result found.\n"
        if "action.SEND " in command:
            self.sharing = "image" if "-t image/png" in command else "file"
            if not self.grants:
                return "java.lang.SecurityException: UID 2000 does not have permission"
            return "Status: ok"
        if self.sharing and command.startswith("cat " + device_ui.DUMP):
            self.now += 1
            if self.sharing == "file":
                return self.page(*((TEXTS["files_verdict_risk"], TEXTS["files_finding_office_macro"] + " (word/vbaProject.bin)")
                                   if self.analyses else (TEXTS["files_verdict_unscanned"],)))
            if self.sharing == "image":
                return self.page(TEXTS["check_share_image_analyze"], TEXTS["check_share_image_read_qr"])
            return self.page(*((TEXTS["check_content_read"], "\u2068%s\u2069" % self.link) if self.reads else (TEXTS["check_qr_no_code"],)))
        if self.sharing == "image" and command.startswith("input tap 450 245"):
            self.sharing = "read"
        return super().run(*args, timeout=timeout, check=check)


def check(phone):
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        code = cr.check(phone, Path("app.apk"))
    return code, out.getvalue()


class Runs(unittest.TestCase):
    def test_what_works_is_green(self):
        phone = Released()
        code, out = check(phone)
        self.assertEqual(0, code, out)
        self.assertEqual({"egtkorin-r8.docx": cr.document(), "egtkorin-r8.png": qr_image.png()}, phone.pushed)

    def test_each_thing_that_does_not_work_is_red(self):
        for why, step, phone in (("not installed", "install", Released(installs=False)),
                                 ("no filter", "filter on", Released(filter_works=False)),
                           ("no file", "file analysed", Released(analyses=False)), ("no QR", "QR read", Released(reads=False)),
                           ("another QR", "QR read", Released(link="https://example.test/")),
                           ("no address", "file shared", Released(answers=False)), ("refused", "file shared", Released(grants=False)),
                           ("a crash", "", Released(log=(START, CRASH))), ("a log of nothing", "", Released(log=()))):
            code, out = check(phone)
            self.assertEqual(1, code, why)
            self.assertIn("::error::", out)
            if step:
                self.assertIn("::error::the APK as published: %s: " % step, out)

    def test_a_red_says_what_the_app_was_given_and_what_is_seen(self):
        out = check(Released(analyses=False))[1]
        self.assertIn("leave to read: UriPermission{content://media/external/file/7}", out)
        self.assertIn("on the screen: " + TEXTS["files_verdict_unscanned"], out)

    def test_a_filter_that_falls_at_the_end_is_red(self):
        phone = Released()
        up = phone.filter_active
        phone.filter_active = lambda words: up(words) and phone.sharing is None
        self.assertIn("did not stay active", check(phone)[1])

    def test_the_labels_are_in_the_app(self):
        for name in cr.LABELS:
            self.assertTrue(TEXTS.get(name), name)

    def test_the_image_is_a_whole_png(self):
        data = qr_image.png()
        side = (29 + 8) * 24
        at = data.index(b"IDAT")
        size = int.from_bytes(data[at - 4:at], "big")
        self.assertEqual(side * (side + 1), len(zlib.decompress(data[at + 4:at + 4 + size])))


class Workflows(unittest.TestCase):
    RUN = "python3 scripts/check_release_runs.py --package %s --apk "

    def script(self, workflow, job):
        return [l for l in job_block(workflow, job) if l.startswith("          script: ")]

    def test_the_published_apk_runs_before_it_is_published(self):
        self.assertIn("run-signed", needs(job_block("release.yml", "publish")))
        for job, signer in (("run-signed", "sign"), ("run-signed-dry-run", "sign-dry-run")):
            block = job_block("release.yml", job)
            self.assertIn(signer, needs(block))
            self.assertEqual(2, len(self.script("release.yml", job)))
            for line in self.script("release.yml", job):
                self.assertIn(self.RUN % "io.github.egt17baa.egtkorin" + "${{ runner.temp }}/signed/", line)
            text = "\n".join(block)
            self.assertNotIn("secrets.", text)
            # The very file that is published: the same artifact as the publishing job's.
            artifact = "app-release-signed" + ("-dry-run" if "dry" in job else "")
            self.assertIn("          name: %s\n" % artifact, text + "\n")
            self.assertIn("name: the APK is the one that was signed", text)
        self.assertIn("          name: app-release-signed", job_block("release.yml", "publish"))

    def test_the_prueba_apk_runs_in_every_round(self):
        block = job_block("android.yml", "prueba-run")
        self.assertEqual({"prueba"}, needs(block))
        self.assertFalse([l for l in block if re.match(r"^    (if|continue-on-error):", l)])
        self.assertIn(self.RUN % "io.github.egt17baa.egtkorin.prueba", self.script("android.yml", "prueba-run")[0])
        for workflow in ("android.yml", "release.yml"):
            self.assertNotIn("check_release_runs.py || ", (WORKFLOWS / workflow).read_text(encoding="utf-8"))

    def test_the_image_on_the_wall_is_the_same(self):
        self.assertIn('        run: python3 -I scripts/qr_image.py "$RUNNER_TEMP/qr-poster.png"',
                      job_block("android.yml", "emulator"))


if __name__ == "__main__":
    unittest.main()
