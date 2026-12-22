#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""The APKs of the `emulator` job trust a throwaway lists key, so none may leave it (Plan 5c Task 24, decisions-7
§131.3); and a checker measurement that is missing or unread is never silent (§131.5). The workflow is read as text (no
YAML parser), as the other workflow tests do."""
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_smoke_foreign_anr import WORKFLOW, function, smoke  # noqa: E402

TEXT = WORKFLOW.read_text(encoding="utf-8")
KEY_SWAP = 'cp "$RUNNER_TEMP/e2e-lists.pub" data/keys/lists.pub'
TABLE = "${{ runner.temp }}/realtime-matrix"


def jobs(text):
    """{job: its text} of the workflow [text]."""
    body = text[text.index("\njobs:\n") + len("\njobs:\n"):]
    parts = re.split(r"^  ([a-z][\w-]*):\n", body, flags=re.M)
    return dict(zip(parts[1::2], parts[2::2]))


def leaks(text):
    """Why something built in a job with the throwaway key could leave it: [] if nothing can."""
    found = []
    for name, job in jobs(text).items():
        if "e2e-lists.pub" not in job:
            continue
        if name != "emulator":
            found.append("%s has the throwaway key" % name)
        code = "\n".join(line for line in job.splitlines() if not line.lstrip().startswith("#"))
        for step in re.split(r"^      - ", code, flags=re.M):
            if "upload-artifact" in step:
                paths = re.findall(r"^ +path: (.*)$", step, flags=re.M)
                if paths != [TABLE]:
                    found.append("%s uploads %s" % (name, paths))
            if "actions/cache@" in step and re.findall(r"^ +path: (.*)$", step, flags=re.M) != ["~/android-sdk"]:
                found.append("%s caches more than the SDK" % name)
            for way in ("actions/cache/save", "gh release", "attest", "upload-pages"):
                if way in step:
                    found.append("%s uses %s" % (name, way))
        if re.search(r"^    outputs:", code, flags=re.M):
            found.append("%s has outputs" % name)
    return found


class ThrowawayKeyStays(unittest.TestCase):
    def test_the_emulator_job_uploads_no_apk(self):
        self.assertIn(KEY_SWAP, jobs(TEXT)["emulator"])
        self.assertEqual([], leaks(TEXT))
        # The one folder it uploads is the script's text output: no line puts an APK there.
        script = (WORKFLOW.parent.parent.parent / "scripts" / "realtime_matrix.sh").read_text(encoding="utf-8")
        for line in script.splitlines():
            if re.search(r"\b(cp|mv|ln|rsync|tar|zip|adb pull)\b", line) and not line.lstrip().startswith("#"):
                self.assertNotRegex(line, r"\.apk|\$apks|\$e2e", line)

    def test_an_upload_added_to_it_is_seen(self):
        at = "      - name: upload real-time matrix table\n"
        self.assertEqual(1, TEXT.count(at))
        upload = ("      - name: x\n        uses: actions/upload-artifact@0\n        with:\n          name: y\n"
                  "          path: android/app/build/outputs/apk\n")
        self.assertEqual(1, len(leaks(TEXT.replace(at, upload + at))))
        self.assertEqual(1, len(leaks(TEXT.replace("path: " + TABLE, "path: ${{ runner.temp }}"))))
        build = jobs(TEXT)["build"]
        first = "      - name: "
        moved = TEXT.replace(build, build.replace(first, "      - run: %s\n%s" % (KEY_SWAP, first), 1))
        self.assertIn("build has the throwaway key", leaks(moved))

    def test_the_overdue_job_smokes_the_engine_and_neither_red_hides_the_other(self):
        line = re.search(r"^ +script: (rc=0; .*engine_smoke.*)$", jobs(TEXT)["overdue"], flags=re.M).group(1)
        line = line.replace("${{ runner.temp }}", "/t")
        for smoke_rc, look_rc, wanted in ((0, 0, 0), (1, 0, 1), (0, 1, 1), (1, 1, 1)):
            fake = 'bash() { echo "$1"; case "$1" in *engine_smoke.sh) return %d;; *) return %d;; esac; }\n'
            done = subprocess.run(["sh", "-c", fake % (smoke_rc, look_rc) + line], capture_output=True, text=True)
            self.assertEqual(wanted, done.returncode)
            self.assertEqual(["scripts/engine_smoke.sh", "scripts/look_overdue.sh"], done.stdout.split())


def measure(log, wanted, marked):
    """(stdout, summary) of the smoke script's `checker_measure WANTED MARKED` with [log] as the device's log."""
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        (tmp / "log").write_text(log)
        body = "\n".join([
            "set -euo pipefail", "sdk=34", "GITHUB_STEP_SUMMARY=%s/summary" % tmp, "touch %s/summary" % tmp,
            "adb() { cat %s/log; }" % tmp, 'fail_check() { echo "RED $1"; }', function(smoke(), "checker_measure"),
            "checker_measure '%s' '%s'" % (wanted, marked), "echo went_on"])
        done = subprocess.run(["bash", "-c", body], capture_output=True, text=True, check=True)
        return done.stdout, (tmp / "summary").read_text()


class CheckerMeasure(unittest.TestCase):
    CALL = ("recents_thumbnail case=.*", "shows_text=(yes|unread)")

    def said(self, *cases):
        return measure("".join("I EgtKorinE2E: recents_thumbnail case=%s x\n" % c for c in cases), *self.CALL)

    def test_a_no_with_a_good_control_is_quiet(self):
        out, summary = self.said("control shows_text=yes", "share shows_text=no")
        self.assertEqual("went_on\n", out)
        self.assertEqual(2, summary.count("\n"))

    def test_a_yes_an_unread_and_a_bad_control_are_warned_of(self):
        for case in ("share shows_text=yes", "share shows_text=unread why=control", "control shows_text=unread"):
            with self.subTest(case=case):
                out, _ = self.said("control shows_text=yes", case)
                self.assertIn("::warning::API 34, to the director: recents_thumbnail case=" + case, out)
        self.assertNotIn("case=control", self.said("control shows_text=yes", "share shows_text=yes")[0])

    def test_each_call_asks_for_one_measurement(self):
        asked = re.findall(r"^ *checker_measure '([^']+)' ", smoke(), flags=re.M)
        self.assertGreaterEqual(len(asked), 11)
        for pattern in asked:
            self.assertNotIn("|", re.sub(r"\([^)]*\)", "", pattern))

    def test_nothing_measured_is_a_failed_check(self):
        out, _ = self.said()
        self.assertIn("RED not measured: recents_thumbnail", out)
        self.assertIn("went_on", out)


class Omitted(unittest.TestCase):
    """The row without a camera: a case it cannot run is omitted with a reason; not run, or passed, is red."""

    def said(self, log):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            (tmp / "log").write_text(log)
            body = "\n".join([
                "set -euo pipefail", "sdk=36", "GITHUB_STEP_SUMMARY=%s/summary" % tmp, "touch %s/summary" % tmp,
                "adb() { cat %s/log; }" % tmp, 'fail_check() { echo "RED $1"; }', function(smoke(), "require_omitted"),
                "require_omitted ATest a_case", "echo went_on"])
            done = subprocess.run(["bash", "-c", body], capture_output=True, text=True, check=True)
            return done.stdout, (tmp / "summary").read_text()

    def test_omitted_with_a_reason_is_told_and_not_red(self):
        out, summary = self.said("I EgtKorinE2E: ATest start a_case\nI EgtKorinE2E: ATest omitted a_case: no camera\n")
        self.assertEqual("::notice::API 36: omitted, not passed: ATest.a_case: no camera\nwent_on\n", out)
        self.assertEqual("- omitted, API 36: ATest.a_case: no camera\n", summary)

    def test_not_run_no_reason_another_case_and_passed_are_red(self):
        for log in ("", "ATest start a_case\n", "ATest omitted a_case:\n", "ATest omitted a_case_b: no camera\n",
                    "ATest passed a_case: x\n", "ATest omitted a_case: no camera\nATest passed a_case: x\n"):
            with self.subTest(log=log):
                out, summary = self.said(log)
                self.assertIn("RED ATest.a_case\n", out)
                self.assertIn("went_on", out)
                self.assertEqual("", summary)

    def test_only_the_row_without_a_camera_omits_and_the_others_require_the_case(self):
        case = "recents_thumbnail_with_something_over_an_entry"
        calls = re.findall(r"^ *require_omitted (\S+) (.*)$", smoke(), flags=re.M)
        self.assertEqual([("LiveScanEndToEndTest", case)], calls)
        without = smoke().split('if [ "$MATRIX_CAMERA" = "none" ]; then\n')
        self.assertEqual(2, len(without))
        self.assertIn("require_omitted", without[1].split("else\n")[0])
        asked = smoke().split('if [ "$MATRIX_CAMERA" != "none" ]; then\n')[1]
        self.assertRegex(asked, r"^(?:.*\n){1,5} *require_passed LiveScanEndToEndTest [a-z_]+ \\\n *" + case)


if __name__ == "__main__":
    unittest.main()
