#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""The APKs of the `emulator` job trust a throwaway lists key, so none may leave it (Plan 5c Task 24);
and a checker measurement that is missing or unread is never silent. The workflow is read as text (no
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

    def test_the_app_of_the_withdrawn_key_is_kept_aside_and_the_key_put_back(self):
        """The app with the other key is only for the update that withdraws it: the APKs of every other test have the
        first one, and it is installed over that one, never the other way round."""
        job = jobs(TEXT)["emulator"]
        build = job[job.index("      - name: build debug APK"):job.index("      - name: build e2e target APK")]
        last = build.rindex("./gradlew")
        self.assertEqual(3, build.count("./gradlew"))
        self.assertIn(":app:assembleDebugAndroidTest", build[last:])
        swaps = re.findall(r'^ +cp "\$RUNNER_TEMP/([\w-]+\.pub)" \.\./data/keys/lists\.pub$', build, flags=re.M)
        self.assertEqual(["e2e-withdrawn.pub", "e2e-lists.pub"], swaps)
        self.assertLess(build.rindex("e2e-lists.pub"), last)
        self.assertEqual(1, job.count('"$RUNNER_TEMP/withdrawn-key/app-debug.apk"; then'))
        phases = [job.index(x) for x in ("withdrawn-key/app-debug.apk\"; then", "e2eListsPhase withdrawn-a",
                                         '"update to the app without the withdrawn key"', "e2eListsPhase withdrawn-b",
                                         "check_open_ports.py --package")]
        self.assertEqual(sorted(phases), phases)

    def test_the_lists_bundled_in_each_apk_that_ci_keeps_are_covered_by_notice(self):
        for name, kind in (("build", "release"), ("prueba", "prueba")):
            job = jobs(TEXT)[name]
            apk = "apk=android/app/build/outputs/apk/%s/app-%s-unsigned.apk\n" % (kind, kind)
            step = job[job.index("      - name: NOTICE covers the bundled lists snapshot"):]
            step = step[:step.index("\n      - ", 1) if "\n      - " in step[1:] else None]
            self.assertIn(apk, step)
            self.assertIn('unzip -p "$apk" assets/lists/manifest.json > "$RUNNER_TEMP/bundled-manifest.json"', step)
            self.assertIn('check_notice_covers.py --manifest "$RUNNER_TEMP/bundled-manifest.json" --notice NOTICE', step)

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
                self.assertIn("::warning::API 34, for review: recents_thumbnail case=" + case, out)
        self.assertNotIn("case=control", self.said("control shows_text=yes", "share shows_text=yes")[0])

    def test_a_yes_is_warned_of_when_the_control_failed_too(self):
        case = "photo_picker_over_share shows_text=yes control=no"
        out, _ = self.said("control shows_text=no", case)
        self.assertIn("recents_thumbnail case=" + case, out)

    def test_each_call_asks_for_one_measurement(self):
        asked = re.findall(r"^ *checker_measure '([^']+)' ", smoke(), flags=re.M)
        self.assertGreaterEqual(len(asked), 11)
        for pattern in asked:
            self.assertNotIn("|", re.sub(r"\([^)]*\)", "", pattern))

    def test_nothing_measured_is_a_failed_check(self):
        out, _ = self.said()
        self.assertIn("RED not measured: recents_thumbnail", out)
        self.assertIn("went_on", out)


class RecentsThumbnailOnEveryRow(unittest.TestCase):
    """Both thumbnail cases of the live scan are required and measured on every row, the one without a camera too: its
    «Escanear QR» is there and asks for the permission. A required case that is skipped or does not run is red."""
    OPENS, CLOSES = re.compile(r"^ *if "), re.compile(r"^ *fi$")

    def unconditional(self, script):
        """The part of [script] on «Escanear QR», without its `if` blocks: what every row runs, its lines joined."""
        part = script[script.index("camera_state() {"):].replace("\\\n", " ")
        self.assertEqual(3, len(re.findall(r"^ *e2e_run .*-e e2eCameraPhase ", part, flags=re.M)))
        part = part[:part.rindex("camera_state ask")]
        lines, depth = [], 0
        for line in part.splitlines():
            depth += bool(self.OPENS.match(line))
            if depth == 0:
                lines.append(re.sub(r" +", " ", line.strip()))
            depth -= bool(self.CLOSES.match(line))
        self.assertEqual(0, depth)
        return lines

    def missing(self, script):
        """The cases that some row does not require, or whose lines, with the cover and without it, it does not measure
        right after their phase."""
        lines, found = self.unconditional(script), []
        for phase, case in (("ask", "recents_thumbnail_with_something_over_an_entry"),
                            ("granted", "recents_thumbnail_right_after_the_scan_tap")):
            runs = [i for i, line in enumerate(lines)
                    if line.startswith("e2e_run ") and "-e e2eCameraPhase %s " % phase in line]
            after = lines[runs[0]:runs[0] + 4] if len(runs) == 1 else [""] * 4
            required = after[1].startswith("require_passed LiveScanEndToEndTest ") and case in after[1].split()
            measured = (after[2] == "checker_measure 'recents_thumbnail case=.*' 'shows_text=(yes|unread)'" and after[3]
                        == "checker_measure 'recents_thumbnail_uncovered case=.*' 'shows_text=(no|unread)'")
            if not required or not measured:
                found.append(case)
        return found

    def test_every_row_requires_and_measures_both(self):
        self.assertEqual([], self.missing(smoke()))

    def test_one_left_out_on_some_row_is_seen(self):
        after = '          if [ "$MATRIX_CAMERA" = "none" ]; then\n'
        for case, start in (("recents_thumbnail_with_something_over_an_entry", "camera_state ask\n"),
                            ("recents_thumbnail_right_after_the_scan_tap", "camera_state granted\n")):
            with self.subTest(case=case):
                script = smoke()
                self.assertEqual([case], self.missing(script.replace(case, "another_case")))
                at = script.index(start, script.index("camera_state() {"))
                line = script.index(case, at)
                end = script.index("\n", script.index("checker_measure", line)) + 1
                only = script[:at] + after.lstrip() + script[at:end] + "fi\n" + script[end:]
                self.assertEqual([case], self.missing(only))
                uncovered = script.index("checker_measure 'recents_thumbnail_uncovered", at)
                without = script[:uncovered] + script[script.index("\n", uncovered) + 1:]
                self.assertEqual([case], self.missing(without))


class RecentsControlsKept(unittest.TestCase):
    """What a failed control leaves on the device goes to the folder the job already uploads, and nothing else does."""

    def run_keep(self, adb):
        with tempfile.TemporaryDirectory() as tmp:
            body = "\n".join(["set -euo pipefail", "sdk=36", "RUNNER_TEMP=%s" % tmp, "adb() { %s; }" % adb,
                              "timeout() { shift; \"$@\"; }", function(smoke(), "keep_recents_controls"),
                              "keep_recents_controls", "echo went_on"])
            done = subprocess.run(["bash", "-c", body], capture_output=True, text=True, check=True)
            return done.stdout, sorted(str(p.relative_to(tmp)) for p in Path(tmp).rglob("*") if p.is_file())

    def test_they_are_pulled_and_only_images_stay(self):
        out, kept = self.run_keep('[ "$1" = shell ] || touch "${@: -1}/a-screen.png" "${@: -1}/a-thumbnail-0.jpg" '
                                  '"${@: -1}/app.apk"')
        self.assertIn("went_on", out)
        self.assertEqual(["realtime-matrix/recents-controls/a-screen.png",
                          "realtime-matrix/recents-controls/a-thumbnail-0.jpg"], kept)

    def test_none_kept_or_a_pull_that_fails_never_ends_the_step(self):
        self.assertEqual(("went_on\n", []), self.run_keep("false"))
        out, kept = self.run_keep('[ "$1" = shell ]')
        self.assertIn("::warning::", out)
        self.assertEqual([], kept)

    def test_it_runs_on_every_row_after_the_last_thumbnail_and_only_it_writes_there(self):
        script = smoke()
        call = script.rindex("\nkeep_recents_controls\n")
        self.assertGreater(call, script.rindex("checker_measure 'recents_thumbnail"))
        self.assertIn("keep_recents_controls", RecentsThumbnailOnEveryRow().unconditional(script))
        self.assertNotIn("realtime-matrix", script.replace(function(script, "keep_recents_controls"), ""))


if __name__ == "__main__":
    unittest.main()
