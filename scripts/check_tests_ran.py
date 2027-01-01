#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""Every instrumented test of the sources ran in the emulator's smoke step: the ones expected on this row against the
ones that the device's log says were started and not skipped. One fewer is red, and each missing one is named.

Reads android/app/src/androidTest and the log streamed in the whole step, where AndroidJUnitRunner writes one line when
a test starts and one when it is skipped. Whether a test passed is not looked at here: each run of it says so.

Usage: check_tests_ran.py --stream logcat.log --sdk 37 --camera none|emulated|virtualscene [--sources <androidTest>]
"""
import argparse
import re
import sys
from pathlib import Path

SOURCES = Path(__file__).resolve().parent.parent / "android" / "app" / "src" / "androidTest"
PACKAGE = "io.github.egt17baa.egtkorin."
# Counted by another step: a class, or one test of it. Its own script is red when it does not run.
ELSEWHERE = {
    "files.RealtimeMatrixTest": "a row of the real-time matrix",
    "files.LookOracleTest": "a row of the real-time matrix, or the overdue observation",
    "files.SharedObserverFactTest": "a row of the real-time matrix",
    "EngineSmokeTest#trustsOnlyTheProjectsKeys": "the overdue job, with the project's own lists",
    "apps.AppScanWorkerEndToEndTest#full_scan_replaced_while_running_keeps_the_foreground": "the manual stress run",
}
LIVE = "check.LiveScanEndToEndTest#"
# Only on some rows: the test, and whether this row (SDK, camera) has what it needs.
WITH_CAMERA = ("camera_denied_for_good_falls_back_to_picker", "camera_granted_reaches_the_capture_screen_in_scan",
               "scan_process_holds_nothing_of_the_graph", "killing_scan_process_mid_scan_keeps_protection_up",
               "camera_held_by_another_app_falls_back_to_picker", "live_scan_leaves_no_file_behind",
               "camera_is_released_when_capture_leaves_the_screen")
ONLY_ON = {
    "filter.FilterEndToEndTest#operator_dns_works_without_local_network_permission": lambda sdk, camera: sdk >= 37,
    LIVE + "no_camera_row_never_gives_a_result": lambda sdk, camera: camera == "none",
    LIVE + "virtual_scene_qr_attempt": lambda sdk, camera: camera == "virtualscene",
    **{LIVE + name: lambda sdk, camera: camera != "none" for name in WITH_CAMERA},
}
CAMERAS = ("none", "emulated", "virtualscene")
LINE = re.compile(rb" TestRunner *: (started|assumption failed|ignored): ([\w$]+)\(([\w.$]+)\)\s*$")


def tests_in(text):
    """The tests of a Kotlin or Java file, as `package.Class#name`."""
    text = re.sub(r"/\*.*?\*/|//[^\n]*", "", text, flags=re.S)
    package = re.search(r"^package ([\w.]+)", text, re.M)
    found = []
    for m in re.finditer(r"@Test\b", text):
        name = re.compile(r"\b(?:fun|void)\s+(\w+)\s*\(").search(text, m.end())
        classes = re.findall(r"^(?:[\w@()]+ )*class (\w+)", text[:m.start()], re.M)
        if not (package and name and classes):
            raise ValueError("a test that cannot be read")
        found.append("%s.%s#%s" % (package[1], classes[-1], name[1]))
    return found


def expected(tests, sdk, camera):
    """The tests that have to run in the smoke step of this row."""
    short = {t.removeprefix(PACKAGE) for t in tests}
    classes = {t.split("#")[0] for t in short}
    gone = [t for t in (*ELSEWHERE, *ONLY_ON) if t not in short | classes]
    if gone:
        raise ValueError("no such test: %s" % ", ".join(gone))
    return {t for t in short
            if t not in ELSEWHERE and t.split("#")[0] not in ELSEWHERE and ONLY_ON.get(t, lambda *_: True)(sdk, camera)}


def ran(stream):
    """The tests started and not skipped in at least one run."""
    times = {}
    for line in stream:
        m = LINE.search(line)
        if m:
            test = "%s#%s" % (m[3].decode().removeprefix(PACKAGE), m[2].decode())
            times[test] = times.get(test, 0) + (1 if m[1] == b"started" else -1)
    return {t for t, n in times.items() if n > 0}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--stream", required=True)
    parser.add_argument("--sdk", required=True, type=int)
    parser.add_argument("--camera", required=True, choices=CAMERAS)
    parser.add_argument("--sources", default=str(SOURCES))
    args = parser.parse_args(argv)
    try:
        files = sorted(p for p in Path(args.sources).rglob("*") if p.suffix in (".kt", ".java"))
        tests = [t for p in files for t in tests_in(p.read_text(encoding="utf-8"))]
        if not tests or len(set(tests)) != len(tests):
            raise ValueError("no tests, or one twice")
        wanted = expected(tests, args.sdk, args.camera)
        with open(args.stream, "rb") as f:
            done = ran(f)
    except (OSError, ValueError) as e:
        print("::error::instrumented tests that ran: %s" % e)
        return 1
    missing = sorted(wanted - done)
    print("instrumented tests: %d of %d ran (API %d, camera %s)" % (len(wanted) - len(missing), len(wanted), args.sdk,
                                                                   args.camera))
    for test in missing:
        print("::error::did not run: %s" % test)
    return 1 if missing else 0


if __name__ == "__main__":
    sys.exit(main())
