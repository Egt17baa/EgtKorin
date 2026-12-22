#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
# EngineSmokeTest on an emulator already booted, with the APKs of the `build` job: the project's own key and the
# published lists (Plan 5c Task 24; director decisions-7 §131.3). The `emulator` job's APKs carry test lists and a
# throwaway key, so this is the only check on a device that the real key verifies a published snapshot and that the
# engine loads every list of it. Red unless every test of TESTS ran and passed: one that was skipped, renamed or never
# reached is a failure, not an absence.
# Usage: scripts/engine_smoke.sh <android/app/build/outputs/apk> <output folder>
set -euo pipefail

TESTS="engineLoadsAndVerifiesTheBundledSnapshot trustsOnlyTheProjectsKeys hostile_manifest_throws_korin_exception
  hostile_list_size_throws_korin_exception"

if [ "$#" -ne 2 ]; then
  echo "usage: $0 <android/app/build/outputs/apk> <output folder>" >&2
  exit 2
fi
apks="$1"
mkdir -p "$2"
out="$2/engine-smoke.txt"
pkg=io.github.egt17baa.egtkorin
keys="$(for key in "$(dirname "$0")"/../data/keys/*.pub; do tr -d '\r\n' < "$key"; echo; done | paste -sd, -)"
for p in "$pkg.test" "$pkg"; do timeout 120 adb uninstall "$p" > /dev/null 2>&1 || true; done
# Bounded, as every step here: look_overdue.sh, next in the job, starts its own deadline only when this one ends.
for apk in debug/app-debug.apk androidTest/debug/app-debug-androidTest.apk; do
  timeout 300 adb install -r "$apks/$apk" || {
    echo "::error::EngineSmokeTest did not run: $apk was not installed (exit $?; 124 is 300 s without an end)"
    exit 1
  }
done
# -r: one block of lines for each test, with its name and its own end (0 passed, -4 skipped by an assumption).
{ timeout 300 adb shell am instrument -w -r -e e2eProjectKeys "$keys" -e class "$pkg.EngineSmokeTest" \
  "$pkg.test/androidx.test.runner.AndroidJUnitRunner" 2>&1 || true; } | tr -d '\r' > "$out"
passed="$(awk '
  /^INSTRUMENTATION_STATUS: test=/ { name = substr($0, length("INSTRUMENTATION_STATUS: test=") + 1) }
  /^INSTRUMENTATION_STATUS_CODE: 0$/ { print name }
' "$out")"
red=0
for t in $TESTS; do
  if grep -qxF "$t" <<<"$passed"; then
    echo "EngineSmokeTest with the project's key and the published lists: $t passed"
  else
    echo "::error::EngineSmokeTest#$t did not pass with the project's key and the published lists (engine-smoke.txt)"
    red=1
  fi
done
if ! grep -q '^INSTRUMENTATION_CODE: -1$' "$out" || grep -Eq '^INSTRUMENTATION_STATUS_CODE: -[1-9]' "$out"; then
  echo "::error::EngineSmokeTest did not end well (engine-smoke.txt)"
  red=1
fi
[ "$red" -eq 0 ] || cat "$out"
exit "$red"
