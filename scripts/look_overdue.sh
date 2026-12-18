#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
# Director decisions-7 §26.5 (fact 2) and §29.2: the `overdue` observation in its own job, API 34 and 37.2 only, on an
# emulator already booted. On a clean install: the Files card in the first minutes under «Tiempo real», after
# 46 minutes of forced idle and how long its gap takes to clear, and any notification (LookOracleTest#overdue, about
# 70 minutes), once the first full pass is done (§33.7). It observes and never judges the app; it fails only when the
# observation did not run (no «OK (1 test)» or no `rt8 look overdue` line) or ran with the first pass not done, so that
# a lost observation is seen. Ends by itself before the job's
# limit (JOB_START_EPOCH, JOB_LIMIT_MIN), so the artifact step runs.
# Usage: scripts/look_overdue.sh <android/app/build/outputs/apk> <output folder>
set -euo pipefail

if [ "$#" -ne 2 ]; then
  echo "usage: $0 <android/app/build/outputs/apk> <output folder>" >&2
  exit 2
fi
apks="$1"
mkdir -p "$2"
out="$(cd "$2" && pwd)"
pkg=io.github.egt17baa.egtkorin
runner="$pkg.test/androidx.test.runner.AndroidJUnitRunner"
if [ -n "${JOB_START_EPOCH:-}" ] && [ -n "${JOB_LIMIT_MIN:-}" ]; then
  deadline=$((JOB_START_EPOCH + JOB_LIMIT_MIN * 60 - ${DEADLINE_MARGIN_S:-600}))
else
  deadline=$(($(date +%s) + 5400))
fi
left=$((deadline - $(date +%s)))
[ "$left" -gt 5400 ] && left=5400
look_file="$out/look-overdue.txt"
: > "$look_file"
echo "overdue on API $(adb shell getprop ro.build.version.sdk | tr -d '\r'): $(adb shell getprop ro.build.fingerprint \
  | tr -d '\r')" | tee -a "$look_file"
if [ "$left" -lt 600 ]; then
  echo "rt8 look overdue verdict=not_run reason=deadline left_s=$left" | tee -a "$look_file"
  exit 1
fi
for p in "$pkg.test" "$pkg"; do adb uninstall "$p" > /dev/null 2>&1 || true; done
adb install -r "$apks/debug/app-debug.apk"
adb install -r "$apks/androidTest/debug/app-debug-androidTest.apk"
adb shell pm grant "$pkg" android.permission.POST_NOTIFICATIONS || true
adb shell appops set "$pkg" MANAGE_EXTERNAL_STORAGE allow
adb logcat -c || true
adb logcat -v threadtime -s EgtKorinE2E:I > "$out/trace-look-overdue.txt" 2>/dev/null &
logcat_pid=$!
text="$(timeout "$left" adb shell am instrument -w -e e2eLook overdue \
  -e class "$pkg.files.LookOracleTest#overdue" "$runner" 2>&1 || true)"
printf -- '--- look overdue\n%s\n' "$text" > "$out/instrument-overdue.txt"
sleep 2
kill "$logcat_pid" 2>/dev/null || true
wait "$logcat_pid" 2>/dev/null || true
{ grep -oE 'rt8 look overdue .*' "$out/trace-look-overdue.txt" || true; } | tee -a "$look_file"
if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
  { echo "### overdue observation (decisions-7 §26.5)"; echo; echo '```'; cat "$look_file"; echo '```'; } \
    >> "$GITHUB_STEP_SUMMARY"
fi
if ! grep -Eq '^OK \([0-9]+ tests?\)' <<<"$text" || ! grep -q 'rt8 look overdue ' "$look_file"; then
  echo "::error::the overdue observation did not run to its end (instrument-overdue.txt)"
  exit 1
fi
# Director decisions-7 §33.7: observed with the first full pass pending, the card never gets to its overdue line.
if ! grep -q 'rt8 look overdue first_pass done=yes' "$look_file"; then
  echo "::error::the first full pass did not end before the observation; the card's overdue line is unobserved"
  exit 1
fi
