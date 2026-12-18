#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
# Director decisions-7 §26.5 (fact 2) and §29.2: the `overdue` observation in its own job, API 34 and 37.2 only, on an
# emulator already booted. On a clean install: the Files card in the first minutes under «Tiempo real», after
# 46 minutes of forced idle and how long its gap takes to clear, and any notification (LookOracleTest#overdue, about
# 70 minutes), once the first full pass is done (§33.7). It fails when the observation did not run (no «OK (1 test)» or
# no `rt8 look overdue` line) or ran with the first pass not done, so that a lost observation is seen; and it judges one
# thing of the app (decisions-7 §38.1, R-115): the card must not read overdue within a minute (device monotonic time,
# `el_ms`) after a 15-minute check that ran (`check_ran stamp_el_ms`); no check seen means that is unjudged, a failure
# too. Ends by itself before the job's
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
# Director decisions-7 §38.1 (R-115): the card never reads overdue in the minute after a check. Review m-2: its state is
# judged, not only its changes: the card the test read with the new stamp (`el_ms`, `card` on the check line), and every
# line it logged from then until a minute after the stamp. A check line with no time or card, or first seen more than a
# minute after its stamp (none of its minute observed), is unjudged, a failure. A check from before the observation
# (`check_before`, review m-1) is judged the same way, but only a `check_ran` counts as a check seen in it.
checks="$(grep -c 'rt8 look overdue check_ran ' "$look_file" || true)"
if [ "$checks" -eq 0 ]; then
  echo "::error::no 15-minute check was seen during the observation; the card right after a check is unjudged"
  exit 1
fi
early="$(awk '
  function num(key,   at) {
    if (!match($0, " " key "=[0-9]+")) return -1
    at = substr($0, RSTART + length(key) + 2, RLENGTH - length(key) - 2)
    return at + 0
  }
  FNR == NR {
    if ($0 ~ /rt8 look overdue check_(ran|before) /) {
      stamp = num("stamp_el_ms"); seen = num("el_ms")
      if (stamp < 0 || seen < 0 || $0 !~ / card=[a-z_]+/) { print "unjudged: " $0; next }
      if (seen > stamp + 60000) { print "unjudged: " $0; next }
      if ($0 ~ / card=files_card_periodic_overdue( |$)/) { print $0; next }
      from[++n] = seen; to[n] = stamp + 60000
    }
    next
  }
  /rt8 look overdue check_(ran|before) / { next }
  /card=files_card_periodic_overdue/ {
    at = num("el_ms")
    if (at < 0) { print "unjudged: " $0; next }
    for (i = 1; i <= n; i++) if (at >= from[i] && at <= to[i]) { print $0; break }
  }
' "$look_file" "$look_file")"
if [ -n "$early" ]; then
  echo "$early"
  echo "::error::the card read overdue within a minute after a check that ran (R-115)"
  exit 1
fi
