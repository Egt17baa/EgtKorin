#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
# Matriz de prueba del tiempo real (decisiones del director 7 §12.2, cierre R15) en un emulador ya arrancado: instala
# la app debug, su APK de pruebas y e2e-writer.apk («la otra app»), ejecuta RealtimeMatrixTest y escribe la tabla
# fila × resultado de esta versión de Android en <salida>/realtime-matrix.md (y en el resumen del job si
# GITHUB_STEP_SUMMARY existe). Sale con 1 si alguna fila no pasó: «Tiempo real» solo con la columna entera en verde.
#
# Orden: (1) filas 1–8 (con 3b), 11 (con 11b) y 12 con los dos disparadores, como se publica (el veredicto); (2) filas
# 1–7 (con 3b) y 11 (con 11b) con un disparador solo, FileObserver y luego MediaStore (medición: qué disparador ve
# cada llegada; nunca falla); (3) fila 9: la app con la vigilancia en marcha, el proceso principal matado (kill -9),
# EICAR escrito por e2e-writer con `content call` mientras tanto, y la comprobación cuando FileWatchService volvió;
# (4) fila 10: reinicio (svc power reboot), EICAR escrito en cuanto termina el arranque, y la comprobación. Si el
# emulador no reinicia, la fila 10 queda «owed on device» con el motivo.
# Uso: scripts/realtime_matrix.sh <directorio-apk-de-gradle> <directorio-e2e-target> <directorio-salida>
set -euo pipefail

if [ "$#" -ne 3 ]; then
  echo "uso: $0 <android/app/build/outputs/apk> <salida de build_e2e_target.sh> <salida>" >&2
  exit 2
fi
apks="$1"
e2e="$2"
mkdir -p "$3"
out="$(cd "$3" && pwd)"
pkg=io.github.egt17baa.egtkorin
writer=io.github.egt17baa.e2ewriter
runner="$pkg.test/androidx.test.runner.AndroidJUnitRunner"
cls="$pkg.files.RealtimeMatrixTest"
rows_file="$out/rows.txt"
log="$out/instrument.txt"
junit_file="$out/junit-unclean.txt"
: > "$rows_file"
: > "$log"
: > "$junit_file"

sdk="$(adb shell getprop ro.build.version.sdk | tr -d '\r')"
release="$(adb shell getprop ro.build.version.release | tr -d '\r')"
echo "real-time matrix on API $sdk (Android $release): $(adb shell getprop ro.build.fingerprint | tr -d '\r')"

# The emulator's data outlives its boots: a clean install, so that nothing an earlier step left (the smoke test's
# force-realtime flag, its settings and rows) counts here.
for p in "$pkg.test" "$pkg" "$writer"; do adb uninstall "$p" > /dev/null 2>&1 || true; done
adb install -r "$apks/debug/app-debug.apk"
adb install -r "$apks/androidTest/debug/app-debug-androidTest.apk"
adb install -r "$e2e/e2e-writer.apk"
adb shell pm grant "$pkg" android.permission.POST_NOTIFICATIONS
adb shell appops set "$pkg" MANAGE_EXTERNAL_STORAGE allow
# The writer writes as another app with «Acceso a todos los archivos» (a messaging app or a file manager).
adb shell appops set "$writer" MANAGE_EXTERNAL_STORAGE allow
for b in main system crash events; do adb logcat -b "$b" -G 16M > /dev/null 2>&1 || true; done

# run NAME ARGS...: one am instrument; its output to the log, its row lines to rows.txt.
run() {
  local name="$1" text
  shift
  adb logcat -c || true
  echo "--- $name"
  text="$(timeout 2700 adb shell am instrument -w "$@" "$runner" 2>&1 || true)"
  printf -- '--- %s\n%s\n' "$name" "$text" >> "$log"
  printf '%s\n' "$text" | tail -n 40
  # Review m2: a row logged «pass» whose test then failed (its teardown: the watch did not let go, rows left for the
  # next row) is not a pass. Every run must end «OK (n tests)» with no failure marker, the expected red rows
  # included: their failure is already a red row.
  if ! grep -Eq '^OK \([0-9]+ tests?\)' <<<"$text" \
    || grep -Eq 'FAILURES!!!|INSTRUMENTATION_FAILED|INSTRUMENTATION_RESULT: shortMsg=|Process crashed' <<<"$text"; then
    echo "$name" >> "$junit_file"
  fi
  { adb logcat -d -s EgtKorinE2E:I || true; } | { grep -oE 'RealtimeMatrixTest row=.*' || true; } | tee -a "$rows_file"
  # The watch's detailed debug trace (`rt8 …`, director decisions-7 §18.1: row 8's per-file timeline), kept whole.
  { adb logcat -d -v threadtime -s EgtKorinE2E:I || true; } > "$out/trace-$(tr -c 'A-Za-z0-9' '-' <<<"$name").txt"
  # Row 8's step 0 (decisions-7 §18.1, §22.2): each stuck file read by EgtKorin, the shell, the writer and
  # MediaProvider (`rt8 probe`), and the step-0 phase's own lines (`rt8 s0`).
  { adb logcat -d -v threadtime -s EgtKorinE2E:I || true; } | { grep -E 'rt8 (probe|s0)' || true; } \
    >> "$out/row8-probe.txt"
}

# A row that could not run here: its line, with the reason.
owed() {
  echo "RealtimeMatrixTest row=$1 result=owed name=$2 sdk=$sdk triggers=both reason=$3" | tee -a "$rows_file"
}

# FileWatchService in the foreground (its ServiceRecord says isForeground=true), as the smoke test reads it.
watch_service_up() {
  local dump
  dump="$(adb shell dumpsys activity services "$pkg" 2>/dev/null || true)"
  awk '/\* ServiceRecord\{/ { inside = index($0, "FileWatchService") > 0 }
    inside && /isForeground=true/ { up = 1 } END { exit !up }' <<<"$dump"
}

# The device's wall clock in ms (to the second: the bound is then read a little stricter, never looser).
device_ms() { echo $(( $(adb shell date +%s | tr -d '\r') * 1000 )); }

# write_eicar RELATIVE: EICAR written by e2e-writer (its own process), as CI does while the app is dead or booting.
write_eicar() {
  local said
  said="$(adb shell content call --uri "content://$writer" --method write_eicar --arg "$1" 2>&1 | tr -d '\r')"
  echo "e2e-writer: $said"
  grep -q 'ok=true' <<<"$said"
}

# writer_ready WHEN: whether e2e-writer's «Acceso a todos los archivos» is in effect in the process that answers it: a
# folder made (and removed) at the storage root, where only that access may write (Download takes any app's files, so
# a write there proves nothing). Rows 6 and 12 write at the root; row 10 writes at boot_completed. A writer process
# that started before its app op took effect keeps the storage view it started with: each failed try logs the op,
# sets it again and stops the writer, so the next call starts a new process. At most 15 tries, 2 s apart.
writer_ready() {
  local probe said i
  for i in $(seq 1 15); do
    probe="egtkorin-rt-probe-$(date +%s%N)"
    said="$(adb shell content call --uri "content://$writer" --method mkdirs --arg "$probe" 2>&1 | tr -d '\r')"
    if grep -q 'ok=true' <<<"$said"; then
      adb shell content call --uri "content://$writer" --method delete_tree --arg "$probe" > /dev/null 2>&1 || true
      echo "e2e-writer ready $1 (try $i)"
      return 0
    fi
    echo "e2e-writer not ready $1 (try $i): $said; app op:" \
      "$(adb shell appops get "$writer" MANAGE_EXTERNAL_STORAGE 2>&1 | tr -d '\r')"
    adb shell appops set "$writer" MANAGE_EXTERNAL_STORAGE allow || true
    adb shell am force-stop "$writer" || true
    sleep 2
  done
  return 1
}

# wait_until_ms MS: sleeps until the device clock passes MS.
wait_until_ms() {
  local now
  now="$(device_ms)"
  if [ "$now" -lt "$1" ]; then sleep $(( ($1 - now) / 1000 + 1 )); fi
}

# The writer must write as an app with all-files access before any row runs (API 35, run 50189307839: it could not
# make a folder at the storage root, so rows 6 and 12 failed on the helper, not on the watch).
if ! writer_ready "before the rows"; then
  echo "::warning::e2e-writer could not write at the storage root on API $sdk: the rows that write there fail on the" \
    "helper (lines above)"
fi
# (1) The verdict: both triggers, as shipped.
run "rows 1-8, 3b, 11, 11b, 12 (both triggers)" -e e2eMatrixTriggers both -e class "$cls"
# (2) Which trigger sees each arrival (measurement).
single="$cls#row01_direct_write_into_download,$cls#row02_temporary_name_then_rename"
single="$single,$cls#row03_download_manager_download,$cls#row03b_slow_download"
single="$single,$cls#row04_media_store_insert_by_another_app"
single="$single,$cls#row05_mkdir_then_file_depth_1_and_2,$cls#row06_folder_moved_in"
single="$single,$cls#row07_folder_deleted_and_recreated,$cls#row11_messaging_folders"
single="$single,$cls#row11b_messaging_folder_made_while_watching"
run "rows 1-7, 3b, 11, 11b (FileObserver alone)" -e e2eMatrixTriggers file-observer -e class "$single"
run "rows 1-7, 3b, 11, 11b (MediaStore alone)" -e e2eMatrixTriggers media-store -e class "$single"

# (3) Row 9: the watch service killed, a file while it is down, the service back.
run "row 9, prepare" -e e2eMatrixPhase kill-prepare -e class "$cls#row09_prepare"
adb shell am start -W -n "$pkg/.MainActivity" > /dev/null
up=0
for _ in $(seq 1 60); do
  if watch_service_up; then up=1; break; fi
  sleep 1
done
main_pid="$(adb shell pidof "$pkg" | tr -d '\r' || true)"
if [ "$up" -ne 1 ]; then
  owed 9 service_killed "FileWatchService_not_in_the_foreground_after_the_app_opened"
elif ! [[ "$main_pid" =~ ^[0-9]+$ ]]; then
  owed 9 service_killed "the_main_process_is_not_one_pid:$main_pid"
else
  adb shell input keyevent KEYCODE_HOME
  adb shell log -t EgtKorinE2E \
    "'e2e-declared-fault process=main kind=kill count=1 what=real-time matrix row 9: kill -9 of the main process'"
  if ! adb shell su 0 kill -9 "$main_pid"; then
    owed 9 service_killed "su_0_kill_-9_failed_on_this_image"
  else
    rel="Download/egtkorin-rt-9-$(date +%s%N).com"
    written="$(device_ms)"
    if ! write_eicar "$rel"; then
      owed 9 service_killed "the_writer_could_not_write_while_the_app_was_dead"
    else
      service=absent
      seconds=none
      for i in $(seq 1 180); do
        now_pid="$(adb shell pidof "$pkg" | tr -d '\r' || true)"
        if [ -n "$now_pid" ] && [ "$now_pid" != "$main_pid" ] && watch_service_up; then
          service=running
          seconds="$i"
          break
        fi
        sleep 1
      done
      echo "row 9 on API $sdk: FileWatchService $service (${seconds}s after the kill)"
      # The row's bound (60 s from the write) is spent before the check: what the restarted watch did is read.
      wait_until_ms $((written + 62000))
      run "row 9, check" -e e2eMatrixPhase kill-check -e class "$cls#row09_watch_service_killed_and_restarted" \
        -e e2eMatrixFile "$rel" -e e2eMatrixWrittenMs "$written" -e e2eMatrixService "$service" \
        -e e2eMatrixServiceSeconds "$seconds"
    fi
  fi
fi

# (4) Row 10: a reboot, a file as soon as the boot completes, the service started by the boot receiver.
run "row 10, prepare" -e e2eMatrixPhase boot-prepare -e class "$cls#row10_prepare"
old_boot_id="$(adb shell cat /proc/sys/kernel/random/boot_id | tr -d '\r')"
adb shell svc power reboot e2e || true
booted=0
for _ in $(seq 1 150); do
  sleep 2
  if [ "$(timeout 10 adb shell getprop sys.boot_completed 2>/dev/null | tr -d '\r')" = "1" ] \
    && boot_id="$(timeout 10 adb shell cat /proc/sys/kernel/random/boot_id 2>/dev/null | tr -d '\r')" \
    && [ -n "$boot_id" ] && [ "$boot_id" != "$old_boot_id" ]; then
    booted=1
    break
  fi
done
if [ "$booted" -ne 1 ]; then
  owed 10 after_reboot "the_emulator_did_not_reboot_with_svc_power_reboot_(owed_on_device)"
else
  for b in main system crash events; do adb logcat -b "$b" -G 16M > /dev/null 2>&1 || true; done
  rel="Download/egtkorin-rt-10-$(date +%s%N).com"
  # The writer's first process after the boot may not have its access yet (APIs 34 and 37.2, run 50189307839: EPERM
  # in Download at boot_completed): the file is written once it has, and the bound counts from that write.
  writer_ready "after the boot" || true
  written="$(device_ms)"
  if ! write_eicar "$rel"; then
    owed 10 after_reboot "the_writer_could_not_write_after_the_boot"
  else
    service=absent
    seconds=none
    for i in $(seq 1 180); do
      if watch_service_up; then
        if [ "$i" -le 60 ]; then service=running; else service=late; fi
        seconds="$i"
        break
      fi
      sleep 1
    done
    echo "row 10 on API $sdk: FileWatchService $service (${seconds}s after the write at boot_completed)"
    wait_until_ms $((written + 122000))
    run "row 10, check" -e e2eMatrixPhase boot-check -e class "$cls#row10_after_reboot" \
      -e e2eMatrixFile "$rel" -e e2eMatrixWrittenMs "$written" -e e2eMatrixService "$service" \
      -e e2eMatrixServiceSeconds "$seconds"
  fi
fi

# Decisions-7 §24.3 (measurement only, never fails): does shared storage accept a file name that is not UTF-8? The
# shell writes one in Download (bytes 0xFF 0xFE in the name), lists it back and removes it at once, after every row,
# so that no row's watch meets it. The answer goes in the risk register.
nonutf8="$(adb shell 'n="/sdcard/Download/egtkorin-nonutf8-$(printf "\377\376").txt"
  if (echo x > "$n") 2> /dev/null; then
    echo "accepted, listed=$(ls /sdcard/Download | grep -c "^egtkorin-nonutf8-")"
  else
    echo "refused: $( (echo x > "$n") 2>&1 | head -n 1)"
  fi
  rm -f /sdcard/Download/egtkorin-nonutf8-* 2> /dev/null' 2>&1 | tr -d '\r' || true)"
echo "non-UTF-8 file name in Download on API $sdk: ${nonutf8:-no answer}" | tee -a "$log"

# Row 8's step 0 (director decisions-7 §22.2): a diagnostic, not a row. It decides nothing and its outcome does not
# change the verdict; its lines go to row8-probe.txt (row8-report.md «Step 0 diagnostic» says how to read them).
# §22.2.5, the control: a burst written while EgtKorin is not running, counted by the shell.
probe_file="$out/row8-probe.txt"
adb shell am force-stop "$pkg" || true
sleep 2
if [ -n "$(adb shell pidof "$pkg" 2>/dev/null | tr -d '\r')" ]; then app_running=yes; else app_running=no; fi
ctl="Download/egtkorin-s0-control-$(date +%s%N)"
ctl_said="$(adb shell content call --uri "content://$writer" --method burst --arg "$ctl" \
  --extra count:i:5000 --extra eicarLast:b:false 2>&1 | tr -d '\r' | tr '\n' ' ' || true)"
ctl_files="$(adb shell "find /sdcard/$ctl -type f | wc -l" 2>/dev/null | tr -d '\r ' || true)"
ctl_empty="$(adb shell "find /sdcard/$ctl -type f -size 0 | wc -l" 2>/dev/null | tr -d '\r ' || true)"
sleep 30
ctl_empty_later="$(adb shell "find /sdcard/$ctl -type f -size 0 | wc -l" 2>/dev/null | tr -d '\r ' || true)"
if [ -n "$(adb shell pidof "$pkg" 2>/dev/null | tr -d '\r')" ]; then app_after=yes; else app_after=no; fi
echo "rt8 s0 control_burst app_running=$app_running app_after=$app_after files=${ctl_files:-none}" \
  "empty=${ctl_empty:-none} empty_after_30s=${ctl_empty_later:-none} writer=[$ctl_said]" | tee -a "$probe_file"
adb shell content call --uri "content://$writer" --method delete_tree --arg "$ctl" > /dev/null 2>&1 || true
# §22.2.1-.4 and .6 in EgtKorin's process (Row8Step0Test): the census, the two-part writes, the looked bursts and
# what refreshes the view. Over an hour (its 30 and 60 minute looks): its own bound, and no junit line.
adb logcat -c || true
echo "--- row 8, step 0"
# Streamed while it runs: an hour of the watch's trace could push its first lines out of the logcat buffer.
adb logcat -v threadtime -s EgtKorinE2E:I > "$out/trace-row-8--step-0.txt" 2>/dev/null &
s0_logcat=$!
s0_text="$(timeout 6000 adb shell am instrument -w -e e2eStep0 run -e class "$pkg.files.Row8Step0Test" "$runner" 2>&1 \
  || true)"
printf -- '--- row 8, step 0\n%s\n' "$s0_text" >> "$log"
printf '%s\n' "$s0_text" | tail -n 10
sleep 2
kill "$s0_logcat" 2>/dev/null || true
wait "$s0_logcat" 2>/dev/null || true
{ grep -E 'rt8 (probe|s0)' "$out/trace-row-8--step-0.txt" || true; } >> "$probe_file"
if ! grep -q 'rt8 s0 end' "$probe_file"; then
  echo "rt8 s0 incomplete: the step-0 phase logged no end (its instrument output is in instrument.txt)" \
    | tee -a "$probe_file"
fi

# The rows' lines as the test also wrote them into the app's files (review m3: logcat may have dropped some).
{ adb shell run-as "$pkg" cat files/realtime-matrix/rows.txt 2>/dev/null | tr -d '\r' \
  | grep -oE 'RealtimeMatrixTest row=.*' || true; } >> "$rows_file"
# The table: one line per row; the verdict from the run with both triggers. «Trigger (trace)» is which trigger offered
# each file, from the watch's debug trace (`watch offer: trigger=…`, FileWatchHost); «Trigger alone» is whether each
# trigger sees the arrival on its own, from the runs with one (the trace names the trigger that came first, not
# whether the other would have seen the file without it, so those runs stay).
rows=(1 2 3 3b 4 5 6 7 8 9 10 11 11b 12)
declare -A names=(
  [1]="direct write into Download" [2]="temporary name, then rename"
  [3]="DownloadManager download (loopback server)"
  [3b]="slow download: half, 10 s pause, the rest (DownloadManager and another app's stream; §18.2)"
  [4]="MediaStore insert by another app"
  [5]="mkdir + file at depth 1 and 2" [6]="folder moved in" [7]="folder deleted and recreated"
  [8]="burst of 5 000 files" [9]="watch service killed and restarted" [10]="after a reboot"
  [11]="messaging folders (made before the watch starts)"
  [11b]="messaging folder made while «Tiempo real» is shown (§15.3)" [12]="InotifyProbe with negative control"
)
declare -A pending=(
  [3b]="until the fix of §18.1 (a file read before its content is whole)"
  [8]="until the fix of §18.1 (rows of other bytes after an empty read, run 50203408560)"
  [11]="until the watch lane's round 3 (§12.3: messaging folders watched)"
  [11b]="until the watch lane's round 3; red after it goes to the director (§15.3)"
)
field() { grep -oE "(^| )$1=[^ ]*" <<<"$2" | head -n 1 | cut -d= -f2-; }
table="$out/realtime-matrix.md"
green=1
{
  echo "### Real-time proof matrix, API $sdk (Android $release) — director decisions 7 §12.2, R15"
  echo
  echo "| Row | Arrival | Result | ms | Bound ms | Trigger (trace) | Trigger alone | Claims seen | May be red |"
  echo "|---|---|---|---|---|---|---|---|---|"
  for n in "${rows[@]}"; do
    line="$({ grep -E "row=$n result=(pass|fail|owed) .*triggers=both" "$rows_file" || true; } | tail -n 1)"
    result="$(field result "$line")"
    [ -n "$result" ] || result="not run"
    [ "$result" = "pass" ] || green=0
    fo="$({ grep -E "row=$n result=[a-z]+ .*triggers=file-observer" "$rows_file" || true; } | tail -n 1)"
    ms_="$({ grep -E "row=$n result=[a-z]+ .*triggers=media-store" "$rows_file" || true; } | tail -n 1)"
    seen=()
    [ "$(field result "$fo")" = "seen" ] && seen+=("FileObserver")
    [ "$(field result "$ms_")" = "seen" ] && seen+=("MediaStore")
    if [ -z "$fo$ms_" ]; then trig="—"; elif [ "${#seen[@]}" -eq 0 ]; then trig="neither alone"
    else trig="$(IFS=,; echo "${seen[*]}")"; fi
    # The reason is the rest of the line (it has spaces).
    reason="$(sed -n 's/.* reason=//p' <<<"$line")"
    shown="$result"
    [ -n "$reason" ] && shown="$result: ${reason//|/\\|}"
    echo "| $n | ${names[$n]} | $shown | $(field ms "$line") | $(field bound "$line") | $(field trace "$line") | $trig |" \
      "$(field claims "$line") | ${pending[$n]:-} |"
  done
  echo
  if [ -s "$junit_file" ]; then
    green=0
    echo "JUnit did not end clean in: $(paste -sd ';' "$junit_file") (instrument.txt)."
    echo
  fi
  if [ "$green" -eq 1 ]; then
    echo "Column green: «Tiempo real» may be claimed on API $sdk."
  else
    echo "Column NOT green: «Tiempo real» may not be claimed on API $sdk (a finding for the watch lane)."
  fi
} > "$table"
cat "$table"
if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then cat "$table" >> "$GITHUB_STEP_SUMMARY"; fi
if [ "$green" -ne 1 ]; then
  echo "::error::real-time matrix on API $sdk: not every row passed (table above; rows.txt and instrument.txt)"
  exit 1
fi
