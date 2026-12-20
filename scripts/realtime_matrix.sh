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
#   [<APK debug no depurable>] (decisiones 7 §26.3: el nombre no UTF-8 también con CheckJNI apagado)
set -euo pipefail

if [ "$#" -lt 3 ] || [ "$#" -gt 4 ]; then
  echo "uso: $0 <android/app/build/outputs/apk> <salida de build_e2e_target.sh> <salida> [<apk no depurable>]" >&2
  exit 2
fi
not_debuggable="${4:-}"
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
# Director decisions-7 §29.2 (review m-8): the script ends by itself before the job's limit, so the table is written and
# the artifact step runs. The deadline is the job's start plus its limit, less a margin for the upload and the
# emulator's teardown (JOB_START_EPOCH and JOB_LIMIT_MIN from android.yml); without them, four hours from now.
if [ -n "${JOB_START_EPOCH:-}" ] && [ -n "${JOB_LIMIT_MIN:-}" ]; then
  deadline=$((JOB_START_EPOCH + JOB_LIMIT_MIN * 60 - ${DEADLINE_MARGIN_S:-900}))
else
  deadline=$(($(date +%s) + 14400))
fi
# left_s CAP: the seconds left before the deadline, at most CAP (a run's own bound); 0 when none is left.
left_s() {
  local left=$((deadline - $(date +%s)))
  if [ "$left" -gt "$1" ]; then echo "$1"; elif [ "$left" -gt 0 ]; then echo "$left"; else echo 0; fi
}
# kv NAME LINE: NAME's value in LINE (`NAME=value`), empty when missing, never a failed pipeline (as `field`, which the
# table defines for itself below).
kv() { { grep -oE "(^| )$1=[^ ]*" <<<"$2" || true; } | head -n 1 | cut -d= -f2-; }
# try_root FN: `adb root` as oracle() tries it (director decisions-7 §79.3 H-6, run 50573601147 on 37.2: root_rm and
# as_root tried once and logged nothing, and the twin-first folder's cleanup said `unrooted`): at most three tries, 2 s
# apart, each one logged on stdout and in look.txt once it exists (`rt8 root_try fn=FN …`); 0 when rooted (rc 0 and
# `id -u` 0). The caller unroots.
try_root() {
  local try rc=0 said uid
  for try in 1 2 3; do
    rc=0
    said="$(adb root 2>&1)" || rc=$?
    adb wait-for-device || true
    uid="$(adb shell id -u 2>&1 | tr -d '\r')" || true
    echo "rt8 root_try fn=$1 try=$try rc=$rc said=$(printf '%s' "$said" | tr -d '\r' | tr '\n ' '|_')" \
      "id_u=$(printf '%s' "$uid" | tr '\n ' '|_')" | tee -a "${look_file:-/dev/null}"
    if [ "$rc" = 0 ] && [ "$uid" = "0" ]; then return 0; fi
    sleep 2
  done
  return 1
}
# root_rm RELATIVE: removes RELATIVE (a shell glob, under the primary storage) on the lower file system as root, where the
# mount may refuse it (a name that is not UTF-8); a no-op where `adb root` is refused three times.
root_rm() {
  if try_root root_rm; then
    adb shell "rm -rf /data/media/0/$1" > /dev/null 2>&1 || true
  fi
  adb unroot > /dev/null 2>&1 || true
  adb wait-for-device || true
}
# as_root COMMAND: COMMAND's output through `adb shell` as root; `unrooted` when adb root is refused three times. Its
# tries are logged on stderr (its stdout is its answer).
as_root() {
  local said=unrooted
  if try_root as_root >&2; then
    said="$(adb shell "$1" 2>&1 | tr -d '\r' || true)"
  fi
  adb unroot > /dev/null 2>&1 || true
  adb wait-for-device || true
  printf '%s' "$said"
}
# spent: fewer than two minutes left before the deadline. Every step that takes long (a burst, a reboot, the service
# killed and awaited) is then not started: it logs `not run` and its row is red (re-review m-D, decisions-7 §31.4).
spent() { [ "$(left_s 120)" -lt 120 ]; }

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
# buffers WHEN: the log buffers' sizes asked for and what `logcat -g` then answers (director decisions-7 §42.2 H-3,
# facts run b26a714: the answer was discarded, and on 35 and 37.2 traces of 17 MB lost their head). The main buffer
# takes the watch's trace, a line per lookup (§40.2): 64 M. Review h42 m-4: an image that refuses 64 M gets 16 M (the
# size before), never its own default (often 256 K–1 M on emulators); `main=` says which size held.
buffers() {
  local b main=default
  for b in system crash events; do adb logcat -b "$b" -G 16M > /dev/null 2>&1 || true; done
  if adb logcat -b main -G 64M > /dev/null 2>&1; then
    main=64M
  elif adb logcat -b main -G 16M > /dev/null 2>&1; then
    main=16M
  fi
  echo "logcat buffers $1 on API $sdk: main=$main $(adb logcat -g 2>&1 | tr -d '\r' | tr '\n' '|')" | tee -a "$log"
}
buffers "at the start"
# §42.3 (R-116): how many times this script has killed or stopped EgtKorin's process so far (each `am instrument` and
# `am force-stop` stops it; row 9 kills it), logged with row 9.
stops=0

# run NAME ARGS...: one am instrument; its output to the log, its row lines to rows.txt.
run() {
  local name="$1" text left
  shift
  left="$(left_s 2700)"
  if [ "$left" -lt 120 ]; then
    echo "--- $name: not run (the script's deadline, §29.2)" | tee -a "$log"
    echo "$name (not run: deadline)" >> "$junit_file"
    return
  fi
  adb logcat -c || true
  echo "--- $name"
  stops=$((stops + 1))
  text="$(timeout "$left" adb shell am instrument -w "$@" "$runner" 2>&1 || true)"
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
  # §27.1: how long each start waited for the 15-minute check's first run before the claim (the start window).
  { adb logcat -d -s EgtKorinE2E:I || true; } | { grep -oE 'RealtimeMatrixTest start_window_ms=[0-9]+' || true; } \
    | sed "s|^|$name |" | tee -a "$out/start-window.txt"
  # §28.1 step 1: how often a name read empty and still open held the watch behind in this row (the gate's changes).
  echo "$name empty_open_changes=$({ adb logcat -d -s EgtKorinE2E:I || true; } | grep -c 'rt8 gate empty-open n=' \
    || true) empty_open_max=$({ adb logcat -d -s EgtKorinE2E:I || true; } | grep -oE 'rt8 gate empty-open n=[0-9]+' \
    | cut -d= -f2 | sort -n | tail -n 1 || true)" | tee -a "$out/empty-open.txt"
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

# watch_notification [FILE]: whether the watch's own ongoing notification (channel `file_watch`) is posted now: a
# NotificationRecord of the package with that channel in `dumpsys notification` (kept in FILE when given, so the
# answer can be checked against the dump).
watch_notification() {
  local dump
  dump="$({ adb shell dumpsys notification --noredact 2>&1 || true; } | tr -d '\r')"
  if [ -n "${1:-}" ]; then printf '%s\n' "$dump" > "$1"; fi
  if grep -Eq "NotificationRecord.*pkg=$pkg .*channel=file_watch" <<<"$dump"; then echo yes; else echo no; fi
}
# row9_logs WHEN: director decisions-7 §42.3 (R-116, facts run b26a714: on 35 the service was absent 180 s after the
# kill and nothing said why): the services dump for the package, the system and events buffers and whether the watch's
# notification is still shown, into the output folder.
row9_logs() {
  { adb shell dumpsys activity services "$pkg" 2>&1 || true; } | tr -d '\r' > "$out/row9-services-$1.txt"
  { adb logcat -d -v threadtime -b system 2>&1 || true; } | tr -d '\r' > "$out/row9-system-$1.txt"
  { adb logcat -d -v threadtime -b events 2>&1 || true; } | tr -d '\r' > "$out/row9-events-$1.txt"
  echo "row 9 on API $sdk, $1: notification_shown=$(watch_notification "$out/row9-notification-$1.txt")" \
    "service_records=$(grep -c 'ServiceRecord{' "$out/row9-services-$1.txt" || true)" \
    "am_proc_died=$(grep -c "am_proc_died.*$pkg" "$out/row9-events-$1.txt" || true)" \
    "am_kill=$(grep -c "am_kill.*$pkg" "$out/row9-events-$1.txt" || true)" \
    "am_proc_start=$(grep -c "am_proc_start.*$pkg" "$out/row9-events-$1.txt" || true)" | tee -a "$out/row9-polls.txt"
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
if ! spent && ! writer_ready "before the rows"; then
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
if spent; then
  echo "row 9 (not run: deadline)" >> "$junit_file"
else
  run "row 9, prepare" -e e2eMatrixPhase kill-prepare -e class "$cls#row09_prepare"
  adb shell am start -W -n "$pkg/.MainActivity" > /dev/null || true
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
    adb shell input keyevent KEYCODE_HOME || true
    adb shell log -t EgtKorinE2E \
      "'e2e-declared-fault process=main kind=kill count=1 what=real-time matrix row 9: kill -9 of the main process'" \
      || true
    # §42.3: what came before this kill in the session, and the state just before it.
    echo "row 9 on API $sdk: main_pid=$main_pid stops_before=$stops" \
      "notification_before=$(watch_notification)" | tee "$out/row9-polls.txt"
    if ! adb shell su 0 kill -9 "$main_pid"; then
      owed 9 service_killed "su_0_kill_-9_failed_on_this_image"
    else
      stops=$((stops + 1))
      rel="Download/egtkorin-rt-9-$(date +%s%N).com"
      written="$(device_ms)"
      if ! write_eicar "$rel"; then
        owed 9 service_killed "the_writer_could_not_write_while_the_app_was_dead"
      else
        service=absent
        seconds=none
        for i in $(seq 1 180); do
          now_pid="$(adb shell pidof "$pkg" | tr -d '\r' || true)"
          up=no
          if watch_service_up; then up=yes; fi
          # §42.3: the pid and the service's state at each poll.
          echo "row 9 poll=$i pid=${now_pid:-none} service_up=$up" >> "$out/row9-polls.txt"
          if [ -n "$now_pid" ] && [ "$now_pid" != "$main_pid" ] && [ "$up" = yes ]; then
            service=running
            seconds="$i"
            break
          fi
          sleep 1
        done
        echo "row 9 on API $sdk: FileWatchService $service (${seconds}s after the kill)" | tee -a "$out/row9-polls.txt"
        row9_logs after-the-wait
        # The row's bound (60 s from the write) is spent before the check: what the restarted watch did is read.
        wait_until_ms $((written + 62000))
        run "row 9, check" -e e2eMatrixPhase kill-check -e class "$cls#row09_watch_service_killed_and_restarted" \
          -e e2eMatrixFile "$rel" -e e2eMatrixWrittenMs "$written" -e e2eMatrixService "$service" \
          -e e2eMatrixServiceSeconds "$seconds"
      fi
    fi
  fi
fi

# (4) Row 10: a reboot, a file as soon as the boot completes, the service started by the boot receiver.
if spent; then
  echo "row 10 (not run: deadline)" >> "$junit_file"
else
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
    buffers "after the reboot"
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
fi

# Decisions-7 §24.3 (measurement only, never fails): does shared storage accept a file name that is not UTF-8? The
# shell writes one in Download (bytes 0xFF 0xFE in the name), lists it back and removes it at once. It runs once,
# after row 10, while the watch of row 10's app is still running (rereview m-1); `left=` counts what the `rm` left.
# §26.3's probe, with the watch looking at such a name on purpose, is in the look phase below.
# shellcheck disable=SC2016 # The $(printf) is the device shell's, on purpose.
nonutf8="$(adb shell 'n="/sdcard/Download/egtkorin-nonutf8-$(printf "\377\376").txt"
  if (echo x > "$n") 2> /dev/null; then
    echo "accepted, listed=$(ls /sdcard/Download | grep -c "^egtkorin-nonutf8-")"
  else
    echo "refused: $( (echo x > "$n") 2>&1 | head -n 1)"
  fi
  rm -f /sdcard/Download/egtkorin-nonutf8-* 2> /dev/null
  echo "left=$(ls /sdcard/Download | grep -c "^egtkorin-nonutf8-")"' 2>&1 | tr -d '\r' | paste -sd ' ' || true)"
echo "non-UTF-8 file name in Download on API $sdk: ${nonutf8:-no answer}" | tee -a "$log"
# Facts run ff1f9fd (API 34 and 35): the shell's `rm` through the mount left the name (left=1), and every later start
# of EgtKorin's debug build listed Download and aborted on it (CheckJNI, NewStringUTF in File.list): each look case
# crashed before it ran. What a measurement leaves is removed on the lower file system, and what is left is logged.
if [ "${nonutf8##*left=}" != "0" ]; then
  root_rm "Download/egtkorin-nonutf8-*"
  echo "non-UTF-8 file name in Download on API $sdk after root removal: left=$(adb shell \
    'ls /sdcard/Download | grep -c "^egtkorin-nonutf8-"' 2>/dev/null | tr -d '\r' || true)" | tee -a "$log"
fi

# Row 8's step 0 (director decisions-7 §22.2): a diagnostic, not a row. It decides nothing and its outcome does not
# change the verdict; its lines go to row8-probe.txt (row8-report.md «Step 0 diagnostic» says how to read them).
# §22.2.5, the control: a burst written while EgtKorin is not running, counted by the shell.
probe_file="$out/row8-probe.txt"
if spent; then
  echo "rt8 s0 control_burst not_run reason=deadline" | tee -a "$probe_file"
else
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
fi
# §22.2.1-.4 and .6 (Row8Step0Test) are gone: its looked bursts `stat` each file at its CREATE, which director
# decisions-7 §25.3.6 forbids in EgtKorin's process (the build measured must be the build shipped). §25.4 replaces it.

# Director decisions-7 §25.4 (R16) and §25.5: the oracle. The host reads each case's files on the lower file system
# (`adb root`, /data/media/0) and through FUSE (the shell, /sdcard), and scripts/look_oracle.py compares them with
# each other and with the rows LookOracleTest dumped (`run-as … files/look/rows.txt`). Its lines go to look.txt; the
# burst with both triggers is row 8 by the oracle (8o). A red here comes to the director; it is never re-run (§25.4).
# Review I-2: scripts/look_rows.py turns every case of this phase into a row of the table (T0, 8c, isdir, T1 in its
# four configurations, T2, T3, T-evade, both non-UTF-8 probes), so each can fail the job; a case that could not run
# logs `verdict=not_run` and its row fails.
look_file="$out/look.txt"
# Director decisions-7 §29.2 (review m-8): each case has its own wall-clock budget (case_s, seconds; the instrumented
# run is cut there, and the script's deadline cuts it shorter). A case cut by it fails its JUnit check, and a case that
# would start with less than two minutes left logs `verdict=not_run reason=budget`: both rows are red. Every case runs
# whatever came before it.
declare -A case_s=(
  [isdir]=300 [burst]=2100 [burst_media]=1800 [burst_pending]=1800 [burst_download]=1500 [writers]=1200 [writers_media]=1200
  [writers_download]=1200 [fuse_mtime]=900 [modify]=1200 [never_closed]=900 [self_look]=900 [nonutf8]=1200
  [observers]=300 [dropper_late]=300 [dropper_append]=300 [held_empty]=300 [stuck_watched]=2400
  [stuck_restart]=1500 [media_reads]=300 [save_as]=900
)
stuck_dir=""
stuck_pid=""
: > "$look_file"
# Review hz I-2: the version, for look_rows.py (the stuck view heals before the listing on 37.x, H-B). Director
# decisions-7 §57.3 H2: written after the truncation above, which wiped it on all five versions at c9fcf0d.
echo "rt8 look sdk sdk=$sdk release=$release" | tee -a "$look_file"
here="$(cd "$(dirname "$0")" && pwd)"
# case_buffers CASE CONFIG WHEN (director decisions-7 §44.5 H-A; facts run 093ad8b, API 34: the main buffer was 64M after
# the reboot and 2 MiB at the first look case, what reset it not established, and stuck_watched's trace lost its head):
# WHEN=before, the sizes as found, then the buffers set again and their sizes as set; WHEN=after, the sizes once the
# case ended. So whatever resets them is seen between two lines.
case_buffers() {
  local main
  if [ "$3" = before ]; then
    echo "rt8 look buffers case=$1 config=$2 when=found sizes=$(adb logcat -g 2>&1 | tr -d '\r' | tr '\n ' '|_')" \
      | tee -a "$look_file"
    main="$({ buffers "before look $1 $2" || true; } | { grep -oE 'main=[^ ]+' || true; } | head -n 1)"
    echo "rt8 look buffers case=$1 config=$2 when=set ${main:-main=unknown}" \
      "sizes=$(adb logcat -g 2>&1 | tr -d '\r' | tr '\n ' '|_')" | tee -a "$look_file"
  else
    echo "rt8 look buffers case=$1 config=$2 when=after sizes=$(adb logcat -g 2>&1 | tr -d '\r' | tr '\n ' '|_')" \
      | tee -a "$look_file"
  fi
}
# listing WHERE DIR PREFIX: sizes and SHA-256 of DIR's files under WHERE (/sdcard or /data/media/0), into PREFIX.*.
listing() {
  adb shell "cd $1 && find '$2' -type f -exec stat -c '%s %n' {} +" 2>/dev/null | tr -d '\r' > "$3.sizes" || true
  adb shell "cd $1 && find '$2' -type f -exec sha256sum {} +" 2>/dev/null | tr -d '\r' > "$3.shas" || true
}
# oracle CASE CONFIG DIR ROWS [SUFFIX [DUMPED]]: the case's line into look.txt (ROWS=no: the control, no rows compared;
# ROWS=positive: the positive control, green only when some file's size through the mount differs from the lower file
# system's). SUFFIX names this run's raw files apart (review h42 m-5: the control's tries, `look-pc-control-try<N>`).
# DUMPED (director decisions-7 §57.3 H1): how many rows the case said it dumped (dumped_count), kept beside the pulled
# dump (`<tag>.dumped`, `none` when it said nothing), which complete_empty compares them with.
oracle() {
  local tag="$out/look-$1-$2${5:+-$5}" rooted=no rows_arg=() said rc=0 uid try
  listing /sdcard "$3" "$tag.fuse"
  # §38.5.4 (run 1ea358e: 37.2's writers_download oracle not run, the cause not logged): what `adb root`, `id -u` and
  # `adb devices` said, logged when not rooted. §42.2 H-5 (facts run b26a714, 37.2: `adb root` failed once, «unable to
  # connect for root: closed», and T3 was not judged): at most three tries, 2 s apart, each one logged.
  for try in 1 2 3; do
    rc=0
    said="$(adb root 2>&1)" || rc=$?
    adb wait-for-device || true
    uid="$(adb shell id -u 2>&1 | tr -d '\r')" || true
    echo "rt8 look root_try case=$1 config=$2 try=$try rc=$rc said=$(printf '%s' "$said" | tr -d '\r' | tr '\n ' '|_')" \
      "id_u=$(printf '%s' "$uid" | tr '\n ' '|_')" | tee -a "$look_file"
    if [ "$rc" = 0 ] && [ "$uid" = "0" ]; then break; fi
    sleep 2
  done
  if [ "$rc" = 0 ] && [ "$uid" = "0" ]; then
    rooted=yes
    listing /data/media/0 "$3" "$tag.lower"
    # §33.2: the positive control's looker wrote each name's events into the other app's files (stuck_modify).
    if [ "$4" = positive ]; then
      adb shell cat "/data/data/$writer/files/pc-events.txt" 2>/dev/null | tr -d '\r' > "$tag.events" || true
    fi
  fi
  adb unroot > /dev/null 2>&1 || true
  adb wait-for-device || true
  if [ "$rooted" != yes ]; then
    echo "rt8 look root case=$1 config=$2 rc=$rc said=$(printf '%s' "$said" | tr -d '\r' | tr '\n' '|')" \
      "id_u=$(printf '%s' "$uid" | tr '\n' '|') devices=$(adb devices 2>&1 | tr -d '\r' | tr '\n' '|')" \
      | tee -a "$look_file"
    echo "look case=$1 config=$2 verdict=not_run reason=no_adb_root" | tee -a "$look_file"
    return
  fi
  if [ "$4" = positive ]; then
    rows_arg=(--expect-stuck --events "$tag.events")
  elif [ "$4" != no ]; then
    adb shell run-as "$pkg" cat files/look/rows.txt 2>/dev/null | tr -d '\r' > "$tag.rows" || true
    echo "${6:-none}" > "$tag.dumped"
    adb shell run-as "$pkg" cat files/look/events.txt 2>/dev/null | tr -d '\r' > "$tag.events" || true
    rows_arg=(--rows "$tag.rows" --events "$tag.events")
    # §36.2: every file proven stuck must have a row that is not COMPLETE; the renamed folder's files are listed apart
    # and, §42.1, judged too (`apart_verdict=`). The same again for the rows a new process dumped (stuck_restart).
    case "$1" in stuck_watched | stuck_restart) rows_arg+=(--stuck-not-complete --apart renamed) ;; esac
  fi
  # The oracle exits 1 on a red verdict (review I-2); the verdict is in its line, which look_rows.py judges.
  if ! python3 -I "$here/look_oracle.py" --case "$1" --config "$2" --lower-sizes "$tag.lower.sizes" \
    --lower-shas "$tag.lower.shas" --fuse-sizes "$tag.fuse.sizes" --fuse-shas "$tag.fuse.shas" "${rows_arg[@]}" \
    | tee -a "$look_file"; then
    echo "rt8 look oracle_exit case=$1 config=$2 status=1"
  fi
}
# media_reads TAG (director decisions-7 §36.2, §42.2; a fact for §42.1's step 2, and a missing line is a harness red):
# the files stuck_watched's oracle proved stuck (at most 100: up to 50 of `renamed/` first, which no earlier run tried,
# then the case folder's), read through MediaStore's descriptor from inside an app: LookOracleTest#media_reads, the
# instrumentation in EgtKorin's process, is handed the paths in the app's files and answers one line per path there
# (the query's rows, id and size, the bytes read and their SHA-256, the first error). In facts run b26a714 the shell's
# query by `_data` found no row for any of them and nothing was read. Here each answer gets the row's status and
# whether the SHA-256 is the lower file system's; then a total.
media_reads() {
  local last entry p status n=0 match=0 answered=0 errors=0 no_cursor=0 ids=0 apart=0 where sum want text line left
  local push=0 app_asked answer rows control cline csum cwant cverdict=none read_failed=0
  local list="$1.media-paths" map="$1.media-map" got="$1.media-reads"
  last="$({ grep -E '^look case=stuck_watched config=both .*verdict=' "$look_file" || true; } | tail -n 1)"
  : > "$list"
  : > "$map"
  for where in apart stuck; do
    for entry in $({ grep -oE "(^| )${where}_all=[^ ]+" <<<"$last" || true; } | cut -d= -f2- | tr ',' '\n'); do
      case "$entry" in *:*) ;; *) continue ;; esac
      if [ "$n" -ge 100 ]; then break; fi
      if [ "$where" = apart ] && [ "$apart" -ge 50 ]; then break; fi
      n=$((n + 1))
      if [ "$where" = apart ]; then apart=$((apart + 1)); fi
      echo "${entry%%:*}" >> "$list"
      echo "${entry%%:*} ${entry##*:} $([ "$where" = apart ] && echo renamed || echo judged)" >> "$map"
    done
  done
  if [ "$n" -eq 0 ]; then
    echo "rt8 look stuck_watched media_reads=0 asked=0 match=0 reason=no_stuck_list" | tee -a "$look_file"
    return
  fi
  left="$(left_s "${case_s[media_reads]}")"
  if [ "$left" -lt 60 ]; then
    echo "rt8 look stuck_watched media_reads=0 asked=$n match=0 reason=budget" | tee -a "$look_file"
    return
  fi
  # Review h42 m-7: the push's exit status is logged (`push=`), and the app's own count of the paths it was handed
  # (`app_asked=`); a failed push is red, named.
  adb shell run-as "$pkg" sh -c "'mkdir -p files/look && cat > files/look/media-paths.txt'" < "$list" || push=$?
  # Director decisions-7 §44.5 (n-4): the control, a file of the case the oracle found not stuck (`control_path=`),
  # asked first by the same process with the same query.
  control="$(kv control_path "$last")"
  if [ -n "$control" ] && [ "$control" != none ]; then
    printf '%s\n' "$control" \
      | adb shell run-as "$pkg" sh -c "'mkdir -p files/look && cat > files/look/media-control.txt'" || push=$?
  else
    adb shell run-as "$pkg" rm -f files/look/media-control.txt > /dev/null 2>&1 || true
  fi
  adb shell run-as "$pkg" rm -f files/look/media-reads.txt > /dev/null 2>&1 || true
  case_buffers media_reads - before
  adb logcat -c || true
  stops=$((stops + 1))
  text="$(timeout "$left" adb shell am instrument -w -e e2eLook media_reads \
    -e class "$pkg.files.LookOracleTest#media_reads" "$runner" 2>&1 || true)"
  case_buffers media_reads - after
  printf -- '--- look media_reads\n%s\n' "$text" >> "$log"
  { adb logcat -d -v threadtime -s EgtKorinE2E:I || true; } > "$out/trace-look-media_reads.txt"
  adb shell run-as "$pkg" cat files/look/media-reads.txt 2>/dev/null | tr -d '\r' > "$got" || true
  app_asked="$({ grep -oE '^rt8 look media_reads asked=[0-9]+' "$got" || true; } | tail -n 1 | sed 's/.*asked=//')"
  # The control passes only read whole: its row found, no error, and the lower file's SHA-256.
  if [ -n "$control" ] && [ "$control" != none ]; then
    cverdict=failed
    cline="$({ grep -F "rt8 look media_control path=$control " "$got" || true; } | tail -n 1)"
    csum="$(kv sha "$cline")"
    cwant="$(awk -v p="$control" '$2 == p { print $1; exit }' "$1.lower.shas" 2>/dev/null || true)"
    if [[ "$(kv query_rows "$cline")" =~ ^[1-9][0-9]*$ ]] && [[ "$(kv id "$cline")" =~ ^[0-9]+$ ]] \
      && [ "$(kv error "$cline")" = - ] && [ -n "$cwant" ] && [ "$csum" = "$cwant" ]; then
      cverdict=passed
    fi
    echo "rt8 look stuck_watched media_control path=$control ${cline#*"path=$control "}" \
      "sha_match=$([ -n "$cwant" ] && [ "$csum" = "$cwant" ] && echo yes || echo no) control=$cverdict" \
      | tee -a "$look_file"
  else
    echo "rt8 look stuck_watched media_control path=none control=none" | tee -a "$look_file"
  fi
  while read -r p status where; do
    line="$({ grep -F "rt8 look media_read path=$p " "$got" || true; } | tail -n 1)"
    if [ -z "$line" ]; then
      echo "rt8 look stuck_watched media_read path=$p row=$status where=$where answer=none" | tee -a "$look_file"
      continue
    fi
    # Review h42 I-1: an answer has no error and a cursor (`query_rows=0`, MediaStore has no row, is one); a line
    # with an error or no cursor (`query_rows=-1`) is said and counted apart, never answered.
    rows="$({ grep -oE ' query_rows=-?[0-9]+' <<<"$line" || true; } | cut -d= -f2)"
    if ! grep -qE ' error=-( |$)' <<<"$line" && grep -qE ' id=[0-9]+' <<<"$line"; then
      # §44.5 (n-4): the row was found and the read failed, its error logged: a fact once the control passed.
      answer=read_failed
      read_failed=$((read_failed + 1))
    elif ! grep -qE ' error=-( |$)' <<<"$line"; then
      answer=error
      errors=$((errors + 1))
    elif ! [[ "$rows" =~ ^[0-9]+$ ]]; then
      answer=no_cursor
      no_cursor=$((no_cursor + 1))
    else
      answer=ok
      answered=$((answered + 1))
    fi
    sum="$({ grep -oE ' sha=[0-9a-f]+' <<<"$line" || true; } | cut -d= -f2)"
    want="$(awk -v p="$p" '$2 == p { print $1; exit }' "$1.lower.shas" 2>/dev/null || true)"
    if grep -qE ' id=[0-9]+' <<<"$line"; then ids=$((ids + 1)); fi
    if [ -n "$want" ] && [ "$sum" = "$want" ]; then match=$((match + 1)); fi
    echo "rt8 look stuck_watched media_read path=$p row=$status where=$where ${line#*"path=$p "}" \
      "sha_match=$([ -n "$want" ] && [ "$sum" = "$want" ] && echo yes || echo no) answer=$answer" | tee -a "$look_file"
  done < "$map"
  echo "rt8 look stuck_watched media_reads=$answered asked=$n errors=$errors no_cursor=$no_cursor renamed=$apart" \
    "ids=$ids match=$match push=$push app_asked=${app_asked:-none}" \
    "junit=$(clean "$text" && echo ok || echo failed) read_failed=$read_failed control=$cverdict" | tee -a "$look_file"
}
# dumped_count TEXT TRACE (director decisions-7 §57.3 H1): how many rows the case said it dumped (`rt8 look rows_dumped
# rows=N`, LookOracleTest.dumpRows through mark()): the last from the instrumentation's own stream (TEXT), else from the
# trace; nothing when neither has it.
dumped_count() {
  local said
  said="$({ grep -oE 'rt8 look rows_dumped rows=[0-9]+' <<<"$1" || true; } | tail -n 1)"
  if [ -z "$said" ] && [ -f "$2" ]; then
    said="$({ grep -oE 'rt8 look rows_dumped rows=[0-9]+' "$2" || true; } | tail -n 1)"
  fi
  echo "${said##*=}"
}
# outcome CASE TEXT TRACE (review h42 I-2): how the case's pass ended, as the test said it through mark()
# (`rt8 look <case> settled=ok|timeout [periodic=…] …`): from the instrumentation's own stream (TEXT) first, which a
# log that loses its head cannot lose, else from the trace. Logged as `rt8 look outcome case=CASE by=… …`;
# look_rows.py does not judge the stuck rows without `settled=ok` (and `periodic=true` for stuck_restart).
outcome() {
  local said by=none
  said="$({ grep -oE "rt8 look $1 settled=[^ ]+( [^ ]+)*" <<<"$2" || true; } | tail -n 1 | tr -d '\r')"
  if [ -n "$said" ]; then
    by=stream
  else
    said="$({ grep -oE "rt8 look $1 settled=[^ ]+( [^ ]+)*" "$3" || true; } | tail -n 1 | tr -d '\r')"
    if [ -n "$said" ]; then by=trace; fi
  fi
  echo "rt8 look outcome case=$1 by=$by ${said:-settled=unknown}" | sed "s/ rt8 look $1 / /" | tee -a "$look_file"
}
# stuck_restart DIR PID (director decisions-7 §42.1, the device check for P-1; facts run b26a714, API 35: a stuck
# file's FAILED row was «COMPLETE, size 0» in the next process): EgtKorin stopped, then LookOracleTest#stuck_restart in
# a new process on stuck_watched's folder (the watch starts, its passes end, the 15-minute check runs once more, the
# rows are dumped again), and the same oracle over those rows: every file proven stuck has a row that is not
# COMPLETE, the files under `renamed/` too. `new_process=` says the rows are another process's than stuck_watched's.
stuck_restart() {
  local text trace state left pid
  left="$(left_s "${case_s[stuck_restart]}")"
  if [ "$left" -lt 120 ]; then
    echo "look case=stuck_restart config=both verdict=not_run reason=budget" | tee -a "$look_file"
    return
  fi
  adb shell am force-stop "$pkg" || true
  case_buffers stuck_restart both before
  adb logcat -c || true
  stops=$((stops + 2))
  text="$(timeout "$left" adb shell am instrument -w -e e2eLook stuck_restart -e e2eLookTriggers both \
    -e e2eLookDir "$1" -e class "$pkg.files.LookOracleTest#stuck_restart" "$runner" 2>&1 || true)"
  case_buffers stuck_restart both after
  printf -- '--- look stuck_restart both\n%s\n' "$text" >> "$log"
  trace="$out/trace-look-stuck_restart-both.txt"
  { adb logcat -d -v threadtime -s EgtKorinE2E:I || true; } > "$trace"
  { grep -oE 'rt8 look .*' "$trace" || true; } >> "$look_file"
  state="$(case_state stuck_restart both "$1" "$text" "$trace")"
  outcome stuck_restart "$text" "$trace"
  pid="$({ grep -oE ' pid=[0-9]+' <<<"$state" || true; } | cut -d= -f2)"
  echo "rt8 look stuck_restart state $state pid_before=${2:-none} pid_after=${pid:-none}" \
    "new_process=$([ -n "$pid" ] && [ -n "${2:-}" ] && [ "$pid" != "$2" ] && echo yes || echo no)" | tee -a "$look_file"
  if ! clean "$text"; then
    echo "look case=stuck_restart config=both junit=failed" | tee -a "$look_file"
  fi
  if [[ "$state" != started=yes\ ended=yes* ]]; then
    echo "look case=stuck_restart config=both verdict=not_run reason=not_ended" | tee -a "$look_file"
    return
  fi
  oracle stuck_restart both "$1" yes "" "$(dumped_count "$text" "$trace")"
}
# stuck_followups: after stuck_watched, on its folder (kept by look_case): §42.1's second judgement, then the reads
# through MediaStore (last: what a read through MediaStore does to a stuck file is not known); then the folder goes.
stuck_followups() {
  if [ -z "${stuck_dir:-}" ]; then
    echo "look case=stuck_restart config=both verdict=not_run reason=no_stuck_watched" | tee -a "$look_file"
    echo "rt8 look stuck_watched media_reads=0 asked=0 match=0 reason=no_stuck_watched" | tee -a "$look_file"
    return
  fi
  stuck_restart "$stuck_dir" "${stuck_pid:-}"
  media_reads "$out/look-stuck_watched-both"
  delete_case stuck_watched both "$stuck_dir"
}
# clean TEXT: the instrumentation ended «OK (n tests)» with no failure marker (as run() asks of the matrix rows).
clean() {
  grep -Eq '^OK \([0-9]+ tests?\)' <<<"$1" \
    && ! grep -Eq 'FAILURES!!!|INSTRUMENTATION_FAILED|INSTRUMENTATION_RESULT: shortMsg=|Process crashed' <<<"$1"
}
# observer_started CASE CONFIG TRACE (director decisions-7 §38.3 (a)): the ms from a folder's event to its observer
# started, as EgtKorin traced them in the case (`rt8 watch observer_started ms=`): how many and the longest.
observer_started() {
  local ms n
  ms="$({ grep -oE 'rt8 watch observer_started ms=-?[0-9]+' "$3" || true; } | sed 's/.*ms=//' | sort -n)"
  if [ -z "$ms" ]; then return; fi
  n="$(wc -l <<<"$ms" | tr -d ' ')"
  echo "rt8 look observer_started case=$1 config=$2 n=$n max_ms=$(tail -n 1 <<<"$ms")" | tee -a "$look_file"
}
# arrivals CASE CONFIG TRACE (§40.1; §41.2 m-4: judged by look_rows.py's row `arrivals`): how many events EgtKorin
# called an arrival one file cannot explain or an event on a doubted name (`rt8 arrival unexplained`), and how many
# first looks found the stored row's own file (`rt8 scan arrival-of-stored-file`), in the case. Each costs a recovery;
# every look case run here has no twin (the non-UTF-8 case, the one with a twin, does not come through look_case), so
# more than 0 is a false loss: red, and it goes to the director. §41 (review m-B): a trace without the case's own first and last lines (logcat failed, or the
# test died before it traced) is no evidence of 0: both counts are `unknown`, red in the row.
arrivals() {
  local events=unknown stored=unknown
  if grep -qF "rt8 look case=$1 config=$2 " "$3" && grep -qE "rt8 look end case=$1"$'\r?$' "$3"; then
    events="$(grep -c 'rt8 arrival unexplained' "$3" || true)"
    stored="$(grep -c 'rt8 scan arrival-of-stored-file' "$3" || true)"
  fi
  echo "rt8 look arrivals case=$1 config=$2 unexplained_events=$events stored_file=$stored" | tee -a "$look_file"
}
# modify_read_empty TRACE LOST (review hz I-2): stuck_watched's `rt8 scan modify-read-empty` lines, the fact its rows
# carry where the view healed before the listing (37.x); none from a trace that lost its head.
modify_read_empty() {
  if [ "${2:-no}" = yes ]; then
    echo "rt8 look stuck_watched modify_read_empty=unknown reason=log_lost" | tee -a "$look_file"
    return
  fi
  echo "rt8 look stuck_watched modify_read_empty=$(grep -c 'rt8 scan modify-read-empty' "$1" || true)" \
    | tee -a "$look_file"
}
# save_as_window TRACE LOST (director decisions-7 §53.2): save_as's files whose trace shows an EgtKorin look (`rt8
# lookup`, `rt8 scan`, `rt8 rs`) between the writer's `rt8 save_as reopen` and `rt8 save_as write` lines for that file
# (`in_window=`), the files the writer reopened (`files=`), and their `rt8 scan modify-read-empty` lines, a fact. Paths
# are compared from `/Download/` on (the writer's and EgtKorin's roots may differ). No count without the whole trace or
# without the writer's lines; look_rows.py's row `save-as` needs at least 60. hz fix 2 (Nm-1, Nm-4): also per pause
# (the file name's `s<pause>-`), the files in the window and the mean ms from each reopen line to its write line, so a
# run shows where EgtKorin's look falls and that the writer waited what it should. Nm-2, the count's edges: a lookup is
# traced just before it is made, the writer logs `write` just before writing, and the two processes' lines are in
# logd's order, so a file can be counted in or out wrongly within a few ms of its write; small against the 100 ms
# around X and 2X and the gate of 60. Director decisions-7 §57.3 H5: `modify_read_empty_after_write=` counts apart the
# empty reads that came after the file's `write` line (a file stuck, the harm), from those inside the window (the
# reopen's truncation read as 0 bytes before the write: true, no harm by themselves).
save_as_window() {
  local said hit files mre bypause gaps after
  if [ "${2:-no}" = yes ]; then
    echo "rt8 look save_as in_window=unknown files=unknown modify_read_empty=unknown reason=log_lost" \
      "modify_read_empty_after_write=unknown" | tee -a "$look_file"
    return
  fi
  said="$(awk '
    function key(line, p, i) {
      sub(/\r$/, "", line); p = line; sub(/.* path=/, "", p); i = index(p, "/Download/")
      return i ? substr(p, i) : p
    }
    function ms(t, a) { split(t, a, ":"); return (a[1] * 3600 + a[2] * 60 + a[3]) * 1000 }
    function pause(k, b) {
      b = k; sub(/.*\//, "", b)
      if (b !~ /^s[0-9]+-/) return "-"
      sub(/^s/, "", b); sub(/-.*/, "", b); return b
    }
    /rt8 save_as reopen path=/ {
      k = key($0); if (!(k in state)) files++; state[k] = 1; opened[k] = ms($2)
      p = pause(k); if (!(p in seen)) { seen[p] = 1; order[++np] = p }
      next
    }
    /rt8 save_as write path=/ {
      k = key($0)
      if ((k in state) && state[k] == 1) { state[k] = 2; p = pause(k); gap[p] += ms($2) - opened[k]; gaps[p]++ }
      next
    }
    / rt8 (lookup|scan|rs) .* path=/ {
      k = key($0)
      if (k in state) {
        if (state[k] == 1) hit[k] = 1
        if ($0 ~ /rt8 scan modify-read-empty path=/) { mre++; if (state[k] == 2) after++ }
      }
    }
    END {
      n = 0
      for (k in hit) { n++; byp[pause(k)]++ }
      for (i = 2; i <= np; i++) {
        v = order[i]; j = i - 1
        while (j > 0 && order[j] + 0 > v + 0) { order[j + 1] = order[j]; j-- }
        order[j + 1] = v
      }
      a = ""; g = ""
      for (i = 1; i <= np; i++) {
        p = order[i]
        a = a (i > 1 ? "," : "") p ":" (byp[p] + 0)
        g = g (i > 1 ? "," : "") p ":" (gaps[p] ? int(gap[p] / gaps[p] + 0.5) : "-")
      }
      printf "%d %d %d %s %s %d\n", n, files, mre, (a == "" ? "-" : a), (g == "" ? "-" : g), after
    }' "$1")"
  read -r hit files mre bypause gaps after <<<"$said"
  if [ "${files:-0}" -eq 0 ]; then
    echo "rt8 look save_as in_window=unknown files=0 modify_read_empty=${mre:-0} reason=no_writer_lines" \
      "modify_read_empty_after_write=unknown" | tee -a "$look_file"
    return
  fi
  echo "rt8 look save_as in_window=$hit files=$files modify_read_empty=$mre in_window_by_pause=$bypause" \
    "gap_ms_by_pause=$gaps modify_read_empty_after_write=$after" | tee -a "$look_file"
}
# held_empty_looks TRACE (§38.3 (a), §40.2): held_empty's judge. EgtKorin's lookups by path of the held file before the
# first MODIFY heard on it (`rt8 ev`, bit 0x2), every kind (R-106: the harm is any lookup between create and first
# write): `rt8 lookup <kind>` (stat, lstat, entry, type, deb, open (the queue's and, §41.2 m-5, the pending paths'
# sniff), follow, attributes), a recovery's `rt8 rs
# row|norow|nostat`, and the scans (`rt8 scan`, opened or not, read or unchanged). One lookup may trace more than one
# line; the row passes only at 0. And whether its CREATE (bit 0x100) was heard: without it the gate was not tested.
# look_rows.py's row `held-empty` reads the line.
held_empty_looks() {
  local p line mask n=0 modify=no create=no
  # §44.5 H-A: a trace that lost its head is no count of lookups.
  if [ "${2:-no}" = yes ]; then
    echo "rt8 look held_empty looks_before_modify=unknown modify_seen=unknown create_heard=unknown reason=log_lost" \
      | tee -a "$look_file"
    return
  fi
  p="$({ grep -oE 'rt8 look held_empty path=[^ ]+' "$1" || true; } | tail -n 1 | sed 's/.* path=//')"
  if [ -z "$p" ]; then
    echo "rt8 look held_empty modify_seen=unknown reason=no_path" | tee -a "$look_file"
    return
  fi
  while IFS= read -r line; do
    line="${line%$'\r'}"
    case "$line" in
      *"rt8 ev mask="*" path=$p")
        mask="${line##*rt8 ev mask=}"
        mask="${mask%% *}"
        if [[ "$mask" =~ ^[0-9a-f]+$ ]]; then
          if (((16#$mask) & 0x100)); then create=yes; fi
          if (((16#$mask) & 0x2)); then
            modify=yes
            break
          fi
        fi
        ;;
      *"rt8 scan "*" path=$p" | *"rt8 lookup "*" path=$p") n=$((n + 1)) ;;
      *"rt8 rs row "*" path=$p" | *"rt8 rs norow "*" path=$p" | *"rt8 rs nostat "*" path=$p") n=$((n + 1)) ;;
    esac
  done < "$1"
  echo "rt8 look held_empty looks_before_modify=$n modify_seen=$modify create_heard=$create" | tee -a "$look_file"
}
# stamp: what makes a case folder's name its own. LOOK_STAMP fixes it (the scripts' tests only).
stamp() { echo "${LOOK_STAMP:-$(date +%s%N)}"; }
# case_folders: the look cases' folders in Download now, by name, one a line.
case_folders() {
  { adb shell 'ls -d /sdcard/Download/egtkorin-look-* 2>/dev/null' 2>/dev/null || true; } | tr -d '\r' \
    | { grep -oE 'egtkorin-look-[^/]+$' || true; }
}
# delete_case CASE CONFIG DIR: DIR removed, always (director decisions-7 §42.2 H-3, facts run b26a714: a case that lost
# its folder's name returned before the delete, and its 5 000 or 7 050 files flooded every case after it on 35 and
# 37.2): by the other app, then by the shell, then on the lower file system; what is left is logged.
delete_case() {
  local left=no
  adb shell content call --uri "content://$writer" --method delete_tree --arg "$3" > /dev/null 2>&1 || true
  if [ -n "$(adb shell "ls -d '/sdcard/$3' 2>/dev/null" 2>/dev/null | tr -d '\r')" ]; then
    adb shell "rm -rf '/sdcard/$3'" > /dev/null 2>&1 || true
    root_rm "$3"
    if [ -n "$(adb shell "ls -d '/sdcard/$3' 2>/dev/null" 2>/dev/null | tr -d '\r')" ]; then left=yes; fi
  fi
  echo "rt8 look deleted case=$1 config=$2 dir=$3 left=$left" | tee -a "$look_file"
}
# no_leftovers CASE CONFIG (§42.2 H-3): each look case starts by checking that no earlier case folder is left in
# Download. One left is said, with its name, and removed; if it cannot be removed the case does not run (it would be
# measured under another case's files): `verdict=not_run reason=leftovers`.
no_leftovers() {
  local left n
  left="$(case_folders)"
  if [ -z "$left" ]; then return 0; fi
  n="$(wc -l <<<"$left" | tr -d ' ')"
  echo "rt8 look leftovers case=$1 config=$2 n=$n names=$(tr '\n' ',' <<<"$left" | cut -c1-400)" | tee -a "$look_file"
  echo "::warning::look on API $sdk: $n case folder(s) of an earlier case left in Download before $1/$2 (removed now)"
  adb shell 'rm -rf /sdcard/Download/egtkorin-look-*' > /dev/null 2>&1 || true
  root_rm "Download/egtkorin-look-*"
  left="$(case_folders)"
  if [ -z "$left" ]; then return 0; fi
  echo "rt8 look leftovers case=$1 config=$2 after_removal=$(wc -l <<<"$left" | tr -d ' ')" | tee -a "$look_file"
  echo "look case=$1 config=$2 verdict=not_run reason=leftovers" | tee -a "$look_file"
  return 1
}
# case_state CASE CONFIG DIR TEXT TRACE (§42.2 H-3): whether the case started and ended, and its pid, from the app's
# own file (`files/look/case.txt`, by `run-as`), else from the instrumentation's own stream (TEXT), else from the
# trace; never the folder's name, which the script chose. Prints `started=<yes|no> ended=<yes|no> pid=<n|none>
# by=<file|stream|trace|none>`.
case_state() {
  local own src by=none started=no ended=no pid=none first
  own="$(adb shell run-as "$pkg" cat files/look/case.txt 2>/dev/null | tr -d '\r' || true)"
  for src in file stream trace; do
    case "$src" in
      file) first="$({ grep -E "^case=$1 config=$2 dir=$3( |\$)" <<<"$own" || true; } | tail -n 1)" ;;
      stream) first="$({ grep -oE "rt8 look case=$1 config=$2 dir=$3( [^ ]+)*" <<<"$4" || true; } | tail -n 1)" ;;
      trace) first="$({ grep -oE "rt8 look case=$1 config=$2 dir=$3( [^ ]+)*" "$5" || true; } | tail -n 1)" ;;
    esac
    if [ -z "$first" ]; then continue; fi
    by="$src"
    started=yes
    pid="$({ grep -oE ' pid=[0-9]+' <<<"$first" || true; } | tail -n 1 | cut -d= -f2)"
    case "$src" in
      file) if grep -qx "end case=$1" <<<"$own"; then ended=yes; fi ;;
      stream) if grep -qE "rt8 look end case=$1\$" <<<"$4"; then ended=yes; fi ;;
      trace) if grep -qE "rt8 look end case=$1"$'\r?$' "$5"; then ended=yes; fi ;;
    esac
    break
  done
  echo "started=$started ended=$ended pid=${pid:-none} by=$by"
}
# look_case CASE CONFIG [RESERVE]: LookOracleTest's case in EgtKorin's process, then the oracle over its folder;
# RESERVE seconds before the deadline are kept for what must run after it. The reserve comes off the time left
# before the deadline, never off the case's cap (§39 I-1): the budget is min(cap, deadline - now - reserve).
# §42.2 H-3: the script names the folder (`-e e2eLookDir`) and always deletes it; stuck_watched's is kept for its
# follow-ups (`stuck_dir`), which delete it.
look_case() {
  local text trace dir left state lost=no cap="${case_s[$1]:-1200}"
  left=$((deadline - $(date +%s) - ${3:-0}))
  if [ "$left" -gt "$cap" ]; then left="$cap"; fi
  if [ "$left" -lt 120 ]; then
    echo "look case=$1 config=$2 verdict=not_run reason=budget" | tee -a "$look_file"
    return
  fi
  if ! no_leftovers "$1" "$2"; then return; fi
  dir="Download/egtkorin-look-$1-$(stamp)"
  case_buffers "$1" "$2" before
  adb logcat -c || true
  echo "--- look $1 $2"
  stops=$((stops + 1))
  text="$(timeout "$left" adb shell am instrument -w -e e2eLook "$1" -e e2eLookTriggers "$2" -e e2eLookDir "$dir" \
    -e class "$pkg.files.LookOracleTest#$1" "$runner" 2>&1 || true)"
  case_buffers "$1" "$2" after
  printf -- '--- look %s %s\n%s\n' "$1" "$2" "$text" >> "$log"
  trace="$out/trace-look-$1-$2.txt"
  { adb logcat -d -v threadtime -s EgtKorinE2E:I || true; } > "$trace"
  { grep -oE 'rt8 look .*' "$trace" || true; } >> "$look_file"
  if [ "$1" != isdir ]; then
    state="$(case_state "$1" "$2" "$dir" "$text" "$trace")"
    # A lost stream (§42.2 H-3): the case started, by its own file or the instrumentation's stream, and the trace has
    # no first line of it. Nothing read from such a trace is whole.
    if [[ "$state" == started=yes* ]] && ! grep -qF "rt8 look case=$1 config=$2 dir=$dir" "$trace"; then lost=yes; fi
    echo "rt8 look case_state case=$1 config=$2 dir=$dir $state log_lost=$lost" \
      "trace_lines=$(wc -l < "$trace" | tr -d ' ') logcat=$(adb logcat -g 2>&1 | tr -d '\r' | head -n 1 | tr ' ' '_')" \
      | tee -a "$look_file"
  fi
  observer_started "$1" "$2" "$trace"
  # isdir is no case of the watch (a test FileObserver in the app's own folder, no `rt8 look case=` line): no count.
  [ "$1" = isdir ] || arrivals "$1" "$2" "$trace"
  if [ "$1" = held_empty ]; then held_empty_looks "$trace" "$lost"; fi
  if [ "$1" = stuck_watched ]; then outcome stuck_watched "$text" "$trace"; fi
  if [ "$1" = stuck_watched ]; then modify_read_empty "$trace" "$lost"; fi
  if [ "$1" = save_as ]; then
    outcome save_as "$text" "$trace"
    save_as_window "$trace" "$lost"
  fi
  if ! clean "$text"; then
    echo "look case=$1 config=$2 junit=failed" | tee -a "$look_file"
  fi
  if [ "$1" = isdir ]; then return; fi
  if [[ "$state" != started=yes* ]]; then
    echo "look case=$1 config=$2 verdict=not_run reason=no_dir" | tee -a "$look_file"
    delete_case "$1" "$2" "$dir"
    return
  fi
  # Director decisions-7 §44.5 H-A: with the case's own file saying it started and ended, a trace that lost its head
  # deletes nothing: the dumps are pulled and the oracle judged; only what is read from the trace is «not judged»
  # (arrivals, held_empty's lookups, self_look's shell read). Said by the stream alone, the case is not run, as before.
  if [ "$lost" = yes ]; then
    if [[ "$state" == started=yes\ ended=yes\ *by=file ]]; then
      echo "rt8 look trace_parts case=$1 config=$2 judged=no reason=log_lost" | tee -a "$look_file"
    else
      echo "look case=$1 config=$2 verdict=not_run reason=log_lost" | tee -a "$look_file"
      delete_case "$1" "$2" "$dir"
      return
    fi
  fi
  oracle "$1" "$2" "$dir" yes "" "$(dumped_count "$text" "$trace")"
  # hz fix 2 (Nm-3): the rows of the case's own dump, which save_as's detection red needs (an empty dump is no row).
  if [ "$1" = save_as ]; then
    echo "rt8 look save_as dump_rows=$({ grep -c '^row ' "$out/look-save_as-both.rows" 2>/dev/null || true; } \
      | head -n 1)" | tee -a "$look_file"
  fi
  if [ "$1" = self_look ] && [ "$lost" = yes ]; then
    echo "rt8 look self_look shell_read=not_judged reason=log_lost" | tee -a "$look_file"
  fi
  # §25.5.2 (self_look): MediaStore's descriptor read by the shell, another process.
  if [ "$1" = self_look ] && [ "$lost" = no ]; then
    uri="$({ grep -oE 'media_uri=[^ ]+' "$trace" || true; } | tail -n 1 | cut -d= -f2-)"
    if [ -n "$uri" ] && [ "$uri" != null ]; then
      sum="$(adb shell content read --uri "$uri" 2>/dev/null | sha256sum | cut -d' ' -f1 || true)"
      want="$({ grep -oE 'eicar_sha=[0-9a-f]+' "$trace" || true; } | tail -n 1 | cut -d= -f2)"
      echo "rt8 look self_look shell_read_sha=$sum shell_read_eicar=$([ -n "$want" ] && [ "$sum" = "$want" ] && echo yes \
        || echo no)" | tee -a "$look_file"
    fi
  fi
  if [ "$1" = stuck_watched ]; then
    # §42.1: its folder is judged again after a restart and read through MediaStore (stuck_followups deletes it).
    stuck_dir="$dir"
    stuck_pid="$({ grep -oE ' pid=[0-9]+' <<<"$state" || true; } | cut -d= -f2)"
    return
  fi
  delete_case "$1" "$2" "$dir"
}
# T0 (§25.4): the control, EgtKorin force-stopped: the other app's burst, the oracle without rows.
if spent; then
  echo "look case=t0 config=control verdict=not_run reason=budget" | tee -a "$look_file"
else
  adb shell am force-stop "$pkg" || true
  sleep 2
  t0="Download/egtkorin-look-t0-$(date +%s%N)"
  adb shell content call --uri "content://$writer" --method burst --arg "$t0" --extra count:i:5000 \
    --extra eicarLast:b:false > /dev/null 2>&1 || true
  sleep 30
  if [ -n "$(adb shell pidof "$pkg" 2>/dev/null | tr -d '\r')" ]; then t0_app=yes; else t0_app=no; fi
  echo "rt8 look t0 app_running=$t0_app" | tee -a "$look_file"
  oracle t0 control "$t0" no
  delete_case t0 control "$t0"
fi
# The positive control (§27.3), EgtKorin force-stopped: the other app's burst of 5 000 while a looker in that app (not in
# EgtKorin's process) reads each new name once at its CREATE. Judged by the same oracle, it must see stuck files on
# this version; if it sees none the oracle is unproven here and T1 (the bursts below, row 8o) cannot count as green.
# §42.2 H-4 (facts run b26a714, 37.2: the control read 0 stuck files once, EgtKorin stopped, cause not established):
# an unproven oracle is red for this version (row 8c, and every row that needs the oracle proven). The control is a
# race, so when it reads no stuck file it is run once more in the same run (it is a control, not a product row; a red
# product row is never re-run), and each try logs the looker's timing: the microseconds from each file's create to
# its stat and how many stats ended before the file's close (`timing=`; per file in look-pc-control.try<N>.timing).
# pc_last: the control's last oracle line.
pc_last() { { grep -E '^look case=pc config=control ' "$look_file" || true; } | tail -n 1; }
# positive_control TRY: one run of the control, its lines into look.txt.
positive_control() {
  local pc said tag="$out/look-pc-control"
  adb shell am force-stop "$pkg" || true
  stops=$((stops + 1))
  sleep 2
  pc="Download/egtkorin-look-pc-$(stamp)-$1"
  said="$(adb shell content call --uri "content://$writer" --method looked_burst --arg "$pc" \
    --extra count:i:5000 --extra prefixCount:i:500 2>&1 | tr -d '\r' || true)"
  sleep 30
  if [ -n "$(adb shell pidof "$pkg" 2>/dev/null | tr -d '\r')" ]; then pc_app=yes; else pc_app=no; fi
  echo "rt8 look pc app_running=$pc_app try=$1 $({ grep -oE 'looked=[0-9]+' <<<"$said" || true; } | head -n 1)" \
    "timing=$({ grep -oE 'timing=[^ ,}]+(,[^ ,}]+)*' <<<"$said" || true; } | head -n 1 | cut -d= -f2-)" \
    "prefix=$({ grep -oE 'prefix=[^ ,}]+(,[^ ,}]+)*' <<<"$said" || true; } | head -n 1 | cut -d= -f2-)" \
    | tee -a "$look_file"
  oracle pc control "$pc" positive "try$1"
  as_root "cat /data/data/$writer/files/pc-timing.txt" > "$tag.try$1.timing" 2>/dev/null || true
  as_root "cat /data/data/$writer/files/pc-prefix.txt" > "$tag.try$1.prefix" 2>/dev/null || true
  delete_case pc control "$pc"
}
if spent; then
  echo "look case=pc config=control verdict=not_run reason=budget" | tee -a "$look_file"
  pc_app=unknown
else
  positive_control 1
  if [ "$pc_app" = no ] && grep -Eq ' stuck=0 .*oracle=unproven' <<<"$(pc_last)"; then
    echo "rt8 look pc repeat=yes reason=no_stuck_file_on_try_1" | tee -a "$look_file"
    positive_control 2
  fi
fi
# The last try decides.
if grep -q 'oracle=proven' <<<"$(pc_last)" && [ "$pc_app" = no ]; then
  pc_proven=yes
else
  pc_proven=no
  echo "::warning::look on API $sdk: the positive control saw no stuck file (or EgtKorin ran); the oracle is unproven" \
    "here and T1 is NOT green on this version (to the director, §27.3)"
fi
echo "rt8 look pc oracle_proven=$pc_proven t1_counts=$pc_proven" | tee -a "$look_file"
# Director decisions-7 §43.6 («no frozen prefix» was never established): on any try of the control, a file whose size
# through the mount is above 0 and below its size on the lower file system after its writer closed (`frozen=` in the
# oracle's line, `frozen_all=` with both sizes). One such file is red (row `frozen-prefix`) and goes to the director
# before anything else.
pc_frozen="$({ grep -E '^look case=pc config=control ' "$look_file" || true; } \
  | { grep -oE ' frozen=[0-9]+' || true; } | cut -d= -f2 | sort -n | tail -n 1)"
if [ "${pc_frozen:-0}" -gt 0 ]; then
  echo "::error::look on API $sdk: $pc_frozen frozen prefix file(s) in the positive control (a size through the mount" \
    "above 0 and below the lower one, after the writer closed): to the director before anything else (§43.6)"
fi
echo "rt8 look pc frozen_prefix=${pc_frozen:-unknown} to_the_director=$([ "${pc_frozen:-0}" -gt 0 ] && echo yes || echo no)" \
  | tee -a "$look_file"
look_case isdir none
# §26.4 (R-105): the kernel's inotify queue size; the app's own reading is the isdir case's line. The shell is refused
# it (facts run ff1f9fd, all five versions): read as root (decisions-7 §33.7).
echo "rt8 look inotify max_queued_events_root=$(as_root "cat /proc/sys/fs/inotify/max_queued_events")" \
  | tee -a "$look_file"
for config in both file-observer media-store walks; do look_case burst "$config"; done
look_case writers both
# Review I-4: T1 and T2 by MediaStore's stream and by DownloadManager; whether the folder's mtime read through the mount
# moves for those writes (fuse_mtime); §28.1.2's MODIFY measurement (modify).
for c in burst_media burst_pending burst_download writers_media writers_download fuse_mtime modify; do look_case "$c" both; done
if grep -Eq 'rt8 look fuse_mtime writer=(media|download) .*moved=no' "$look_file"; then
  echo "rt8 look fuse_mtime bypass_unmoved=yes" | tee -a "$look_file"
  echo "::warning::look on API $sdk: a folder's mtime read through the mount did not move for a file made by MediaStore" \
    "or DownloadManager (fuse_mtime lines in look.txt); the walks' folder check does not see such a write (review I-4)"
fi
# Director decisions-7 §48.4 (M-10): the «Guardar como» pattern (created and closed empty, opened later, a pause, then
# written; pauses 0, 1, 2.9, 3.1, 5.9 and 6.1 s), three bursts, judged by the lower-layer oracle. A stuck file with
# EgtKorin on is a product red (look_rows.py's `red=product-harm`), and §53.1 a row still not the lower file's bytes
# with no stuck file another (`red=product-detection`): both to the director. §53.2: a green needs the window hit.
look_case save_as both
look_case never_closed both
# Director decisions-7 §33.1.4: both droppers (wait, then write; append after the scan), no close, each within its bound.
look_case dropper_late both
look_case dropper_append both
# §38.3 (a): a file held open and empty for 4 s in a folder older than X, then written: no look before its first MODIFY.
look_case held_empty both
look_case self_look both
# Director decisions-7 §30.2.1, a fact (tests only): SharedObserverFactTest, in EgtKorin's process, starts two
# FileObservers on one folder (one path, then the same folder under two paths), stops the second, writes a file and logs
# whether the first still hears it (`rt8 look observers …`). look_rows.py makes rows `observers` and `observers-paths`.
observers_fact() {
  local text trace left
  left="$(left_s "${case_s[observers]}")"
  if [ "$left" -lt 120 ]; then
    echo "look observers verdict=not_run reason=budget" | tee -a "$look_file"
    return
  fi
  adb logcat -c || true
  text="$(timeout "$left" adb shell am instrument -w -e e2eLook observers \
    -e class "$pkg.files.SharedObserverFactTest" "$runner" 2>&1 || true)"
  printf -- '--- look observers\n%s\n' "$text" >> "$log"
  trace="$out/trace-look-observers.txt"
  { adb logcat -d -v threadtime -s EgtKorinE2E:I || true; } > "$trace"
  { grep -oE 'rt8 look observers .*' "$trace" || true; } | tee -a "$look_file"
  if ! clean "$text"; then
    echo "look observers junit=failed" | tee -a "$look_file"
  fi
}
observers_fact
# nonutf8_pid TRACE TEXT PATTERN KEY (§57.3 H4): the number after KEY in the last line matching PATTERN, from the trace,
# else from the instrumentation's stream (TEXT); nothing when neither has it.
nonutf8_pid() {
  local said
  said="$({ grep -oE "$3" "$1" || true; } | tail -n 1)"
  if [ -z "$said" ]; then said="$({ grep -oE "$3" <<<"$2" || true; } | tail -n 1)"; fi
  { grep -oE "(^| )$4[0-9]+" <<<"$said" || true; } | tail -n 1 | sed "s/.*$4//"
}
# nonutf8_probe BUILD (§26.3, §38.2, R-108): LookOracleTest#nonutf8 on the installed build (the not-debuggable one only:
# the debug build's CheckJNI abort is the platform's, §38.2); EgtKorin's pid before and after, any `JNI DETECTED ERROR`,
# how many `rt8 rs unread` lines name the folder (`unread=`), the trace's lines for the folder (`rt8 ev`, `deb gone`,
# `host recovery`; §40.1: `rt8 arrival unexplained|settled` and `rt8 scan arrival-of-stored-file`, which rule saw the
# twin). §40.1: the test judges the twin there first, made after and deleted while the unreadable file exists. §41.1:
# `twin_first_by=` says whether a §40 rule or a listing saw the twin first in the twin-first folder. §42.2 H-3, §42.4
# (facts run b26a714: on 35 the case ran among 7 050 files another case left and its trace lost its head, so twin-first
# was not judged there): no case folder may be left before it; the script names its folder and always removes it; the
# pid and the judged line are also read from the instrumentation's own stream (this build has no `run-as`); a trace
# without the case's first line is `log_lost=yes`, and the row says so. Director decisions-7 §57.3 H4 (run c9fcf0d, 34
# and 35: the test's cleanup through the mount removed none of the twin-first folder's entries, while root's removal
# afterwards worked): the case runs twice on its folder. The twin-first run; then its folder removed as root here and
# what root still sees there judged (a leftover is `verdict=not_run reason=leftover`, and the main run does not start);
# then the main run, handed the twin-first fields. The pids are compared per run (each run is its own process).
nonutf8_probe() {
  local text trace dir pid_before pid_after jni left unread by first lost=no started gone
  local t0 cleaned fields skip="" pb1 pa1 pb2 pa2 runs run missing heads streamed dead
  t0="$(date +%s)"
  left="$(left_s "${case_s[nonutf8]}")"
  if [ "$left" -lt 120 ]; then
    echo "look nonutf8 build=$1 verdict=not_run reason=budget" | tee -a "$look_file"
    return
  fi
  if ! no_leftovers nonutf8 both; then
    echo "look nonutf8 build=$1 verdict=not_run reason=leftovers" | tee -a "$look_file"
    return
  fi
  dir="Download/egtkorin-look-nonutf8-$(stamp)"
  case_buffers nonutf8 both before
  adb logcat -c || true
  stops=$((stops + 1))
  text="$(timeout "$left" adb shell am instrument -w -e e2eLook nonutf8 -e e2eLookTriggers both -e e2eLookDir "$dir" \
    -e e2eLookPhase twin_first -e class "$pkg.files.LookOracleTest#nonutf8" "$runner" 2>&1 || true)"
  # §57.3 H4: the twin-first folder removed as root, and judged on what root sees.
  root_rm "$dir-tw"
  cleaned="$(as_root "echo \"left=\$(find '/data/media/0/$dir-tw' -mindepth 1 2>/dev/null | wc -l | tr -d ' ')\" \
    \"dir=\$([ -e '/data/media/0/$dir-tw' ] && echo yes || echo no)\"" | tr -d '\r' | tail -n 1)"
  case "$cleaned" in left=*) ;; *) cleaned="left=unknown dir=unknown said=$(tr ' ' '_' <<<"${cleaned:-none}")" ;; esac
  echo "rt8 look nonutf8 twin_first_cleanup by=root $cleaned" | tee -a "$look_file"
  fields="$({ grep -oE 'rt8 look nonutf8 twin_first_done .*' <<<"$text" || true; } | tail -n 1 | tr -d '\r')"
  fields="$(tr ' ' '\n' <<<"${fields#*twin_first_done }" | grep -E '^(twin_first|first_triggers|shown_before_first|shown_twin_first)=' \
    | paste -sd, - || true)"
  left=$((left - ($(date +%s) - t0)))
  if [ "$cleaned" != "left=0 dir=no" ]; then
    skip="leftover $cleaned twin_first=$({ grep -oE 'twin_first=[^,]+' <<<"$fields" || true; } | cut -d= -f2)"
  elif [ "$left" -lt 120 ]; then
    skip=budget
  else
    stops=$((stops + 1))
    text="$text
$(timeout "$left" adb shell am instrument -w -e e2eLook nonutf8 -e e2eLookTriggers both -e e2eLookDir "$dir" \
      -e e2eLookPhase main -e e2eLookFirst "${fields:-twin_first=unknown}" -e class "$pkg.files.LookOracleTest#nonutf8" \
      "$runner" 2>&1 || true)"
  fi
  case_buffers nonutf8 both after
  printf -- '--- look nonutf8 %s\n%s\n' "$1" "$text" >> "$log"
  trace="$out/trace-look-nonutf8-$1.txt"
  { adb logcat -d -v threadtime -b main -b system -b crash || true; } > "$trace"
  # Each run's pid at its start and the pid it logged at its end (facts run ff1f9fd: `am instrument -w` stops the
  # process when it ends, so a pid read after it is always none; a process that died during the run logs no end),
  # from the trace, else from the instrumentation's stream. The first run whose two differ is the one said; else the
  # last run's.
  pb1="$(nonutf8_pid "$trace" "$text" 'rt8 look nonutf8 pid=[0-9]+ .*phase=twin_first' 'pid=')"
  pa1="$(nonutf8_pid "$trace" "$text" 'rt8 look nonutf8 twin_first_done .*pid_end=[0-9]+' 'pid_end=')"
  pb2="$(nonutf8_pid "$trace" "$text" 'rt8 look nonutf8 pid=[0-9]+ .*phase=main' 'pid=')"
  pa2="$(nonutf8_pid "$trace" "$text" 'rt8 look nonutf8 shell=.*pid_end=[0-9]+' 'pid_end=')"
  if [ -z "$pb1" ] || [ "$pb1" != "$pa1" ] || [ -n "$skip" ]; then
    pid_before="$pb1"
    pid_after="$pa1"
  else
    pid_before="$pb2"
    pid_after="$pa2"
  fi
  jni="$(grep -c 'JNI DETECTED ERROR' "$trace" || true)"
  started="$(case_state nonutf8 both "$dir" "$text" "$trace")"
  # o-3 (ORD-4405; review-hfix m-1): both runs write into this one trace (the log is cleared before the first only),
  # each its own first line with `run=1` (twin-first) or `run=2` (main). Each run that was launched must have its
  # line: one missing is a trace that lost that run's head, while the other's line would hide it. Review t0b m-3: the
  # instrumentation's stream (`mark()` writes there too) tells the two causes apart: the line in the stream and not
  # in the trace is a lost log (`log_lost=yes`); in neither, the run never started (`run_not_started`). Both are red
  # and not judged.
  runs=1
  if [ -z "$skip" ]; then runs="1 2"; fi
  missing=""
  dead=""
  heads="$({ grep -F "rt8 look case=nonutf8 config=both dir=$dir pid=" "$trace" || true; } | tr -d '\r')"
  streamed="$({ grep -F "rt8 look case=nonutf8 config=both dir=$dir pid=" <<<"$text" || true; } | tr -d '\r')"
  for run in $runs; do
    if grep -qE " run=$run( |\$)" <<<"$heads"; then continue; fi
    missing="${missing:+$missing,}$run"
    if grep -qE " run=$run( |\$)" <<<"$streamed"; then lost=yes; else dead="${dead:+$dead,}$run"; fi
  done
  if [ -n "$missing" ]; then
    # Nothing of the folder is read from a trace that lost a run's head.
    echo "look nonutf8 build=$1 case_state $started missing_runs=$missing not_started_runs=${dead:-none}" \
      "log_lost=$lost" | tee -a "$log"
  fi
  unread=0
  if [ "$lost" = no ]; then unread="$({ grep -F "$dir/" "$trace" || true; } | grep -c 'rt8 rs unread' || true)"; fi
  # §41.1: who saw the twin first in the twin-first folder (<dir>-tw/tw, §61: the folder the device test writes
  # since H-D), by the trace's order: a §40 rule (`rule`) or a listing (`listing`); `none`: neither. Only the first
  # line counts: once a listing doubted the name, every event on it traces `rt8 arrival unexplained` too. §41 (review
  # m-A): only the judged window is read, from the test's marker (`twin_first_write`, logged just before the
  # unreadable file is written) to the phase's end line (`twin_first=`, logged before the clean-up, whose own DELETE
  # on a doubted name traces `rt8 arrival unexplained` too); no marker or no end line, nothing is read. The folder is
  # matched as `<dir>-tw/tw/` (a path in it) or a line ending in `<dir>-tw/tw` (`rt8 watch unread dir=`), never as a
  # bare prefix. Director decisions-7 §83.3 (run 50588155448, 34: exit 141): awk picks the first line itself; a
  # reader that leaves at its first line (`grep -m 1`) killed awk writing the rest of a big window, and `pipefail`
  # with `set -e` ended the script with no row.
  by=none
  if [ "$lost" = no ]; then
    first="$(awk -v a="$dir-tw/tw/" -v b="$dir-tw/tw" '
      { sub(/\r$/, "") }
      !on && /rt8 look nonutf8 twin_first_write/ { on = 1; next }
      on && /rt8 look nonutf8 twin_first=/ { ended = 1; exit }
      on && (index($0, a) || substr($0, length($0) - length(b) + 1) == b) { kept[n++] = $0 }
      END {
        if (ended) for (i = 0; i < n; i++)
          if (match(kept[i], /rt8 (scan arrival-of-stored-file|arrival unexplained|rs unread|watch unread)/)) {
            print substr(kept[i], RSTART, RLENGTH)
            exit
          }
      }' "$trace")"
    case "$first" in
      *arrival*) by=rule ;;
      *unread*) by=listing ;;
    esac
  fi
  echo "look nonutf8 build=$1 pid_before=${pid_before:-none} pid_after=${pid_after:-none} jni_errors=$jni unread=$unread" \
    "twin_first_by=$by log_lost=$lost" \
    "crashed=$(grep -q 'Process crashed' <<<"$text" && echo yes || echo no)" \
    "junit=$(clean "$text" && echo ok || echo failed)" \
    "checkjni=$(adb shell getprop debug.checkjni | tr -d '\r')/$(adb shell getprop ro.kernel.android.checkjni \
    | tr -d '\r')" "twin_pid_before=${pb1:-none} twin_pid_after=${pa1:-none}" | tee -a "$look_file"
  # §44.5 H-D, §57.3 H4: root still sees an entry of the twin-first folder (or the time ran out), so the main run did
  # not start.
  if [ -n "$skip" ]; then
    echo "look nonutf8 build=$1 verdict=not_run reason=$skip" | tee -a "$look_file"
  fi
  # Review t0b m-3: a launched run that never wrote its first line (in neither the stream nor the trace) is not judged.
  if [ -n "$dead" ]; then
    echo "look nonutf8 build=$1 verdict=not_run reason=run_not_started runs=$dead" | tee -a "$look_file"
  fi
  { grep -oE 'rt8 look nonutf8 .*' "$trace" || true; } | sed "s/^/build=$1 /" >> "$look_file"
  # The judged line from the instrumentation's stream when the trace does not have it.
  if ! grep -q 'rt8 look nonutf8 shell=' "$trace"; then
    { grep -oE 'rt8 look nonutf8 shell=.*' <<<"$text" || true; } | tail -n 1 | sed "s/^/build=$1 /" >> "$look_file"
  fi
  { grep -F "$dir" "$trace" | grep -oE 'rt8 (ev|arrival|scan arrival-of-stored-file|deb gone|host recovery|rs unread|watch offer).*' || true; } \
    | sed "s/^/build=$1 /" >> "$look_file"
  { grep -oE 'rt8 host recovery .*' "$trace" || true; } | sed "s/^/build=$1 /" >> "$look_file"
  # The case's folder and, §44.5 H-D, the twin-first phase's own folder beside it.
  for gone in "$dir" "$dir-tw"; do
    adb shell "rm -rf '/sdcard/$gone'" > /dev/null 2>&1 || true
    # The non-UTF-8 name may not go through the mount (facts run ff1f9fd): removed on the lower file system too.
    root_rm "$gone"
    echo "rt8 look deleted case=nonutf8 config=both dir=$gone" \
      "left=$([ -n "$(adb shell "ls -d '/sdcard/$gone' 2>/dev/null" 2>/dev/null | tr -d '\r')" ] && echo yes || echo no)" \
      | tee -a "$look_file"
  done
}

# The rows' lines as the test also wrote them into the app's files (review m3: logcat may have dropped some).
{ adb shell run-as "$pkg" cat files/realtime-matrix/rows.txt 2>/dev/null | tr -d '\r' \
  | grep -oE 'RealtimeMatrixTest row=.*' || true; } >> "$rows_file"
# Director decisions-7 §36.2: the positive control's looker while EgtKorin watches (direct, IS_PENDING and
# DownloadManager writers); every file proven stuck must have a row that is not COMPLETE. It also logs, not judged, each
# stuck file read through MediaStore's descriptor and a folder written then renamed (predicted red, with the director).
# §37.4 m-1: it runs last, after the observers, so a long case cannot take their time; only the not-debuggable build's
# non-UTF-8 case comes after it (it needs every `run-as` done first), and its time is kept (RESERVE: its budget and the
# install). §38.2: the debug build's non-UTF-8 probe and the NIO probe left the matrix.
look_case stuck_watched both $((case_s[nonutf8] + 2000))
stuck_followups
# §26.5 (fact 2), the `overdue` observation: its own job on API 34 and 37.2 (director decisions-7 §29.2,
# scripts/look_overdue.sh).

# §26.3: the same build made not debuggable (CheckJNI off, as in what ships), installed over the debug one with the
# test APK kept. Last, after every `run-as` (which a build that is not debuggable refuses).
if [ -n "$not_debuggable" ] && [ -f "$not_debuggable" ]; then
  adb uninstall "$pkg" > /dev/null 2>&1 || true
  if adb install -r "$not_debuggable"; then
    adb shell pm grant "$pkg" android.permission.POST_NOTIFICATIONS || true
    adb shell appops set "$pkg" MANAGE_EXTERNAL_STORAGE allow || true
    nonutf8_probe not-debuggable
  else
    echo "look nonutf8 build=not-debuggable verdict=not_run reason=install_failed" | tee -a "$look_file"
  fi
else
  echo "look nonutf8 build=not-debuggable verdict=not_run reason=no_apk" | tee -a "$look_file"
fi
# Director decisions-7 §45.5, the gate on every version: over every rows dump of the run (`look-*.rows`), the COMPLETE
# rows of size 0 (the director's count on 093ad8b: 0 in 171 290); look_rows.py's row `complete-empty`.
complete_empty() {
  local f n=0 rows=0 found=0 all="" p c empty=0 empties="" logged unproven=0 unprovens="" lower=0
  for f in "$out"/look-*.rows; do
    [ -e "$f" ] || continue
    n=$((n + 1))
    c="$(grep -c '^row ' "$f" || true)"
    rows=$((rows + c))
    # Review hz I-3: a dump with no rows is named. Director decisions-7 §57.3 H1: it is no failed pull when the case
    # said it dumped 0 (the four EICAR cases, whose file was quarantined); every dump is compared with the number its
    # case logged (`<tag>.dumped`), and one that differs, or has none, is named `unproven`: look_rows.py reads «not run».
    if [ "$c" -eq 0 ]; then
      empty=$((empty + 1))
      empties="${empties:+$empties,}$(basename "$f")"
      # The cross-check, never the proof (§57.3): the files the lower listing has in that case's folder.
      if [ -f "${f%.rows}.lower.sizes" ]; then lower=$((lower + $(wc -l < "${f%.rows}.lower.sizes"))); fi
    fi
    logged="$(head -n 1 "${f%.rows}.dumped" 2>/dev/null || true)"
    if ! [[ "$logged" =~ ^[0-9]+$ ]] || [ "$logged" -ne "$c" ]; then
      [[ "$logged" =~ ^[0-9]+$ ]] || logged=none
      unproven=$((unproven + 1))
      unprovens="${unprovens:+$unprovens,}$(basename "$f"):logged=$logged/pulled=$c"
    fi
    while read -r p; do
      found=$((found + 1))
      all="${all:+$all,}$(basename "$f"):$p"
    done < <({ grep -E '^row COMPLETE 0 ' "$f" || true; } | cut -d' ' -f5-)
  done
  p="rt8 look complete_empty dumps=$n rows=$rows complete_empty=$found empty_dumps=$empty"
  if [ -n "$empties" ]; then p="$p empty_dumps_all=${empties:0:600}"; fi
  p="$p empty_dumps_lower=$lower unproven_dumps=$unproven"
  if [ -n "$unprovens" ]; then p="$p unproven_dumps_all=${unprovens:0:600}"; fi
  if [ -n "$all" ]; then p="$p complete_empty_all=${all:0:600}"; fi
  echo "$p" | tee -a "$look_file"
}
complete_empty
# Review I-2: every look case as a row (scripts/look_rows.py reads look.txt as data).
python3 -I "$here/look_rows.py" "$look_file" | tee -a "$rows_file"

# The table: one line per row; the verdict from the run with both triggers. «Trigger (trace)» is which trigger offered
# each file, from the watch's debug trace (`watch offer: trigger=…`, FileWatchHost); «Trigger alone» is whether each
# trigger sees the arrival on its own, from the runs with one (the trace names the trigger that came first, not
# whether the other would have seen the file without it, so those runs stay).
rows=(1 2 3 3b 4 5 6 7 8 t0 8c frozen-prefix isdir 8o 8o-fo 8o-ms 8o-walks 8o-media 8o-pending 8o-download t2 t2-media t2-download t3 self-look
  mtime-writes modify dropper-late dropper-append held-empty nonutf8-nd observers observers-paths
  premise-direct premise-media premise-pending premise-download arrivals stuck-watched stuck-renamed stuck-restart
  media-reads complete-empty save-as 9 10 11 11b 12)
declare -A names=(
  [1]="direct write into Download" [2]="temporary name, then rename"
  [3]="DownloadManager download (loopback server)"
  [3b]="slow download: half, 10 s pause, the rest (DownloadManager and another app's stream; §18.2)"
  [4]="MediaStore insert by another app"
  [5]="mkdir + file at depth 1 and 2" [6]="folder moved in" [7]="folder deleted and recreated"
  [8]="burst of 5 000 files"
  [stuck-renamed]="the same for the stuck files of a folder renamed while watched: each has a row not COMPLETE (§42.1)"
  [stuck-restart]="the same again over the rows of a new EgtKorin process that started and passed (P-1, §42.1)"
  [media-reads]="each stuck file read through MediaStore from inside an app, with a control file not stuck read whole: every path asked answered (a fact; §42.2, §44.5)"
  [save-as]="«Guardar como»: created and closed empty, opened later, a pause (0 to 6.1 s), then written; three bursts, by the lower-layer oracle (§48.4)"
  [complete-empty]="every rows dump of the run: no COMPLETE row of size 0 (§45.5, the gate on every version)"
  [8c]="positive control: EgtKorin stopped, a looker in the other app at CREATE; the oracle must see stuck files (§27.3)"
  [frozen-prefix]="positive control, a second looker after the first of two writes: no size above 0 and below the lower one (§43.6)"
  [8o]="T1: burst of 5 000 files, both triggers, by the oracle (lower file system, FUSE, rows; §25.4)"
  [t0]="T0: the other app's burst with EgtKorin stopped; no difference by the oracle (§25.4)"
  [isdir]="a folder's CREATE carries IN_ISDIR, a file's does not (§25.3.1)"
  [8o-fo]="T1 with FileObserver alone, by the oracle (§25.4)" [8o-ms]="T1 with MediaStore alone, by the oracle (§25.4)"
  [8o-walks]="T1 with the walks alone (two periodic checks 2X apart), by the oracle (§25.4)"
  [t2]="T2: writes with pauses (X and X+100 ms included) and two-part writes, by the oracle (§25.4, §27.3)"
  [8o-media]="T1 by MediaStore: 1 000 items inserted and written by its stream, by the oracle (review I-4)"
  [8o-pending]="T1 by MediaStore with IS_PENDING: 1 000 items inserted pending, written, then published (m-C, §31.4)"
  [8o-download]="T1 by DownloadManager: 50 downloads at once from a loopback server, by the oracle (review I-4)"
  [t2-media]="T2 by MediaStore: pauses before or after its stream is opened, by the oracle (review I-4)"
  [t2-download]="T2 by DownloadManager: the server pauses mid-body (up to X+100 ms), by the oracle (review I-4)"
  [mtime-writes]="the files of the folder-mtime measurement (direct, MediaStore, DownloadManager), by the oracle (I-4)"
  [modify]="64 MiB in 8 KiB writes, one file then two in turn (§28.1.2 measurement), by the oracle"
  [t3]="T3: EICAR written at once and held open, analysed or held within its bound (§25.3.2)"
  [self-look]="T-evade: the other app's own EICAR read empty through the mount (§25.5.2)"
  [dropper-late]="dropper: kept open empty past X, then EICAR written, never closed; held or detected within Q + 10 s (§33.1)"
  [dropper-append]="dropper: part of EICAR read, the rest appended, never closed; held or detected within Q + 10 s (§33.1)"
  [held-empty]="a file held open and empty for 4 s in a folder older than X, then EICAR written: no look before its first MODIFY; held or detected within Q + 10 s (§38.3)"
  [nonutf8-nd]="a non-UTF-8 file name in a watched folder, the build made not debuggable: same pid, no JNI error, unread and never «Tiempo real» while it exists, also after a full pass and with a clean twin there first, made after and deleted (§26.3, §38.2, §40.1)"
  [observers]="two FileObservers on one folder in EgtKorin's process, the second stopped: the first still hears a write (§30.2)"
  [observers-paths]="the same, the folder reached under two paths (/storage/emulated/0 and /sdcard; §30.2)"
  [arrivals]="arrivals EgtKorin called unexplained in the look cases with no twin: 0 in each (a false loss otherwise; §40.1, §41.2)"
  [premise-direct]="closes whose look read bytes with no MODIFY and no gap: 0, direct writes (T2's case; §35.1)"
  [premise-media]="the same, MediaStore writes (T2 by MediaStore; §35.1)"
  [premise-pending]="the same, MediaStore with IS_PENDING (T1's pending case; §35.1)"
  [premise-download]="the same, DownloadManager (T2 by DownloadManager; §35.1)"
  [stuck-watched]="another app looks at each CREATE while EgtKorin watches: every stuck file has a row not COMPLETE (§36.2)"
  [9]="watch service killed and restarted" [10]="after a reboot"
  [11]="messaging folders (made before the watch starts)"
  [11b]="messaging folder made while «Tiempo real» is shown (§15.3)" [12]="InotifyProbe with negative control"
)
declare -A pending=(
  [3b]="until the fix of §18.1 (a file read before its content is whole)"
  [8]="until the fix of §18.1 (rows of other bytes after an empty read, run 50203408560)"
  [8c]="a red: the oracle is unproven on this version and 8o does not count (§27.3); to the director"
  [frozen-prefix]="a red (a frozen prefix) goes to the director before anything else (§43.6); never re-run"
  [8o]="a red goes to the director (§25.4); never re-run"
  [t2]="expected red at the X and X+100 ms pauses (review m-1); to the director, never re-run"
  [t2-media]="as T2 (review m-1); to the director, never re-run"
  [t2-download]="as T2 (review m-1); to the director, never re-run"
  [self-look]="until the director rules §25.5 (b); a red goes to the director"
  [stuck-watched]="a red (a stuck file with a COMPLETE row, or none) goes to the director (§36.2); never re-run"
  [save-as]="a stuck file is a PRODUCT red, to the director (§48.4); never re-run"
  [11]="until the watch lane's round 3 (§12.3: messaging folders watched)"
  [11b]="until the watch lane's round 3; red after it goes to the director (§15.3)"
)
# A missing field is empty, never a failed pipeline: under `set -e -o pipefail` that would end the script before the
# table (a row with no line at all, «not run», must still be written; decisions-7 §29.1).
field() { { grep -oE "(^| )$1=[^ ]*" <<<"$2" || true; } | head -n 1 | cut -d= -f2-; }
table="$out/realtime-matrix.md"
green=1
# Director decisions-7 §29.1: every red is marked predicted (only t2, t2-media and t2-download at X and X + 100 ms, and
# self-look: look_rows.py's `red=predicted`) or not predicted; the ones not predicted are named below and go to the
# director by name. A predicted red is still a red: the job fails on any.
unpredicted=()
# Director decisions-7 §30.2.1: a row `result=fact` (the first observer does not hear) is a fact for the director, marked
# as such and named below; it does not turn the column red. Its controls failing, or the case not running, is a red.
facts=()
# Director decisions-7 §45.3, §45.5: a row `result=not_judged` (a harness or emulator cause, named in its reason) is
# neither green nor red: marked, named below for the director to rule, and it does not turn the column red.
not_judged=()
# Director decisions-7 §48.4 (M-10), §53.1: a row `red=product-harm` (a stuck file with EgtKorin on) or
# `red=product-detection` (a missed write) is a product red, named as such and named below for the director; the column
# is red.
product=()
{
  echo "### Real-time proof matrix, API $sdk (Android $release) — director decisions 7 §12.2, R15"
  echo
  echo "| Row | Arrival | Result | Red | ms | Bound ms | Trigger (trace) | Trigger alone | Claims seen | May be red |"
  echo "|---|---|---|---|---|---|---|---|---|---|"
  for n in "${rows[@]}"; do
    line="$({ grep -E "row=$n result=(pass|fail|owed|fact|not_judged) .*triggers=both" "$rows_file" || true; } \
      | tail -n 1)"
    result="$(field result "$line")"
    [ -n "$result" ] || result="not run"
    red=""
    if [ "$result" = "fact" ]; then
      red="fact (decisions-7 §30.2)"
      facts+=("$n")
    elif [ "$result" = "not_judged" ]; then
      red="not judged (decisions-7 §45.3)"
      not_judged+=("$n")
    elif [ "$result" != "pass" ]; then
      green=0
      if [ "$(field red "$line")" = product-harm ]; then
        red="PRODUCT red: harm (decisions-7 §48.4, §53.1)"
        product+=("$n")
      elif [ "$(field red "$line")" = product-detection ]; then
        red="PRODUCT red: detection (decisions-7 §53.1)"
        product+=("$n")
      elif [ "$(field red "$line")" = product-harm-or-detection ]; then
        red="PRODUCT red: harm or detection (decisions-7 §53.1)"
        product+=("$n")
      elif [ "$(field red "$line")" = predicted ]; then
        red="predicted (decisions-7 §29.1)"
      else
        red="not predicted"
        unpredicted+=("$n")
      fi
    fi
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
    echo "| $n | ${names[$n]} | $shown | $red | $(field ms "$line") | $(field bound "$line") | $(field trace "$line") | $trig |" \
      "$(field claims "$line") | ${pending[$n]:-} |"
  done
  echo
  if [ -s "$junit_file" ]; then
    green=0
    echo "JUnit did not end clean in: $(paste -sd ';' "$junit_file") (instrument.txt)."
    echo
  fi
  if [ "${#unpredicted[@]}" -gt 0 ]; then
    echo "Reds not predicted (to the director by name, decisions-7 §29.1): ${unpredicted[*]}."
    echo
  fi
  if [ "${#product[@]}" -gt 0 ]; then
    echo "PRODUCT reds, to the director (decisions-7 §48.4, §53.1): ${product[*]}."
    echo
  fi
  if [ "${#facts[@]}" -gt 0 ]; then
    echo "Facts for the director (decisions-7 §30.2): ${facts[*]}."
    echo
  fi
  if [ "${#not_judged[@]}" -gt 0 ]; then
    echo "Not judged, for the director to rule (decisions-7 §45.3): ${not_judged[*]}."
    echo
  fi
  if [ "$green" -eq 1 ] && [ "${#not_judged[@]}" -gt 0 ]; then
    echo "Column green but for the rows not judged (${not_judged[*]}): the director rules them (decisions-7 §45.3)."
  elif [ "$green" -eq 1 ]; then
    echo "Column green: «Tiempo real» may be claimed on API $sdk."
  else
    echo "Column NOT green: «Tiempo real» may not be claimed on API $sdk (a finding for the watch lane)."
  fi
} > "$table"
cat "$table"
if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then cat "$table" >> "$GITHUB_STEP_SUMMARY"; fi
if [ "${#unpredicted[@]}" -gt 0 ]; then
  echo "::error::real-time matrix on API $sdk: reds not predicted (decisions-7 §29.1): ${unpredicted[*]}"
fi
if [ "${#product[@]}" -gt 0 ]; then
  echo "::error::real-time matrix on API $sdk: PRODUCT reds, to the director (decisions-7 §48.4, §53.1): ${product[*]}"
fi
if [ "${#facts[@]}" -gt 0 ]; then
  echo "::warning::real-time matrix on API $sdk: facts for the director (decisions-7 §30.2): ${facts[*]}"
fi
if [ "${#not_judged[@]}" -gt 0 ]; then
  echo "::warning::real-time matrix on API $sdk: rows not judged, for the director (decisions-7 §45.3): ${not_judged[*]}"
fi
if [ "$green" -ne 1 ]; then
  echo "::error::real-time matrix on API $sdk: not every row passed (table above; rows.txt and instrument.txt)"
  exit 1
fi
