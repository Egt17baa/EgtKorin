#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
# Native-library checks of an APK, the same ones .github/workflows/android.yml runs:
# - 16 KB: zip alignment of the uncompressed .so entries (zipalign -c -P 16) and every ELF LOAD
#   segment aligned to >= 0x4000 (llvm-readelf from the pinned NDK);
# - ABIs: the packaged lib/<abi>/ directories are exactly arm64-v8a, armeabi-v7a and x86_64, each
#   with libkorin_jni.so (a device whose ABI directory lacks the engine could not load it).
# Uso: ANDROID_HOME=... ANDROID_NDK_HOME=... scripts/check_apk_native.sh <apk>...
set -euo pipefail

if [ "$#" -lt 1 ]; then
  echo "uso: $0 <apk>..." >&2
  exit 2
fi
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
build_tools="$(sed -n 's/^buildTools=//p' "$root/android/sdk-versions.properties")"
zipalign="${ANDROID_HOME:?ANDROID_HOME is not set}/build-tools/$build_tools/zipalign"
readelf="${ANDROID_NDK_HOME:?ANDROID_NDK_HOME is not set}/toolchains/llvm/prebuilt/linux-x86_64/bin/llvm-readelf"
expected="$(printf '%s\n' arm64-v8a armeabi-v7a x86_64)"

for apk in "$@"; do
  echo "== $apk"
  "$zipalign" -c -P 16 -v 4 "$apk" >/dev/null || { echo "::error::$apk: zip alignment check (16 KB) failed"; exit 1; }
  x="$(mktemp -d)"
  unzip -q "$apk" 'lib/*' -d "$x"
  for abi in $expected; do
    [ -f "$x/lib/$abi/libkorin_jni.so" ] || { echo "::error::$apk has no lib/$abi/libkorin_jni.so"; exit 1; }
  done
  while IFS= read -r -d '' so; do
    aligns="$("$readelf" -lW "$so" | awk '$1 == "LOAD" { print $NF }')"
    [ -n "$aligns" ] || { echo "::error::$apk: ${so#"$x"/} has no LOAD segment"; exit 1; }
    for a in $aligns; do
      if (( a < 0x4000 )); then
        echo "::error::$apk: ${so#"$x"/} has a LOAD segment aligned to $a (< 0x4000)"
        exit 1
      fi
    done
    echo "ok ${so#"$x"/}: LOAD Align" $aligns
  done < <(find "$x/lib" -name '*.so' -print0)
  rm -rf "$x"

  entries="$(unzip -Z1 "$apk")"
  abis="$(sed -n 's|^lib/\([^/]*\)/.*|\1|p' <<<"$entries" | sort -u)"
  for abi in $abis; do
    grep -qx "lib/$abi/libkorin_jni.so" <<<"$entries" \
      || { echo "::error::$apk: lib/$abi/ has no libkorin_jni.so"; exit 1; }
  done
  if [ "$abis" != "$expected" ]; then
    echo "::error::$apk packages ABIs [$(echo $abis)], expected [$(echo $expected)]"
    exit 1
  fi
  echo "ok $apk: zip aligned for 16 KB, ABIs $(echo $abis)"
done
