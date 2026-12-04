#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Instala el SDK/NDK de Android fijado en android/sdk-versions.properties.
# Uso: scripts/android-sdk.sh <directorio>   (idempotente; imprime ANDROID_HOME=<dir>)
set -euo pipefail

if [ "$#" -ne 1 ]; then
  echo "uso: $0 <directorio-sdk>" >&2
  exit 2
fi
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
props="$root/android/sdk-versions.properties"
mkdir -p "$1"
dir="$(cd "$1" && pwd)"

prop() {
  local v
  v="$(grep -E "^$1=" "$props" | head -n1 | cut -d= -f2-)"
  if [ -z "$v" ]; then echo "falta la clave $1 en $props" >&2; exit 1; fi
  printf '%s' "$v"
}

platform_pkg="$(prop platformPackage)"
build_tools="$(prop buildTools)"
ndk="$(prop ndk)"
url="$(prop cmdlineToolsUrl)"
sha256="$(prop cmdlineToolsSha256)"

sdkmanager="$dir/cmdline-tools/latest/bin/sdkmanager"
marker="$dir/cmdline-tools/.pinned-sha256"
if [ ! -x "$sdkmanager" ] || [ "$(cat "$marker" 2>/dev/null || true)" != "$sha256" ]; then
  tmp="$(mktemp -d)"
  trap 'rm -rf "$tmp"' EXIT
  curl -fsSL --retry 3 -o "$tmp/clt.zip" "$url"
  echo "$sha256  $tmp/clt.zip" | sha256sum -c - >&2 \
    || { echo "sha256 de las command-line tools NO coincide; abortando" >&2; exit 1; }
  unzip -q "$tmp/clt.zip" -d "$tmp/x"
  mkdir -p "$dir/cmdline-tools"
  rm -rf "$dir/cmdline-tools/latest"
  mv "$tmp/x/cmdline-tools" "$dir/cmdline-tools/latest"
  printf '%s' "$sha256" > "$marker"
fi

# Licencias del SDK: herramienta de compilacion que no se distribuye (ver docs/android.md).
# 'yes' recibe SIGPIPE al cerrar sdkmanager; se tolera solo ese caso.
{ yes || true; } | "$sdkmanager" --sdk_root="$dir" --licenses >/dev/null

"$sdkmanager" --sdk_root="$dir" \
  "platforms;$platform_pkg" "build-tools;$build_tools" "ndk;$ndk" >&2

test -d "$dir/ndk/$ndk/toolchains/llvm" || { echo "NDK $ndk incompleto" >&2; exit 1; }
echo "ANDROID_HOME=$dir"
