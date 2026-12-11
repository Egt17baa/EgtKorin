#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
# Instala solo build-tools (apksigner, zipalign) desde el zip fijado en android/sdk-versions.properties
# (buildToolsUrl + buildToolsSha256), sin sdkmanager ni NDK: es lo que usa el job de firma de release.yml.
# Uso: scripts/build-tools.sh <directorio>   (imprime BUILD_TOOLS=<dir con apksigner y zipalign>)
set -euo pipefail

if [ "$#" -ne 1 ]; then
  echo "uso: $0 <directorio>" >&2
  exit 2
fi
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
props="$root/android/sdk-versions.properties"
prop() {
  local v
  v="$(grep -E "^$1=" "$props" | head -n1 | cut -d= -f2-)"
  if [ -z "$v" ]; then echo "falta la clave $1 en $props" >&2; exit 1; fi
  printf '%s' "$v"
}
url="$(prop buildToolsUrl)"
sha256="$(prop buildToolsSha256)"

mkdir -p "$1"
dir="$(cd "$1" && pwd)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
curl -fsSL --retry 3 -o "$tmp/bt.zip" "$url"
echo "$sha256  $tmp/bt.zip" | sha256sum -c - >&2 \
  || { echo "sha256 de build-tools NO coincide; abortando" >&2; exit 1; }
unzip -q "$tmp/bt.zip" -d "$tmp/x"
# El zip tiene un único directorio raíz (p. ej. android-37.0/).
shopt -s nullglob dotglob
top=("$tmp/x"/*)
if [ "${#top[@]}" -ne 1 ] || [ ! -d "${top[0]}" ]; then echo "build-tools: estructura inesperada del zip" >&2; exit 1; fi
for t in apksigner zipalign; do
  [ -x "${top[0]}/$t" ] || { echo "build-tools: falta $t" >&2; exit 1; }
done
rm -rf "$dir/build-tools"
mv "${top[0]}" "$dir/build-tools"
echo "BUILD_TOOLS=$dir/build-tools"
