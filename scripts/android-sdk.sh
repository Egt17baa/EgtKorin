#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
# Instala el SDK/NDK de Android fijado en android/sdk-versions.properties.
# Uso: scripts/android-sdk.sh <directorio>   (idempotente; imprime ANDROID_HOME=<dir>)
#
# Sin sdkmanager: descarga directamente los zips de plataforma, build-tools y NDK de dl.google.com y
# comprueba el SHA-256 fijado de cada uno antes de descomprimir. sdkmanager descargaba en tiempo de
# ejecución un componente sin fijar y enviaba métricas de uso; así cada byte del SDK está fijado.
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

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

# Valor de <clave> en el source.properties del paquete (admite "clave=valor" y "clave = valor").
sp() {
  local v
  v="$(sed -n -E "s/^$2[[:space:]]*=[[:space:]]*//p" "$1/source.properties" | head -n1 | tr -d '\r')"
  if ! [[ $v =~ ^[A-Za-z0-9.]+$ ]]; then echo "$1/source.properties: $2 ausente o no válido" >&2; exit 1; fi
  printf '%s' "$v"
}

# <revision> de package.xml a partir de "M[.m[.µ]]".
revision_xml() {
  local IFS=. part tag i=0
  printf '<revision>'
  for part in $1; do
    case $i in 0) tag=major ;; 1) tag=minor ;; *) tag=micro ;; esac
    printf '<%s>%s</%s>' "$tag" "$part" "$tag"
    i=$((i + 1))
  done
  printf '</revision>'
}

# package.xml mínimo (lo que escribiría sdkmanager, sin el texto de la licencia): AGP no reconoce una
# plataforma 37.2 solo por su source.properties y, si cree que falta, intenta descargarla él mismo.
# Los valores salen del source.properties del zip ya verificado.
package_xml() {
  local dest="$1" path="$2" details="$3" rev="$4" display="$5"
  cat > "$dest/package.xml" <<XML
<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<ns2:repository xmlns:ns2="http://schemas.android.com/repository/android/common/02" xmlns:ns5="http://schemas.android.com/repository/android/generic/02" xmlns:ns6="http://schemas.android.com/sdk/android/repo/repository2/04">
  <localPackage path="$path" obsolete="false">
    $details
    $(revision_xml "$rev")
    <display-name>$display</display-name>
  </localPackage>
</ns2:repository>
XML
}

# install <nombre> <url> <sha256> <destino>: el zip debe tener un único directorio raíz, que pasa a ser
# <destino>. El marcador <destino>/.pinned-sha256 hace el script idempotente y reinstala si cambia el hash.
install() {
  local name="$1" url="$2" sha256="$3" dest="$4"
  if [ "$(cat "$dest/.pinned-sha256" 2>/dev/null || true)" = "$sha256" ]; then
    echo "$name: ya instalado ($dest)" >&2
    return
  fi
  echo "$name: descargando $url" >&2
  rm -rf "$tmp/zip" "$tmp/x"
  curl -fsSL --retry 3 --proto '=https' --tlsv1.2 -o "$tmp/zip" "$url"
  echo "$sha256  $tmp/zip" | sha256sum -c - >&2 \
    || { echo "$name: el SHA-256 NO coincide; abortando" >&2; exit 1; }
  unzip -q "$tmp/zip" -d "$tmp/x"
  rm -f "$tmp/zip"
  local top
  shopt -s nullglob dotglob
  top=("$tmp/x"/*)
  shopt -u nullglob dotglob
  if [ "${#top[@]}" -ne 1 ] || [ ! -d "${top[0]}" ] || [ ! -f "${top[0]}/source.properties" ]; then
    echo "$name: estructura inesperada del zip" >&2
    exit 1
  fi
  mkdir -p "$(dirname "$dest")"
  rm -rf "$dest"
  mv "${top[0]}" "$dest"
  printf '%s' "$sha256" > "$dest/.pinned-sha256"
}

platform="$(prop platformPackage)"
build_tools="$(prop buildTools)"
ndk="$(prop ndk)"
install "plataforma $platform" "$(prop platformUrl)" "$(prop platformSha256)" "$dir/platforms/$platform"
install "build-tools $build_tools" "$(prop buildToolsUrl)" "$(prop buildToolsSha256)" "$dir/build-tools/$build_tools"
install "NDK $ndk" "$(prop ndkUrl)" "$(prop ndkSha256)" "$dir/ndk/$ndk"

p="$dir/platforms/$platform"
api="$(sp "$p" AndroidVersion.ApiLevel)"
[ "android-$api" = "$platform" ] || { echo "plataforma: el zip es android-$api, no $platform" >&2; exit 1; }
base="$(sp "$p" AndroidVersion.IsBaseSdk)"
[ "$base" = true ] || [ "$base" = false ] || { echo "plataforma: IsBaseSdk no válido" >&2; exit 1; }
package_xml "$p" "platforms;$platform" \
  "<type-details xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\" xsi:type=\"ns6:platformDetailsType\"><api-level>$api</api-level><codename></codename><extension-level>$(sp "$p" AndroidVersion.ExtensionLevel)</extension-level><base-extension>$base</base-extension><layoutlib api=\"$(sp "$p" Layoutlib.Api)\"/></type-details>" \
  "$(sp "$p" Pkg.Revision)" "Android SDK Platform $api"
generic='<type-details xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="ns5:genericDetailsType"/>'
b="$dir/build-tools/$build_tools"
[ "$(sp "$b" Pkg.Revision)" = "$build_tools" ] || { echo "build-tools: el zip no es la revisión $build_tools" >&2; exit 1; }
package_xml "$b" "build-tools;$build_tools" "$generic" "$build_tools" "Android SDK Build-Tools $build_tools"
n="$dir/ndk/$ndk"
[ "$(sp "$n" Pkg.Revision)" = "$ndk" ] || { echo "NDK: el zip no es la revisión $ndk" >&2; exit 1; }
package_xml "$n" "ndk;$ndk" "$generic" "$ndk" "NDK (Side by side) $ndk"

# Restos de la instalación anterior con sdkmanager (ya no se usan).
rm -rf "$dir/cmdline-tools"

test -d "$n/toolchains/llvm" || { echo "NDK $ndk incompleto" >&2; exit 1; }
echo "ANDROID_HOME=$dir"
