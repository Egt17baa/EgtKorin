#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Construye la APK objetivo de AppScanEndToEndTest (Plan 5a, tarea 16) desde android/e2e-target:
# javac → d8 → aapt2 link → zipalign → apksigner, con la plataforma y las build-tools fijadas en
# android/sdk-versions.properties (instaladas por scripts/android-sdk.sh) y una clave efímera creada aquí con
# keytool y borrada al terminar. javac y keytool son los del JDK. La APK no entra nunca en la de la app.
# Uso: scripts/build_e2e_target.sh <directorio-sdk> <directorio-salida>
# Deja <salida>/e2e-target.apk y <salida>/e2e-target.sha256 (64 hex en minúsculas) e imprime el SHA-256.
set -euo pipefail

if [ "$#" -ne 2 ]; then
  echo "uso: $0 <directorio-sdk> <directorio-salida>" >&2
  exit 2
fi
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
props="$root/android/sdk-versions.properties"
src="$root/android/e2e-target"
sdk="$(cd "$1" && pwd)"
mkdir -p "$2"
out="$(cd "$2" && pwd)"

prop() {
  local v
  v="$(grep -E "^$1=" "$props" | head -n1 | cut -d= -f2-)"
  if [ -z "$v" ]; then echo "falta la clave $1 en $props" >&2; exit 1; fi
  printf '%s' "$v"
}

bt="$sdk/build-tools/$(prop buildTools)"
jar="$sdk/platforms/$(prop platformPackage)/android.jar"
for t in d8 aapt2 zipalign apksigner; do
  [ -x "$bt/$t" ] || { echo "falta $bt/$t (scripts/android-sdk.sh $1)" >&2; exit 1; }
done
[ -f "$jar" ] || { echo "falta $jar (scripts/android-sdk.sh $1)" >&2; exit 1; }
for t in javac keytool zip; do
  command -v "$t" > /dev/null || { echo "falta $t" >&2; exit 1; }
done

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/classes" "$tmp/dex"

# Solo java.lang: --release 11 basta y no depende del JDK del runner.
find "$src/src" -name '*.java' | sort > "$tmp/sources"
javac -nowarn --release 11 -d "$tmp/classes" @"$tmp/sources"
find "$tmp/classes" -name '*.class' | sort > "$tmp/class-files"
"$bt/d8" --release --min-api 26 --lib "$jar" --output "$tmp/dex" @"$tmp/class-files"
[ -f "$tmp/dex/classes.dex" ] || { echo "d8 no produjo classes.dex" >&2; exit 1; }

"$bt/aapt2" link -I "$jar" --manifest "$src/AndroidManifest.xml" -o "$tmp/unaligned.apk"
(cd "$tmp/dex" && zip -q -X "$tmp/unaligned.apk" classes.dex)
"$bt/zipalign" -P 16 -f 4 "$tmp/unaligned.apk" "$tmp/aligned.apk"

# Clave efímera: contraseña aleatoria por variable de entorno, almacén en el temporal (se borra con él).
pass="$(head -c 24 /dev/urandom | base64 | tr -dc 'A-Za-z0-9')"
export E2E_TARGET_KS_PASS="$pass"
(umask 077 && keytool -genkeypair -keystore "$tmp/e2e.p12" -storetype PKCS12 -alias e2e \
  -keyalg EC -groupname secp256r1 -validity 1 -dname "CN=EgtKorin e2e target" \
  -storepass:env E2E_TARGET_KS_PASS -keypass:env E2E_TARGET_KS_PASS > /dev/null 2>&1) \
  || { echo "keytool no pudo crear la clave efímera" >&2; exit 1; }
"$bt/apksigner" sign --ks "$tmp/e2e.p12" --ks-key-alias e2e --ks-pass env:E2E_TARGET_KS_PASS \
  --min-sdk-version 26 --v1-signing-enabled false --v2-signing-enabled true --v3-signing-enabled true \
  --out "$out/e2e-target.apk" "$tmp/aligned.apk"
unset E2E_TARGET_KS_PASS
rm -f "$out/e2e-target.apk.idsig"
"$bt/apksigner" verify --min-sdk-version 26 "$out/e2e-target.apk"
"$bt/zipalign" -c -P 16 4 "$out/e2e-target.apk"

sha="$(sha256sum "$out/e2e-target.apk" | cut -d' ' -f1)"
[[ "$sha" =~ ^[0-9a-f]{64}$ ]] || { echo "SHA-256 no válido: $sha" >&2; exit 1; }
printf '%s\n' "$sha" > "$out/e2e-target.sha256"
echo "$sha"
