#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
# Construye la APK objetivo de AppScanEndToEndTest (Plan 5a, tarea 16) desde android/e2e-target:
# javac → d8 → aapt2 link → zipalign → apksigner, con la plataforma y las build-tools fijadas en
# android/sdk-versions.properties (instaladas por scripts/android-sdk.sh) y una clave efímera creada aquí con
# keytool y borrada al terminar. javac y keytool son los del JDK. La APK no entra nunca en la de la app.
# Uso: scripts/build_e2e_target.sh <directorio-sdk> <directorio-salida>
# Deja <salida>/e2e-target.apk y <salida>/e2e-target.sha256 (64 hex en minúsculas) e imprime el SHA-256.
# Deja también e2e-target-crash.apk y e2e-target-hang.apk (Plan 5b, tarea 7), con sus .sha256: la misma APK, firmada
# con la misma clave, más una entrada vacía en la raíz llamada egtkorin-test-hook-crash o egtkorin-test-hook-hang.
# Solo el motor de la APK debug (feature test-hooks) reacciona a ese nombre, en el proceso aislado :analyzer:
# abort() o una espera sin fin. Ninguna de las tres es malware ni se ejecuta.
# Deja además e2e-decoy.apk (Plan 5b, tarea 28, CRY-017) desde android/e2e-decoy: paquete
# io.github.egt17baa.e2edecoy, sin permisos ni código, con los filtros de las pantallas del sistema que abre la app;
# WatchEndToEndTest comprueba que ninguna de ellas se resuelve a ella. Firmada con la misma clave efímera.
# Deja además e2e-writer.apk (R15) desde android/e2e-writer: paquete
# io.github.egt17baa.e2ewriter, «la otra app» de RealtimeMatrixTest: un proveedor cuyos métodos call() escriben
# archivos como lo hacen otras apps (directo, renombrado, MediaStore, DownloadManager, carpetas, ráfaga). Compilado
# contra el android.jar fijado. Firmada con la misma clave efímera; solo se instala en el emulador.
# Deja además e2e-watch.apk y e2e-watch-other.apk desde android/e2e-watch: paquetes io.github.egt17baa.e2ewatch
# y io.github.egt17baa.e2ewatch.other, las apps de AppWatchEndToEndTest: servicios que Android deja encender o elegir
# (accesibilidad, teclado, autorrelleno, lector de notificaciones, app de SMS) y que no hacen nada. Sin permisos.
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
"$bt/d8" --release --min-api 34 --lib "$jar" --output "$tmp/dex" @"$tmp/class-files"
[ -f "$tmp/dex/classes.dex" ] || { echo "d8 no produjo classes.dex" >&2; exit 1; }

"$bt/aapt2" link -I "$jar" --manifest "$src/AndroidManifest.xml" -o "$tmp/unaligned.apk"
(cd "$tmp/dex" && zip -q -X "$tmp/unaligned.apk" classes.dex)
# Clave efímera: contraseña aleatoria por variable de entorno, almacén en el temporal (se borra con él).
pass="$(head -c 24 /dev/urandom | base64 | tr -dc 'A-Za-z0-9')"
export E2E_TARGET_KS_PASS="$pass"
(umask 077 && keytool -genkeypair -keystore "$tmp/e2e.p12" -storetype PKCS12 -alias e2e \
  -keyalg EC -groupname secp256r1 -validity 1 -dname "CN=EgtKorin e2e target" \
  -storepass:env E2E_TARGET_KS_PASS -keypass:env E2E_TARGET_KS_PASS > /dev/null 2>&1) \
  || { echo "keytool no pudo crear la clave efímera" >&2; exit 1; }

# sign <apk sin alinear> <nombre de salida sin .apk>: alinea, firma, verifica y escribe el .sha256.
sign() {
  "$bt/zipalign" -P 16 -f 4 "$1" "$tmp/aligned.apk"
  "$bt/apksigner" sign --ks "$tmp/e2e.p12" --ks-key-alias e2e --ks-pass env:E2E_TARGET_KS_PASS \
    --min-sdk-version 34 --v1-signing-enabled false --v2-signing-enabled true --v3-signing-enabled true \
    --out "$out/$2.apk" "$tmp/aligned.apk"
  rm -f "$out/$2.apk.idsig" "$tmp/aligned.apk"
  "$bt/apksigner" verify --min-sdk-version 34 "$out/$2.apk"
  "$bt/zipalign" -c -P 16 4 "$out/$2.apk"
  local sha
  sha="$(sha256sum "$out/$2.apk" | cut -d' ' -f1)"
  [[ "$sha" =~ ^[0-9a-f]{64}$ ]] || { echo "SHA-256 no válido: $sha" >&2; exit 1; }
  printf '%s\n' "$sha" > "$out/$2.sha256"
}

for hook in crash hang; do
  mkdir "$tmp/$hook"
  : > "$tmp/$hook/egtkorin-test-hook-$hook"
  cp "$tmp/unaligned.apk" "$tmp/unaligned-$hook.apk"
  (cd "$tmp/$hook" && zip -q -X "$tmp/unaligned-$hook.apk" "egtkorin-test-hook-$hook")
  sign "$tmp/unaligned-$hook.apk" "e2e-target-$hook"
done
# La app que escribe: su código usa la API de Android (android.jar en el classpath, solo para compilar).
mkdir "$tmp/writer-classes" "$tmp/writer-dex"
find "$root/android/e2e-writer/src" -name '*.java' | sort > "$tmp/writer-sources"
javac -nowarn --release 11 -classpath "$jar" -d "$tmp/writer-classes" @"$tmp/writer-sources"
find "$tmp/writer-classes" -name '*.class' | sort > "$tmp/writer-class-files"
"$bt/d8" --release --min-api 34 --lib "$jar" --output "$tmp/writer-dex" @"$tmp/writer-class-files"
[ -f "$tmp/writer-dex/classes.dex" ] || { echo "d8 no produjo classes.dex (e2e-writer)" >&2; exit 1; }
"$bt/aapt2" link -I "$jar" --manifest "$root/android/e2e-writer/AndroidManifest.xml" -o "$tmp/unaligned-writer.apk"
(cd "$tmp/writer-dex" && zip -q -X "$tmp/unaligned-writer.apk" classes.dex)
sign "$tmp/unaligned-writer.apk" e2e-writer
# Las apps de AppWatchEndToEndTest: el mismo código con dos manifiestos, y el recurso que Android pide a un teclado.
mkdir "$tmp/watch-classes" "$tmp/watch-dex"
find "$root/android/e2e-watch/src" -name '*.java' | sort > "$tmp/watch-sources"
javac -nowarn --release 11 -classpath "$jar" -d "$tmp/watch-classes" @"$tmp/watch-sources"
find "$tmp/watch-classes" -name '*.class' | sort > "$tmp/watch-class-files"
"$bt/d8" --release --min-api 34 --lib "$jar" --output "$tmp/watch-dex" @"$tmp/watch-class-files"
[ -f "$tmp/watch-dex/classes.dex" ] || { echo "d8 no produjo classes.dex (e2e-watch)" >&2; exit 1; }
"$bt/aapt2" compile --dir "$root/android/e2e-watch/res" -o "$tmp/watch-res.zip"
"$bt/aapt2" link -I "$jar" --manifest "$root/android/e2e-watch/AndroidManifest.xml" \
  -o "$tmp/unaligned-watch.apk" "$tmp/watch-res.zip"
"$bt/aapt2" link -I "$jar" --manifest "$root/android/e2e-watch/other/AndroidManifest.xml" \
  -o "$tmp/unaligned-watch-other.apk"
for name in watch watch-other; do
  (cd "$tmp/watch-dex" && zip -q -X "$tmp/unaligned-$name.apk" classes.dex)
  sign "$tmp/unaligned-$name.apk" "e2e-$name"
done
# El señuelo: solo el manifiesto (hasCode="false"), sin DEX ni recursos.
"$bt/aapt2" link -I "$jar" --manifest "$root/android/e2e-decoy/AndroidManifest.xml" -o "$tmp/unaligned-decoy.apk"
sign "$tmp/unaligned-decoy.apk" e2e-decoy
sign "$tmp/unaligned.apk" e2e-target
unset E2E_TARGET_KS_PASS
cat "$out/e2e-target.sha256"
