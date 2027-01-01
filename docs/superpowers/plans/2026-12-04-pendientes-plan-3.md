# Pendientes para el Plan 3 (heredados del Plan 2)

Notas que dejaron las revisiones del Plan 2 (canal de listas firmadas). Se tienen en cuenta al
escribir el Plan 3 (app Android). Los informes que se citan son papeles de trabajo y no están en el árbol.

## Requisitos de la app
- Cargar `data/trackers.json`: el núcleo no lo incrusta y sin `--trackers` la base está vacía.
- La instantánea inicial de listas de la APK se descarga de `lists-current` y se verifica; nunca se compila en el build (KFL2 usa clave aleatoria).
- Aceptar un conjunto de claves públicas de listas (rotación, ver `docs/claves.md`).
- Rechazar manifiestos con `generated_at` demasiado en el futuro (una clave comprometida podría congelar el anti-rollback).
- Mostrar la antigüedad de las listas y avisar cuando estén viejas (GitHub desactiva los flujos programados tras 60 días sin actividad; una fuente caída bloquea la actualización de todas).
- Un análisis incompleto nunca se muestra como limpio (`korin scan` sale con 3).
- Limitar el tamaño de fichero en la frontera JNI (el directorio ZIP de primer nivel ocupa ~3,4× la entrada).
- Avisos de terceros (cargo-about o similar) en la app antes de la primera versión.
- Política de privacidad redactada por el abogado digital (titular: Egt17baa).

## CI y firma
- Flujo de firma de la APK solo en tags; secretos `APK_*`; decidir la firma para F-Droid.
- ~~Fijar `actions/upload-artifact` y `actions/download-artifact` (y las acciones de `core.yml`) a SHA de commit.~~ Hecho en la Tarea 8b del Plan 3.
- Relanzar un job `publish` antiguo cuando ya hay una publicación posterior repone un manifiesto anterior (los clientes lo rechazan por anti-rollback); añadir comprobación de frescura o documentarlo.
- Un asset con subida a medias cuenta como presente en `release_state`; hoy lo cubre la recuperación manual (§1.11 de `docs/claves.md`).

## Optimización
- Los `.kfl` cambian de nombre en cada compilación (clave SipHash aleatoria), así que los clientes vuelven a descargar todas las listas de dominios cada día. Valorar una clave derivada del contenido sin perder la resistencia a HashDoS.

## Interfaz
- El selector de color de la semilla (Plan 6) debe comprobar el contraste 4,5:1 del texto que se dibuja directamente sobre las manchas (cabecera, «Disponible pronto», botón desactivado) y sobre el relleno de la pestaña seleccionada; hoy solo se verifica para la semilla por defecto.
- Cabecera con acceso a ajustes y «último análisis» en la tarjeta del escudo (spec §7): no están en el Plan 3.

## Para el Plan 4+
Hallazgos menores de la auditoría de la Tarea 8 del Plan 3 (cripto, rust, deps y revisiones 8a/8b) y de la revisión de la Tarea 8a que no se corrigieron en 8a/8b. Una línea por hallazgo: ID, fichero, arreglo propuesto.

- DEP-001 — `android/gradle/verification-metadata.xml` (`verify-signatures=false`, 604 sha256 TOFU) — activar verificación de firmas PGP con `trusted-keys` curadas (androidx, Kotlin/JetBrains, Google) o contrastar cada diff de `verification-metadata.yml` con una segunda fuente. **Obligatorio antes de la primera versión publicada (Plan 6).** **Decidido el 2027-01-01:** cada archivo sigue fijado por su SHA-256 y su firma se comprueba al añadirlo o cambiarlo, no en cada compilación (`scripts/check_dependency_signatures.py`; `docs/android.md`, «Firmas de las dependencias»); `verify-signatures` se queda en `false`.
- DEP-003 (resto) — `.github/workflows/android.yml` — escaneo de vulnerabilidades de Gradle (OWASP dependency-check u OSV-Scanner sobre `releaseRuntimeClasspath`); necesita clave de NVD o usar OSV. `cargo deny check` completo ya corre en cada push (`core.yml`).
- DEP-005 — `android/app/build.gradle.kts` (licensee) — añadir una comprobación de que JUnit (EPL-1.0, excepción solo de test) nunca aparece en `releaseRuntimeClasspath`.
- DEP-006 — `android/gradle/libs.versions.toml` — detekt 1.23.8 es antiguo frente a Kotlin 2.5.0: subir a detekt 2.x cuando sea estable.
- DEP-007 — `core/Cargo.lock`, `core/deny.toml` — duplicados `cpufeatures` 0.2/0.3 y `syn` 2/3 con `multiple-versions = "warn"`; revisar al actualizar dependencias y pasar a `deny` con `skip` explícitos.
- DEP-008 — `core/crates/korin-jni` (jni 0.22.4) — confirmar con `cargo tree --target aarch64-linux-android -e normal` que `walkdir`, `java-locator` y `libloading` no entran en la `.so`.
- DEP-009 — `android/` (classpath de build) — bcprov-jdk18on 1.80.2/1.86 solo en herramientas de AGP/lint, no en la APK; vigilar avisos de seguridad.
- DEP-010 — `android/` (classpath de build) — protobuf-java 3.25.5, guava 33.4.0-jre y httpcomponents antiguos (solo build); revisar al subir AGP.
- CRY-002 (resto) — `.github/workflows/release.yml` (job `publish`) — comprobar que el commit etiquetado es ancestro de `main` (`gh api repos/$REPO/compare/main...$SHA` = `behind`/`identical`) y, si hay más de una persona, *required reviewer* en el entorno `release`.
- CRY-001 (resto) — entorno `lists` — valorar *required reviewer* para ejecuciones manuales; los `build.rs` de las dependencias aún se ejecutan en el job `sign` antes de escribir la clave (mitigado por `--locked`, checksums de crates.io y `cargo deny`).
- CRY-003 — `android/app/src/main/res/xml/data_extraction_rules.xml` — añadir secciones `<cloud-backup>` y `<device-transfer>` con exclusiones de todos los dominios, guardar el estado anti-retroceso en `noBackupFilesDir` y una prueba que falle si faltan las secciones.
- CRY-004 — `scripts/fetch_snapshot.py`, `android/app/build.gradle.kts`, `release.yml` — anclar el snapshot de la APK con `android/lists-snapshot.lock` (`manifest_sha256`, `generated_at`), rechazar `generated_at` futuro (> 48 h) o anterior al último empaquetado, y añadir a las notas de la release el SHA-256 y `generated_at` del manifiesto empaquetado.
- CRY-005 — `AndroidAssetSource.kt`, `build.gradle.kts` (`generateListsPublicKey`) — generar la clave pública como constante Kotlin (`ListsKey.PUBLIC_HEX`) en vez de recurso `raw`, comprobar en CI que el hex de `data/keys/lists.pub` aparece en `README.md`, y `CODEOWNERS` para `data/keys/**`, `scripts/check_apk_cert.py` y `.github/workflows/**`.
- RUST-M1 — `core/crates/korin-jni/src/lib.rs` — `ErrorPolicy` propia (`ThrowKorinAndDefault`) que compruebe `exception_check` antes de lanzar y nunca devuelva `null` sin excepción; opcional `android_logger` para los `log::error!` de `jni`.
- RUST-M3 — `core/crates/korin-jni/src/api.rs`, `docs/formats.md` — exigir `publicHex` en minúsculas (`is_lower_hex(public_hex, 64)`) como `sha256Hex`, o documentar que acepta ambas cajas.
- RUST-M4 — `core/crates/korin-jni/src/lib.rs` (`read_string`) — comprobar la longitud de la cadena (`GetStringUTFLength` ≤ 64) antes de copiarla; resuelve también la frase «every native allocation small and bounded» de la sección «# Memory» (8a-review Minor 1).
- RUST-M6 — `core/.cargo/config.toml` — añadir `-Wl,--build-id=sha1` y `-Wl,-soname,libkorin_jni.so` a los triples Android; opcional `debug = "line-tables-only"` y subir la `.so` sin strip como artefacto de CI.
- RUST-M7 — `core/crates/korin-jni/src/api.rs` — mapear `ManifestError::Json(_)` a un mensaje fijo (`invalid manifest JSON`) para no mostrar en la UI texto controlado por el firmante.
- RUST-M8 (resto) — `.github/workflows/core.yml` — `fuzz-smoke` también en `push` (o en `main`), persistir el corpus con `actions/cache` por objetivo o versionar semillas, y añadir `cargo clippy --locked -p korin-jni --all-targets --features jvm-test -- -D warnings` (8a-review Minor 6).
- RUST-M9 — `core/deny.toml` — `[graph] targets` con los tres triples Android y `x86_64-unknown-linux-gnu`, `[bans] wildcards = "deny"` y `unmaintained`/`unsound` explícitos.
- 8a-review Minor 2 — `.github/workflows/android.yml` — paso negativo que pruebe el `compile_error!`: `! CARGO_PROFILE_RELEASE_PANIC=abort cargo build --locked --release -p korin-jni 2>err.txt && grep -q 'panic = "unwind"' err.txt`.
- 8a-review Minor 3 — `.github/workflows/core.yml` — ejecutar `tests/props.rs` y `tests/api.rs` de korin-jni con `usize` de 32 bits (`--target i686-unknown-linux-gnu`).
- 8a-review Minor 4 — `core/crates/korin-jni/tests/alloc_caps.rs` — comentar que `realloc` suma `new_size` a propósito (cota pesimista) y revisar el margen de `MESSAGE_ONLY = 64`.
- 8a-review Minor 5 — `core/crates/korin-jni/src/lib.rs` — corregir el comentario de `GetByteArrayRegion`: «si hay una excepción Java pendiente gana en `throw_korin`; si no, se lanza el mensaje `read error`».
- CI-8b-1 — `.github/workflows/core.yml` — `cargo-deny-action` (fijada por SHA) dentro de su Docker hace `apk update; apk add …` sin fijar y descarga el tarball de cargo-deny con `curl -L | tar` sin `-f` ni checksum; sustituir por `cargo install cargo-deny --locked --version <x>` (checksums de crates.io).
- CI-8b-2 — `.github/workflows/core.yml` (`NIGHTLY`, `CARGO_FUZZ_VERSION`) — el nightly fechado y cargo-fuzz quedan fijos: subirlos a mano de vez en cuando (p. ej. cada trimestre).
- CI-8b-3 — `.github/workflows/android.yml` — actionlint/shellcheck avisan de SC2086/SC2116 (información/estilo) en dos pasos; limpiar.
- 8b-review Minor 1 — `scripts/android-sdk.sh` — las llamadas `$(sp "$p" …)` dentro de los argumentos de `package_xml` no abortan con `set -e`: asignarlas antes a variables locales.
- 8b-review Minor 2 — `.github/workflows/lists.yml` (job `sign`) — validar la estructura del manifiesto (JSON, `format: 1`, nombres, `generated_at` no futuro) con `korin` antes de firmar, para que un job `build` comprometido no consiga firmar contenido arbitrario.
- 8b-review Minor 5 — `.github/workflows/android.yml` (jobs `emulator`) — emulador, platform-tools e imágenes sin fijar: la excepción queda documentada en `docs/android.md`, la revisión se registra en el log y `PAGE_SIZE` se comprueba (revisión final I1); fijar las revisiones puede esperar al Plan 4.

Hallazgos Minor de la revisión final del Plan 3 (M1, M2 y la parte de I1 ya corregidos):

- Final M3 — `MainActivity.kt:21`, `KorinNative.kt:10` — dos instancias de `NativeLoader`: inyectar la misma o exponer `KorinNative.loader`. Plan 4.
- Final M4 — `.github/workflows/android.yml` — `aapt2 dump permissions` y `dump xmltree` sobre las dos APK, con `grep` negativo de `INTERNET` y positivo de `allowBackup=false`. Plan 4, antes de la primera versión.
- Final M5 — `src/androidTest/.../EngineSmokeTest.kt` — entradas hostiles en el dispositivo (firma alterada, `nativeCheckListFile` de tamaño incorrecto): deben lanzar `KorinException` sin matar el proceso. Plan 4.
- Final M6 — `.github/workflows/release.yml` — fallar en modo release si `verification-metadata.xml` tiene `verify-signatures` a `false`. Antes de la primera etiqueta `v*` (Plan 6), junto a DEP-001. Desde el 2027-01-01 la puerta pide la comprobación de DEP-001 en lugar de ese valor.
- Final M7 — cerrado: las casillas sin marcar eran las del plan de ejecución del Plan 3, que salió del árbol al cerrar el Plan 5c.
- Final M1 (prueba pendiente) — `HomeViewModelTest` — añadir una prueba que inyecte un `Error` distinto de `LinkageError` en `engineVersion` (el manejador ya está añadido, sin prueba porque no se pudo ejecutar Gradle aquí). Plazo: Plan 4. Al escribirla, añadir un `Log.w` al `CoroutineExceptionHandler` vacío de `HomeViewModel`, que hoy traga la excepción sin registrarla (re-revisión final, Minor).
- Final re-revisión — resuelta: `getconf` no existe en la imagen API 26; el smoke test usa `getconf PAGE_SIZE` si imprime un número y, si no, `KernelPageSize` de `/proc/self/smaps` (× 1024); sin número, `::error::could not determine guest PAGE_SIZE` y exit 1.

- Final fix 2 (Minor) — `.github/workflows/android.yml`, smoke — si no se obtiene `PAGE_SIZE`, volcar en el `::error::` las salidas crudas de `getconf` y `smaps` para diagnosticar en CI.

## Fuentes de datos aprobadas para el Plan 4 (usuario, 2026-12-06)
Dictamen del 2026-12-06, no publicado (`docs/legal/fuentes-de-datos.md` §10.7). Antes de entrar en el manifiesto, cada una necesita su ficha en `docs/legal/fuentes-de-datos.md` y su aviso en NOTICE.
- `durablenapkin/scamblocklist` (MIT) → `phishing`, formato `hosts`; condición: restar los dominios que estén también en la NorwegianList (exclusión por fuente en `sources.json`/`fetch_sources.py`).
- `infinitytec` scams-and-phishing (MIT, incluye Snota418 MIT) → `phishing`, formato `adblock`; añadir el aviso de Snota418.
- ShadowWhisperer `Scam` (Unlicense) → `phishing`, formato `domains`.
- Cisco Talos IOCs (CC0-1.0) → `hashes`, zip con `members: "*.txt"`; solo hashes, nunca sus dominios; la descarga da 403 por el proxy de Claude: probar en Actions.
- `hoshsadiq/adblock-nocoin-list` (MIT) → `malware` (criptominería), formato `hosts`.
- `AdguardTeam/cname-trackers` (MIT; excepción nominativa del usuario 2026-12-06 a «nada se copia de AdGuard», ver spec) → `trackers`, formato `domains`; solo `combined_disguised_trackers_justdomains.txt` (~294 000 dominios, 9,4 MB: comprobar el impacto en el tamaño del APK y del manifiesto); NO `clickthroughs`, `microsites` ni `mail_trackers`. Aviso MIT «Copyright 2021 Adguard Software Ltd» en NOTICE y en la ficha legal.
- Descartadas por el usuario: ShadowWhisperer `Typo`; no se usan entonces: Volexity, WithSecure, Echap stalkerware.
- Phishing.Database: re-verificada el 2026-12-06, sigue rechazada (`docs/legal/fuentes-de-datos.md` §10.7).
