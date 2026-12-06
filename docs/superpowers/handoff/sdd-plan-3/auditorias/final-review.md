# Revisión final — Plan 3 (esqueleto de la app Android)

- Rama: `claude/android-antimalware-app-mzchz4`. Rango revisado: `d9a3551..6e7c83c` (30 commits).
- Fuera del rango: `56bd8d3` (solo docs: excepción nominativa del usuario para `AdguardTeam/cname-trackers`), subido mientras se hacía esta revisión. No toca código.
- Método: `requesting-code-review/code-reviewer.md` + `reviewer-rules.md`; skills `doctor-rust-phd:revisar-codigo-rust`, `ingeniero-movil-senior:desarrollo-movil-senior` y `ingeniero-movil-senior:seguridad-criptografia-movil`. Revisión de solo lectura, hecha en varias pasadas: Rust/JNI, Kotlin/Android, Gradle/licencias, CI/firma y registro de aplazados. Del `verification-metadata.xml` solo se revisó la cabecera y la política, no las 604 entradas.
- Comprobaciones hechas: no hay ningún `Co-Authored-By` en `d9a3551..56bd8d3`. CI de `46c71fa` (último commit con código; lo posterior es solo docs) en verde en `release`, `lists`, `core` y `android`, con los 3 emuladores (26, 37.0 y 37.2-ps16k) y el job reproducible. CI de `6e7c83c`/`56bd8d3` **en curso** al cerrar esta revisión. Se descargó la APK debug del run 47611567241: el manifiesto binario no tiene `INTERNET` (solo aparece `android.permission.DUMP`, que es la protección del receptor de profileinstaller, no un `uses-permission`), lleva `libkorin_jni.so` en las 3 ABIs y las 5 listas, más `manifest.json` y `manifest.sig`.

## Cumplimiento de la spec y del plan

| Requisito | Estado |
|---|---|
| Paquete `io.github.egt17baa.egtkorin`, minSdk 26, compileSdk/targetSdk 37 (37.2) | ✅ `android/sdk-versions.properties`, `app/build.gradle.kts:50-57` |
| Sin `INTERNET`, `allowBackup=false`, `dependenciesInfo` excluido, sin Play Services ni Firebase | ✅ `AndroidManifest.xml`, `build.gradle.kts:84-87`, APK de CI inspeccionada |
| 16 KB: estático (zipalign -P 16 y `LOAD` ≥ 0x4000 en todas las `.so` de las dos APK) | ✅ `android.yml` «16 KB alignment»; `release.yml` → `scripts/check_apk_native.sh` |
| 16 KB: carga real en un kernel de páginas de 16 KB | ⚠️ El job ps16k pasa, pero nadie comprueba que el invitado tenga `PAGE_SIZE == 16384` → **I1** |
| `unsafe` solo en korin-jni, con `// SAFETY:`; `catch_unwind` en cada entrada; nunca `unwrap` sobre datos Java | ✅ `korin-jni/src/lib.rs` (el único `unsafe` es `#[unsafe(no_mangle)]`) |
| `panic = "unwind"` garantizado | ✅ `compile_error!` con `cfg(panic = "abort")`, más el perfil fijado en `core/Cargo.toml` |
| Ninguna entrada aborta la app («No quiero que el motor falle») | ✅ en lo esencial: puertas de longitud antes de copiar, hash por trozos de 64 KiB, proptest y fuzz. Quedan los residuos de M1 y RUST-M4 (aplazado) |
| La UI nunca muestra «protegido» en un estado desconocido | ✅ `HomeState.shield`: `Protected` es inalcanzable hasta los Planes 4 y 5 |
| Licencias: directas Apache-2.0/MIT; licensee rechaza el resto; JUnit EPL solo en pruebas | ✅ `build.gradle.kts:409-420`. JUnit solo en `testImplementation`/androidTest; licensee lo rechazaría si llegara a `runtimeClasspath` |
| Secretos solo en entornos (`release` → v*, `lists` → main) | ✅ `release.yml:160` (`environment: release`) y `lists.yml:268-269` (`environment: lists` + comprobación de la ref) |
| Herramientas fijadas (SHA de acciones, sha256 de descargas) | ✅ en SDK/NDK/build-tools (sin sdkmanager) y en las acciones. ⚠️ Hay dos excepciones conocidas: emulador e imágenes sin fijar (aplazado 8b-M5) y `cargo-deny-action` por dentro (CI-8b-1) |
| Repositorio SHA-256 | ✅ checkout manual con `--object-format=sha256` en todos los flujos |
| Snapshot de listas verificado en build y en arranque | ✅ `fetch_snapshot.py` + `BundledLists.verify()`. Smoke test en el dispositivo: Verified con 5 listas |

## Fortalezas

- **Puente JNI ejemplar.** `entry()` tiene doble `catch_unwind`, protege también el `drop` del payload y deja ganar a una excepción Java pendiente (`throw_korin`). Las longitudes se comprueban antes de copiar (`read_bytes` con `check_len`). `JByteArrayReader` hashea con `GetByteArrayRegion` en trozos de 64 KiB, así que la memoria nativa es constante. `check_list_size` compara en `u64`, sin truncar en armv7. La feature `jvm-test` no compila para Android (`compile_error!`).
- **Pruebas de verdad:** JVM real con la `.so` del host (debug y release), proptest de `api`, objetivos de fuzz, `alloc_caps.rs` para acotar las asignaciones y smoke test en 3 emuladores, uno de ellos de 16 KB.
- **Kotlin defensivo:** `NativeLoader` cachea el fallo y no lo reintenta en bucle; `BundledLists.verify()` no lanza (atrapa incluso `OutOfMemoryError`); `readBounded` evita `readNBytes` (API 33); `MiniJson` acota la profundidad.
- **Cadena de suministro:** `verification-metadata` con sha256 y un paso que comprueba que se puede regenerar igual, wrapper validado, SDK/NDK descargados sin sdkmanager con sha256 fijado, build reproducible en dos rutas distintas, comprobación de ABIs exacta y `dependenciesInfo` fuera.
- **Firma:** separación limpia entre dry-run y release, el job `sign` es el único que ve los secretos y queda restringido por entorno, huella fijada en una constante y el commit de la etiqueta se compara con `github.sha`.

## Hallazgos

### Critical
Ninguno.

### Important

**I1 — El job ps16k no comprueba que el emulador tenga páginas de 16 KB** (aplazado Task 6 M5, prioridad del usuario)
- Ubicación: `.github/workflows/android.yml`, job `emulator`, script `smoke.sh` (unas líneas 300-315) y matriz (`37.2` / `google_apis_ps16k`).
- Problema: el único motivo de esa pata es cargar `libkorin_jni.so` en un kernel de 16 KB. Hoy pasa en verde sin comprobarlo. Si la imagen `google_apis_ps16k` cambia, si `android-emulator-runner` arranca otra imagen o si el emulador cae a 4 KB, la prueba sigue en verde sin probar nada. La alineación 16 KB es una restricción global y el usuario la marcó como prioritaria.
- Arreglo (una pasada, sin cambiar código de la app):
  1. Añadir a la matriz `page-size: "4096"` en las patas 26 y 37.0 y `page-size: "16384"` en la ps16k, y exportar `EXPECTED_PAGE_SIZE: ${{ matrix.page-size }}` al paso del emulador.
  2. En `smoke.sh`, antes de `adb install`:
     ```bash
     ps="$(adb shell getconf PAGE_SIZE | tr -d '\r')"
     echo "guest PAGE_SIZE=$ps"
     [ "$ps" = "$EXPECTED_PAGE_SIZE" ] || { echo "::error::guest PAGE_SIZE $ps, expected $EXPECTED_PAGE_SIZE"; exit 1; }
     ```
     Así queda comprobada la pata de 16 KB y también que las de 4 KB lo son.
  3. Registrar en el log la revisión de la imagen (`adb shell getprop ro.build.fingerprint`) y, en `docs/android.md`, documentar la excepción «emulador e imágenes sin fijar». Con eso queda cubierta la parte «fijar o documentar» de 8b-review Minor 5 / Task 6 M5.
- Verificación: el run de `android` en GitHub debe mostrar `guest PAGE_SIZE=16384` en la pata ps16k y `4096` en las otras dos.

### Minor

**M1 — La última red de seguridad de `HomeViewModel` solo atrapa `LinkageError`.** `ui/home/HomeViewModel.kt:40-53`. Si `verify()` o `engineStatus()` dejan escapar otro `Error` (`StackOverflowError`, `InternalError`…), la corrutina falla en un `CoroutineScope` sin `CoroutineExceptionHandler` y el handler por defecto de Android cierra la app. Hoy no hay ninguna entrada conocida que lo provoque (OOM ya se atrapa en `verify()` y la profundidad de JSON está acotada), pero la orden del usuario es absoluta. Arreglo: añadir `+ CoroutineExceptionHandler { _, _ -> }` al scope, o `catch (t: Throwable)` que vuelva a lanzar `CancellationException` y si no deje `EngineStatus.Unavailable`; con una prueba que inyecte un `Error`.

**M2 — El comentario de `data_extraction_rules.xml` es incorrecto.** `res/xml/data_extraction_rules.xml:3` dice que «nothing is included in … device-to-device transfer». Con targetSdk ≥ 31, `allowBackup=false` no desactiva la transferencia entre dispositivos, y un `<data-extraction-rules/>` vacío no excluye nada. Hoy no hay estado persistido, así que no se fuga nada. Arreglo: corregir el comentario ya; las secciones `<cloud-backup>`/`<device-transfer>` con exclusiones van en CRY-003.

**M3 — Dos instancias de `NativeLoader`.** `MainActivity.kt:21` crea una y `KorinNative.kt:10` tiene otra privada. Es inocuo (`System.loadLibrary` es idempotente), pero deja dos fuentes de verdad para «motor disponible». Arreglo: inyectar la misma instancia o exponer `KorinNative.loader`.

**M4 — Falta una comprobación automática del manifiesto fusionado.** No hay ningún paso de CI que falle si una dependencia futura añade `android.permission.INTERNET` o cambia `allowBackup`. Hoy está bien porque se comprobó a mano la APK de CI. Arreglo: en `android.yml`, `aapt2 dump permissions` / `aapt2 dump xmltree --file AndroidManifest.xml` sobre las dos APK, con un `grep` negativo de `INTERNET` y positivo de `allowBackup=false`.

**M5 — El smoke test en el dispositivo solo cubre el camino feliz.** `src/androidTest/.../EngineSmokeTest.kt`. Las entradas hostiles solo se prueban en el host. Arreglo barato: dos llamadas más en el dispositivo, una con firma alterada y otra con `nativeCheckListFile` de tamaño incorrecto; ambas deben lanzar `KorinException` y el proceso debe seguir vivo. Así queda cubierta «el motor no falla» en el ABI y el `libc` reales (Bionic, x86_64 de 16 KB).

**M6 — Ningún control automático impide publicar antes de cumplir las condiciones de la primera versión.** `release.yml`. DEP-001, CRY-004, avisos de terceros y política de privacidad son obligatorios antes de la primera `v*`, pero solo lo protege el ruleset de etiquetas y la disciplina. Arreglo (Plan 4/6): un paso en `build` que falle en modo `release` si `verification-metadata.xml` tiene `verify-signatures` a `false`.

**M7 — Las casillas del plan siguen sin marcar.** `docs/superpowers/plans/2026-12-04-plan-3-esqueleto-app-android.md`: todos los pasos están en `- [ ]` aunque `progress.md` da las 8 tareas por completas. Arreglo: marcarlas, o anotar en el plan que el registro vive en `progress.md`.

## Clasificación de los aplazados

### Antes de fusionar
| ID | Por qué |
|---|---|
| **Task 6 M5** — comprobar `getconf PAGE_SIZE == 16384` en el emulador ps16k (+ fijar o documentar las revisiones de la imagen) | Prioridad explícita del usuario. Sin ella, la prueba de carga en 16 KB, restricción global, no demuestra nada. Coste: unas 10 líneas de YAML/bash. Es **I1**. |
| CI en verde sobre la cabeza que se fusione | Los runs de `6e7c83c`/`56bd8d3` estaban en curso. El código es idéntico a `46c71fa` (verde), pero la regla exige verde en la cabeza, también tras el arreglo de I1. |

### Pueden esperar (con la condición que las ata)
| ID | Cuándo |
|---|---|
| Task 6 M1 (repro de metadata solo con caché fría), M2 (`pins()` ignora also-trust), M3 (lista de ABIs duplicada), M4 (validación del wrapper solo en `build`), M6 (frase duplicada en docs) | Plan 4, limpieza de CI. No afectan a la corrección. |
| Task 6 ⚠️ reproducibilidad entre máquinas | Plan 6 (comprobación de F-Droid). |
| Task 7 M5 (duplicación de las comprobaciones 16 KB/ABI en `android.yml`) | Plan 4. *Nota:* `release.yml` ya usa `check_apk_native.sh`. |
| Task 7 M2 / CRY-002 (entorno `release`) | **Resuelto** (`release.yml:160`). |
| Plan-wide: sdkmanager con «Android CLI» y telemetría | **Resuelto** (`scripts/android-sdk.sh` y `build-tools.sh` sin sdkmanager). |
| Task 4 M4, M5; Task 4 M6 (KORIN_BIN) | M6 **resuelto** (`core.yml:71-78`); M4/M5 aceptados. |
| Task 5 M5, M7, contraste `onGlass` / MotionTest | Planes 4 y 6 (UI). |
| DEP-001 (verify-signatures, TOFU) | **Obligatorio antes de la primera `v*` (Plan 6).** Recomendado: control automático en M6. |
| DEP-003 resto (escaneo de vulnerabilidades de Gradle) | Plan 4; antes de la primera versión. |
| DEP-005 (JUnit fuera de `releaseRuntimeClasspath`) | Puede esperar: licensee ya rechaza EPL en el classpath de ejecución. |
| DEP-006…DEP-010 | Al subir dependencias o AGP. |
| CRY-001 resto, CRY-002 resto (tag ancestro de `main`, *required reviewer*) | Antes de la primera `v*` / cuando haya más de una persona. |
| CRY-003 (`cloud-backup`/`device-transfer`) | **Antes de que el Plan 4 persista cualquier estado** (anti-retroceso). Corregir ya el comentario (M2). |
| CRY-004 (anclar el snapshot, `generated_at` futuro) | Plan 4 (actualizador), antes de la primera versión. |
| CRY-005 (clave como constante, CODEOWNERS) | Plan 4. |
| RUST-M1, M3, M4, M6, M7, M8, M9; 8a-review M2-M5 | Plan 4. RUST-M4 (longitud de `JString`) no se puede explotar hoy: las cadenas vienen de un manifiesto de ≤ 1 MiB y de una clave de ≤ 256 B. |
| CI-8b-1 (`cargo-deny-action` hace `apk add` y `curl \| tar` sin fijar) | Plan 4. Es un job sin secretos ni token de escritura que no produce artefactos, pero incumple la regla de herramientas fijadas: priorizarlo. |
| CI-8b-2, CI-8b-3; 8b-review M1, M2 | Plan 4. |
| 8b-review M5 (emulador sin fijar) | Su parte de documentación entra con I1; fijar las revisiones puede esperar. |
| Pendientes heredados del Plan 2 (trackers.json, multiclave, avisos de terceros en la app, política de privacidad, antigüedad de las listas) | Planes 4 a 6; avisos y política, antes de la primera versión. |

## Fuera de lo juzgado
- `56bd8d3` (excepción AdGuard cname-trackers): fuera del rango y solo docs. Es una decisión del usuario sobre fuentes de datos, que se integran en el Plan 4. Choca con la línea de `progress.md` «REJECTED … AdGuard cname-trackers». Conviene registrar el cambio de criterio en el registro, aunque no es un defecto del código.
- Contenido de las 604 entradas de `verification-metadata.xml`: no se revisó una por una. La regeneración en un runner limpio y el paso «metadata reproducible» sirven de control.
- Que no se reescribieron commits ya subidos: no se puede comprobar en solo lectura más allá de que `HEAD` local coincide con `origin` y la historia es lineal.
- Comportamiento en dispositivos de 32 bits reales (armv7): solo cubierto por la compilación y por la comparación en `u64`; no hay emulador armv7 en CI (aceptado en 8a).

## Veredicto

**¿Lista para fusionar? Con correcciones.**

0 Critical, 1 Important, 7 Minor. El puente Rust/JNI, la app y la CI cumplen la spec y las restricciones globales. No hay UB, ninguna entrada conocida aborta la app y los secretos están restringidos por entorno. Antes de fusionar en `main` hay que corregir **I1** (comprobar `PAGE_SIZE` en la pata ps16k, prioridad del usuario) y ver la CI en verde sobre la cabeza resultante. Los Minor y el resto de aplazados pueden ir al Plan 4. DEP-001, CRY-002 resto, CRY-004, los avisos de terceros y la política de privacidad son condición obligatoria para la primera `v*`.
