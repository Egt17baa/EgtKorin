# Tarea 12 (Plan 4) - Auditoría de dependencias (rango f08445d..HEAD)

Recuento: Critical 0, Important 2, Minor 5.

## Qué se ejecutó y qué no
- Ejecutado: `cargo-deny check` en `core/` (advisories, bans, licenses, sources: todo ok; advisory-db local fechada 2026-12-08) y en `core/fuzz` (advisories ok, bans ok, sources ok, licenses FALLA, ver DEP-12-01). Consultas a OSV (api.osv.dev) para las coordenadas Maven nuevas.
- No ejecutado: `./gradlew dependencies` ni OWASP Dependency-Check (no está configurado; no hay plugin `org.owasp.dependencycheck`). El árbol Maven se dedujo de `verification-metadata.xml` (678 componentes, 1307 artefactos). Para añadirlo: plugin `org.owasp.dependencycheck` aplicado en el módulo `app` y `./gradlew dependencyCheckAnalyze` con `NVD_API_KEY`, sobre `releaseRuntimeClasspath`.
- Búsqueda web general no disponible; la fuente de CVE/GHSA es OSV y la RustSec DB local.

## Hallazgos Important
- DEP-12-01 (Important, licencias, Rust): `libfuzzer-sys 0.4.13` es dependencia DIRECTA de `core/fuzz/Cargo.toml` y su licencia es `(MIT OR Apache-2.0) AND NCSA`. NCSA no está permitida ni para directas (solo Apache-2.0/MIT) ni para indirectas. cargo-deny lo rechaza (`licenses FAILED` en fuzz). Además el propio crate `korin-core-fuzz` figura "unlicensed" (falta `license`; el SPDX del fichero no basta). Preexistente (ya estaba en f08445d), no entra en el APK ni en release, y CI solo ejecuta `cargo deny` sobre `core/`, así que nadie lo ve. Arreglo: excepción documentada y acotada (`[[licenses.exceptions]]` en un deny.toml de fuzz con motivo) o decisión explícita del usuario sobre herramienta solo de desarrollo; añadir `license = "Apache-2.0"` a `core/fuzz/Cargo.toml`; ejecutar `cargo deny --manifest-path fuzz/Cargo.toml check` en CI.
- DEP-12-02 (Important, integridad de la cadena de suministro): `verification-metadata.xml` tiene `verify-signatures=false` y sin `trusted-keys`: los 1307 sha256 son TOFU (primera descarga). Lo cubre todo con sha256 (comprobado: 0 artefactos sin sha256, sin md5/sha1, sin `ignored-keys` ni `trusted-artifacts`), pero un artefacto comprometido en la primera resolución quedaría fijado. Es el DEP-001 del Plan 3 sin resolver; Plan 4 añade 592 líneas más (Room, DataStore, KSP, WorkManager y transitivas) de la misma forma. Arreglo: `verify-signatures=true` con `trusted-keys` para androidx/google/kotlin/jetbrains/square, o contraste del diff de `verification-metadata.yml` con una segunda fuente.

## Minor
- DEP-12-03: `guava 33.2.1-jre` (transitiva de `room-compiler`/KSP, solo classpath del procesador, no empaquetada) coincide con GHSA-xxph-c9ww-hj94 / CVE-2026-102554 (HIGH, deserialización de CompactHashMap/Set sin límite de memoria; corregida en 33.7.2). Fuente: OSV. Solo en tiempo de compilación, sin deserialización de datos no confiables: riesgo práctico nulo. Sospechoso el alcance real hasta confirmar con `./gradlew :app:dependencies --configuration releaseRuntimeClasspath` que guava no llega al APK (las dependencias de runtime de Room/WorkManager/DataStore no la incluyen).
- DEP-12-04: dependencias antiguas solo de build en el classpath de KSP/room-compiler: `commons-codec 1.15`, `sqlite-jdbc 3.41.2.2`, `kotlin-reflect 2.0.10`, `kotlin-stdlib 2.2.0`, `symbol-processing-api 2.0.10-1.0.24`, `lifecycle-livedata/service 2.6.2`, `core 1.12.0`. OSV no devuelve avisos para ellas (sin verificar con NVD). Sin impacto en el APK.
- DEP-12-05: duplicidad de versiones (kotlin-stdlib 2.2.0/2.3.20, kotlinx-coroutines 1.8.1/1.10.2, lifecycle 2.6.2/2.11.1, tracing 1.2.0/2.0.1, concurrent-futures 1.0.0/1.1.0). Normal por Gradle (se resuelve a la mayor en cada classpath); revisar en `releaseRuntimeClasspath`. Heredado del Plan 3: haze arrastra org.jetbrains.compose.* (DEP-004).
- DEP-12-06: `junit` es EPL-1.0 (no está en la lista). Permitido por la política solo para tests: confirmado que está solo en `testImplementation` (también robolectric, coroutines-test, compose ui-test-junit4), `androidTestImplementation` (test runner, ext-junit) y `debugImplementation` (`ui-test-manifest`). Nada de test en `implementation`; `ksp(room-compiler)` no se empaqueta. Falta un chequeo automático (p. ej. fallar si `junit` aparece en `releaseRuntimeClasspath`).
- DEP-12-07: Rust. `core/Cargo.lock` solo cambia `serde_json 1.0.154 -> 1.0.157` (corrige RUSTSEC-2026-0649, -0650 y -0659; parcheadas en >=1.0.157, >=1.0.157 y >=1.0.156) y registra `rustix`/`korin-core` como dependencias de `korin-jni`/`korin-cli` (rustix 1.1.6 ya estaba en el lock, solo transitiva de tempfile antes). `core/fuzz/Cargo.lock`: mismo bump más errno 0.3.15, linux-raw-sys 0.12.1, rustix 1.1.6 (MIT/Apache-2.0). cargo-deny: advisories ok en ambos lock; nada más afectado. `Cargo.toml` raíz sin cambios de dependencias.

## Tabla de dependencias nuevas o cambiadas

| Librería | Versión actual | Recomendada | CVE / motivo | Severidad | Estado | Fuente |
|---|---|---|---|---|---|---|
| androidx.room:room-runtime / room-compiler (directa) | 2.8.5 | 2.8.5 (última estable 2026-12-06 según toml) | Sin avisos. Apache-2.0 | - | OK | OSV; toml |
| androidx.datastore:datastore-preferences (directa) | 1.3.0 | igual | Sin avisos. Apache-2.0. Proto BSD-3 indirecta (permitida) | - | OK | OSV |
| androidx.work:work-runtime (directa) | 2.12.0 | igual | Sin avisos. Apache-2.0 | - | OK | OSV |
| com.google.devtools.ksp (plugin, directa) | 2.3.15 | igual | Sin avisos; build-only. Apache-2.0 | - | OK | OSV |
| androidx.lifecycle 2.11.1, concurrent-futures 1.1.0, tracing 2.0.1, sqlite 2.6.2, collection 1.5.0, core 1.12.0 | varias | igual | Sin avisos; Apache-2.0 | - | OK | OSV |
| com.squareup.okio:okio | 3.17.0 | igual | Sin avisos. Apache-2.0 | - | OK | OSV |
| org.jetbrains.kotlinx:atomicfu, kotlinx-coroutines | 0.28.0 / 1.10.2 | igual | Sin avisos. Apache-2.0 | - | OK | OSV |
| com.google.guava:guava (build) | 33.2.1-jre | >=33.7.2 | GHSA-xxph-c9ww-hj94 | Minor | Verificado en OSV; alcance sospechoso | OSV |
| org.xerial:sqlite-jdbc (build) | 3.41.2.2 | última | Sin avisos en OSV; antigua | Minor | Sin verificar en NVD | OSV |
| commons-codec (build) | 1.15 | 1.17+ | Sin avisos en OSV | Minor | Sin verificar en NVD | OSV |
| org.checkerframework:checker-qual (build) | 3.42.0 | igual | MIT (indirecta) | - | OK | verification-metadata |
| libfuzzer-sys (directa, solo fuzz) | 0.4.13 | excepción o alternativa | NCSA no permitida | Important | Incumple política | cargo-deny |
| serde_json (directa) | 1.0.157 | igual | RUSTSEC-2026-0649/-0650/-0659 corregidos | - | OK | cargo-deny, advisory-db |
| errno 0.3.15, linux-raw-sys 0.12.1, rustix 1.1.6 (fuzz, indirectas) | - | igual | MIT/Apache-2.0 | - | OK | cargo-deny |

## GitHub Actions
Todas las `uses:` de `.github/workflows` están fijadas a SHA completo con la versión en comentario (actions/cache, download/upload-artifact, setup-java, gradle wrapper-validation, android-emulator-runner, cargo-deny-action v2.1.5, dtolnay/rust-toolchain). El DEP-002 del Plan 3 queda resuelto. Nightly fijado (`nightly-2026-12-06`) y `cargo-fuzz` con `--version ... --locked`. `permissions: contents: read` en los workflows. No hay `checkout` por acción: se usa clone propio. Mantenimiento: no verificado si los SHA corresponden al último release (sin acceso a la API).

## Verification-metadata
- 678 componentes, 1307 artefactos, todos con sha256 (comprobado con script). Ver DEP-12-02 (sin firmas).

## Sin hallazgos
Sin security-crypto, SQLCipher ni librerías nativas nuevas en Plan 4. Permisos: WorkManager añade `RECEIVE_BOOT_COMPLETED`, `WAKE_LOCK` y `FOREGROUND_SERVICE` por manifest merge; el control existe en CI (`check_apk_manifest.py` contra `expected-permissions.txt`), no auditado aquí.
