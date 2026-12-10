# Plan 5a — Antivirus de apps · Plan de implementación

> **Para agentes:** SUB-SKILL OBLIGATORIA: `superpowers:subagent-driven-development` (elegida por el
> usuario como método permanente). Pasos con casillas (`- [ ]`).

**Objetivo:** que el módulo «Apps» deje de decir «Disponible pronto» y sea un antivirus real de las apps
instaladas: «Malware conocido» por SHA-256 exacto, riesgo bajo/medio/alto explicado, rastreadores por
app, avisos al momento, y nada mostrado como limpio si no se pudo analizar.

**Arquitectura:** enfoque A del diseño. Rust (`korin-core::scan::app`, nuevo) lee cada APK **desde su
ruta**, con límites: SHA-256 de cada archivo y rastreadores en los DEX; `korin-jni` lo expone con un
registro de contextos de análisis, como el del filtro. Kotlin (paquete nuevo `apps/`) reúne los hechos de
Android, puntúa con una función pura, guarda en Room y avisa; lo orquesta una cola en serie movida por un
receptor dinámico (con la VPN activa), WorkManager y la apertura de la app.

**Tecnología:** Rust 1.100.1 (`korin-core`, `korin-jni`, `core/fuzz`), Kotlin 2.5 + Compose, AGP 9.5,
Room 2.8.5, DataStore 1.3.0, WorkManager 2.12.0, GitHub Actions. **Sin dependencias nuevas.**

**Spec:** `docs/superpowers/specs/2026-12-08-plan-5a-antivirus-de-apps-design.md` (aprobada 2026-12-08,
§11 bis incluido), que concreta `docs/superpowers/specs/2026-12-04-egtkorin-v1-design.md` (§5, §8.1, §9,
§10). Deuda: `docs/superpowers/plans/2026-12-08-pendientes-plan-4.md`. Quien ejecute una tarea lee
también la sección de la spec que cita.

## Restricciones globales

- Idioma de trabajo y documentos: español. Código, identificadores y commits: inglés.
- Rust con el Doctor Rust (`doctor-rust-phd:doctor-rust` + `unsafe-ffi`, `rust-movil`,
  `seguridad-cripto-rust`, `rendimiento` según toque). Kotlin/Android/CI con
  `ingeniero-movil-senior:desarrollo-movil-senior`; intents, permisos y notificaciones con acciones
  también con `ingeniero-movil-senior:seguridad-criptografia-movil`.
- **Licencias:** dependencias directas solo Apache-2.0 o MIT. **No se prevé ninguna dependencia nueva**
  (ni cargo ni Gradle); cualquiera necesita la aprobación del usuario y pasa por
  `abogado-digital:propiedad-intelectual-ia`. `cargo deny check` (workspace y `core/fuzz`) y licensee en verde.
- **Datos:** solo `hashes` (ESET `malware-ioc` + Cisco Talos, ya aprobada) y `data/trackers.json` (propia,
  Apache-2.0). Exodus Privacy **rechazada** (ODbL). Ante la duda, se rechaza.
- **Muestras:** solo APK/ZIP/DEX fabricados por el proyecto y la cadena EICAR. **Nunca malware real.**
- `unsafe` **solo** en `core/crates/korin-jni`, con `// SAFETY:`; `#![forbid(unsafe_code)]` sigue en
  `korin-core` y `korin-cli`.
- **Ningún pánico cruza JNI:** cada punto de entrada nuevo pasa por `entry` (`ThrowKorinAndDefault`);
  `panic = "unwind"`; errores como `KorinException(String)`.
- **Nada bloquea el hilo principal:** llamadas nativas, `PackageManager` y Room en `Dispatchers.IO` o en
  un worker; `onReceive` solo entrega el evento y vuelve.
- **Cada devolución de llamada contiene sus excepciones** (receptores, workers, colectores de `Flow`,
  `NetworkCallback`): se registra con `safeLog` y el proceso sigue.
- **Un análisis incompleto nunca se muestra como limpio:** sin hash de algún archivo, sin lista `hashes`,
  error del motor o app ilegible ⇒ «No se pudo analizar» con el motivo; DEX ilegible o límite en la fase
  de rastreadores ⇒ «Análisis incompleto».
- **Textos (spec §4):** ningún texto `apps_*` dice «virus», «maliciosa/malicious», «limpia/clean» ni
  «segura/safe». Solo un hash exacto dice «Malware conocido», con el texto fijo «Uno de sus archivos
  coincide con una muestra de la lista de malware conocido (fuentes: ESET y Cisco Talos)» / «One of its
  files matches a sample in the known-malware list (sources: ESET and Cisco Talos)». Nunca una familia.
  Nunca «tu móvil no está rooteado». El abogado digital revisa los textos (Tarea 17) antes de cerrar.

> **Nota (2026-12-10): los textos fijos cambiaron.** El código dice «Coincidencia con malware conocido: <app>» y
> «Uno de sus archivos coincide con una muestra de la lista de malware conocido (fuentes de la lista: ESET y Cisco
> Talos)» (`values-es/strings.xml`: `apps_alert_malware_title`, `apps_known_malware_match`; el inglés, en
> `values/strings.xml`: «(list sources: ESET and Cisco Talos)»), no «Malware conocido» ni «(fuentes: ESET y Cisco
> Talos)». Lo decidió la ronda 17c-C (`56d879e`, `director-decisions-8.md`, dictamen legal de 2026-12-09).

- **Commits:** mensaje en inglés **sin ninguna línea de atribución** (ni `Co-Authored-By` ni
  `Claude-Session`). Nunca reescribir lo subido (`--amend`, rebase, `--force`).
- **Quien implementa nunca hace push**; lo hace el controlador. Ninguna PR sin que el usuario la pida.
- **Verificación Rust:** `cd core && cargo fmt --check && cargo clippy --all-targets --all-features --
  -D warnings && cargo test --all-features`, y `cargo deny check` (también con `--manifest-path
  core/fuzz/Cargo.toml`). La feature `jvm-test` es solo del host.
- **Verificación Kotlin:** sin Gradle local (Maven Central responde 429). En local, lo que no dependa de
  Android: `kotlinc` + JUnit contra `android.jar`, ktlint 1.8.0 y detekt 1.23.8. En CI: `./gradlew
  :app:assembleDebug :app:assembleRelease :app:testDebugUnitTest :app:lintDebug detekt ktlintCheck
  :app:licensee`, Robolectric y los emuladores (26, 37.0, 37.2-16k). El informe separa lo verificado en
  local de lo que queda para CI.
- Checks obligatorios con el mismo nombre: `core`, `scripts`, `fuzz-smoke`, `build`, `reproducible`,
  `emulator (26, google_apis)`, `emulator (37.0, google_apis)`, `emulator (37.2, google_apis_ps16k)`.
- minSdk 26, targetSdk 37. Todo fichero nuevo empieza con la cabecera SPDX Apache-2.0.
- **Permisos nuevos (release y prueba), y ninguno más:** `QUERY_ALL_PACKAGES` (ver todas las apps en
  Android 11+) y `REQUEST_DELETE_PACKAGES` (sin él, `ACTION_DELETE` no abre el diálogo con targetSdk ≥ 28).
- **Límites del análisis (Rust):** ≤ **64 rutas** por app, absolutas y ≤ 4096 bytes; archivo hasheado
  ≤ **4 GiB**; DEX descomprimido ≤ **64 MiB** cada uno y ≤ **512 MiB** por app; ≤ **65 535** entradas en el
  directorio central; ratio ≤ **100**; **90 s** por app; `trackersJson` ≤ **1 MiB**; `nativeMatchHashes`
  ≤ **200 000** hashes de 32 bytes; ≤ **4** contextos de análisis abiertos.
- EgtKorin no se analiza a sí misma (`context.packageName`). Solo el usuario y el perfil actuales.

## Puntos de revisión (entradas que la spec no nombra pero morderán al usuario)

1. **Juegos con splits de varios GB:** se hashea todo en streaming con memoria constante y la fase de DEX
   respeta sus topes; el APK nunca se carga entero, ni en Java ni en Rust. → Tarea 2,
   `large_file_hashed_with_constant_memory` (asignador contador de `korin-jni`), y Tarea 1,
   `dex_over_cap_is_partial_not_clean`.
2. **App actualizada o desinstalada a mitad de análisis** (el archivo desaparece entre `PackageManager` y
   la llamada nativa): no queda un «No se pudo analizar» de una app que ya no existe ni se cierra nada.
   → Tarea 10, `package_removed_during_scan_is_dropped`.
3. **Proceso matado o reinicio a mitad del análisis inicial:** al reanudar se saltan las apps ya guardadas
   sin cambios. → Tarea 11, `full_scan_resumes_skipping_unchanged`.
4. **Android 12+ niega el primer plano al worker** (arrancado en segundo plano tras un reinicio): el
   análisis sigue sin notificación de progreso y se vuelve a encolar si no acaba. → Tarea 11,
   `foreground_refused_scan_continues_and_requeues`.
5. **La misma app reaparece con otra firma** (reempaquetada) tras «Confío en esta app»: la confianza se
   pierde y vuelve el aviso de riesgo alto. → Tarea 10, `trust_lost_when_signer_changes`.

---

### Task 1: Análisis de una app instalada desde sus rutas (`korin-core::scan::app`)

**Spec:** §2.1, §4 (APK hostil), §7 «Rust», §11 bis (`hashes` sin metadatos), §12. Skills: Doctor Rust
(`doctor-rust`, `seguridad-cripto-rust`, `rendimiento`).

**Ficheros:**
- Crear: `core/crates/korin-core/src/scan/app.rs`. Test: `core/crates/korin-core/tests/app_scan.rs`
  (APK fabricados en la prueba con el crate `zip`, ya dependencia; sin asignador contador: `unsafe` está
  prohibido en `korin-core`), `…/tests/trackers.rs` (ya existe: se modifica).
- Modificar: `…/scan/mod.rs` (reexportar); `…/scan/archive.rs` (la comprobación del registro de fin de
  directorio y del número de entradas declarado pasa a `pub(crate)` sobre `Read + Seek`);
  `…/scan/rules.rs` (`is_classes_dex` → `pub(crate)`); `…/scan/trackers.rs` (tabla de prefijos ordenada
  con búsqueda binaria, mismo resultado); `docs/formats.md` (incluye la divergencia de `AppLimits` con
  `scan::Limits`, ver más abajo).

**Interfaces (Produces):**
```rust
pub struct AppLimits { pub max_file_bytes: u64 /* 4 GiB */, pub max_dex_bytes: u64 /* 64 MiB */,
    pub max_total_dex_bytes: u64 /* 512 MiB */, pub max_entries: u32 /* 65_535 */,
    pub max_ratio: u64 /* Limits::default().max_ratio */, pub max_duration: std::time::Duration /* 90 s */ }
impl Default for AppLimits;
pub enum ScanIssue { Unreadable, TooLarge, NotZip, ZipLimit, Ambiguous, DexInvalid, DexTooLarge, Ratio, TimeLimit }
impl ScanIssue { pub fn code(self) -> &'static str } // "unreadable", "too_large", "not_zip", "zip_limit",
                                                    // "ambiguous", "dex_invalid", "dex_too_large", "ratio", "time_limit"
pub struct FileResult { pub sha256: Option<Sha256>, pub size: u64, pub known: bool, pub issue: Option<ScanIssue> }
pub struct AppScan { pub files: Vec<FileResult> /* orden de `paths` */, pub trackers: Vec<String> /* ordenados, únicos */,
                     pub tracker_issues: Vec<ScanIssue> /* vacía ⇒ rastreadores completos */ }
pub fn scan_app_files(paths: &[&Path], hashes: Option<&HashSet256>, trackers: &TrackerDb, limits: &AppLimits,
                      detect_trackers: bool) -> AppScan; // false = solo hashes: no se abre el ZIP ni se lee ningún DEX
```
`AppLimits` **no** reutiliza `scan::Limits` (la spec §7 dice que salen de sus constantes): solo `max_ratio`
sale de `Limits::default()`; el resto (4 GiB por archivo, 64 MiB y 512 MiB de DEX, 65 535 entradas, 90 s)
son propios del análisis de apps, y `docs/formats.md` documenta la divergencia con `Limits`.
Comportamiento fijado. (1) Por archivo, SHA-256 en streaming (trozos de 64 KiB, plazo comprobado entre
trozos): más de `max_file_bytes` ⇒ `TooLarge`; error de E/S ⇒ `Unreadable`; plazo ⇒ `TimeLimit`; los
tres sin hash. `known = hashes.contains(sha)`; sin `hashes`, `false`. (2) Con `detect_trackers == true`, el mismo archivo como ZIP
**desde disco** (`zip::ZipArchive` sobre `BufReader<File>`) solo tras la comprobación previa del fin de
directorio y de las entradas declaradas; solo se descomprimen los `classes*.dex` de primer nivel, con
`take(max_dex_bytes + 1)` y ratio frente al tamaño comprimido declarado (que debe caber en el archivo);
nombres repetidos ⇒ `Ambiguous`. Un split sin DEX no es un problema. Un DEX a la vez en memoria
(`dex_type_names` ⇒ `TrackerDb::detect`). Un fallo de esta fase va a `tracker_issues` y nunca borra el
hash. Con `detect_trackers == false` (apps del sistema sin análisis completo) esta fase no
se ejecuta: `trackers` y `tracker_issues` salen vacíos y el DEX no se lee. Sin pánico con ninguna entrada.

- [ ] **Paso 1: Pruebas que fallan** (`tests/app_scan.rs`): `base_and_split_hashes_in_path_order`,
  `known_hash_in_split_marks_only_that_file`, `no_hash_set_never_marks_known`,
  `trackers_found_in_all_dex_of_base_and_splits` (prefijo `Lio/github/egt17baa/fake/`),
  `split_without_dex_is_not_an_issue`, `missing_file_is_unreadable_without_hash`,
  `file_over_max_is_too_large_without_hash` (tope de 1 KiB en la prueba),
  `dex_over_cap_is_partial_not_clean` (hash presente, `tracker_issues ==
  [DexTooLarge]`), `invalid_dex_is_partial_keeps_hash` (DEX corrupto ⇒ `tracker_issues == [DexInvalid]`,
  hash presente), `hash_only_mode_does_not_read_dex` (con `detect_trackers == false` y un DEX corrupto o
  sobredimensionado: hash presente, `trackers` y `tracker_issues` vacíos), `zip_bomb_dex_hits_ratio`, `declared_entries_over_cap_is_zip_limit_before_parsing`,
  `duplicate_dex_name_is_ambiguous`, `not_a_zip_keeps_hash`, `deadline_stops_with_time_limit`.
- [ ] **Paso 2: Rendimiento** (`tests/trackers.rs`): `detect_equals_linear_reference` (proptest frente al
  algoritmo actual) y `detect_100_sigs_65535_names_under_50ms` (`#[ignore]`; en CI con `--release -- --ignored`).
- [ ] **Paso 3: Implementar** y documentar en `docs/formats.md`.
- [ ] **Paso 4: Verificar** las puertas Rust.
- [ ] **Paso 5: Commit** `feat(core): bounded on-disk scan of an installed app's APK files`.

---

### Task 2: API JNI de análisis y fuzzing

**Spec:** §7 «Rust» (`nativeScanApp`, `nativeMatchHashes`, errores parciales, límites en Rust, nada del
APK pasa por Java); pendientes M7 de la revisión final (`nativeCheckListFile` por ruta) y M10
(`is_instance_of`). Skills: Doctor Rust (`unsafe-ffi`, `rust-movil`).

**Ficheros:** `core/crates/korin-jni/src/{lib.rs,api.rs}`, `…/tests/{api.rs,props.rs,jvm.rs,alloc_caps.rs}` +
`tests/java`, `core/fuzz/Cargo.toml`, `core/fuzz/fuzz_targets/jni_scan_app.rs` (nuevo),
`.github/workflows/core.yml` (lista de `fuzz-smoke`), `android/…/core/KorinNative.kt`,
`…/core/KorinNativeApi.kt`, los dobles que implementan la interfaz (`test/…/core/NoFilterNative.kt`,
`test/…/lists/ListsTestSupport.kt`, `test/…/lists/BundledListsTest.kt`, `test/…/filter/FilterTestSupport.kt`),
`docs/formats.md` (§ «Interfaz JNI» y § nueva «Análisis de apps»).

**Interfaces (Produces, `KorinNativeApi`):**
```kotlin
fun nativeScanOpen(trackersJson: String, hashesPath: String?): Long        // id > 0; valida trackers.json, carga KHS1 (≤ 64 MiB)
fun nativeScanApp(scan: Long, paths: Array<String>, fullAnalysis: Boolean): String // JSON de abajo; false = solo hashes
fun nativeMatchHashes(scan: Long, hashes: Array<ByteArray>): BooleanArray // mismo orden
fun nativeScanClose(scan: Long)                                           // idempotente para un id conocido
fun nativeCheckListFileAt(sha256Hex: String, size: Long, path: String)    // como nativeCheckListFile, en streaming desde la ruta
```
Firmas JNI: `(Ljava/lang/String;Ljava/lang/String;)J`, `(J[Ljava/lang/String;Z)Ljava/lang/String;`,
`(J[[B)[Z`, `(J)V`, `(Ljava/lang/String;JLjava/lang/String;)V`. Salida de `nativeScanApp`:
`{"hashes":true,"files":[{"sha256":"<64 hex>"|null,"size":n,"known":false,"issue":null|"<code>"}],"trackers":["id"],"tracker_issues":["<code>"]}`.
Errores fijos: `need 1 to 64 paths`, `path must be absolute`, `path too long`, `unknown scan handle`,
`too many scan contexts`, `trackersJson larger than 1 MiB`, `invalid trackers: …` (texto de
`TrackerDbError`, ≤ 200 caracteres), `scan has no hash list`, `hash must be 32 bytes`, `too many hashes`.
El registro guarda `Arc` del contexto y lo usa **fuera** del cerrojo. Cada elemento de `paths` pasa
`is_instance_of(java/lang/String)` antes de `read_string` (M10).

`fullAnalysis == false` llega a `scan_app_files` como `detect_trackers = false`.

- [ ] **Paso 1: Pruebas que fallan:** `scan_open_rejects_bad_license`,
  `scan_open_without_hashes_reports_hashes_false`, `scan_app_json_shape`, `scan_app_hash_only_skips_trackers` (`fullAnalysis=false` con un DEX fabricado con rastreador:
  `trackers` vacío), `large_file_hashed_with_constant_memory` (en `tests/alloc_caps.rs`, con el asignador
  contador ya existente de `korin-jni`: archivo disperso de 300 MiB por `api::scan_app`, pico < 8 MiB),
  `scan_app_rejects_65_paths`,
  `scan_app_rejects_relative_path`, `scan_app_unknown_handle_throws`, `scan_close_twice_is_ok`,
  `fifth_context_is_refused`, `match_hashes_order_and_values`, `match_hashes_rejects_31_byte_hash`,
  `match_hashes_without_list_throws`, `check_list_file_at_matches_check_list_file` (mismos casos y
  mensajes); en la JVM real `scan_app_over_jni_on_fabricated_apk` y
  `non_string_path_element_throws_korin_exception`.
- [ ] **Paso 2: Implementar** `api::{scan_open, scan_app, match_hashes, scan_close, check_list_path}` y los
  puntos de entrada; actualizar `KorinNative.kt`, `KorinNativeApi.kt` (KDoc: fuera del hilo principal),
  los dobles y `docs/formats.md`.
- [ ] **Paso 3: Propiedades y fuzzing:** `paths` y `trackersJson` arbitrarios sin pánico (`props.rs`);
  objetivo `jni_scan_app` (bytes a un temporal, `api::scan_app` con `fullAnalysis` alternado y un `trackers.json` mínimo y un KHS1
  de un hash) en `core/fuzz/Cargo.toml` y en `fuzz-smoke`.
- [ ] **Paso 4: Verificar** puertas Rust + `cargo test -p korin-jni --features jvm-test`; Kotlin local.
- [ ] **Paso 5: Commit** `feat(jni): app scan contexts, hash re-matching and path-based list checks`.

---

### Task 3: `trackers.json` en los assets de la APK

**Spec:** §7 («viaja en los assets… se valida al cargarla»). Skills: `desarrollo-movil-senior`.

**Ficheros:** `android/app/build.gradle.kts` (tarea `CopyTrackers` como `CopyNeverBlock`, registrada en
`onVariants`); crear `…/egtkorin/apps/TrackerSignatures.kt`; `scripts/test_data_files.py`;
`.github/workflows/android.yml` (job `build`); `docs/android.md` (§ nueva «Antivirus de apps (Plan 5a)»);
`AppGraph.kt` (`trackerSignatures`, ver la interfaz). Test: `test/…/apps/TrackerSignaturesTest.kt`.

**Interfaces (Produces):**
```kotlin
class TrackerSignatures(private val open: () -> InputStream) { // AppGraph: { assets.open("trackers.json") }
    fun json(): String                // leído una vez, ≤ 1 MiB con readBounded; IOException si falta o sobra
    fun names(): Map<String, String>  // id -> name, para la ficha (MiniJson)
}
```
`AssetSource` no sirve (solo lee bajo `lists/`). La validación de formato y licencia la hace Rust en
`nativeScanOpen`: un `trackers.json` inválido es error del motor ⇒ «No se pudo analizar».

- [ ] **Paso 1: Pruebas que fallan:** `asset_is_read_once_and_bounded`, `missing_asset_throws`,
  `names_maps_ids`; Python `test_trackers_json_license_and_ids` (`format` 1, `Apache-2.0`, ids únicos
  `[a-z0-9-]`, prefijos `L…/`); en el job `build`, `unzip -p` de la APK release comparado con `cmp` con
  `data/trackers.json`.
- [ ] **Paso 2: Implementar.**
- [ ] **Paso 3: Verificar** en local (kotlinc + JUnit, `python3 -m unittest scripts/test_data_files.py`) y CI.
- [ ] **Paso 4: Commit** `feat(app): ship the project's tracker signatures as an APK asset`.

---

### Task 4: Ampliar `data/trackers.json` a 60–100 firmas (puerta legal)

**Spec:** §2.6, §11 bis «Rastreadores»; `docs/legal/fuentes-de-datos.md`. Skills:
`abogado-digital:propiedad-intelectual-ia` (obligatoria **antes** de añadir firmas).

**Ficheros:** crear `docs/legal/dictamenes/2026-12-08-firmas-de-rastreadores.md` y
`docs/legal/firmas-de-rastreadores.md` (procedencia: por cada `id`, la documentación pública del propio
fabricante del SDK usada); modificar `data/trackers.json`, `docs/legal/fuentes-de-datos.md` (ficha),
`NOTICE` si el dictamen lo pide, `core/crates/korin-core/tests/trackers.rs`, `scripts/test_data_files.py`.

**Interfaces:** formato 1 sin cambios; categorías `ads`, `analytics`, `crash`, `marketing`.

- [ ] **Paso 1: Dictamen (puerta).** Criterio: prefijos de paquete como hechos técnicos públicos,
  redactados por el proyecto desde la documentación de cada fabricante; **prohibido** consultar o extraer
  bases de terceros (Exodus Privacy: ODbL y derecho *sui generis* sobre bases de datos); nombres
  comerciales solo para identificar. Sin dictamen favorable no hay Paso 3, y **el controlador no fusiona
  la tarea** sin ese dictamen en el repositorio.
- [ ] **Paso 2: Pruebas que fallan:** `bundled_db_has_60_to_100_signatures` (**sustituye** a
  `bundled_db_has_eleven_sdks` de `tests/trackers.rs`, que se borra; la nueva conserva la comprobación de
  que siguen presentes los 11 `id` originales),
  `no_prefix_is_shorter_than_two_segments`, `no_prefix_covers_platform_namespaces` (`Landroid/`,
  `Landroidx/`, `Ljava/`, `Lkotlin/`, `Lcom/google/android/gms/common/`),
  `no_prefix_shadows_another_trackers_prefix`, `every_id_has_provenance` (Python).
- [ ] **Paso 3: Ampliar** (SDK de publicidad, analítica, marketing y errores más extendidos; las 11
  actuales conservan su `id`).
- [ ] **Paso 4: Verificar** puertas Rust y `scripts/`.
- [ ] **Paso 5: Commit** `feat(data): expand the project's tracker signatures after legal review`.

---

### Task 5: Room (`AppScanResult`, `TrustedApp`), migración y ajustes del módulo

**Spec:** §7 «Room», §2.2, §2.5, §11 bis. Decisión de §12: **migración 1→2 escrita a mano y probada**;
`exportSchema` sigue en `false` y M9 sigue en el Plan 6 (el JSON de la versión 1 solo se generaría con
Gradle en CI, y `room-testing` sería una dependencia nueva). Nunca `fallbackToDestructiveMigration`
(borraría las excepciones del usuario).

**Ficheros:** crear `data/{AppScanEntities,AppScanDao,TrustedAppDao,Migrations,ScanConverters}.kt` y
`apps/ScanCursorStore.kt`; modificar `data/AppDatabase.kt` (versión 2, `addMigrations(MIGRATION_1_2)`),
`settings/{Settings,SettingsRepository}.kt`, `AppGraph.kt`. Test: `test/…/data/{AppScanDaoTest,MigrationTest}.kt`,
`test/…/settings/SettingsRepositoryTest.kt`, `test/…/apps/ScanCursorStoreTest.kt`.

**Interfaces (Produces):**
```kotlin
enum class ScanStatus { COMPLETE, PARTIAL, FAILED }
enum class AppVerdict { KNOWN_MALWARE, HIGH, MEDIUM, LOW, NOT_RATED /* sistema: solo hashes */, UNSCANNED }
enum class ScanFailure { ENGINE_UNAVAILABLE, NO_HASH_LIST, PACKAGE_UNREADABLE, FILE_UNREADABLE, FILE_TOO_LARGE, TIME_LIMIT, ENGINE_ERROR }
data class ScannedFile(val name: String /* "base.apk" o el split */, val sha256: String?, val known: Boolean, val issue: String?)
@Entity(tableName = "app_scan_results") data class AppScanResultEntity(@PrimaryKey val packageName: String,
    val label: String, val versionName: String?, val versionCode: Long, val lastUpdateTime: Long,
    val pathsKey: String /* rutas unidas con '\n' */, val files: List<ScannedFile>, val system: Boolean,
    val fullAnalysis: Boolean, val status: ScanStatus, val failure: ScanFailure?, val verdict: AppVerdict,
    val reasons: List<String> /* RiskReason.name */, val trackers: List<String>, val trackerIssues: List<String>,
    val signingDigest: String?, val hashesListAtUnix: Long? /* generated_at de la lista usada */, val scannedAtMs: Long)
@Entity(tableName = "trusted_apps") data class TrustedAppEntity(@PrimaryKey val packageName: String, val signingDigest: String, val addedMs: Long)
interface AppScanDao { fun observeAll(): Flow<List<AppScanResultEntity>>; fun observe(packageName: String): Flow<AppScanResultEntity?>
    suspend fun get(packageName: String): AppScanResultEntity?; suspend fun all(): List<AppScanResultEntity>
    suspend fun upsert(r: AppScanResultEntity); suspend fun delete(packageNames: List<String>)
    suspend fun staleHashes(currentAtUnix: Long): List<AppScanResultEntity> } // hashesListAtUnix null o menor; retirada en la Tarea 15: sin uso
interface TrustedAppDao { fun observeAll(): Flow<List<TrustedAppEntity>>; suspend fun get(packageName: String): TrustedAppEntity?
    suspend fun trust(e: TrustedAppEntity); suspend fun untrust(packageName: String) }
val MIGRATION_1_2: Migration
// Settings: + appScanEnabled: Boolean = false, + scanSystemApps: Boolean = false
data class ScanCursor(val sequence: Int? = null, val bootCount: Int? = null, val initialScanDoneMs: Long? = null, val lastFullReconcileMs: Long? = null)
interface ScanCursorStore { val cursor: Flow<ScanCursor>; suspend fun update(transform: (ScanCursor) -> ScanCursor) } // DataStore "app_scan"
// AppDatabase: + appScans(): AppScanDao, + trustedApps(): TrustedAppDao. AppGraph: + scanCursor: ScanCursorStore
```
`ScanConverters` guarda las listas como JSON con `org.json` (de Android). DataStore `app_scan` con
`ReplaceFileCorruptionHandler`, como `settings`.

- [ ] **Paso 1: Pruebas que fallan** (Robolectric): `migration_1_2_keeps_block_log_and_allowlist` (SQLite
  versión 1 creado con el DDL exacto de Room 2.8.5 para `block_events`, `index_block_events_timeMs` y
  `allowed_domains`; filas insertadas; `AppDatabase.build` las vuelve a leer y Room valida el esquema),
  `migration_1_2_creates_empty_scan_tables`, `upsert_replaces_by_package`, `delete_removes_only_named`,
  `stale_hashes_selects_null_and_older`, `files_and_reasons_roundtrip`, `trust_untrust`,
  `settings_defaults_scan_off_and_no_system_apps`, `settings_scan_flags_persist`,
  `scan_cursor_corrupt_file_falls_back_to_empty`.
- [ ] **Paso 2: Implementar.**
- [ ] **Paso 3: Verificar** en CI (Room y Robolectric no corren en local).
- [ ] **Paso 4: Commit** `feat(app): app scan results, trusted apps and a hand-written schema migration`.

---

### Task 6: Detección de root (`RootSignals`)

**Spec:** §6, §2.2, §4 («Afirmar tu móvil no está rooteado»). Skills: `seguridad-criptografia-movil`.

**Ficheros:** crear `apps/RootSignals.kt`; modificar `docs/android.md` (procedencia de los cuatro
paquetes de `ROOT_MANAGERS`); test `test/…/apps/RootSignalsTest.kt`.

**Interfaces (Produces):**
```kotlin
enum class RootSignal { SU_BINARY, ROOT_MANAGER, TEST_KEYS, DEBUGGABLE_BUILD }
class RootSignals(fileExists: (String) -> Boolean, isInstalled: (String) -> Boolean,
                  buildTags: () -> String?, systemProperty: (String) -> String?) { fun check(): Set<RootSignal> } // vacío = no se dice nada
val SU_PATHS = listOf("/system/bin/su", "/system/xbin/su", "/sbin/su", "/vendor/bin/su", "/su/bin/su", "/data/local/xbin/su", "/data/local/bin/su")
val ROOT_MANAGERS = listOf("com.topjohnwu.magisk", "me.weishu.kernelsu", "me.bmax.apatch", "eu.chainfire.supersu")
fun androidRootSignals(context: Context): RootSignals
```
Nunca se ejecuta `su`. `DEBUGGABLE_BUILD` = `ro.debuggable == "1"` o `ro.secure == "0"`, leídos con
`ProcessBuilder("/system/bin/getprop", name)` (tope 1 s y 128 bytes, fuera del hilo principal);
cualquier fallo ⇒ `null`, la señal no cuenta. Cada sonda va contenida. Los cuatro paquetes de
`ROOT_MANAGERS` se confirman en la tarea en el manifiesto del repositorio oficial de cada proyecto y se
anotan en `docs/android.md`.

- [ ] **Paso 1: Pruebas que fallan:** `no_signals_is_empty_set`, `su_in_any_path_is_signal`,
  `root_manager_installed_is_signal`, `test_keys_tag_is_signal`, `debuggable_or_insecure_is_signal`,
  `unreadable_property_is_not_a_signal`, `throwing_probe_is_contained_and_ignored`.
- [ ] **Paso 2: Implementar.**  **Paso 3: Verificar** en local (kotlinc + JUnit).
- [ ] **Paso 4: Commit** `feat(app): root heuristics without running su`.

---

### Task 7: Hechos de las apps instaladas (`InstalledApps`)

**Spec:** §5 «Datos de entrada», §2.2, §10 (instaladores), §11 bis (alcance, firma). Skills:
`desarrollo-movil-senior`, `seguridad-criptografia-movil`.

**Ficheros:** crear `apps/{AppFacts,InstalledApps,KnownStores,SigningDigest}.kt`; modificar
`AndroidManifest.xml` (`QUERY_ALL_PACKAGES`), `android/expected-permissions.txt`, `docs/android.md`
(§ «Permisos»: publicación solo en GitHub, la lista de apps no sale del móvil). Test:
`test/…/apps/{InstalledAppsTest,KnownStoresTest}.kt` (Robolectric `ShadowPackageManager`).

**Interfaces (Produces):**
```kotlin
enum class SensitivePermission { READ_SMS, RECEIVE_SMS, SEND_SMS, READ_CALL_LOG, WRITE_CALL_LOG, CALL_PHONE,
    ANSWER_PHONE_CALLS, PROCESS_OUTGOING_CALLS, READ_CONTACTS, ACCESS_BACKGROUND_LOCATION, CAMERA, RECORD_AUDIO,
    SYSTEM_ALERT_WINDOW, REQUEST_INSTALL_PACKAGES, QUERY_ALL_PACKAGES, READ_PHONE_STATE } // "android.permission.<name>"
enum class InstallOrigin { KNOWN_STORE, UNKNOWN }
data class AppSummary(val packageName: String, val versionCode: Long, val lastUpdateTime: Long,
    val apkPaths: List<String> /* base primero */, val system: Boolean)
data class AppFacts(val summary: AppSummary, val label: String, val versionName: String?,
    val requested: Set<SensitivePermission>, val granted: Set<SensitivePermission>,
    val declaresAccessibilityService: Boolean, val declaresNotificationListener: Boolean, val declaresDeviceAdmin: Boolean,
    val accessibilityEnabled: Boolean?, val deviceAdminActive: Boolean?, val notificationListenerEnabled: Boolean?,
    val overlayAllowed: Boolean?, val origin: InstallOrigin, val installerPackage: String?,
    val hiddenFromLauncher: Boolean?, val signingDigest: String?) // null = desconocido (en el 5b, los de app instalada)
data class ActiveCapabilities(val accessibility: Set<String>?, val deviceAdmins: Set<String>?, val notificationListeners: Set<String>?)
data class ChangedPackages(val sequence: Int, val names: List<String>)
interface InstalledApps {
    fun summaries(): List<AppSummary>                               // sin el propio paquete
    fun capabilities(): ActiveCapabilities                          // una lectura por lote
    fun facts(packageName: String, caps: ActiveCapabilities): AppFacts? // null = ya no está
    fun changedSince(sequence: Int): ChangedPackages?               // null ⇒ reconciliación completa
    fun bootCount(): Int?                                           // Settings.Global.BOOT_COUNT
}
class AndroidInstalledApps(context: Context) : InstalledApps
object KnownStores { val INSTALLERS: Set<String>; fun originOf(installer: String?): InstallOrigin }
```

> **Nota (2026-12-10): la firma cambió.** El código tiene `originOf(source: InstallSource, sdk: Int)`, no
> `originOf(installer: String?)`: una tienda cuenta como origen solo si el sistema registró quién instaló (regla
> CRY-016, `director-decisions-8.md` §1, `830de53`, ronda 17c-B).

Fuentes fijadas: `getPackageInfo(GET_PERMISSIONS | GET_SERVICES | GET_RECEIVERS)` y
`requestedPermissionsFlags` (concedidos); servicios con permiso `BIND_ACCESSIBILITY_SERVICE` o
`BIND_NOTIFICATION_LISTENER_SERVICE`, receptor con `BIND_DEVICE_ADMIN`; accesibilidad activa con
`AccessibilityManager.getEnabledAccessibilityServiceList(FEEDBACK_ALL_MASK)`; administradores con
`DevicePolicyManager.activeAdmins`; acceso a notificaciones con el ajuste seguro
`enabled_notification_listeners` (lo que lee `NotificationManagerCompat`); superposición con
`AppOpsManager.unsafeCheckOpNoThrow`/`checkOpNoThrow(OPSTR_SYSTEM_ALERT_WINDOW)`, que **para otra app
suele lanzar `SecurityException`** ⇒ `null`; instalador con
`getInstallSourceInfo(pkg).installingPackageName` (API 30+) o `getInstallerPackageName`; **una app del
sistema tiene siempre `origin = KNOWN_STORE`** (es del fabricante: «fuera de tienda» no se le puntúa,
así no se inflan las apps de fábrica con root o con «analizar apps del sistema»); oculta = sin
actividad `MAIN`/`LAUNCHER` y no del sistema; sistema = `FLAG_SYSTEM` o `FLAG_UPDATED_SYSTEM_APP`.
`SigningDigest`: SHA-256 hex del certificado más antiguo de `signingInfo.signingCertificateHistory`
(API 28+, sobrevive a la rotación de clave); con varios firmantes, de los digests de `apkContentsSigners`
ordenados y unidos; antes de API 28, `GET_SIGNATURES`. Cada lectura va contenida: un fallo deja ese
hecho en `null`; `NameNotFoundException` ⇒ `facts` devuelve `null`; cualquier otra excepción al leer el paquete se
propaga (la cola la guarda como `PACKAGE_UNREADABLE`, Tarea 10).

**Instaladores conocidos** (decisión del usuario, spec §10):

| Tienda | Paquete | Fuente primaria |
|---|---|---|
| Google Play | `com.android.vending` | Ayuda de Play Console: «the package name for the Google Play Store is com.android.vending» ✔ |
| F-Droid | `org.fdroid.fdroid` | `f-droid.org/packages/org.fdroid.fdroid` ✔ |
| Neo Store | `com.machiav3lli.fdroid` | `f-droid.org/packages/com.machiav3lli.fdroid` ✔ |
| Droid-ify | `com.looker.droidify` | `f-droid.org/packages/com.looker.droidify` ✔ |
| Amazon Appstore | `com.amazon.venezia` | guía oficial de IAP de Amazon (`<queries>` del Appstore) ✔ |
| Samsung Galaxy Store | `com.sec.android.app.samsungapps` | fuentes secundarias coincidentes; **se incluye**; la tarea intenta la fuente primaria |
| Huawei AppGallery | `com.huawei.appmarket` | fuentes secundarias coincidentes; **se incluye**; la tarea intenta la fuente primaria |
| Xiaomi GetApps | `com.xiaomi.mipicks` **y** `com.xiaomi.market` (ambos) | fuentes secundarias coincidentes; **se incluyen**; la tarea intenta la fuente primaria |

Samsung, Huawei y Xiaomi (los dos nombres) **se incluyen** desde fuentes secundarias coincidentes (decisión
del controlador: un nombre equivocado es una cadena que no coincide con nada, y omitir uno marcaría como
«fuera de tienda» las apps reales de esa tienda). La tarea **intenta** verificar cada uno con la
documentación del propio fabricante y anota en `docs/android.md` (§ «Permisos» o la sección del
antivirus) la procedencia de cada paquete (fuente primaria o secundaria); no se pregunta al usuario por
ellos. `org.fdroid.basic` (F-Droid Basic) y `org.fdroid.fdroid.privileged` (extensión privilegiada) son
variantes oficiales de F-Droid: **se incluyen** como «F-Droid» (decisión del controlador, 2026-12-08,
comunicada al usuario), verificadas en f-droid.org en la tarea. Instalador `null`,
`com.google.android.packageinstaller`, navegadores, gestores de archivos y `adb` ⇒ origen desconocido.

- [ ] **Paso 1: Pruebas que fallan:** `summaries_exclude_self_and_put_base_first`,
  `system_and_updated_system_flags`, `granted_comes_from_requested_permissions_flags`,
  `declared_services_and_admin_receiver_detected`, `active_capabilities_marked_per_package`,
  `overlay_security_exception_is_unknown`, `notification_listeners_unreadable_is_unknown`,
  `known_store_installers_are_known_origin`, `null_and_package_installer_are_unknown_origin`,
  `hidden_from_launcher_only_for_non_system`, `signing_digest_survives_key_rotation`,
  `removed_package_facts_is_null`, `changed_since_null_means_full_reconcile`,
  `system_app_origin_is_known_store` (R8), `known_store_includes_samsung_huawei_and_both_xiaomi_names`.
- [ ] **Paso 2: Implementar** y fijar `QUERY_ALL_PACKAGES` en el manifiesto y en `expected-permissions.txt`.
- [ ] **Paso 3: Verificar** en CI (Robolectric y el paso «pinned permissions» del job `build`).
- [ ] **Paso 4: Commit** `feat(app): read installed apps' permissions, capabilities and install source`.

---

### Task 8: Puntuación de riesgo (`RiskScorer`) con casos de calibración

**Spec:** §5, §4 («Llenar la pantalla de riesgo alto»), §11 bis (los rastreadores no puntúan).

**Ficheros:** crear `apps/RiskScorer.kt`; textos en `res/values/strings.xml` y `res/values-es/strings.xml`;
test `test/…/apps/{RiskScorerTest,CalibrationCases,AppStringsTest}.kt`.

**Interfaces (Produces):**
```kotlin
enum class RiskLevel { LOW, MEDIUM, HIGH }
enum class RiskReason { ACCESSIBILITY_ACTIVE, DEVICE_ADMIN_ACTIVE, NOTIFICATION_ACCESS_ACTIVE, OVERLAY, SMS, INSTALLS_APPS,
    HIDDEN_FROM_LAUNCHER, UNKNOWN_SOURCE, CALLS, CONTACTS, BACKGROUND_LOCATION, CAMERA_OR_MIC, PHONE_STATE, SEES_ALL_APPS,
    ACCESSIBILITY_DECLARED, DEVICE_ADMIN_DECLARED, NOTIFICATION_ACCESS_DECLARED }
data class Risk(val level: RiskLevel, val rule: String?, val reasons: List<RiskReason>) // los de la regla primero, luego en orden del enum
object RiskScorer { fun score(f: AppFacts): Risk } // pura
```
Señales: `*_ACTIVE` solo con el hecho a `true` (desconocido y declarado ⇒ `*_DECLARED`); `OVERLAY` =
`overlayAllowed == true`, o `null` y `SYSTEM_ALERT_WINDOW` pedido; `SMS`, `CALLS`, `CONTACTS`,
`BACKGROUND_LOCATION`, `CAMERA_OR_MIC`, `PHONE_STATE` = concedido; `INSTALLS_APPS`, `SEES_ALL_APPS` =
pedido; `UNKNOWN_SOURCE` = `origin == UNKNOWN`; `HIDDEN_FROM_LAUNCHER` = `true`. La primera regla que se
cumple decide; ninguna ⇒ `LOW` con `rule = null`:

| Regla | Nivel | Combinación |
|---|---|---|
| H1 | HIGH | ACCESSIBILITY_ACTIVE + OVERLAY + SMS |
| H2 | HIGH | DEVICE_ADMIN_ACTIVE + UNKNOWN_SOURCE |
| H3 | HIGH | INSTALLS_APPS + HIDDEN_FROM_LAUNCHER + UNKNOWN_SOURCE |
| H4 | HIGH | ACCESSIBILITY_ACTIVE + UNKNOWN_SOURCE + (SMS o NOTIFICATION_ACCESS_ACTIVE) |
| M1 | MEDIUM | ACCESSIBILITY_ACTIVE + UNKNOWN_SOURCE |
| M2 | MEDIUM | NOTIFICATION_ACCESS_ACTIVE + SMS |
| M3 | MEDIUM | OVERLAY + UNKNOWN_SOURCE |
| M4 | MEDIUM | DEVICE_ADMIN_ACTIVE |
| M5 | MEDIUM | HIDDEN_FROM_LAUNCHER + UNKNOWN_SOURCE + (SMS, CALLS, CONTACTS, BACKGROUND_LOCATION o CAMERA_OR_MIC) |

Textos (es; en equivalente, sujetos a la revisión legal): «Puede leer lo que aparece en pantalla y pulsar
por ti (accesibilidad)»; «Es administradora del dispositivo: puede bloquear o borrar el móvil, y hay que
retirarla antes de desinstalarla»; «Puede leer tus notificaciones, también los códigos que llegan por
ellas»; «Puede mostrarse encima de otras apps»; «Puede leer, recibir o enviar SMS»; «Puede pedir instalar
otras apps»; «No tiene icono en la lista de apps»; «Se instaló fuera de una tienda conocida»; «Puede ver
o gestionar tus llamadas»; «Puede leer tus contactos»; «Puede saber dónde estás aunque no la uses»;
«Puede usar la cámara o el micrófono»; «Puede leer datos del teléfono y de la línea»; «Puede ver qué
apps tienes instaladas»; `*_DECLARED`: «Pide <capacidad>, sin tenerla activa ahora». Niveles: «Riesgo
alto», «Riesgo medio», «Riesgo bajo».

- [ ] **Paso 1: Pruebas que fallan:** una por regla (`h1_accessibility_overlay_sms_is_high` …
  `m5_hidden_unknown_with_personal_data_is_medium`), `unknown_overlay_uses_requested`,
  `unknown_accessibility_counts_as_declared_only`, `reasons_start_with_the_rule`, y la **calibración**
  (perfiles fijos en `CalibrationCases.kt`): `keyboard_from_play_is_low`, `keyboard_from_fdroid_is_low`,
  `password_manager_with_accessibility_from_store_is_low`, `password_manager_sideloaded_is_at_most_medium`,
  `launcher_seeing_all_apps_is_low`, `banking_app_from_play_is_low`, `fdroid_client_sideloaded_is_low`,
  `company_mdm_from_play_is_medium`, `textbook_banking_trojan_is_high` (sin tienda, oculta, accesibilidad,
  superposición, SMS, notificaciones, instala apps), `stalkerware_admin_hidden_is_high`,
  `sideloaded_without_permissions_is_low`, y dos de app de fábrica (`origin = KNOWN_STORE`, `system = true`,
  también con `RootSignals` o «analizar apps del sistema» activos): `factory_admin_app_under_root_is_not_high`
  (administradora de dispositivo activa) y `factory_accessibility_app_is_not_high` (accesibilidad activa).
  Ningún perfil legítimo sale `HIGH`.
- [ ] **Paso 2: Textos:** `strings_never_say_virus_or_malicious` (ningún `apps_*` de `values/` ni
  `values-es/` contiene, **como palabra completa**, `virus`, `malicios[ao]s?`, `malicious`, `limpi[ao]s?`,
  `clean`, `segur[ao]s?` o `safe`; «Seguridad» y «Antivirus» están permitidas, así que «ajustes de
  seguridad» y «Antivirus de apps» no la rompen) y
  `every_apps_string_has_both_languages`.
- [ ] **Paso 3: Implementar.**  **Paso 4: Verificar** en local (kotlinc + JUnit; XML con el parser del JDK).
- [ ] **Paso 5: Commit** `feat(app): explained risk scoring with calibration profiles`.

---

### Task 9: Sesión nativa en Kotlin y veredicto

**Spec:** §2.1, §4 («Dar por limpia…»), §11 bis («Malware conocido» en base o split).

**Ficheros:** crear `apps/{ScanEngine,Verdicts}.kt`. Consume T3 (`TrackerSignatures`), T5 (`ScanStatus`,
`AppVerdict`, `ScanFailure`) y T8 (`Risk`). Test `test/…/apps/{ScanEngineTest,VerdictsTest}.kt`.

**Interfaces (Produces):**
```kotlin
data class FileScan(val sha256: String?, val size: Long, val known: Boolean, val issue: String?)
data class NativeScan(val hashesLoaded: Boolean, val files: List<FileScan>, val trackers: List<String>, val trackerIssues: List<String>)
interface ScanSession : AutoCloseable { fun scan(paths: List<String>, fullAnalysis: Boolean): NativeScan; fun match(hashes: List<ByteArray>): BooleanArray }
fun interface ScanEngine { fun open(): ScanSession } // KorinException / IOException
class NativeScanEngine(native: KorinNativeApi, trackers: TrackerSignatures, hashesFile: () -> File?) : ScanEngine // hashesFile: ActiveLists.files["hashes"]
object Verdicts { fun decide(scan: NativeScan?, risk: Risk?, failure: ScanFailure?, fullAnalysis: Boolean): Pair<ScanStatus, AppVerdict> }
fun failureOf(issue: String): ScanFailure // unreadable → FILE_UNREADABLE, too_large → FILE_TOO_LARGE, time_limit → TIME_LIMIT,
                                          // cualquier otro código (not_zip, zip_limit, ambiguous, dex_*, ratio, desconocido) → ENGINE_ERROR
```
`scan(paths, fullAnalysis)` pasa `fullAnalysis` a `nativeScanApp`.
`decide`, por orden: algún `known` ⇒ `KNOWN_MALWARE` (aunque otro archivo fallara); `failure`, `scan ==
null`, `!hashesLoaded` o algún `sha256 == null` ⇒ `(FAILED, UNSCANNED)`; `!fullAnalysis` ⇒ `NOT_RATED`;
si no, el nivel de `risk`. Estado `PARTIAL` si `trackerIssues` no está vacía **o**, con `KNOWN_MALWARE`, falta el hash de algún
archivo o algún archivo trae `issue` (nunca se declara completo un análisis con fallos), si no `COMPLETE`.
`KorinException` ⇒ `ENGINE_ERROR`; motor no cargado ⇒ `ENGINE_UNAVAILABLE`; sin fichero `hashes` ⇒
`NO_HASH_LIST`. `NativeScan` se parsea con `MiniJson`, estricto.

- [ ] **Paso 1: Pruebas que fallan:** `known_in_split_wins_over_failed_base`, `missing_hash_is_failed_never_low`,
  `no_hash_list_is_failed`, `tracker_issue_is_partial_not_complete`, `known_with_failed_sibling_is_partial` (KNOWN_MALWARE más otro
  archivo sin hash o con `issue` ⇒ `(PARTIAL, KNOWN_MALWARE)`), `known_with_tracker_issue_is_partial`,
  `unknown_issue_code_maps_to_engine_error`, `full_analysis_flag_reaches_native`,
  `system_app_without_full_analysis_is_not_rated`,
  `engine_exception_is_failed`, `native_json_parsed_strictly` (campo desconocido o tipo erróneo ⇒
  `ENGINE_ERROR`), `session_closed_on_exception`.
- [ ] **Paso 2: Implementar.**  **Paso 3: Verificar** en local (JUnit con dobles; `KorinNativeHostTest`
  contra la `.so` del host si está compilada).
- [ ] **Paso 4: Commit** `feat(app): native scan session wrapper and verdict rules`.

---

### Task 10: Cola del análisis (`AppScanner`)

**Spec:** §7 «AppScanner» (cola única, en serie, cancelable; hechos → nativo → puntuación → Room → aviso;
salta lo que no cambió), §2.2, §2.4 (lista `hashes` nueva), §11 bis.

**Ficheros:** crear `apps/{AppScanner,ScanProgress,PackageEvent}.kt` (`PackageEvent.kt` incluye
`collectPackageEvents`); modificar `AppGraph.kt`; test
`test/…/apps/AppScannerTest.kt`.

**Interfaces:**
- Consumes: T5 (DAOs, `Settings`, `ScanCursorStore`), T6, T7, T8, T9, `ListsStore.active()`.
- Produces:
```kotlin
data class ScanProgress(val running: Boolean, val done: Int, val total: Int, val current: String?)
sealed interface PackageEvent { data class Changed(val packageName: String) : PackageEvent; data class Removed(val packageName: String) : PackageEvent }
fun interface AppAlertSink { fun onResult(previous: AppScanResultEntity?, current: AppScanResultEntity, trusted: Boolean) }
class AppScanner(apps: InstalledApps, engine: ScanEngine, results: AppScanDao, trusted: TrustedAppDao, settings: SettingsRepository,
                 cursor: ScanCursorStore, root: RootSignals, hashesListAt: () -> Long?, alerts: AppAlertSink, clock: () -> Long) {
    val progress: StateFlow<ScanProgress>; val rootSignals: StateFlow<Set<RootSignal>>
    suspend fun scanPackages(names: Collection<String>, force: Boolean = false): Int
    suspend fun scanAll(force: Boolean = false): Int
    suspend fun reconcile(): Int      // instaladas vs Room: nuevas o cambiadas, desinstaladas fuera, hashes viejos re-comparados
    suspend fun rematchHashes(): Int  // filas con hashesListAtUnix viejo; sin releer APK; devuelve las que pasan a KNOWN_MALWARE
}
suspend fun collectPackageEvents(events: Flow<PackageEvent>, scanner: AppScanner) // cada evento ⇒ scanner.scanPackages(listOf(nombre)); excepciones contenidas con safeLog
// AppGraph: + packageEvents: SharedFlow<PackageEvent>, + emitPackageEvent(e), + appScanner, + trackerSignatures;
//   en su ámbito de fondo lanza collectPackageEvents(packageEvents, appScanner).
// Hasta la Tarea 12, AppGraph pasa a AppScanner un AppAlertSink que no hace nada (`{ _, _, _ -> }`).
```
Reglas: un `Mutex` hace la cola en serie; `ensureActive()` entre apps; todo en `Dispatchers.IO`; una
sesión nativa por lote (`use {}`). Sin cambios = mismos `versionCode`, `lastUpdateTime`, `pathsKey` y
`hashesListAtUnix`, estado distinto de `FAILED` (los fallos se reintentan) **y `fullAnalysis` guardado ==
el requerido ahora** (si cambia el ajuste de apps del sistema o aparece una señal de root, se reanaliza).
Análisis completo = no es
del sistema, o `scanSystemApps`, o `RootSignals` con alguna señal (una comprobación por lote). `facts ==
null` ⇒ se borra la fila, no se guarda fallo; `facts()` que lanza (que no sea `NameNotFound`) o
`apkPaths` vacío ⇒ se guarda `FAILED`/`UNSCANNED` con `PACKAGE_UNREADABLE`. `session.scan(paths,
fullAnalysis)` recibe el `fullAnalysis` calculado. Con `appScanEnabled == false` todo devuelve 0 sin tocar
nada. `rematchHashes` usa `ScanSession.match` con los `sha256` guardados y **recalcula `known` por archivo**
(puede subir y bajar); las filas que **dejan** de ser `KNOWN_MALWARE` (hash retirado de la lista) se
reanalizan desde los APK en la misma pasada, porque su veredicto anterior no se puede reconstruir sin
leerlos. Tras cada `upsert`, `alerts.onResult` con `trusted = (trusted row != null && current.signingDigest
!= null && trusted.signingDigest == current.signingDigest)`: sin fila de confianza, o con firma
desconocida, no hay confianza. El colector de `AppGraph.packageEvents` (`collectPackageEvents`)
convierte `Changed` y `Removed` en `scanPackages(listOf(nombre))` (una app ya desinstalada se borra por
`facts == null`). El `onListsChanged` del actualizador llama también a `rematchHashes()` en el
ámbito de fondo de `AppGraph`, contenido; si el proceso muere antes, `reconcile` lo recupera por
`hashesListAtUnix`.

- [ ] **Paso 1: Pruebas que fallan** (dobles en memoria): `skips_unchanged_app`, `failed_app_is_retried`,
  `changed_version_is_rescanned`, `package_removed_during_scan_is_dropped`,
  `system_app_only_hash_checked_by_default` (el doble recibe `scan(paths, fullAnalysis = false)`),
  `fullanalysis_change_is_rescanned` (estado guardado con `fullAnalysis=false` y ahora requerido `true`),
  `facts_exception_saves_package_unreadable`, `empty_apk_paths_saves_package_unreadable`,
  `package_event_triggers_scan` (`collectPackageEvents` con un `Changed` llama a `scanPackages`),
  `trust_lost_when_signer_changes` (misma app con otra firma ⇒ `trusted == false`),
  `missing_trust_row_is_untrusted`, `null_signing_digest_is_untrusted`, `system_app_fully_scanned_when_setting_on`,
  `system_app_fully_scanned_when_root_suspected`, `self_package_never_scanned`,
  `serial_queue_never_runs_two_batches_at_once`, `cancellation_between_apps_keeps_saved_results`,
  `reconcile_deletes_uninstalled_and_scans_new`, `rematch_marks_known_without_rereading_apks` (0
  llamadas a `scan`), `rematch_recomputes_known_per_file`,
  `rematch_delisted_app_is_rescanned_from_apks`, `disabled_module_does_nothing`,
  `alert_sink_gets_previous_and_trust`, `engine_unavailable_saves_failed`.
- [ ] **Paso 2: Implementar** y conectar en `AppGraph`.  **Paso 3: Verificar** en local (JUnit + corrutinas de prueba).
- [ ] **Paso 4: Commit** `feat(app): serial, cancellable app scan queue with hash re-matching`.

---

### Task 11: Receptor, workers y reconciliación

**Spec:** §2.4, §7 («PackageChangeReceiver», «AppScanWorker»), §11 bis (secuencia, `null` ⇒
reconciliación completa, una al día y en cada apertura, trabajo largo en primer plano que se reanuda,
«Pausar»/«Reanudar»); pendiente M11 (caché de etiquetas de `EventPump`).

**Ficheros:** crear `apps/{PackageChangeReceiver,AppScanWorker,AppScanScheduler,ScanModeRunner}.kt`; modificar
`filter/EgtKorinVpnService.kt` (registra el receptor en `onCreate`, lo quita en `onDestroy`; cada
`PackageEvent` vacía las etiquetas de `EventPump`), `filter/EventPump.kt` (`forgetLabels()` como **miembro** de `EventPump`: `labels` es privado),
`MainActivity.kt` (`onResume` ⇒ `reconcileSoon`), `AppGraph.kt` (un observador de
`Settings.appScanEnabled`, al estilo de `UpdateScheduler`, llama a `AppScanScheduler.enable`/`disable`; es
el único que lo hace), `AndroidManifest.xml` (`androidx.work.impl.foreground.SystemForegroundService` con
`tools:node="merge"`, `foregroundServiceType="specialUse"` y `PROPERTY_SPECIAL_USE_FGS_SUBTYPE` «On-device
scan of installed apps against a known-malware hash list»; `FOREGROUND_SERVICE_SPECIAL_USE` ya está),
`docs/android.md` (porqué de `specialUse`: `dataSync` tiene cuota diaria desde Android 15 y no describe
un análisis local; `specialUse` ya se declara y no tiene requisitos previos). Test:
`test/…/apps/{PackageChangeReceiverTest,AppScanWorkerTest,ScanModeRunnerTest}.kt`, `test/…/filter/EventPumpTest.kt`.

**Interfaces (Produces):**
```kotlin
class PackageChangeReceiver(private val onEvent: (PackageEvent) -> Unit) : BroadcastReceiver() {
    companion object { fun filter(): IntentFilter } } // PACKAGE_ADDED, PACKAGE_REPLACED, PACKAGE_FULLY_REMOVED; scheme "package"
enum class ScanMode { CHANGES, RECONCILE, FULL }
class AppScanWorker(ctx: Context, params: WorkerParameters) : CoroutineWorker(ctx, params) // inputData "mode"
object AppScanScheduler {
    fun enable(context: Context)        // "apps-periodic" 15 min CHANGES (UPDATE); y FULL si initialScanDoneMs == null
    fun disable(context: Context)       // cancela los tres nombres
    fun scanNow(context: Context)       // "apps-full" FULL, ExistingWorkPolicy.KEEP
    fun pause(context: Context)         // cancela "apps-full"; «Reanudar» = scanNow
    fun reconcileSoon(context: Context) // "apps-reconcile" RECONCILE, KEEP
}
class ScanModeRunner(scanner: AppScanner, cursor: ScanCursorStore, apps: InstalledApps, clock: () -> Long) {
    suspend fun run(mode: ScanMode): Boolean } // la lógica de modos, sin WorkManager; `AppScanWorker` solo la invoca
// EventPump: + fun forgetLabels()  (miembro, no extensión)
```
Sin dependencia nueva (`androidx.work:work-testing` **no** está permitida): la lógica de `CHANGES`,
`RECONCILE` y `FULL` vive en `ScanModeRunner` y se prueba con dobles; el worker se prueba con
`WorkManager.initialize` bajo Robolectric con una `Configuration` de ejecutor síncrono. Si eso no
resultara posible, la tarea lo informa y el controlador pregunta al usuario; no se añade la dependencia.
Reglas: registro con `RECEIVER_NOT_EXPORTED` (API 33+); `onReceive` solo llama a
`graph.emitPackageEvent` e ignora `PACKAGE_ADDED` con `EXTRA_REPLACING` (llega también `REPLACED`).
`CHANGES`: `changedSince(sequence)`; `null`, o `bootCount` distinto del guardado ⇒ `reconcile()`; además
`reconcile()` si `lastFullReconcileMs` tiene más de 24 h. `FULL`: `setForeground(ForegroundInfo(3, …,
FOREGROUND_SERVICE_TYPE_SPECIAL_USE))` (tipo en API 34+); si Android lo niega
(`ForegroundServiceStartNotAllowedException`, `IllegalStateException`) se registra y se sigue; al acabar
guarda `initialScanDoneMs`; si se corta devuelve `Result.retry()` y la siguiente vuelta salta lo hecho.
Progreso con `setProgress` y `appScanner.progress`; canal «Análisis de apps», importancia baja.

- [ ] **Paso 1: Pruebas que fallan** (Robolectric con `WorkManager.initialize` y ejecutor síncrono; los
  modos, en `ScanModeRunnerTest` con dobles):
  `receiver_maps_actions_to_events`, `added_with_replacing_is_ignored`, `receiver_exception_is_contained`,
  `changes_mode_scans_changed_packages_and_stores_sequence`, `null_changes_triggers_full_reconcile`,
  `reboot_triggers_full_reconcile`, `daily_reconcile_when_older_than_24h`,
  `full_scan_resumes_skipping_unchanged`, `foreground_refused_scan_continues_and_requeues`,
  `full_scan_sets_initial_done`, `pause_cancels_full_work_and_resume_requeues`,
  `disable_cancels_all_work`, `app_scan_setting_drives_scheduler` (el observador de `AppGraph` llama a
  `enable`/`disable` al cambiar `appScanEnabled`), `label_cache_cleared_on_package_change` (M11).
- [ ] **Paso 2: Implementar.**  **Paso 3: Verificar** en CI; en local, la lógica de modos con dobles.
- [ ] **Paso 4: Commit** `feat(app): package receiver, periodic and long-running app scan work`.

---

### Task 12: Avisos y flujo de desinstalación

**Spec:** §2.3, §7 «Notificaciones», §11 bis («Desinstalar», administrador o accesibilidad activos,
«Confío» por paquete y firma). Skills: también `seguridad-criptografia-movil`.

**Ficheros:** crear `apps/{AppAlerts,AlertPolicy,AppIntents}.kt`; modificar `MainActivity.kt` (solo
declara las acciones `ACTION_APP_DETAILS` y `ACTION_APP_UNINSTALL` con el extra del paquete; **no navega**:
la ficha la abre la Tarea 13), `AppGraph.kt` (sustituye el `AppAlertSink` vacío de la Tarea 10 por el real), `AndroidManifest.xml` (`REQUEST_DELETE_PACKAGES`), `android/expected-permissions.txt`,
`docs/android.md`, textos es/en. Test: `test/…/apps/{AlertPolicyTest,AppAlertsTest,AppIntentsTest}.kt`.

**Interfaces (Produces):**
```kotlin
enum class AlertKind { KNOWN_MALWARE, HIGH_RISK }
object AlertPolicy { fun decide(previous: AppScanResultEntity?, current: AppScanResultEntity, trusted: Boolean): AlertKind? }
class AppAlerts(context: Context) : AppAlertSink { fun createChannel(); fun cancel(packageName: String)
    companion object { const val CHANNEL = "app_alerts"; const val ID_BASE = 0x200000 } }
    // notify(tag = packageName, id = ID_BASE); cancel(tag, ID_BASE). Sin hash: ID_BASE está por encima de los avisos del filtro (≤ 0x111000)
object AppIntents {
    fun uninstall(packageName: String): Intent      // ACTION_DELETE, package:<pkg>
    fun appSettings(packageName: String): Intent    // ACTION_APPLICATION_DETAILS_SETTINGS
    fun accessibilitySettings(): Intent             // Settings.ACTION_ACCESSIBILITY_SETTINGS
    fun deviceAdminSettings(): Intent               // Settings.ACTION_SECURITY_SETTINGS (no hay acción pública de la lista)
    fun openDetails(context: Context, packageName: String): PendingIntent       // MainActivity; inmutable; distinto por paquete vía `data = package:<pkg>` (Intent.filterEquals); requestCode = 0
    fun uninstallFromAlert(context: Context, packageName: String): PendingIntent
}
```
`AlertPolicy`: `KNOWN_MALWARE` al **pasar** a ese veredicto (o si cambia el conjunto de hashes
coincidentes), **sin** mirar la confianza; `HIGH_RISK` al pasar a `HIGH` desde otro nivel y solo con
`!trusted`; nada para MEDIUM, LOW, NOT_RATED, UNSCANNED ni rastreadores. Canal «Avisos de apps»,
`IMPORTANCE_HIGH`. Títulos «Malware conocido: <app>» (texto fijo de las restricciones) y «Riesgo alto:
<app>» (los dos primeros motivos). Acciones «Desinstalar» (solo malware conocido) y «Ver detalles».
Versión pública sin nombre de app («Aviso de EgtKorin sobre una app»). «Desinstalar» abre `MainActivity`:
si la app es administradora activa, emite el intent de la ficha (que lo explica); si no, lanza
`AppIntents.uninstall` y emite el intent de la ficha. Esta tarea **solo emite** el intent con la acción y
el extra del paquete; la Tarea 13 los recibe y navega a `Route.AppDetail`. Nada se desinstala sin el
diálogo del sistema. Orden de ejecución: la Tarea 11 antes que la 12 (comparten `MainActivity.kt`,
`AppGraph.kt` y textos).

> **Nota (2026-12-10): el título de la alerta cambió.** El código usa «Coincidencia con malware conocido: <app>»
> (`apps_alert_malware_title`, `values-es/strings.xml`), no «Malware conocido: <app>»; la ronda 17c-C (`56d879e`,
> `director-decisions-8.md`, dictamen legal de 2026-12-09) redactó cada texto como lo que EgtKorin observó.

- [ ] **Paso 1: Pruebas que fallan:** `malware_alerts_on_transition_only`, `malware_ignores_trust`,
  `new_known_file_alerts_again`, `high_alerts_on_transition_only`, `trusted_high_is_silent`,
  (`trust_lost_when_signer_changes` está en la Tarea 10: el cálculo de `trusted` es suyo),
  `medium_low_unscanned_and_trackers_never_alert`,
  `alert_id_avoids_filter_range_and_tag_is_package`, `uninstall_intent_targets_package`,
  `admin_active_uninstall_emits_details_intent_instead`, `pending_intents_are_immutable_and_distinct_per_package`,
  `public_version_hides_app_name`, `missing_notification_permission_is_contained`.
- [ ] **Paso 2: Implementar** y fijar `REQUEST_DELETE_PACKAGES` (manifiesto, `expected-permissions.txt`, porqué).
- [ ] **Paso 3: Verificar** en CI.
- [ ] **Paso 4: Commit** `feat(app): known-malware and high-risk alerts with a system uninstall flow`.

---

### Task 13: Interfaz (módulo Apps, lista, ficha y ajustes)

**Spec:** §2.5, §6, §11 bis (ficha), spec v1 §7 (Aurora/cristal, accesibilidad, inicio con «Analizar ahora»).

**Ficheros:** crear `ui/apps/{AppsModuleCard,AppListScreen,AppListViewModel,AppDetailScreen,
AppDetailViewModel,AppScanSettingsScreen,AppScanSettingsViewModel,AppTexts}.kt`; modificar
`ui/Navigation.kt`, `ui/AppContent.kt` (`when (Route)` exhaustivo y `ModuleKind`), `ui/home/{HomeScreen,HomeState,HomeViewModel,ShieldCard,ShieldTexts,ModuleGrid}.kt`,
`MainActivity.kt` (`ScreenModels`; recibe las acciones `ACTION_APP_DETAILS`/`ACTION_APP_UNINSTALL` que emite la Tarea 12 y navega a `Route.AppDetail` con el paquete), textos es/en. Test: `test/…/ui/apps/*Test.kt`,
`test/…/ui/NavigationTest.kt`, `test/…/ui/home/HomeStateTest.kt`.

**Interfaces (Produces):**
```kotlin
enum class Route { Home, Log, AllowList, Settings, Apps, AppDetail, AppScanSettings }
data class Screen(val route: Route, val arg: String? = null)                 // arg: paquete de AppDetail
data class BackStack(val screens: List<Screen> = listOf(Screen(Route.Home)))  // encode "Route" o "Route:arg"
data class AppsModuleState(val enabled: Boolean, val initialDone: Boolean, val progress: ScanProgress, val knownMalware: Int,
    val high: Int, val failed: Int, val root: Set<RootSignal>, val notificationsAllowed: Boolean)
// HomeState: + apps: AppsModuleState. Shield: + Threat(count: Int); Partial(+ appsOff: Boolean)
data class AppRow(val packageName: String, val label: String, val verdict: AppVerdict, val status: ScanStatus,
    val trackers: Int, val trusted: Boolean, val system: Boolean)
fun sortRows(rows: List<AppRow>): List<AppRow> // KNOWN_MALWARE, HIGH, UNSCANNED, MEDIUM, LOW, NOT_RATED; luego etiqueta
```
Reglas: «Estás protegido» = criterio del Plan 4 **y** escáner activo (`enabled && initialDone`); si no,
«Protección parcial» con «Antivirus de apps desactivado». `knownMalware > 0` ⇒ `Threat` («Atención: hay
apps con malware conocido»), por encima de todo salvo `Checking` y `Unknown`. **Tarjetas (usuario,
2026-12-08):** la tarjeta «Antivirus» pasa a ser **el antivirus de apps**: su interruptor **solo escribe** `Settings.appScanEnabled` (el observador de `AppGraph`, Tarea 11, activa o
desactiva `AppScanScheduler`) y su línea muestra el escáner («N apps analizadas», «Analizando X de Y»,
«Desactivado»). El bloqueo de webs de malware deja esa tarjeta y pasa a una **tarjeta nueva «Webs de
malware»** (`ModuleKind.MalwareSites`, interruptor de `FilterCategory.MALWARE`), junto a Antiphishing,
Anuncios y Rastreadores; los ajustes guardados de la categoría no cambian (sin migración). Pestaña Apps (sustituye «Próximamente»): estado, progreso con «Pausar» /
«Reanudar», «Analizar ahora», «Tu móvil parece estar rooteado (<señal>)» solo con señales, aviso si falta
`POST_NOTIFICATIONS`, enlaces a la lista y a los ajustes; el botón «Analizar ahora» del inicio deja de
estar deshabilitado cuando el módulo está activo. Lista: apartado «Apps del sistema» al final. Ficha:
«Malware conocido» (archivo y hash coincidentes), «Riesgo alto/medio/bajo», «Solo comparada con la lista
de malware conocido», «No se pudo analizar: <motivo>», «Análisis incompleto: <motivo>»; motivos;
rastreadores con nombre; versión y fecha; acciones «Desinstalar», «Abrir ajustes de la app», «Confío en
esta app» / «Ya no confío» (oculta para malware conocido; guarda `signingDigest`); administradora activa
⇒ explicación y botón a los ajustes de seguridad; accesibilidad activa ⇒ botón a sus ajustes. Ajustes del
módulo: «Antivirus de apps» (⇒ solo `Settings.appScanEnabled`), «Analizar también las apps del
sistema», «Analizar ahora».

- [ ] **Paso 1: Pruebas que fallan** (Compose + Robolectric): `backstack_roundtrips_app_detail_argument`,
  `decode_drops_detail_with_invalid_package`, `rows_sorted_by_gravity_with_system_last`,
  `shield_protected_requires_app_scanner`, `antivirus_card_writes_app_scan_setting`,
  `malware_sites_card_toggles_malware_category`, `shield_threat_when_known_malware`,
  `failed_app_never_shown_as_low`, `partial_app_says_incomplete`, `root_banner_only_with_signals`,
  `trust_button_hidden_for_known_malware`, `trust_stores_signing_digest`,
  `admin_active_detail_explains_and_links_security_settings`, `scan_now_enqueues_full_work`,
  `pause_and_resume_buttons`, `toggle_module_writes_setting_only` (el ViewModel no llama al planificador), `alert_intent_opens_app_detail`, `system_apps_setting_persists`,
  `notifications_missing_shows_hint`, `home_scan_button_enabled_when_module_on`, y accesibilidad
  (`contentDescription`, objetivos ≥ 48 dp, contraste con `Contrast.kt`).
- [ ] **Paso 2: Implementar.**  **Paso 3: Verificar** en CI; en local `HomeState`, `BackStack`, `sortRows`.
- [ ] **Paso 4: Commit** `feat(app): apps module, app list, app details and scanner settings`.

---

### Task 14: Deuda del motor en Rust

**Spec:** §2.7; pendientes del Plan 4: M2, M5, M7, M8 y M10 de la auditoría Rust y M8 de la revisión
final. **M6 sigue aceptado y no se toca.** No bloquea el escáner: cualquier momento tras la Tarea 2
(ambas tocan `korin-jni/src/api.rs`). Skills: Doctor Rust (`async-concurrencia`, `rendimiento`).

**Ficheros:** `core/crates/korin-core/src/tunnel/{upstream,edns,loop_,config,mod}.rs`,
`core/crates/korin-jni/src/api.rs` (`filter_update`, `filter_stop`),
`core/fuzz/fuzz_targets/forwarder_ops.rs` (nuevo), `core/fuzz/Cargo.toml`, `.github/workflows/core.yml`,
`docs/formats.md`, `docs/android.md`. Test: `core/crates/korin-core/tests/{tunnel,tunnel_props}.rs`,
`core/crates/korin-jni/tests/api.rs`.

**Interfaces (Produces):**
```rust
pub const MAX_RETIRED_SLOTS: usize = 16; // M2: al llegar, se falla el slot retirado más antiguo
#[must_use] pub struct Retired(/* motores y configuraciones sustituidos */);
impl FilterHandle { pub fn update(&self, engine: DnsEngine, cfg: FilterConfig) -> Result<Retired, TunnelError>; }
#[cfg(feature = "test-tuning")] #[doc(hidden)] pub fn forwarder_ops(ops: &[u8]); // M8
```
- M8 final + M10: el bucle deja el motor viejo en `Shared::retired`, no lo suelta en su hilo; `update` y
  `stop` lo devuelven en `Retired`, que `api.rs` suelta **fuera** del cerrojo del registro.
- M8: `forwarder_ops` interpreta `{forward, reply, expire, set_upstreams, fail_slot}` y comprueba tras
  cada una `pending.len() <= max`, que cada `Pending` está en `order` y que la suma de `inflight` es
  `pending.len()`.
- M5: ante FORMERR o NOTIMP a una consulta a la que el filtro añadió OPT, un único reintento sin OPT;
  si el OPT era del cliente, se pasa la respuesta tal cual.
- M7: sin cambio de comportamiento; **prueba de caracterización** (pasa desde el principio) que fija
  REFUSED, y que `_` **se acepta explícitamente** en una etiqueta (p. ej. `_dmarc`); documentación (y que
  no se miran los CNAME).
- M10: documentar que `UPSTREAM_SOCKET_QUERIES` cuenta solo envíos correctos y que la caducidad se evalúa
  en `forward` (comprobación de documentación: `grep -q` de ambas frases en `docs/formats.md`, no una
  prueba que falla); reutilizar los `Vec` del bucle caliente.

- [ ] **Paso 1: Pruebas que fallan:** `retired_slots_are_capped`, `formerr_to_added_opt_retries_without_opt`,
  `formerr_to_client_opt_is_passed_through`, `non_ldh_names_are_refused` (caracterización: `*`, `!`, UTF-8 sin punycode; no falla antes) y
  `underscore_label_is_accepted` (caracterización),
  `replaced_engine_is_not_dropped_on_filter_thread`, `filter_update_drops_previous_outside_registry_lock`
  (un `Drop` de prueba comprueba que el cerrojo está libre), propiedad `forwarder_invariants_hold`.
- [ ] **Paso 2: Implementar;** `forwarder_ops` en `core/fuzz` y en `fuzz-smoke`.
- [ ] **Paso 3: Verificar** puertas Rust y la prueba JVM.
- [ ] **Paso 4: Commit** `fix(core): cap retired upstream sockets, retry without EDNS and free old engines off the loop`.

---

### Task 15: Deuda en Kotlin (listas por ruta, N4, `PrivateDnsMonitor` A–E)

**Spec:** §2.7; pendientes del Plan 4: M7 de la revisión final, N4, y los menores A–E de
`docs/superpowers/handoff/sdd-plan-4/auditorias/followup3-rereview.md` (orden de publicación, `start()`,
coste, pruebas, documentación). Cualquier momento tras la Tarea 2.

**Ficheros:** `lists/ListsUpdater.kt` (`fill`, `reuse`), `lists/PointerRecovery.kt`,
`filter/FilterRunner.kt` (`markApplied`/`publishWhenRouted`), `filter/PrivateDnsMonitor.kt`,
`filter/DefaultNetworkTracker.kt`, `docs/android.md` (~367–375). Test:
`test/…/lists/{ListsUpdaterTest,ListsRecoveryTest}.kt`, `test/…/filter/{FilterRunnerTest,DefaultNetworkTrackerTest}.kt`.

**Interfaces:** consume `nativeCheckListFileAt` (T2). `BundledLists` conserva la variante por bytes (lee assets).

- [ ] **Paso 1: Pruebas que fallan:** `update_checks_lists_by_path_without_loading_them` (el doble falla
  con la variante por bytes), `recovery_checks_by_path`, `reload_without_vpn_callback_does_not_show_starting_again`
  (N4: esperar la ruta solo en la primera publicación tras un arranque o reinicio),
  `tracker_publishes_in_computed_order` (A: el rastreador es el único dueño del valor),
  `initial_read_runs_even_if_physical_registration_fails` (B),
  `physical_event_skips_walk_when_default_is_physical` (C), `shared_transport_beats_validated` y
  `tracker_with_empty_previous_value` (D).
- [ ] **Paso 2: Implementar** y corregir la documentación (E).  **Paso 3: Verificar** en CI y en local.
- [ ] **Paso 4: Commit** `fix(app): path-based list checks, one first-route wait and ordered private DNS publication`.

---

### Task 16: Prueba de principio a fin en el emulador

**Spec:** §8 «CI» (APK fabricado, hash inyectado en una lista `hashes` de prueba, aviso de «Malware
conocido» de principio a fin).

**Ficheros:** crear `android/e2e-target/AndroidManifest.xml` (paquete
`io.github.egt17baa.egtkorin.e2etarget`, minSdk 26, targetSdk 35, sin permisos),
`android/e2e-target/src/io/github/egt17baa/e2etarget/{Marker,tracker/Probe}.java`,
`scripts/build_e2e_target.sh` (javac → d8 → aapt2 link → zipalign → apksigner con clave efímera, todo
del SDK fijado), `android/app/src/androidTest/kotlin/…/apps/AppScanEndToEndTest.kt`; modificar
`.github/workflows/android.yml` (job `emulator`: construir e instalar el objetivo, pasar su SHA-256 como
argumento `e2eTargetSha256`, conceder `POST_NOTIFICATIONS` en API 33+), `docs/android.md` (§ «Pruebas en
el emulador»).

**Interfaces:** consume `AppScanner` (T10) construido en la prueba con un `TrackerSignatures` de prueba
(`{"format":1,"license":"Apache-2.0","trackers":[{"id":"e2e-test","name":"E2E","category":"analytics","prefixes":["Lio/github/egt17baa/e2etarget/tracker/"]}]}`)
y un KHS1 escrito por la prueba en `cacheDir` (`KHS1`, versión 1, recuento 1, el hash). Ni prefijos de
terceros ni malware real.

- [ ] **Paso 1: Pruebas que fallan en el emulador** (los tres de la matriz):
  `fabricated_apk_with_injected_hash_is_known_malware_and_alerts` (fila `KNOWN_MALWARE`; notificación
  activa en `app_alerts` con la acción «Desinstalar»), `same_apk_without_hash_is_not_known` (`COMPLETE`,
  rastreador `e2e-test`), `new_hash_list_rematch_turns_known_and_alerts`,
  `uninstall_intent_resolves_to_system_dialog` (resuelve, no se pulsa),
  `hostile_path_throws_korin_exception_and_process_survives`.
- [ ] **Paso 2: Implementar** el script y el job.
- [ ] **Paso 3: Verificar** CI completa en verde en la rama (`reproducible` incluido: el objetivo no entra en la APK).
- [ ] **Paso 4: Commit** `test(android): end-to-end known-malware alert with a fabricated APK on emulators`.

---

### Task 17: Revisión de seguridad y legal del Plan 5a

Como la Tarea 12 del Plan 4: auditorías de solo lectura en paralelo, informes en
`docs/superpowers/handoff/sdd-plan-5a/auditorias/`:
- Doctor Rust (`revisar-codigo-rust` + `unsafe-ffi` + `seguridad-cripto-rust`) sobre `scan::app`, el
  registro de contextos y los puntos JNI nuevos, con fuzzing largo (`fuzz_seconds` 600 en
  `jni_scan_app`, `zip_walk`, `dex`, `forwarder_ops`);
- `auditor-android-cripto:auditar-cripto` y revisión de dependencias sobre intents y `PendingIntent`,
  permisos nuevos, receptor dinámico, componentes exportados, datos de Room fuera de copias y el resumen
  de firma;
- **abogado digital** (`abogado-digital:despacho-digital` + `propiedad-intelectual-ia`) sobre todos los
  textos `apps_*` es/en, notificaciones y ficha (entregable 5 de la spec v1 §10), con dictamen en
  `docs/legal/dictamenes/`.

- [ ] **Paso 1:** auditorías y dictamen.
- [ ] **Paso 2:** corrección de Critical/Important con revisión; menores a `docs/superpowers/plans/<fecha>-pendientes-plan-5a.md`.
- [ ] **Paso 3:** CI en verde.
- [ ] **Paso 4: Commit** `fix: plan 5a security and legal review findings`.

---

Después de la Tarea 17: revisión final de la rama, una ola de correcciones, re-revisión,
`superpowers:finishing-a-development-branch` y **preguntar al usuario** si quiere PR.

> **Nota (2026-12-10): paso sustituido.** Este paso ya no se hace: por orden del usuario del 2026-12-09, no hay menú
> de ramas ni PR hasta que la V1 esté completa (orden: 5a, 5b, 5c, Plan 6), y la PR a `main` es lo último de la V1
> (`director-decisions-9.md` §3). `finishing-a-development-branch` no se ejecuta al cerrar el Plan 5a.

**Orden (en serie, un implementador a la vez):** 1 → 2 → 3; después 5, 6, 7 (en serie); 8 tras 7; 9 tras
3, 5 y 8; 10 tras 5–9; 4 (puerta legal) tras 3, en cualquier hueco; 11 tras 10; 12 tras 11; 13 tras 11
y 12; 14 y 15 en cualquier momento tras 2; 16 tras 13; 17 al final.

## Autorrevisión

- **Cobertura:** §2.1 → T1, T2, T9, T10; §2.2 → T6, T7, T10, T13; §2.3 → T12; §2.4 → T10, T11; §2.5 →
  T13; §2.6 → T3, T4; §2.7 → T14, T15 (M6 fuera); §4 → restricciones, T1, T8, T9; §5 → T7, T8; §6 → T6;
  §7 → T1–T3, T5, T10–T12; §8 → restricciones, T16, T17; §10 (instaladores) → T7; §11 bis → T5, T10–T13.
- **Tipos:** `AppScanResultEntity`, `AppVerdict`, `ScanStatus`, `ScanFailure` (T5) iguales en T9–T13;
  `ScanSession.match` (T9) sostiene `rematchHashes` (T10); `AppAlertSink` (T10) lo implementa `AppAlerts`
  (T12); `PackageEvent` (T10) lo emite el receptor (T11); `nativeCheckListFileAt` (T2) lo usa T15.
- **Puntos de revisión:** cada uno tiene su prueba en la tarea dueña (T1, T10, T11, T11, T12).
- **Proporción:** firmas, tablas de reglas y nombres de prueba; ningún cuerpo de función.
