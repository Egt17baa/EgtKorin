# Plan 4 — Filtro DNS y actualizador de listas · Plan de implementación

> **Para agentes:** SUB-SKILL OBLIGATORIA: `superpowers:subagent-driven-development` (elegida por el
> usuario como método permanente). Pasos con casillas (`- [ ]`).

**Objetivo:** que el usuario use EgtKorin a diario en su móvil: filtro DNS por VPN local con
categorías, pausa, avisos, registro, excepciones y ajustes, y listas que se actualizan solas.

**Arquitectura:** enfoque A del diseño: un hilo Rust (`korin-core::tunnel`) lee el túnel de
`VpnService`, decide con el `DnsEngine` existente, responde bloqueos y reenvía al resolvedor; Kotlin
crea la VPN, recoge eventos por JNI, guarda datos (Room/DataStore) y pinta la interfaz. WorkManager
descarga y verifica las listas firmadas y las activa por generaciones atómicas.

**Tecnología:** Rust 1.97 (`korin-core`, `korin-jni`, `korin-cli`), Kotlin 2.5 + Compose, AGP 9.5,
WorkManager, Room, DataStore, GitHub Actions.

**Spec:** `docs/superpowers/specs/2026-12-06-plan-4-filtro-dns-y-actualizador-design.md` (aprobada
2026-12-06), que concreta `docs/superpowers/specs/2026-12-04-egtkorin-v1-design.md`. Quien ejecute
una tarea lee también la sección de la spec que cita.

## Restricciones globales

- Idioma de trabajo y documentos: español. Código, identificadores y mensajes de commit: inglés.
- Todo el Rust lo escribe y revisa el Doctor Rust (`doctor-rust-phd:doctor-rust` + el módulo que
  toque: `unsafe-ffi`, `rust-movil`, `async-concurrencia`, `seguridad-cripto-rust`).
- Android/Kotlin/CI con `ingeniero-movil-senior:desarrollo-movil-senior`; firma, claves y
  verificación con `ingeniero-movil-senior:seguridad-criptografia-movil`.
- **Cada dependencia nueva** (Gradle o cargo) pasa por `abogado-digital:propiedad-intelectual-ia`:
  directas solo Apache-2.0 o MIT; indirectas además BSD-2/3, ISC, Zlib, 0BSD, Unicode-3.0. JUnit
  (EPL-1.0) solo en pruebas. `cargo deny check` y licensee en verde.
- Dependencias Gradle nuevas ⇒ `android/gradle/verification-metadata.xml` se regenera **en GitHub**
  (`verification-metadata.yml`), nunca a mano ni desde el entorno de Claude (Maven Central da 429).
- Commits: mensaje en inglés que termina **solo** con
  `Claude-Session: https://claude.ai/code/session_01M7bg4fybdu8YaTdJjfdTEK`; **nunca**
  `Co-Authored-By`; nunca reescribir lo subido (`--amend`, rebase, `--force`).
- «No quiero que el motor falle»: ningún pánico cruza JNI (`catch_unwind`, `panic = "unwind"`
  obligatorio, `KorinException(String)`); el hilo del filtro sobrevive a cualquier paquete.
- Cero telemetría: la app solo habla con GitHub (listas) y con el resolvedor DNS elegido.
- minSdk 26, targetSdk 37 (`android-37.2`), páginas de 16 KB, ABIs `arm64-v8a`, `armeabi-v7a`,
  `x86_64` (+ `x86` en CI de emulador si ya lo usa el Plan 3).
- Nombres de checks obligatorios intactos: `core`, `scripts`, `fuzz-smoke`, `build`,
  `reproducible`, `emulator (26, google_apis)`, `emulator (37.0, google_apis)`,
  `emulator (37.2, google_apis_ps16k)`.
- Límites fijos: manifiesto ≤ 1 MiB, firma 64 bytes, lista ≤ 64 MiB (= `MAX_LIST_BYTES`),
  `generated_at` como mucho **48 h** en el futuro, cola de eventos **1024**, tiempo de espera del
  resolvedor **3 s**, registro **7 días**, aviso de listas viejas a los **7 días**, un aviso de
  peligro por dominio cada **10 min**, reintentos del filtro **3 en 10 min**.
- Resolvedores: Quad9 `9.9.9.9`, `149.112.112.112`, `2620:fe::fe`; Cloudflare `1.1.1.1`,
  `1.0.0.1`, `2606:4700:4700::1111`; «Operador» = servidores DNS de la red subyacente
  (`LinkProperties.dnsServers`). Por defecto Quad9. Bloqueo por defecto `0.0.0.0` / `::`.
- Origen de listas fijo:
  `https://github.com/Egt17baa/EgtKorin/releases/download/lists-current/<fichero>`.

## Puntos de revisión (entradas que la spec no nombra pero morderán al usuario)

1. **Cambio de red con el filtro activo** (Wi-Fi ↔ datos, avión): las consultas siguen
   resolviéndose tras el cambio; un socket hacia el resolvedor que falla se recrea. → Tarea 4,
   prueba `upstream_socket_error_is_recreated`; Tarea 9, prueba `network_change_reconfigures_operator_dns`.
2. **Resolvedor inalcanzable o lento** (móvil en reposo, red caída): cada consulta recibe SERVFAIL
   en ≤ 3 s, los bloqueos siguen siendo inmediatos y la tabla de pendientes no crece sin límite.
   → Tarea 4, `timeout_yields_servfail` y `pending_table_full_evicts_oldest_with_servfail`.
3. **Actualización interrumpida** (proceso muerto a mitad de descarga o de cambio): siguen activas
   las listas anteriores y el puntero nunca apunta a una generación incompleta. → Tarea 8,
   `killed_mid_download_keeps_previous` y `pointer_written_last`.
4. **Reloj del móvil mal puesto**: un manifiesto válido que parece «del futuro» por un reloj
   atrasado no se acepta, pero la app lo dice («Comprueba la fecha y hora del móvil») en vez de
   fallar en silencio para siempre. → Tarea 8, `future_manifest_reports_clock_hint`.
5. **Ráfaga de consultas** (una app que hace miles de consultas por segundo): la cola de eventos
   descarta los antiguos y cuenta los perdidos; las notificaciones respetan el límite por dominio;
   el registro no crece más de 7 días. → Tarea 4, `event_queue_overflow_counts_dropped`; Tarea 9,
   `danger_notification_rate_limited_per_domain`.

---

### Task 1: CI fiable frente a los 429 de Maven Central

**Spec:** §2.6, §6.8 (primera tarea). Skill: `superpowers:systematic-debugging` primero.

**Ficheros:**
- Modificar: `.github/workflows/android.yml` (y `release.yml` / `verification-metadata.yml` si
  comparten la causa), `android/app/build.gradle.kts` (configuraciones `robolectricRuntime*`) según
  la causa.
- Documentar: `docs/android.md` (sección «Caché de dependencias en CI»).

**Interfaces:** ninguna nueva.

- [ ] **Paso 1: Reproducir con evidencia.** Recoger de los logs de las ejecuciones fallidas del
  2026-12-06 (`47613191944`, `47615740010` intento 1, `47617678710`) qué artefactos se descargaron
  y desde qué paso; comprobar en un run verde si `actions/setup-java` restauró la caché (`Cache
  restored from key …`) y si `syncRobolectricRuntime` y la resolución de plugins leen de
  `~/.gradle/caches`. Anotar la causa raíz en el informe (p. ej. clave de caché que no incluye
  las configuraciones de Robolectric, caché guardada solo en `main` y no restaurable desde
  ramas/PR, o descarga fuera de la caché de Gradle).
- [ ] **Paso 2: Prueba que falla.** Añadir al job `build` un paso que, tras restaurar caché,
  ejecute `./gradlew --offline :app:syncRobolectricRuntime help` y falle si necesita red. Debe
  fallar con la configuración actual (demuestra la causa).
- [ ] **Paso 3: Corregir la causa** (sin reintentos a ciegas): caché explícita con
  `actions/cache` fijada por SHA cuya clave incluya `android/gradle/verification-metadata.xml`,
  `android/gradle/libs.versions.toml`, `android/app/build.gradle.kts` y el wrapper; guardada en
  `main` y restaurable en ramas y PR; un job previo único de «calentamiento» si hace falta, para
  que los 5 jobs no descarguen en paralelo.
- [ ] **Paso 4: Verificar.** Tres ejecuciones seguidas en la rama: el paso `--offline` pasa en
  todos los jobs y ningún log contiene `repo.maven.apache.org` en una descarga de Robolectric ni
  del plugin licensee.
- [ ] **Paso 5: Commit** `ci(android): restore Gradle dependency cache before Robolectric and plugin resolution`.

---

### Task 2: Fuentes aprobadas en el flujo de listas

**Spec:** §2.4, §6.9; pendientes «Fuentes de datos aprobadas para el Plan 4». Skills:
`abogado-digital:propiedad-intelectual-ia` (fichas y NOTICE) y Doctor Rust para `korin-cli`.

**Ficheros:**
- Modificar: `data/sources.json`, `docs/legal/fuentes-de-datos.md` (6 fichas nuevas con ancla),
  `NOTICE`, `scripts/fetch_sources.py`, `scripts/test_fetch_sources.py`,
  `core/crates/korin-cli/src/build.rs`, `docs/formats.md` (§ sources.json y § Compilación),
  `.github/workflows/lists.yml` (job `sign`, validación previa).
- Test: `core/crates/korin-cli/tests/` (existentes de `lists build`), `scripts/test_*.py`.

**Interfaces:**
- Produces: campo opcional nuevo en cada fuente de `sources.json`:
  `"exclude": ["<id de otra fuente>", …]` — los dominios que aparezcan en esas fuentes se restan de
  esta antes de unirla a su `kind`. La fuente excluida puede tener `"kind": "exclude"` (se descarga,
  no se publica). `members` ya admite patrones (Talos: `"members": "*.txt"`).
- Produces: subcomando `korin manifest check <manifest.json> --max-future-hours 48` (exit 0 si
  estructura, `format`, nombres `<kind>-<16 hex>.kfl|.khs` y `generated_at` ≤ ahora+48 h; 2 si no).

- [ ] **Paso 1: Fichas legales y NOTICE** de las 6 fuentes, con el texto de sus fichas
  (`docs/legal/fuentes-de-datos.md` §7; incluidos Snota418 y «Copyright 2021 Adguard Software Ltd»).
  La `test_data_files.py` existente debe seguir verificando que cada `legal` apunta a un encabezado
  real.
- [ ] **Paso 2: Pruebas que fallan** en `korin-cli`: `exclude_removes_domains_of_excluded_source`
  (fuente A con `a.com`, `b.com`; fuente B excluida con `b.com` ⇒ lista final sin `b.com`),
  `exclude_unknown_id_is_usage_error` (exit 1), `exclude_kind_is_never_published` (sin entrada en
  el manifiesto), `manifest_check_rejects_future_generated_at` (ahora+49 h ⇒ 2).
- [ ] **Paso 3: Implementar** `exclude` y `kind: "exclude"` en `parse_source`/`collect_inputs` y el
  subcomando `manifest check`; documentar ambos en `docs/formats.md`.
- [ ] **Paso 4: Añadir las fuentes** a `data/sources.json`: `durablenapkin-scam` (phishing, hosts,
  `exclude: ["norwegianlist"]`), `norwegianlist` (`kind: exclude`), `infinitytec-scams` (phishing,
  adblock), `shadowwhisperer-scam` (phishing, domains), `talos-iocs` (hashes, zip,
  `members: "*.txt"`), `nocoin` (malware, hosts), `adguard-cname-trackers` (trackers, domains,
  solo `combined_disguised_trackers_justdomains.txt`). URLs y `max_bytes` según el dictamen.
- [ ] **Paso 5: Validación antes de firmar.** En `lists.yml`, job `sign`, ejecutar
  `korin manifest check` antes de `korin manifest sign`.
- [ ] **Paso 6: Verificar en Actions** con un push a la rama (ensayo con clave desechable): las 6
  fuentes descargan (Talos incluido, que el proxy de Claude no alcanza), la compilación pasa y el
  log imprime `entries=` por lista. Anotar en el informe el tamaño de cada lista y del total, y
  el de la APK con la nueva instantánea frente a la actual; si crece más de un 50 %, el
  coordinador informa al usuario antes de seguir (spec §6.9).
- [ ] **Paso 7: Commit** `feat(lists): add approved MIT/Apache/CC0 sources with source exclusion`.

---

### Task 3: Nombres estables de listas

**Spec:** §6.2 «Nombres estables». Skills: Doctor Rust (`seguridad-cripto-rust`).

**Ficheros:** `core/crates/korin-core/src/filter.rs`, `core/crates/korin-cli/src/build.rs`,
`docs/formats.md` (§ KFL2 y § Compilación, «Determinismo»), pruebas en ambos crates.

**Interfaces:**
- Produces: `korin lists build` con `--previous <manifest.json>` y `--previous-dir <dir>` (ficheros
  de la publicación anterior): una lista cuyo **conjunto de entradas normalizadas** no ha cambiado
  conserva **el mismo fichero byte a byte** (mismo nombre, mismo sha256). Alternativa admitida si el
  Doctor Rust la justifica por escrito en `docs/formats.md`: clave SipHash derivada del contenido
  con una construcción que conserve la resistencia a HashDoS.
- `lists.yml` pasa los ficheros de la publicación anterior al build.

- [ ] **Paso 1: Pruebas que fallan:** `unchanged_list_keeps_file_name_and_bytes`,
  `changed_list_gets_new_name`, `previous_dir_with_tampered_file_is_rejected` (sha256 distinto del
  manifiesto anterior ⇒ se recompila con clave nueva, nunca se reutiliza un fichero no verificado).
- [ ] **Paso 2: Implementar** y documentar.
- [ ] **Paso 3: Verificar** en Actions dos ejecuciones seguidas de `lists.yml` en la rama (ensayo):
  las listas sin cambios conservan nombre (comparar manifiestos de los artefactos).
- [ ] **Paso 4: Commit** `feat(lists): keep unchanged list files byte-identical across builds`.

---

### Task 4: Bucle del filtro en Rust (`korin-core::tunnel`)

**Spec:** §6.3, §6.4. Skills: Doctor Rust (`doctor-rust`, `async-concurrencia`, `unsafe-ffi`,
`rendimiento`). Probado en el host (Linux) con un `socketpair` `SOCK_DGRAM` como túnel falso.

**Ficheros:**
- Crear: `core/crates/korin-core/src/tunnel/mod.rs`, `…/tunnel/config.rs`, `…/tunnel/loop_.rs`,
  `…/tunnel/upstream.rs`, `…/tunnel/events.rs`, `…/tunnel/passthrough.rs`.
- Modificar: `core/crates/korin-core/src/lib.rs`, `core/crates/korin-core/Cargo.toml` (solo
  dependencias MIT/Apache aprobadas, p. ej. `libc` o `rustix` para `poll`/`eventfd`),
  `core/deny.toml` si hace falta.
- Test: `core/crates/korin-core/tests/tunnel.rs`, `core/crates/korin-core/tests/tunnel_props.rs`,
  `core/fuzz/fuzz_targets/tunnel_packet.rs`.

**Interfaces (Produces):**
```rust
pub struct EnabledCategories { pub ads: bool, pub trackers: bool, pub phishing: bool, pub malware: bool }
pub struct FilterConfig {
    pub upstream: Vec<std::net::SocketAddr>,   // 1..=4, puerto 53
    pub block_mode: BlockMode,                  // existente
    pub categories: EnabledCategories,
    pub paused: bool,                           // true = paso directo (reenvía todo, sin eventos)
}
pub struct ListFile { pub category: Category, pub path: std::path::PathBuf }
pub fn load_engine(lists: &[ListFile], allow: Vec<String>, cfg: &FilterConfig) -> Result<DnsEngine, TunnelError>;
// categoría desactivada ⇒ su DomainSet vacío; fichero > 64 MiB o KFL2 inválido ⇒ error

pub struct BlockEvent { pub unix_ms: i64, pub domain: String, pub category: Category,
                        pub src: std::net::SocketAddr, pub dst: std::net::SocketAddr }
pub enum FilterStatus { Running, Stopped, Failed }
pub struct FilterHandle { /* privado */ }
impl FilterHandle {
    pub fn update(&self, engine: DnsEngine, cfg: FilterConfig);       // intercambio atómico, sin cortar
    pub fn drain_events(&self, max: usize) -> (Vec<BlockEvent>, u64); // (eventos, descartados desde la última llamada)
    pub fn status(&self) -> FilterStatus;
    pub fn stop(self);                                                // despierta el bucle, une el hilo, cierra el fd
}
pub fn spawn_filter(tun: std::os::fd::OwnedFd, engine: DnsEngine, cfg: FilterConfig) -> Result<FilterHandle, TunnelError>;
pub fn spawn_passthrough(tun: std::os::fd::OwnedFd, upstream: Vec<std::net::SocketAddr>) -> Result<FilterHandle, TunnelError>;
// reserva independiente: no usa DnsEngine ni el estado del filtro; sin eventos
```
Comportamiento fijado: bloqueo respondido sin esperar al resolvedor; reenvío UDP no bloqueante;
tabla de pendientes acotada (p. ej. 512) con expulsión de la más antigua respondiendo SERVFAIL;
SERVFAIL a los 3 s; pánico al procesar un paquete ⇒ se descarta y se sigue; un pánico fuera de
esa zona ⇒ `FilterStatus::Failed`, el hilo termina **sin** cerrar el proceso; solo eventos de
`Decision::Blocked(_)`; cola de 1024 con descarte del más antiguo; IPv4 e IPv6.

- [ ] **Paso 1: Pruebas que fallan** (`tests/tunnel.rs`, servidor DNS falso en `127.0.0.1` y
  túnel `socketpair`): `blocked_query_answered_without_upstream` (respuesta `0.0.0.0` con el
  resolvedor parado), `allowed_query_forwarded_and_wrapped`, `timeout_yields_servfail` (≤ 3,5 s),
  `pending_table_full_evicts_oldest_with_servfail`, `upstream_socket_error_is_recreated`,
  `disabled_category_is_forwarded`, `allowlist_overrides_block`, `paused_forwards_everything_without_events`,
  `update_swaps_lists_without_dropping_inflight`, `event_queue_overflow_counts_dropped`,
  `stop_closes_tun_and_joins`, `passthrough_forwards_without_engine`,
  `ipv6_query_blocked_with_unspecified`.
- [ ] **Paso 2: Pruebas de propiedades** (`tunnel_props.rs`, proptest ya en el workspace):
  cualquier secuencia de bytes escrita en el túnel ⇒ el hilo sigue `Running` y, como mucho, una
  respuesta por paquete.
- [ ] **Paso 3: Implementar** según las interfaces.
- [ ] **Paso 4: Objetivo de fuzzing** `tunnel_packet` (paquete arbitrario por la ruta de decisión y
  de construcción de respuesta) añadido a `fuzz-smoke` de `core.yml` (60 s, como los existentes).
- [ ] **Paso 5: Verificar** `cargo test --locked -p korin-core`, `cargo clippy --locked
  --all-targets -- -D warnings`, `cargo deny check`, y compilación para los triples Android.
- [ ] **Paso 6: Commit** `feat(core): DNS filter loop over a tun file descriptor`.

---

### Task 5: Puente JNI del filtro y endurecimiento de la interfaz

**Spec:** §6.2 (varias claves), §6.3, §6.4, §6.10 (RUST-M1, M3, M4, M7). Skills: Doctor Rust
(`unsafe-ffi`, `rust-movil`).

**Ficheros:** `core/crates/korin-jni/src/lib.rs`, `…/src/api.rs`, `…/tests/api.rs`,
`…/tests/props.rs`, `…/tests/jvm.rs` + `tests/java`, `core/fuzz/fuzz_targets/` (objetivo de
configuración), `android/app/src/main/kotlin/io/github/egt17baa/egtkorin/core/KorinNative.kt`,
`…/core/KorinNativeApi.kt`, `docs/formats.md` (§ Interfaz JNI).

**Interfaces (Produces, `KorinNativeApi`):**
```kotlin
fun nativeVerifyManifest(publicKeysHex: Array<String>, sig: ByteArray, manifest: ByteArray): String // 1..=8 claves, minúsculas (RUST-M3); vale si verifica con cualquiera
fun nativeCheckListFile(sha256Hex: String, size: Long, bytes: ByteArray)                           // sin cambios
fun nativeValidateListFile(kind: String, path: String)          // carga KFL2/KHS1 como lo haría el filtro; ≤ 64 MiB
fun nativeFilterStart(tunFd: Int, configJson: String): Long     // asume la propiedad del fd; devuelve id > 0
fun nativePassthroughStart(tunFd: Int, upstreamJson: String): Long
fun nativeFilterUpdate(handle: Long, configJson: String)
fun nativeFilterPollEvents(handle: Long, max: Int): String      // {"dropped":n,"events":[{"t":ms,"domain":"…","category":"ads|trackers|phishing|malware","src":"ip:port","dst":"ip:port"}]}
fun nativeFilterStatus(handle: Long): Int                       // 0 Running, 1 Stopped, 2 Failed
fun nativeFilterStop(handle: Long)                              // idempotente
```
`configJson` (≤ 1 MiB; campos desconocidos = error):
`{"upstream":["9.9.9.9:53"],"block_mode":"zero"|"nxdomain","categories":{"ads":true,"trackers":true,"phishing":true,"malware":true},"paused":false,"lists":[{"kind":"ads","path":"/…"}],"allow":["example.com"]}`
con `allow` ≤ 10 000 entradas. Los ids viven en un registro global en Rust (nunca punteros crudos
hacia Kotlin); id desconocido ⇒ `KorinException("unknown filter handle")`. RUST-M1: `ErrorPolicy`
propia que no deja `null` sin excepción; RUST-M4: longitud de cadenas comprobada antes de copiar
(cadenas de clave ≤ 64, `configJson` por bytes); RUST-M7: `invalid manifest JSON` fijo.

- [ ] **Paso 1: Pruebas que fallan** en `tests/api.rs` y `tests/jvm.rs`:
  `verify_manifest_accepts_second_key`, `verify_manifest_rejects_uppercase_key`,
  `verify_manifest_json_error_message_is_fixed`, `config_unknown_field_rejected`,
  `config_allow_over_limit_rejected`, `unknown_handle_throws`, `stop_twice_is_ok`,
  `poll_events_json_shape`, `validate_list_file_rejects_truncated_kfl`, y en la JVM real
  `filter_start_on_socketpair_blocks_and_stops` (fd de un `socketpair` creado en Rust para la prueba).
- [ ] **Paso 2: Implementar** y actualizar `KorinNative.kt`/`KorinNativeApi.kt` y `docs/formats.md`.
- [ ] **Paso 3: Propiedades/fuzzing** de `configJson` arbitrario (sin pánico, error o éxito) en
  `props.rs` y un objetivo de fuzzing añadido a `fuzz-smoke`.
- [ ] **Paso 4: Verificar** como en la Tarea 4 + `cargo test -p korin-jni --features jvm-test`.
- [ ] **Paso 5: Commit** `feat(jni): DNS filter bridge, multi-key manifest verification and JNI hardening`.

---

### Task 6: Almacenamiento y ajustes

**Spec:** §6.6. Skills: `ingeniero-movil-senior:desarrollo-movil-senior`, abogado digital
(Room, DataStore, WorkManager, KSP/compilador de Room, navegación de Compose).

**Ficheros:**
- Modificar: `android/gradle/libs.versions.toml`, `android/app/build.gradle.kts`,
  `android/gradle/verification-metadata.xml` (regenerado en GitHub), `docs/android.md` (licencias).
- Crear (`android/app/src/main/kotlin/io/github/egt17baa/egtkorin/`): `data/AppDatabase.kt`,
  `data/BlockEventDao.kt`, `data/AllowedDomainDao.kt`, `data/Entities.kt`, `settings/Settings.kt`,
  `settings/SettingsRepository.kt`, `AppGraph.kt` (inyección manual; una sola `NativeLoader`,
  Final M3).
- Modificar: `MainActivity.kt`, `core/KorinNative.kt` (usar el loader de `AppGraph`).
- Test: `android/app/src/test/kotlin/…/data/`, `…/settings/`.

**Interfaces (Produces):**
```kotlin
enum class Upstream { QUAD9, CLOUDFLARE, OPERATOR }
enum class FilterCategory { ADS, TRACKERS, PHISHING, MALWARE }
data class Settings(
    val filterEnabled: Boolean = false,
    val pausedUntilMs: Long = 0,               // 0 = sin pausa; Long.MAX_VALUE = hasta reactivar
    val upstream: Upstream = Upstream.QUAD9,
    val categories: Set<FilterCategory> = FilterCategory.entries.toSet(),
    val updateOnlyUnmetered: Boolean = true,
)
interface SettingsRepository { val settings: Flow<Settings>; suspend fun update(transform: (Settings) -> Settings) }
@Entity data class BlockEventEntity(@PrimaryKey(autoGenerate = true) val id: Long = 0, val timeMs: Long,
    val domain: String, val category: FilterCategory, val appUid: Int?, val appLabel: String?)
@Entity data class AllowedDomainEntity(@PrimaryKey val domain: String, val addedMs: Long)
interface BlockEventDao { suspend fun insertAll(e: List<BlockEventEntity>); fun recent(limit: Int): Flow<List<BlockEventEntity>>; suspend fun deleteOlderThan(cutoffMs: Long): Int }
interface AllowedDomainDao { fun all(): Flow<List<AllowedDomainEntity>>; suspend fun add(d: AllowedDomainEntity); suspend fun remove(domain: String) }
class AppGraph(context: Context) { val nativeLoader: NativeLoader; val native: KorinNativeApi; val settings: SettingsRepository; val db: AppDatabase }
```
Base de datos y DataStore en almacenamiento interno, excluidos de copias (Tarea 8 completa las reglas).

- [ ] **Paso 1: Pruebas que fallan** (Robolectric): `settings_defaults_match_spec`,
  `settings_update_persists`, `delete_older_than_7_days`, `allowed_domain_add_remove`,
  `allowed_domain_is_normalized_lowercase`, `single_native_loader_instance`.
- [ ] **Paso 2: Dependencias** con visto bueno de licencia; regenerar metadatos en GitHub; licensee
  en verde.
- [ ] **Paso 3: Implementar.**
- [ ] **Paso 4: Verificar** `./gradlew :app:testDebugUnitTest :app:lint detekt ktlintCheck` en CI.
- [ ] **Paso 5: Commit** `feat(app): settings, block log and allowlist storage`.

---

### Task 7: Variante «prueba» de la APK

**Spec:** §6.7. Skills: `seguridad-criptografia-movil`.

**Ficheros:** `android/app/build.gradle.kts`, `.github/workflows/android.yml`, `docs/android.md`,
`docs/claves.md` (clave de prueba: generar, guardar en el gestor de contraseñas del titular y en el secreto del entorno
`prueba`; rotar), `android/app/src/prueba/res/values/strings.xml` (nombre visible).

**Interfaces (Produces):** tipo de compilación `prueba` que hereda de `release`
(`initWith(release)`, R8, no depurable), `applicationIdSuffix = ".prueba"`, nombre «EgtKorin
(prueba)». En CI: job que en `main` firma con los secretos `PRUEBA_KEYSTORE`,
`PRUEBA_KEYSTORE_PASSWORD`, `PRUEBA_KEY_ALIAS`, `PRUEBA_KEY_PASSWORD` del entorno `prueba`
(escrita con `umask 077` en `$RUNNER_TEMP`, borrada en `if: always()`), y en ramas con una clave
efímera; artefacto `egtkorin-prueba-<sha corto>.apk`, `retention-days: 30`. Si faltan los secretos
en `main`: aviso `::warning::` y no se sube APK firmada; el CI no falla. Ningún job sin `main`
referencia `PRUEBA_*`.

- [ ] **Paso 1: Prueba que falla:** paso de CI que comprueba con `aapt2 dump badging` el
  `package: name='io.github.egt17baa.egtkorin.prueba'`, `debuggable` ausente y el nombre visible;
  y con `apksigner verify --print-certs` que la APK de rama está firmada.
- [ ] **Paso 2: Implementar** variante, job y documentación (pasos para el usuario: generar el
  keystore, guardarlo en el gestor de contraseñas del titular, crear entorno `prueba` limitado a `main`, `gh secret set --env prueba`).
- [ ] **Paso 3: Verificar** en la rama: artefacto descargable, firmado con clave efímera, 30 días.
- [ ] **Paso 4: Commit** `ci(android): installable test variant with a fixed signing key on main`.

---

### Task 8: Actualizador de listas

**Spec:** §6.2; CRY-003, CRY-004. Skills: `desarrollo-movil-senior`, `seguridad-criptografia-movil`.

**Ficheros:**
- Crear (`…/egtkorin/lists/`): `ListsStore.kt` (generaciones), `ListsDownloader.kt` (HTTP),
  `ListsUpdater.kt` (lógica), `UpdateWorker.kt` (WorkManager), `ListsKeys.kt`
  (`PUBLIC_KEYS_HEX: List<String>` generada desde `data/keys/*.pub` por Gradle, CRY-005 parcial).
- Modificar: `lists/BundledLists.kt` (generación inicial desde la instantánea), `AppGraph.kt`,
  `AndroidManifest.xml` (`INTERNET`, `ACCESS_NETWORK_STATE`),
  `res/xml/data_extraction_rules.xml` (`<cloud-backup>` y `<device-transfer>` excluyendo todo),
  `scripts/fetch_snapshot.py` + `android/lists-snapshot.lock` (CRY-004: `manifest_sha256`,
  `generated_at`; fallo si el snapshot descargado no casa con el lock).
- Test: `android/app/src/test/kotlin/…/lists/`, `scripts/test_fetch_snapshot.py`.

**Interfaces (Produces):**
```kotlin
data class ActiveLists(val generatedAtUnix: Long, val files: Map<String, File>) // kind -> fichero
interface ListsStore {
    fun active(): ActiveLists?                          // null solo antes de instalar la instantánea
    fun stageDir(): File                                // directorio nuevo y vacío en noBackupFilesDir
    fun commit(stage: File, generatedAtUnix: Long)      // escribe el puntero al final (atómico + fsync), borra la generación vieja
    fun installedGeneratedAtUnix(): Long?
}
sealed interface UpdateResult {
    data object UpToDate : UpdateResult
    data class Updated(val generatedAtUnix: Long) : UpdateResult
    data class Failed(val reason: UpdateFailure) : UpdateResult
}
enum class UpdateFailure { NETWORK, BAD_SIGNATURE, ROLLBACK, CLOCK_SKEW, BAD_FILE, TOO_LARGE, STORAGE }
class ListsUpdater(store: ListsStore, http: ListsDownloader, native: KorinNativeApi, clock: () -> Long) { suspend fun runOnce(): UpdateResult }
object UpdateScheduler { fun schedule(context: Context, onlyUnmetered: Boolean); fun runNow(context: Context) }
val ListsUpdater.lastResult: Flow<Pair<Long, UpdateResult>?> // instante y resultado, para Ajustes
fun interface OnListsChanged { fun onListsChanged(active: ActiveLists) } // la Tarea 9 lo usa para recargar el filtro
```
`ListsDownloader` usa `HttpsURLConnection`; solo `https://github.com/Egt17baa/EgtKorin/releases/download/lists-current/`
y redirecciones a `objects.githubusercontent.com` / `release-assets.githubusercontent.com` (lista
cerrada); topes de §Restricciones; tiempos de espera de 15 s de conexión y 60 s de lectura. Un
fichero ya presente en la generación activa con mismo nombre y sha256 se enlaza/copia sin
descargar. `CLOCK_SKEW` cuando `generated_at` > ahora + 48 h.

- [ ] **Paso 1: Pruebas que fallan** (servidor HTTP falso en JVM, `KorinNativeApi` real en la JVM
  si está disponible o falso con la misma semántica): `first_run_installs_bundled_snapshot`,
  `valid_update_switches_atomically`, `bad_signature_keeps_previous`, `older_manifest_is_rollback`,
  `future_manifest_reports_clock_hint`, `wrong_sha_keeps_previous`, `oversized_file_aborts_before_reading_all`,
  `unchanged_file_not_downloaded`, `killed_mid_download_keeps_previous` (simula excepción entre
  ficheros), `pointer_written_last`, `redirect_to_foreign_host_rejected`,
  `data_extraction_rules_exclude_everything` (parsea el XML).
- [ ] **Paso 2: Implementar.** WorkManager: trabajo periódico único (`ExistingPeriodicWorkPolicy.UPDATE`)
  de 24 h con `NetworkType.UNMETERED` o `CONNECTED` y `requiresBatteryNotLow`.
- [ ] **Paso 3: CRY-004** lock de la instantánea y su prueba en `scripts/`.
- [ ] **Paso 4: Verificar** pruebas, lint y detekt en CI.
- [ ] **Paso 5: Commit** `feat(app): signed list updater with atomic generations`.

---

### Task 9: Servicio VPN, notificaciones y control del filtro

**Spec:** §6.3, §6.4, §6.5 (notificaciones), §6.6. Skills: `desarrollo-movil-senior`,
`seguridad-criptografia-movil` (superficie de la VPN).

**Ficheros:**
- Crear (`…/egtkorin/filter/`): `EgtKorinVpnService.kt`, `FilterController.kt`, `FilterState.kt`,
  `VpnConfig.kt` (direcciones, MTU, rutas; elegidas aquí y documentadas en `docs/android.md`),
  `EventPump.kt` (lee eventos cada 1 s, atribuye UID, guarda en Room), `Notifications.kt`,
  `NotificationActionReceiver.kt`, `BootReceiver.kt`, `PrivateDnsMonitor.kt`, `RestartPolicy.kt`.
- Modificar: `AndroidManifest.xml` (servicio con `BIND_VPN_SERVICE`, receptores,
  `FOREGROUND_SERVICE` y el tipo que exija targetSdk 37, `POST_NOTIFICATIONS`,
  `RECEIVE_BOOT_COMPLETED`), `AppGraph.kt`, `res/values/strings.xml` y `res/values-en/strings.xml`,
  `android/app/build.gradle.kts` (copia `data/never-block.txt` a los assets, como la instantánea).
- Test: `android/app/src/test/kotlin/…/filter/`.

**Interfaces (Produces):**
```kotlin
sealed interface FilterState {
    data object Off : FilterState
    data object Starting : FilterState
    data class Active(val missing: Set<FilterCategory>) : FilterState  // categorías apagadas
    data class Paused(val untilMs: Long) : FilterState
    data object Fallback : FilterState          // reserva: internet sin filtrar
    data class Error(val reason: String) : FilterState
}
class FilterController(context: Context, graph: AppGraph) {
    val state: StateFlow<FilterState>
    val privateDnsBypass: StateFlow<Boolean>
    fun prepareIntent(): Intent?                // VpnService.prepare
    fun start(); fun stop()
    fun pause(untilMs: Long); fun resume()
    fun setCategory(c: FilterCategory, enabled: Boolean)
    suspend fun allow(domain: String)           // Room + recarga en caliente
}
class RestartPolicy(clock: () -> Long) { fun onFailure(): Decision } // Decision = RESTART | GIVE_UP (3 en 10 min)
```
Reglas fijas: el servicio guarda el `ParcelFileDescriptor` y pasa a Rust `pfd.dup().detachFd()`;
fallo del hilo (`status == 2`) ⇒ `RestartPolicy`; `GIVE_UP` ⇒ si `isLockdownEnabled` (API 29+)
`nativePassthroughStart` con un nuevo `dup` y estado `Fallback` + aviso; si no, cerrar la VPN,
estado `Error` + aviso. Pausa ⇒ `nativeFilterUpdate` con `paused: true` y alarma para reanudar.
`onRevoke` ⇒ `Off` y `filterEnabled = false`. Atribución: `getConnectionOwnerUid(IPPROTO_UDP,
src, dst)` en API 29+, `null` antes. Aviso de peligro solo para `phishing`/`malware`, uno por
dominio cada 10 min, con acción «Permitir este dominio». Borrado diario de eventos > 7 días.
«Operador»: DNS de la red por defecto, actualizado en cada cambio de red (sin direcciones del propio
túnel).

- [ ] **Paso 1: Pruebas que fallan** (Robolectric/JVM, `KorinNativeApi` falso):
  `restart_policy_gives_up_after_three_in_ten_minutes`, `give_up_in_lockdown_starts_passthrough`,
  `give_up_without_lockdown_stops_vpn_and_notifies`, `pause_sends_paused_config_and_schedules_resume`,
  `revoke_sets_off_and_disables`, `danger_notification_rate_limited_per_domain`,
  `ads_and_trackers_never_notify`, `allow_action_adds_domain_and_reloads`,
  `event_pump_attributes_uid_on_api29_only`, `network_change_reconfigures_operator_dns`,
  `private_dns_strict_sets_bypass_flag`, `boot_receiver_restarts_only_if_enabled`,
  `config_json_matches_settings` (categorías, resolvedor, allowlist ∪ `never-block`).
- [ ] **Paso 2: Implementar.**
- [ ] **Paso 3: Verificar** pruebas, lint, detekt.
- [ ] **Paso 4: Commit** `feat(app): local DNS VPN service with pause, alerts and fallback`.

---

### Task 10: Interfaz (inicio, registro, excepciones, ajustes)

**Spec:** §6.5; Final M1. Skills: `desarrollo-movil-senior`; estilo Aurora del Plan 3.

**Ficheros:**
- Modificar: `ui/home/HomeScreen.kt`, `HomeViewModel.kt`, `HomeState.kt`, `ShieldCard.kt`,
  `ModuleGrid.kt`, `MainActivity.kt` (navegación, permiso de VPN y de notificaciones).
- Crear: `ui/log/LogScreen.kt` + `LogViewModel.kt`, `ui/allow/AllowListScreen.kt` +
  `AllowListViewModel.kt`, `ui/settings/SettingsScreen.kt` + `SettingsViewModel.kt`,
  `ui/Navigation.kt`; textos en `res/values/strings.xml` y `res/values-en/strings.xml`.
- Test: `android/app/src/test/kotlin/…/ui/`.

**Interfaces:** consume `FilterController`, `SettingsRepository`, DAOs, `ListsUpdater.lastResult`,
`ListsStore.installedGeneratedAtUnix()`.

Textos fijados por la spec: «Estás protegido» (solo con `Active(missing ∩ {PHISHING, MALWARE} = ∅)`
y sin `privateDnsBypass`), «Hemos bloqueado una web peligrosa: <dominio>», «Permitir este dominio»,
«Comprueba la fecha y hora del móvil» (`CLOCK_SKEW`), «La protección se ha detenido por un error»,
«La protección está detenida por un error; tienes internet sin filtrar» (`Fallback`).

- [ ] **Paso 1: Pruebas que fallan** (Compose + Robolectric): `shield_protected_only_when_dangerous_categories_on`,
  `shield_warns_when_phishing_off`, `shield_shows_private_dns_warning`, `toggle_requests_vpn_permission_when_needed`,
  `module_card_toggles_category`, `log_allow_button_adds_exception`, `allowlist_remove`,
  `settings_upstream_choice_persists`, `settings_update_now_enqueues_work`,
  `lists_older_than_7_days_shows_warning`, `notification_permission_requested_on_api33_plus`,
  `home_viewmodel_logs_unexpected_error` (Final M1: `Error` no `LinkageError` en `engineVersion`
  ⇒ estado de error y `Log.w`), y accesibilidad (`contentDescription`, objetivos ≥ 48 dp) en las
  pantallas nuevas.
- [ ] **Paso 2: Implementar.**
- [ ] **Paso 3: Verificar** pruebas, lint, detekt, contraste (prueba existente de `Contrast.kt`).
- [ ] **Paso 4: Commit** `feat(app): filter controls, block log, allowlist and settings screens`.

---

### Task 11: Pruebas en dispositivo y comprobaciones de la APK

**Spec:** §6.8; Final M4, M5, Final fix 2 Minor.

**Ficheros:** `android/app/src/androidTest/kotlin/…/FilterEndToEndTest.kt`, `…/EngineSmokeTest.kt`,
`.github/workflows/android.yml`, `android/expected-permissions.txt`, `docs/android.md`.

**Interfaces:** consume todo lo anterior; no produce API.

- [ ] **Paso 1: Pruebas que fallan en el emulador** (los tres de la matriz, contra la variante que
  ya prueba el job `emulator`):
  `filter_blocks_domain_from_bundled_snapshot` (antes: `adb shell appops set <pkg> ACTIVATE_VPN allow`;
  un dominio de `data/lists/ads.txt` resuelve a `0.0.0.0`), `filter_allowed_domain_gets_answer_or_servfail`,
  `filter_stop_restores_system_resolution`, `hostile_manifest_throws_korin_exception` y
  `hostile_list_size_throws_korin_exception` (Final M5: el proceso sigue vivo).
- [ ] **Paso 2: Permisos fijados** (Final M4): `aapt2 dump permissions` de la APK release y de la
  `prueba` comparado línea a línea con `android/expected-permissions.txt`; `aapt2 dump xmltree`
  confirma `allowBackup=false`.
- [ ] **Paso 3:** el `::error::could not determine guest PAGE_SIZE` incluye las salidas crudas de
  `getconf` y `smaps` (Final fix 2 Minor).
- [ ] **Paso 4: Verificar** CI completa en verde en la rama.
- [ ] **Paso 5: Commit** `test(android): end-to-end DNS filter test on emulators and pinned permissions`.

---

### Task 12: Revisión de seguridad del Plan 4

Igual que la Tarea 8 del Plan 3: auditorías de solo lectura en paralelo
(`auditor-android-cripto:revisor-cripto` sobre actualizador, claves, firma de la variante y
superficie de la VPN; `auditor-android-cripto:revisor-dependencias` sobre las dependencias
nuevas; Doctor Rust `revisar-codigo-rust` + `unsafe-ffi` sobre `tunnel` y el JNI nuevo, con
fuzzing ampliado), informes en `docs/superpowers/handoff/sdd-plan-4/auditorias/`, corrección de
Critical/Important y menores a pendientes del Plan 5.

- [ ] **Paso 1:** auditorías.
- [ ] **Paso 2:** correcciones con revisión.
- [ ] **Paso 3:** CI en verde.
- [ ] **Paso 4: Commit** `fix: plan 4 security review findings`.

---

Después de la Tarea 12: revisión final de la rama, una ola de correcciones, re-revisión,
`superpowers:finishing-a-development-branch` y **preguntar al usuario** si quiere PR.
