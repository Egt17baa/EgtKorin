# Plan 3 — Esqueleto de la app Android, puente JNI y firma de la APK

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Una APK de EgtKorin que se compila de forma reproducible en GitHub Actions. Carga el motor Rust por JNI, muestra la pantalla de inicio Aurora con el estado real de las listas incluidas, y la versión que se publica la firma GitHub con la clave del usuario.

**Architecture:**
- Un crate nuevo, `korin-jni` (`cdylib`), es la única frontera `unsafe`. Expone una interfaz JNI mínima con tipos simples y delega todo en `korin-core`.
- `cargo-ndk` compila `libkorin.so` para cada ABI. Una tarea de Gradle la copia a `jniLibs`.
- La app es un único módulo `:app` con Kotlin y Compose:
  - un tema Aurora con cristal (Haze) y contraste automático;
  - una pantalla de inicio cuyos módulos aún están «Sin activar»;
  - la lectura del manifiesto de listas incluido en la APK, verificado con la clave pública.
- CI compila, prueba y bloquea licencias no permitidas. Otro flujo firma y publica la APK cuando se crea una etiqueta `v*`.

**Tech Stack:**
- Rust 1.97 (edición 2024) con el crate `jni` (MIT/Apache-2.0) y `cargo-ndk` (herramienta de compilación).
- Kotlin, Jetpack Compose y Material 3, con AndroidX (Apache-2.0) y Haze (Apache-2.0).
- Gradle con catálogo de versiones, Android SDK/NDK, `app.cash.licensee` (Apache-2.0), detekt y ktlint.
- GitHub Actions.

**Spec:** `docs/superpowers/specs/2026-12-04-egtkorin-v1-design.md` (§5, §6, §7, §8 y §8.4, §9, §12, §13). Pendientes heredados: `docs/superpowers/plans/2026-12-04-pendientes-plan-3.md`. Claves: `docs/claves.md`. Formatos: `docs/formats.md`.

**Alcance de este plan y de los siguientes.** La v1 completa no cabe en un solo plan, así que se divide así:
- **Plan 3 (este):** esqueleto, puente, tema, CI y firma.
- **Plan 4:** actualizador de listas y filtro DNS (VpnService).
- **Plan 5:** antivirus de apps y antimalware de archivos, con cuarentena.
- **Plan 6:** pantallas avanzadas, ajustes de color completos, textos legales y política de privacidad (abogado digital), auditoría completa y primera publicación en GitHub. Compatible con F-Droid, pero sin enviarla a F-Droid (más adelante, si el usuario lo decide; decisión 2026-12-06).

Ninguna etiqueta `v*` se crea antes del Plan 6.

## Global Constraints

- Paquete Android `io.github.egt17baa.egtkorin`, minSdk **26**, targetSdk y compileSdk con la API estable más reciente disponible al ejecutar. Idiomas: español (por defecto) e inglés.
- Licencias (spec §5):
  - Dependencias directas: solo Apache-2.0 o MIT.
  - Indirectas: además BSD-2/3, ISC, Zlib, 0BSD y Unicode-3.0.
  - `licensee` **hace fallar la compilación** con cualquier otra licencia.
  - Prohibido: Google Play Services, Firebase, SDK propietarios, UniFFI/JNA (MPL) y cualquier código copiado de NetGuard, Blokada, AdGuard, DNS66 o personalDNSfilter.
- Versiones fijadas:
  - Gradle wrapper con `distributionSha256Sum`, y catálogo `gradle/libs.versions.toml` con versiones exactas, las estables más recientes al ejecutar.
  - Android SDK, NDK y build-tools fijados en `android/sdk-versions.properties`.
  - Las acciones de GitHub de los flujos nuevos se fijan a SHA de commit. Si no se puede consultar el SHA desde la sesión, se usa la etiqueta y se anota en el informe.
- Rust:
  - `korin-core` mantiene `#![forbid(unsafe_code)]`.
  - `unsafe` solo en `korin-jni`, con comentario `// SAFETY:` en cada bloque.
  - Cada función JNI envuelve su trabajo en `catch_unwind` y convierte el pánico en excepción de Java (perfil `panic = "unwind"`, ya fijado en `core/Cargo.toml`).
  - Todo `cargo` con `--locked`.
  - Todo el trabajo Rust lo hace el Doctor Rust PhD (`doctor-rust-phd:doctor-rust` + `doctor-rust-phd:rust-movil` / `unsafe-ffi`).
- ABIs: `arm64-v8a`, `armeabi-v7a`, `x86_64`. Las `.so` se alinean a páginas de 16 KB.
- APK:
  - No contiene secretos; solo la clave pública de listas (`data/keys/lists.pub`).
  - Copias de seguridad desactivadas (`android:allowBackup="false"`, más reglas de extracción de datos vacías).
  - Sin permiso `INTERNET` en este plan, porque aún no hace falta.
- Instantánea inicial de listas: la descarga Gradle desde la release `lists-current`, la verifica con `korin manifest verify` y comprueba los sha256. **Nunca se compila en el build** (KFL2 usa clave aleatoria). Si no hay red, la compilación falla con un mensaje claro, salvo con `-Pegtkorin.offlineSnapshot=<dir>`, que usa una carpeta ya verificada.
- Firma:
  - Solo el flujo `release.yml` firma, con los secretos `APK_KEYSTORE`, `APK_KEYSTORE_PASSWORD`, `APK_KEY_ALIAS` y `APK_KEY_PASSWORD`.
  - Solo se ejecuta en etiquetas `v*` del propio repositorio.
  - Antes de publicar, la huella SHA-256 del certificado debe ser igual a la del README: `7F:AA:6B:25:F8:36:BF:FA:EE:64:E3:01:83:97:68:7C:83:67:76:1B:DB:9C:10:88:A5:0F:CB:06:DE:60:A5:58`.
- El repositorio usa objetos git SHA-256: todo flujo copia el checkout manual de `core.yml`.
- Texto al usuario: nunca «virus» por heurística. Un estado desconocido o incompleto nunca se muestra como «protegido».
- Commits sin `Co-Authored-By`; terminan solo con la línea `Claude-Session`. Nunca `--amend` ni force push.

## Review Focus

1. **Pánico o error en Rust durante una llamada JNI** → la app no muere: Kotlin recibe una `KorinException` con un mensaje. Hay un test con una entrada que provoca error (firma corrupta) y otro con un pánico provocado solo en compilación de test. (Task 2)
2. **La `.so` no carga o falta su ABI** (emulador x86, dispositivo de 32 bits) → la app arranca, muestra «Motor no disponible» y ningún módulo aparece como activo. Hay un test del ViewModel con el cargador simulado fallando. (Tasks 3 y 5)
3. **Instantánea de listas corrupta, de otra clave o incompleta dentro de la APK** → la verificación al arrancar falla, el inicio muestra «Listas no verificadas» y nunca «Estás protegido». Hay un test con un manifiesto alterado. (Tasks 4 y 5)
4. **Color elegido con poco contraste** (amarillo claro, gris medio) sobre cualquier fondo → el texto cambia a un color que cumple 4,5:1. Hay un test de propiedad sobre una rejilla de colores y los tres fondos. (Task 5)
5. **Etiqueta `v*` con secretos ausentes o un keystore de otra clave** → el flujo falla antes de publicar y nunca sube una APK sin firmar o firmada con otra clave. El log no muestra secretos. (Task 7)

---

## Estructura de archivos

- `core/crates/korin-jni/` — `cdylib` `korin` → `libkorin.so`: `src/lib.rs` (funciones JNI) y `src/api.rs` (lógica segura y testeable sin JVM).
- `android/` — proyecto Gradle: `settings.gradle.kts`, `build.gradle.kts`, `gradle/libs.versions.toml`, wrapper, `sdk-versions.properties` y `app/`.
- `android/app/src/main/java/io/github/egt17baa/egtkorin/`:
  - `core/` — `KorinNative.kt`, `KorinException.kt`, `NativeLoader.kt`.
  - `lists/` — `BundledLists.kt`: verifica la instantánea.
  - `ui/theme/` — `AuroraTheme.kt`, `Contrast.kt`, `Glass.kt`, `AuroraBackground.kt`.
  - `ui/home/` — `HomeScreen.kt`, `HomeViewModel.kt`, `HomeState.kt`.
  - `MainActivity.kt`.
- `android/app/src/main/res/values{,-en}/strings.xml`.
- `scripts/android-sdk.sh` — instala el SDK y el NDK fijados (desarrollo local y CI).
- `scripts/fetch_snapshot.py` — descarga y verifica la instantánea (solo stdlib), con sus tests.
- `.github/workflows/android.yml` y `.github/workflows/release.yml`.
- `docs/android.md` — cómo compilar, probar y firmar en local. También la reproducibilidad.

---

### Task 1: Entorno Android reproducible

**Files:** Create `scripts/android-sdk.sh`, `android/sdk-versions.properties`, `docs/android.md` (sección «Entorno»).

**Interfaces:**
- Produces: `scripts/android-sdk.sh <dir>`. Instala en `<dir>` las command-line tools fijadas, con su sha256 comprobado, y después `platforms;android-<compileSdk>`, `build-tools;<v>` y `ndk;<v>`, que lee de `sdk-versions.properties`. Imprime `ANDROID_HOME=<dir>`. Es idempotente.
- `sdk-versions.properties` contiene las claves `compileSdk`, `targetSdk`, `minSdk=26`, `buildTools`, `ndk`, `cmdlineToolsUrl` y `cmdlineToolsSha256`.

- [ ] **Step 1:** Consultar `https://dl.google.com/android/repository/repository2-3.xml` y elegir las versiones estables más recientes. Anotar la fuente en el informe.
- [ ] **Step 2:** Escribir el script con `set -euo pipefail`. Debe aceptar la licencia del SDK con `yes | sdkmanager --licenses`: es una herramienta de compilación que no se distribuye; anotarlo en `docs/android.md`. Además, debe fallar si el sha256 no coincide.
- [ ] **Step 3:** Ejecutarlo en la sesión (`/tmp/claude-0/s/786887460067/scratchpad/android-sdk`). Comprobar `sdkmanager --list_installed` y que existe `ndk/<v>/toolchains/llvm`.
- [ ] **Step 4:** `rustup target add aarch64-linux-android armv7-linux-androideabi x86_64-linux-android`, y `cargo install cargo-ndk --locked` con la versión fijada en `sdk-versions.properties` (`cargoNdk=`). Documentarlo.
- [ ] **Step 5:** Commit `build(android): pinned SDK/NDK setup script`.

### Task 2: Crate `korin-jni` (Doctor Rust)

**Files:** Create `core/crates/korin-jni/{Cargo.toml,src/lib.rs,src/api.rs,tests/api.rs}`. Modify `core/Cargo.toml` (miembro), `NOTICE` (crate `jni` y sus dependencias), `docs/formats.md` (sección «Interfaz JNI»).

**Interfaces:**
- **`src/api.rs`** (seguro, sin JNI):
  - `pub fn version() -> String`: la versión del workspace.
  - `pub fn verify_manifest(public_hex: &str, sig: &[u8], manifest: &[u8]) -> Result<ManifestInfo, String>`, donde `ManifestInfo { generated_at_unix: i64, lists: Vec<ListInfo { id, kind, file, sha256, size, entries }> }`. Reutiliza `korin_core::manifest`.
  - `pub fn check_list_file(sha256_hex: &str, size: u64, bytes: &[u8]) -> Result<(), String>`.
- **`src/lib.rs`** (JNI). La clase Kotlin es `io.github.egt17baa.egtkorin.core.KorinNative`:
  - `nativeVersion(): String`;
  - `nativeVerifyManifest(publicHex: String, sig: ByteArray, manifest: ByteArray): String`. Devuelve el JSON compacto de `ManifestInfo`, que es más simple que construir objetos Java desde JNI.
  - `nativeCheckListFile(sha256Hex: String, size: Long, bytes: ByteArray)`: no devuelve nada si todo va bien.
  - Errores y pánicos se convierten en `throw io.github.egt17baa.egtkorin.core.KorinException(message)`.

- [ ] **Step 1:** Invocar `doctor-rust-phd:doctor-rust`, `doctor-rust-phd:rust-movil` y `doctor-rust-phd:unsafe-ffi`. Verificar la versión y la licencia actuales del crate `jni`, más las de su árbol, con `cargo deny check` y `scripts/check_direct_licenses.py`.
- [ ] **Step 2: tests de `api.rs` (fallan):** manifiesto válido firmado con una clave de test (`korin_core::manifest::generate_keypair`), luego firma alterada, clave pública con hex inválido, manifiesto que no es JSON, y `check_list_file` con hash y tamaño correctos e incorrectos.
- [ ] **Step 3:** Implementar `api.rs` y `lib.rs`:
  - `catch_unwind(AssertUnwindSafe(..))` en cada entrada;
  - nunca `unwrap` sobre datos de Java;
  - limitar el tamaño de `manifest` a 1 MiB y el de la firma a 64 bytes exactos.
- [ ] **Step 4: test JNI en el host:** `tests/jvm.rs` se ejecuta con `cargo test -p korin-jni --features jvm-test`. Usa la feature `invocation` de `jni`, solo en desarrollo, para arrancar una JVM, cargar la `cdylib` del host y llamar a `nativeVerifyManifest` por JNI. Comprueba el JSON y que la firma alterada lanza `KorinException`. El pánico se fuerza con una función `#[cfg(feature = "jvm-test")]`. Si en CI no hay JVM con `libjvm`, el test se omite con un mensaje explícito, pero en `android.yml` debe ejecutarse.
- [ ] **Step 5:** Compilar las tres ABIs con `cargo ndk -t arm64-v8a -t armeabi-v7a -t x86_64 --platform 26 build --locked --release -p korin-jni`, con el enlazador configurado para `-z max-page-size=16384`. Comprobarlo con `llvm-readelf -l`: todo segmento `LOAD` con `Align 0x4000`.
- [ ] **Step 6:** fmt, clippy `-D warnings`, `cargo test --locked` y `cargo deny`. Commit `feat(jni): korin-jni bridge with panic-safe entry points`.

### Task 3: Proyecto Gradle y carga del motor

**Files:** Create `android/**` (wrapper, settings, catálogo, `app/build.gradle.kts`, manifiesto, `MainActivity.kt` mínima, `core/*.kt`, `proguard-rules.pro`) y `app/src/test/.../core/NativeLoaderTest.kt`. Modify `.gitignore` (`android/.gradle`, `android/**/build`, `local.properties`, `jniLibs` generados).

**Interfaces:**
- `object KorinNative`: declaraciones `external fun` con los nombres de Task 2.
- `class NativeLoader(private val load: (String) -> Unit = System::loadLibrary)`, con `fun ensureLoaded(): Result<Unit>`.
- `class KorinException(message: String) : RuntimeException(message)`.
- Tarea Gradle `buildRustLibs`:
  - ejecuta `cargo ndk ... -o app/build/generated/jniLibs` y queda conectada a `preBuild`;
  - respeta `-Pegtkorin.abis=x86_64` para compilar más rápido en local;
  - usa la ruta de `cargo` del `PATH`, sin variables secretas.

- [ ] **Step 1:** `gradle wrapper --gradle-version <última estable>` con `--gradle-distribution-sha256-sum`. Catálogo de versiones: AGP, Kotlin, Compose BOM, activity-compose, lifecycle, core-ktx, Haze, JUnit, kotlinx-coroutines-test, detekt, ktlint (plugin `org.jlleitschuh.gradle.ktlint` o equivalente MIT/Apache) y licensee. Comprobar la licencia de cada uno.
- [ ] **Step 2: `NativeLoaderTest` (falla):** un cargador que lanza `UnsatisfiedLinkError` produce `Result.failure`, y no se reintenta en bucle.
- [ ] **Step 3:** Configurar `app/build.gradle.kts`:
  - `namespace`/`applicationId` del paquete, `minSdk 26`, `compileSdk`/`targetSdk` leídos de `sdk-versions.properties`;
  - Compose activado, `allowBackup=false`, sin `INTERNET`, R8 en release con reglas `-keep` para `KorinNative`/`KorinException`;
  - `dependenciesInfo { includeInApk = false; includeInBundle = false }`, porque F-Droid rechaza ese blob.
- [ ] **Step 4:** Configurar licensee con `allow("Apache-2.0")`, `allow("MIT")`, las indirectas permitidas de la spec §5 y `allowUrl` solo para URLs de esas licencias, con una justificación en un comentario.
- [ ] **Step 5:** `./gradlew :app:assembleDebug :app:testDebugUnitTest :app:licensee` en verde. Comprobar que la APK incluye las tres `.so` (`unzip -l`).
- [ ] **Step 6:** Commit `feat(android): gradle project with native engine loading`.

### Task 4: Instantánea de listas incluida y verificada

**Files:** Create `scripts/fetch_snapshot.py`, `scripts/test_fetch_snapshot.py`, `lists/BundledLists.kt` y su test. Modify `app/build.gradle.kts` (tarea `fetchListsSnapshot` → `app/build/generated/assets/lists/`), `docs/android.md`.

**Interfaces:**
- **`python3 scripts/fetch_snapshot.py --repo Egt17baa/EgtKorin --public data/keys/lists.pub --korin <bin> --out <dir>`**:
  - descarga `manifest.json`, `manifest.sig` y cada lista de `https://github.com/<repo>/releases/download/lists-current/<file>`;
  - ejecuta `korin manifest verify` y comprueba el sha256 y el tamaño de cada fichero;
  - escribe en `<dir>` solo si todo pasa.
- **`--from <dir>`**: verifica una carpeta local sin descargar nada (modo `offlineSnapshot`).
- **`class BundledLists(assets: AssetSource, native: KorinNativeApi)`**, con `fun verify(): SnapshotState`. `SnapshotState` es `Verified(generatedAt: Instant, lists: List<ListInfo>)`, `Invalid(reason: String)` o `EngineUnavailable`.
  - Lee `lists/manifest.json`, `lists/manifest.sig` y la clave pública, que va como recurso `raw` generado desde `data/keys/lists.pub` en la compilación.
  - Llama a `nativeVerifyManifest` y a `nativeCheckListFile`.
- **`interface KorinNativeApi`**: la implementan `KorinNative` en producción y un doble en los tests.

- [ ] **Step 1: tests (fallan).**
  - Python, con un servidor local fabricado y una clave de test (reutilizar el patrón de `test_fetch_sources.py`):
    - descarga correcta;
    - firma alterada → exit 1 y nada escrito;
    - un sha256 distinto → exit 1;
    - `--from` válido e inválido.
  - Kotlin: `BundledLists` con un doble que devuelve OK, con otro que lanza `KorinException` y con un fichero ausente.
- [ ] **Step 2:** Implementar.
  - La tarea Gradle se cachea por el `generated_at` del manifiesto remoto y declara sus entradas y salidas.
  - La compilación de CI usa siempre la release real.
- [ ] **Step 3:** Commit `feat(android): verified bundled lists snapshot`.

### Task 5: Tema Aurora y pantalla de inicio

**Files:** Create `ui/theme/*`, `ui/home/*` con sus tests unitarios y de Compose (`app/src/test`, Robolectric si su licencia es MIT/Apache, o pruebas puras del ViewModel), y `strings.xml` (es y en).

**Interfaces:**
- `fun contentColorFor(background: Color, preferred: Color): Color`. Devuelve `preferred` si cumple el contraste WCAG ≥ 4,5:1; si no, el blanco o negro con más contraste. Se implementa a mano con la luminancia relativa de WCAG 2.x.
- `enum class Backdrop { Aurora, Light, Amoled }` y `data class AuroraColors(seed: Color, backdrop: Backdrop)`. La semilla por defecto es un violeta propio; el selector de color completo queda para el Plan 6.
- `Modifier.glass(level: GlassLevel)`:
  - en Android 12+ usa el desenfoque de Haze;
  - en versiones anteriores usa solo translucidez;
  - `GlassLevel` tiene tres niveles.
- `HomeState`:
  - `engine: EngineStatus` (`Ready(version)` o `Unavailable`);
  - `lists: SnapshotState`;
  - `modules: List<ModuleCard(kind, status = NotActive, count = null)>`;
  - `shield: Shield`. Este se deriva así: `Protected` solo si el motor está listo, las listas están verificadas y todos los módulos están activos; si no, `Partial(missing)` o `Unavailable`. En este plan siempre es `Partial`, porque los módulos llegan en los planes 4 y 5.
- `HomeViewModel(loader, bundledLists)` expone `StateFlow<HomeState>`.

- [ ] **Step 1: tests (fallan).**
  - Contraste: propiedad sobre una rejilla de 4096 colores × 3 fondos, siempre ≥ 4,5. Valores conocidos: blanco sobre `#070b1a` > 15.
  - ViewModel: con el motor no disponible, `Unavailable` y ningún «Protegido». Con listas inválidas, nunca `Protected`. Con todo bien pero módulos sin activar, `Partial`.
- [ ] **Step 2:** Implementar el tema según el §7: fondo `#070b1a` con 2 o 3 manchas radiales teñidas con la semilla, tarjetas de cristal, barra inferior de cristal (Inicio, Red, Apps, Avanzado; Red, Apps y Avanzado muestran «Próximamente»), escudo con su estado, botón «Analizar ahora» desactivado con el texto «Disponible pronto» y la cuadrícula de módulos (Antivirus, Antiphishing, Anuncios, Rastreadores).
  - Accesibilidad: `contentDescription` en escudo y tarjetas, objetivos de 48 dp como mínimo, respeto a «reducir animaciones» (sin animación si la escala de animación del sistema es 0) y tamaños en `sp`.
  - Diseño propio; nada copiado de otras apps.
- [ ] **Step 3:** Prueba de interfaz de Compose (o una captura con Paparazzi o Roborazzi, solo si su licencia es Apache/MIT): con el estado `Partial`, el texto «Protección parcial» existe y «Estás protegido» no.
- [ ] **Step 4:** Commit `feat(android): aurora theme and home screen`.

### Task 6: CI Android

**Files:** Create `.github/workflows/android.yml`. Modify `docs/android.md`.

En push y pull_request, el flujo hace, en orden:
1. checkout SHA-256 manual;
2. JDK (solo la acción `actions/setup-java`, fijada a SHA si es posible);
3. `scripts/android-sdk.sh`, con caché por el hash de `sdk-versions.properties`;
4. Rust 1.97 con `rustup`, más los targets Android y `cargo-ndk` con versión fijada;
5. `cargo test --locked -p korin-jni --features jvm-test`;
6. `./gradlew --no-daemon :app:assembleDebug :app:assembleRelease :app:testDebugUnitTest :app:lintDebug detekt ktlintCheck :app:licensee`. `assembleRelease` se compila sin firmar, para comprobar R8;
7. comprobar la alineación de 16 KB de las `.so` dentro de la APK (`zipalign -c -P 16 -v 4`);
8. subir la APK de depuración como artefacto con retención de 7 días.

La compilación reproducible se comprueba en un job aparte: compila `assembleRelease` dos veces en directorios limpios y compara los sha256 de las APK sin firmar; deben ser iguales. Si difieren, `diffoscope` no está disponible, así que se usa `unzip` más `cmp` por entrada para localizar la diferencia, y se documenta.

- [ ] **Step 1:** Escribir el flujo y validarlo con PyYAML.
- [ ] **Step 2:** Ensayarlo en local: los mismos comandos en la sesión, en verde.
- [ ] **Step 3:** Commit `ci(android): build, test, lint and licence gate`. Tras subirlo, el flujo debe quedar en verde en GitHub; si el job reproducible falla, se corrige la causa (marcas de tiempo, rutas absolutas en la `.so`: `--remap-path-prefix`, `-C link-arg=-Wl,--build-id=none` si hace falta).

### Task 7: Firma y publicación de la APK (`release.yml`)

**Files:** Create `.github/workflows/release.yml`. Modify `docs/claves.md` (enlace al flujo), `docs/android.md` (sección «Publicar»).

Se dispara con `push` de etiquetas `v*` y con `workflow_dispatch` con `dry_run: true` por defecto, que firma con una clave desechable y no publica.
- **Job `build`** (`contents: read`): compila `assembleRelease` sin firmar, con la instantánea real verificada, y sube la APK sin firmar como artefacto.
- **Job `sign`** (`contents: read`; es el único con los secretos `APK_*`):
  - escribe el keystore desde base64 con `umask 077` en `$RUNNER_TEMP`;
  - firma con `apksigner sign` (esquemas v2 y v3; v1 desactivado, porque minSdk 26 no lo necesita);
  - comprueba con `apksigner verify --print-certs` que la huella SHA-256 es igual a la de Global Constraints y, si no, falla;
  - borra el keystore en un paso con `if: always()`;
  - sube la APK firmada y su `.sha256`.
- **Job `publish`** (`contents: write`, sin secretos): crea la release `vX.Y.Z`, que no es prerelease, con la APK, el `.sha256` y el texto «Huella del certificado: …». Usa la API REST, igual que `publish_lists.py`, o `gh release create`.
- La versión sale de la etiqueta: `versionName` = etiqueta sin la `v` y `versionCode` derivado (`major*10000+minor*100+patch`). Se pasan a Gradle con `-Pegtkorin.versionName/Code`. Por defecto valen `0.0.0-dev` y `1`.

- [ ] **Step 1:** Escribir el flujo y validarlo con PyYAML. Ensayar en local la firma con un keystore desechable (`keytool` + `apksigner` del SDK fijado) y la comprobación de huella:
  - con la huella esperada sustituida por la de la clave desechable, pasa;
  - con la del README, falla.
- [ ] **Step 2:** Commit `ci(release): sign and publish APK on version tags`.
- [ ] **Step 3, tras subir:** lanzar `workflow_dispatch` con `dry_run: true`. Debe terminar en verde sin publicar nada; la huella de la clave desechable la acepta solo el modo dry-run. **No se crea ninguna etiqueta `v*` en este plan.**

### Task 8: Revisión de seguridad del puente y de la configuración

**Files:** ninguno nuevo (informes en el espacio SDD). Correcciones en los ficheros afectados.

- [ ] **Step 1:** Ejecutar el agente `auditor-android-cripto:revisor-dependencias` sobre el catálogo de Gradle y `revisor-cripto` sobre `KorinNative`/`BundledLists`, el manifiesto de Android y `release.yml`.
- [ ] **Step 2:** Revisar `korin-jni` con `doctor-rust-phd:revisar-codigo-rust` (unsafe y FFI).
- [ ] **Step 3:** Corregir los hallazgos Critical e Important. El resto se anota en `docs/superpowers/plans/2026-12-04-pendientes-plan-3.md`, en una sección «Para el Plan 4+». Commit `fix: plan 3 security review findings`.
