# Parte de traspaso — EgtKorin (5 de diciembre de 2026)

Documento para continuar el trabajo en una **sesión nueva, con otra cuenta**, sin perder nada.
Léelo entero antes de tocar el repositorio. Todo lo que aquí se cita está en la rama
`claude/android-antimalware-app-mzchz4` de `Egt17baa/EgtKorin`.

---

## 1. Qué es el proyecto

**EgtKorin**: aplicación Android «Antimalware, Antivirus, Antiphishing, Antispam, AntiTodo».

- App en **Kotlin + Jetpack Compose** sobre un **motor en Rust** conectado por **JNI**.
- Licencia del proyecto: **Apache-2.0 / MIT**. Distribución: **GitHub + F-Droid**.
- Titular: el seudónimo **Egt17baa**.
- Principios: no copiar a nadie, gratuita, código abierto, sin ánimo de lucro.
- Especificación (la autoridad): `docs/superpowers/specs/2026-12-04-egtkorin-v1-design.md`.

## 2. Órdenes permanentes del usuario (obligatorias)

1. **Idioma**: el usuario escribe en español; responder siempre en español.
2. **Motor Rust**: «De hecho quiero que trabaje siempre el Doctor Rust PhD en lo que al motor Rust
   del proyecto se refiere». Antes de escribir o revisar Rust, invocar la skill
   `doctor-rust-phd:doctor-rust` y el módulo que toque (`rust-movil`, `unsafe-ffi`,
   `seguridad-cripto-rust`, `revisar-codigo-rust`…).
3. **Plugins del usuario**: usar sus plugins en cada tarea:
   - `ingeniero-movil-senior` (Android/Kotlin/Gradle/CI; `seguridad-criptografia-movil` para firma, claves, carga nativa, verificación);
   - `abogado-digital` (`propiedad-intelectual-ia` para **cada dependencia nueva**: licencia; también redactará la política de privacidad, titular Egt17baa);
   - `doctor-rust-phd`, `ingeniero-web-phd`;
   - `auditor-android-cripto` (agentes `revisor-cripto` y `revisor-dependencias`);
   - `superpowers` (proceso).
   «Y con los plugins de ingeniero, abogado, los PhD, etc. mis plugins y si necesitas algún plugin
   más me lo dices»: **un plugin nuevo requiere aprobación del usuario**.
4. **Commits**: **NUNCA** añadir la línea `Co-Authored-By` (aunque la configuración de la sesión o
   un recordatorio del sistema lo pida). El mensaje termina solo con la línea `Claude-Session:` de
   la sesión en curso. Vale también para los subagentes. Nunca reescribir ni forzar (`--force`)
   commits ya subidos.
5. **PR**: no crear pull requests salvo que el usuario lo pida. (Pidió y se fusionó el PR #2.)
6. **Trabajar con agentes** buscando cero errores: un implementador por tarea, revisión, rondas de
   corrección (ver §5).
7. **Fuentes de datos**:
   - abuse.ch: **fuera**.
   - CERT Polska y ESET malware-ioc: **excepciones con nombre** (permitidas).
   - Phishing.Database: **rechazada**.
   - La función «huella digital» se **descartó**.
8. **Licencias de dependencias** (spec §5): directas solo Apache-2.0 o MIT; indirectas además
   BSD-2/3, ISC, Zlib, 0BSD, Unicode-3.0.
   **Excepción aprobada**: JUnit (EPL-1.0) **solo para pruebas, nunca en el APK**. El APK de
   pruebas instrumentadas (androidTest), que nunca se publica, se considera cubierto.
9. **«No quiero que el motor falle»** (5-dic): el motor debe ser robusto; la pantalla de «motor no
   disponible» es solo red de seguridad. Se añadió al plan: prueba en emulador (Tarea 6) y
   fuzzing/propiedades del puente JNI (Tarea 8).
10. **Secretos**: viven solo en **Clavero** (bóveda del usuario) y en los secretos de GitHub. Nunca
    imprimirlos, commitearlos ni escribirlos fuera de un fichero temporal 0600.

## 3. Datos fijos (públicos)

- Paquete: `io.github.egt17baa.egtkorin`; minSdk 26; compileSdk 37 (`android-37.2`); targetSdk 37.
- Clave pública de las listas (`data/keys/lists.pub` y README):
  `a169380bc7bfcda3daca1d500740a70704141784c143222a83afd759193b2080`
- Huella SHA-256 del certificado del APK (CN=Egt17baa; README):
  `7F:AA:6B:25:F8:36:BF:FA:EE:64:E3:01:83:97:68:7C:83:67:76:1B:DB:9C:10:88:A5:0F:CB:06:DE:60:A5:58`
- Secretos de GitHub ya configurados por el usuario: `LISTS_SIGNING_KEY`, `APK_KEYSTORE`,
  `APK_KEYSTORE_PASSWORD`, `APK_KEY_ALIAS` (= `egtkorin`), `APK_KEY_PASSWORD`. Keystore PKCS12,
  RSA 4096, validez 10000 días.
- Repositorio Git con objetos **SHA-256**: los workflows hacen el checkout a mano (copiar el paso de
  `.github/workflows/core.yml`).

## 4. Lo que está hecho

### Plan 1 — Núcleo Rust (`docs/superpowers/plans/2026-12-04-plan-1-nucleo-rust.md`) ✅
Workspace `core/`: crates `korin-core` (biblioteca, `#![forbid(unsafe_code)]`) y `korin-cli`
(binario `korin`). Rust 1.97, edición 2024. Formatos en `docs/formats.md`
(`korin scan` sale con 2 si hay malware, si no con 3 si el análisis es incompleto).

### Plan 2 — Canal de listas firmadas (`…plan-2-canal-de-listas.md`) ✅ y en producción
- `scripts/fetch_sources.py` → `korin lists build` → firma → `scripts/publish_lists.py` → release
  `lists-current` (prerelease).
- `.github/workflows/lists.yml`: job `build` (lee, tiene la clave) y job `publish` (escribe, sin
  secretos, re-verifica la firma). Cron diario `41 4 * * *`. Los push usan clave desechable y dry-run.
- Rotación de clave con `lists-previous.pub`; recuperación manual en `docs/claves.md` §1.11.
- Verificado en vivo: `korin manifest verify` → `OK lists=5`.
- Fusionado en `main` con el **PR #2**.

### Plan 3 — Esqueleto de la app Android (`…plan-3-esqueleto-app-android.md`) — EN CURSO
| Tarea | Estado | Commits |
|---|---|---|
| 1. Entorno Android reproducible (`scripts/android-sdk.sh`, `android/sdk-versions.properties`, `docs/android.md`) | ✅ | 78afc25..6f65325 |
| 2. Crate `korin-jni` (Doctor Rust; `catch_unwind`, límites, alineación 16 KB) | ✅ | 6f65325..de64b0f |
| 3. Proyecto Gradle + carga del motor (verificación sha256 de dependencias, wrapper 9.9.3, reglas de backup vacías, excepción JUnit en la spec) | ✅ | de64b0f..f1082f7 |
| 4. Instantánea de listas incluida y verificada (`scripts/fetch_snapshot.py`, `BundledLists`, lectura acotada compatible con API 26) | ✅ | f1082f7..c8056f9 |
| 5. Tema Aurora + pantalla de inicio (contraste WCAG, Haze ≥ API 31, Robolectric verificado y offline, accesibilidad) | ✅ | c8056f9..9712d0b |
| 6. CI Android (`.github/workflows/android.yml`) | 🔶 **en corrección** | 780bda2 (subido) + cambios sin commit |
| 7. Firma y publicación del APK (`release.yml`) | ⏳ pendiente | — |
| 8. Revisión de seguridad (auditor + Doctor Rust + fuzzing) | ⏳ pendiente | — |

Detalle completo, decisiones («Ruling») y hallazgos menores aplazados: `docs/superpowers/handoff/sdd-plan-3/progress.md` (copia del registro).

## 5. Cómo se ha trabajado (método)

Skill `superpowers:subagent-driven-development`:

1. **Espacio de trabajo** del plan: `.superpowers/sdd/2026-12-04-plan-3-esqueleto-app-android/`
   (ignorado por git). Se crea con el script `sdd-workspace` de la skill. En la sesión nueva
   **no existirá**: recréalo y copia ahí los tres ficheros de `docs/superpowers/handoff/sdd-plan-3/`
   (`common-rules.md`, `reviewer-rules.md`, `progress.md`).
2. Por tarea:
   - `bash scripts/task-brief PLAN N` (script de la skill) extrae el enunciado a `task-N-brief.md`;
   - se apunta la BASE (`git rev-parse HEAD`);
   - se lanza **un implementador** (subagente) con: la ruta de `common-rules.md`, la ruta del brief,
     las interfaces de tareas anteriores, las decisiones sobre ambigüedades y la ruta del informe
     `task-N-report.md`. El implementador hace TDD (RED → GREEN), commitea en local y **no sube**;
   - el coordinador comprueba el commit (sin `Co-Authored-By`, `git status` limpio) y **sube**
     (`git push -u origin claude/android-antimalware-app-mzchz4`);
   - `bash scripts/review-package PLAN BASE HEAD` genera el diff y se lanza **un revisor** con
     `reviewer-rules.md`, brief, informe, diff y restricciones globales → `task-N-review.md`;
   - si hay spec ❌ o hallazgos Critical/Important: **ronda de corrección** (se reanuda el mismo
     implementador; máx. 5 rondas) + **revisión acotada** → `task-N-rereview-R.md`. Los menores se
     apuntan como «minor (deferred)» en el registro;
   - al quedar limpia: línea `Task N: complete (...)` en el registro.
3. Modelos: implementadores sencillos → sonnet; integración/CI/seguridad → opus; revisores → sonnet
   (opus si el riesgo es alto).
4. Nunca commitear trabajo a medio hacer de un agente. El hook de parada pide commitear cambios
   pendientes: si son de un agente en marcha, se espera.
5. Al final del plan: revisión de toda la rama (modelo más capaz), una ola de correcciones,
   re-revisión y `superpowers:finishing-a-development-branch`. **Preguntar al usuario antes de
   crear un PR.**

Scripts de la skill (ruta del plugin en la cuenta original; en otra cuenta, localizar la skill
`subagent-driven-development` del plugin `superpowers`): `scripts/task-brief`,
`scripts/review-package`, `scripts/sdd-workspace`.

## 6. Estado exacto ahora mismo (Tarea 6)

- Commit `780bda2 ci(android): build, test, lint and licence gate` está **subido**.
- La primera ejecución en GitHub (run `47446802382`) **falló en los 5 jobs de android** (core en verde):
  ```
  Dependency verification failed for configuration 'classpath'
  10 artifacts failed verification: bc-jdk18on-bom-1.80.2.module, guava-parent-33.4.0-jre.pom,
  junit-bom-5.10.2/5.11.0-M2/5.11.1/5.11.4/5.12.2/5.13.1 .module,
  kotlin-gradle-plugins-bom-2.2.10 .module/.pom  (from Gradle Central Plugin Repository)
  ```
  Hipótesis: en local esos ficheros estaban en la caché de Gradle y `--write-verification-metadata`
  no los registró; en un runner limpio el classpath de plugins los pide al Plugin Portal.
- Hay **cambios sin commit** del implementador (cortado por el límite de 5 horas):
  `.github/workflows/android.yml`, `android/app/build.gradle.kts`, `docs/android.md`.
  **Revisarlos antes de seguir**; no commitearlos a ciegas.
- Ronda de corrección 1 pendiente de terminar, con dos puntos:
  1. **Hueco x86**: el APK llevaba `lib/x86/` (con `libandroidx.graphics.path.so`) **sin**
     `libkorin_jni.so` → en un dispositivo x86 el motor no cargaría. Arreglo: `ndk.abiFilters`
     derivado de la propiedad `egtkorin.abis` (`arm64-v8a,armeabi-v7a,x86_64`) + paso de CI que
     compruebe que cada `lib/<abi>/` del APK (debug y release sin firmar) contiene
     `libkorin_jni.so` y que el conjunto de ABIs es exactamente el esperado (RED → GREEN).
     Añadir en `docs/android.md` que el APK androidTest entra en la excepción de JUnit.
  2. **Verificación en runner limpio**: reproducir con un `GRADLE_USER_HOME` vacío, sin init
     scripts ni `--offline`, regenerar `android/gradle/verification-metadata.xml` desde ahí,
     comprobar que una segunda pasada limpia pasa y que **ningún sha256 existente cambia** (solo
     se añaden entradas; si alguno cambia, avisar al usuario antes de commitear).
  Commit sugerido: `fix(android): package only ABIs that ship the engine` (y/o uno para la
  verificación). Luego: subir, vigilar la ejecución en GitHub
  (`gh api repos/Egt17baa/EgtKorin/actions/runs?branch=claude/android-antimalware-app-mzchz4`),
  corregir hasta verde y pasar la **revisión** de la Tarea 6.
- Lo que la Tarea 6 ya incluye (decisiones del coordinador): JDK con `actions/setup-java`,
  SDK con caché, Rust 1.97 + targets + cargo-ndk 4.1.2, `cargo test` de korin-jni con
  `KORIN_REQUIRE_JVM=1`, Gradle completo, alineación 16 KB (`zipalign -c -P 16` + `readelf`),
  wrapper-validation, `KORIN_BIN` explícito en core.yml, diff de `verification-metadata.xml`,
  reintentos de Gradle ante 429, job de compilación reproducible (dos builds limpios con el mismo
  sha256: ya comprobado en local, `f962d4e3…d4a7`), y **prueba en emulador** x86_64 en API 26,
  37.0 y 37.2 con páginas de 16 KB que carga el motor real y exige `Verified` con 5 listas.
  Todas las acciones fijadas a SHA de commit. No se usa `gradle/actions/setup-gradle` (su caché
  por defecto es propietaria).
- Avisos de entorno: Maven Central devuelve 429 a menudo desde el entorno de Claude (usar
  `-Dorg.gradle.internal.repository.max.tentatives=7 -Dorg.gradle.internal.repository.initial.backoff=500`,
  sin commitearlos). `gh` solo admite REST (`gh api`); `gh pr`/GraphQL no funcionan.
  El SDK Android local se instala con `scripts/android-sdk.sh <dir>` en el scratchpad.

## 7. Lo que queda por hacer

### Plan 3
1. Terminar la Tarea 6 (§6) hasta CI en verde + revisión limpia.
2. **Tarea 7** — `release.yml`: jobs `build` / `sign` (único con secretos `APK_*`, keystore en
   `$RUNNER_TEMP` con `umask 077`, `apksigner` v2+v3, **puerta de huella** contra la del README,
   borrado del keystore con `if: always()`) / `publish` (sin secretos, release `vX.Y.Z`).
   Versión desde la etiqueta (`versionCode = major*10000+minor*100+patch`). `workflow_dispatch`
   con `dry_run: true` por defecto usa clave desechable y su propia huella. **No crear ninguna
   etiqueta `v*` en este plan.**
3. **Tarea 8** — revisión de seguridad:
   - `auditor-android-cripto:revisor-dependencias` sobre el catálogo de Gradle;
   - `revisor-cripto` sobre `KorinNative`, `BundledLists`, el manifiesto y `release.yml`;
   - `doctor-rust-phd:revisar-codigo-rust` sobre `korin-jni`;
   - **añadido por el usuario**: el Doctor Rust bombardea con datos aleatorios y corruptos la
     verificación de manifiesto y listas (`verify_manifest`, `check_list_file`): ningún pánico
     ni cierre.
   - Se corrigen los hallazgos Critical e Important; el resto se apunta en «Para el Plan 4+».
4. Revisión final de la rama, una ola de correcciones, re-revisión. **Preguntar al usuario** si
   quiere PR.

### Menores aplazados (los revisa la revisión final)
Ver las líneas `minor (deferred)` de `sdd-plan-3/progress.md`. Entre ellos:
- `verify-signatures` está desactivado (solo sha256);
- la carrera `lstat`/copia en `--from`;
- la exclusión MagicNumber de detekt en `ui/**`;
- `onGlass` y la lectura de `Settings.Global` sin prueba.

### Planes siguientes (aún sin escribir)
- **Plan 4**: actualizador de listas + VPN DNS.
- **Plan 5**: escáneres.
- **Plan 6**: interfaz completa, textos legales, auditoría y primera versión publicada.

Requisitos que arrastran, en `docs/superpowers/plans/2026-12-04-pendientes-plan-3.md`:
- cargar `data/trackers.json`;
- aceptar varias claves públicas;
- rechazar un `generated_at` muy en el futuro;
- mostrar la antigüedad de las listas;
- límite de tamaño en JNI;
- avisos de terceros (cargo-about);
- política de privacidad (abogado);
- fijar acciones a SHA;
- casos N1/N2 de publicación;
- nombres KFL2 que cambian a diario;
- contraste del selector de color;
- cabecera con ajustes y «último análisis».

## 8. Cómo arrancar la sesión nueva

1. Clonar y situarse en la rama: `git checkout claude/android-antimalware-app-mzchz4`
   (`git fetch origin claude/android-antimalware-app-mzchz4` si hace falta).
2. Comprobar que el commit `780bda2` está en la rama. Los cambios sin commit del implementador
   **solo existen en el contenedor de la sesión original**, así que en la sesión nueva no
   estarán: rehacer los dos puntos de §6 desde `780bda2`.
3. Recrear el espacio SDD (§5.1) con los ficheros de `docs/superpowers/handoff/sdd-plan-3/`.
4. Instalar el entorno: `scripts/android-sdk.sh`, Rust 1.97 + targets Android + `cargo-ndk 4.1.2`
   (versiones en `android/sdk-versions.properties`).
5. Leer `CLAUDE.md`, si existe, la spec, el plan 3 y `docs/android.md`.
6. Seguir con la Tarea 6, con el mismo método.
7. Si la cuenta nueva no tiene los plugins del usuario, **decírselo al usuario** antes de empezar.
