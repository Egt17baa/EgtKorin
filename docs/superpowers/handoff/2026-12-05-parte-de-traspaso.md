# Parte de traspaso — EgtKorin (5 de diciembre de 2026, actualizado el 6 de diciembre)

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
   - `doctor-rust-phd` (`ingeniero-web-phd` no está instalado en esta cuenta);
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
   - Phishing.Database: **rechazada** (se volvió a verificar el 6-dic y sigue rechazada).
   - Fuentes MIT/Apache aprobadas el 6-dic y excepción AdGuard cname-trackers: ver §6.
   - «Tampoco quiero que me demanden por coger algo que no es posible cogerlo»: ante la duda, fuera.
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

### Plan 3 — Esqueleto de la app Android (`…plan-3-esqueleto-app-android.md`) — TERMINADO (falta decidir el PR)
| Tarea | Estado | Commits |
|---|---|---|
| 1. Entorno Android reproducible (`scripts/android-sdk.sh`, `android/sdk-versions.properties`, `docs/android.md`) | ✅ | 78afc25..6f65325 |
| 2. Crate `korin-jni` (Doctor Rust; `catch_unwind`, límites, alineación 16 KB) | ✅ | 6f65325..de64b0f |
| 3. Proyecto Gradle + carga del motor (verificación sha256 de dependencias, wrapper 9.9.3, reglas de backup vacías, excepción JUnit en la spec) | ✅ | de64b0f..f1082f7 |
| 4. Instantánea de listas incluida y verificada (`scripts/fetch_snapshot.py`, `BundledLists`, lectura acotada compatible con API 26) | ✅ | f1082f7..c8056f9 |
| 5. Tema Aurora + pantalla de inicio (contraste WCAG, Haze ≥ API 31, Robolectric verificado y offline, accesibilidad) | ✅ | c8056f9..9712d0b |
| 6. CI Android (`.github/workflows/android.yml` + `verification-metadata.yml`) | ✅ CI en verde (run 47498202363) y revisión aprobada | 9712d0b..b680965 |
| 7. Firma y publicación del APK (`release.yml`) | ✅ revisiones limpias; ensayo en verde (run 47501033777) | fe99f60..f87bc0d |
| 8. Revisión de seguridad (auditor + Doctor Rust + fuzzing) | ✅ revisiones aprobadas | f87bc0d..46c71fa |
| Revisión final de la rama + ola de correcciones | ✅ re-revisión limpia | 46c71fa..ea6130c |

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

## 6. Estado exacto ahora mismo (Plan 3 terminado)

**Todo está commiteado y subido.** Último commit de código: `d3a9b57`; después solo documentación. No hay etiquetas `v*` ni releases de
APK (solo existe la release `lists-current`).

### Tarea 6 — terminada
CI Android en verde en GitHub (run `47498202363` sobre `b680965`): `build`, `reproducible` y
emuladores x86_64 API 26, 37.0 y 37.2 con páginas de 16 KB; el motor real carga y verifica
5 listas. Revisión: spec ✅, aprobada, 6 menores aplazados (el prioritario: comprobar
`getconf PAGE_SIZE == 16384` en el emulador ps16k, por la orden «que el motor no falle»).

Lecciones de la Tarea 6 (no repetir):
- `verification-metadata.xml` se regenera **siempre con Gradle home vacío**; se hace en GitHub con
  `.github/workflows/verification-metadata.yml` (se lanza al modificar ese fichero en la rama, o
  con `workflow_dispatch` cuando esté en `main`) porque Maven Central devuelve 429 a la IP del
  entorno de Claude. El job falla si cambia o desaparece algún sha256 ya anotado.
- Un init script con espejo de Google fue **rechazado por el sistema de permisos**: no usarlo.
- Al descargar artefactos de una ejecución con reintentos, elegir el **más reciente por
  `created_at`**.
- En los runners hay que poner `ANDROID_SDK_ROOT = ANDROID_HOME` (el runner trae su propio SDK).
- `workflow_dispatch` solo funciona para flujos que estén en `main`; para ensayar desde la rama
  se usa un trigger `push` filtrado por la ruta del propio fichero.

### Tarea 7 — `release.yml`
- `e30d9b0` ci(release): sign and publish APK on version tags.
- `f87bc0d` ci(release): minimal pinned signing toolchain and verified tag publish (ronda de
  corrección 1).
Diseño:
- Disparadores: etiquetas `v*` (publicación real), `workflow_dispatch` con `dry_run` (true por
  defecto) y `push` que modifique `release.yml` (siempre ensayo).
- Jobs: `build` → `sign` (único con secretos `APK_*`; solo en publicación real) /
  `sign-dry-run` (clave desechable generada en el job) → `verify-signed` /
  `verify-signed-dry-run` (sin secretos; 16 KB + ABIs sobre el APK firmado) → `publish`
  (`contents: write`, sin secretos, nunca en ensayo).
- El job de firma **no** usa sdkmanager ni el NDK: `scripts/build-tools.sh` descarga solo
  `build-tools_r37_linux.zip` comprobado contra `buildToolsSha256` de
  `android/sdk-versions.properties` (TOFU: Google solo publica SHA-1; coincidía).
- Puerta de huella: `scripts/check_apk_cert.py`, con la huella del certificado **fijada en el
  script** (`RELEASE_CERT_SHA256`) y comprobando además que el README la contiene; v2+v3 sí, v1 no.
- `publish` resuelve la etiqueta por la API (pelando etiquetas anotadas) y exige que apunte a
  `github.sha`; las notas llevan la huella medida en el APK.
- Validación estricta de la etiqueta; `versionCode = major*10000+minor*100+patch`.
Revisión: spec ✅; 1 Important (sdkmanager/«Android CLI» sin fijar y NDK en el job de firma) +
3 menores corregidos en `f87bc0d`; re-revisión limpia. Ensayo de `e30d9b0` en verde
(run `47499951964`).

Ensayo final de `f87bc0d` (run `47501033777`) en verde: `build`, `sign-dry-run` y
`verify-signed-dry-run` OK; `sign`, `verify-signed` y `publish` omitidos; el job de firma ya no
usa sdkmanager; sin releases nuevas. **Tarea 7 terminada.**

### Tarea 8 — terminada
- Tres auditorías (cripto, dependencias, Doctor Rust) en `docs/superpowers/handoff/sdd-plan-3/auditorias/`.
- **8a** `c13ba7e` `fix(jni): plan 3 security review findings`:
  - hash por bloques con `GetByteArrayRegion`;
  - `MAX_LIST_BYTES = 64 MiB` (igual que `BundledLists.MAX_LIST_BYTES`);
  - guarda `compile_error!` si no hay `panic = "unwind"`;
  - propiedades proptest P1–P12, prueba de límites de memoria, 2 objetivos cargo-fuzz y prueba JVM en release.
  - Revisión aprobada.
- **8b** `46c71fa` `fix(ci): plan 3 security review findings`:
  - `lists.yml` partido en `build` / `sign` / `publish`; solo `sign` ve `LISTS_SIGNING_KEY`, con `environment: lists` y solo en `main`; en las ramas hay un ensayo con clave desechable;
  - `environment: release` en el job `sign` de `release.yml`;
  - acciones de `core.yml` y `lists.yml` fijadas por SHA; `nightly-2026-12-06`; cargo-fuzz 0.13.2;
  - `android-sdk.sh` ya no usa sdkmanager: zips con sha256 fijado y `package.xml` generado;
  - DEP-004 descartado (0 clases duplicadas).
  - Revisión aprobada.
- Menores a «Para el Plan 4+» de `docs/superpowers/plans/2026-12-04-pendientes-plan-3.md`.
  DEP-001 (`verify-signatures`) es **obligatorio antes de la primera versión (Plan 6)**.

### Revisión final de la rama — terminada
- Revisión de toda la rama `final-review.md`: 0 Critical, 1 Important (I1: `PAGE_SIZE` no se comprobaba en el emulador de 16 KB) y 7 Minor.
- Ola de correcciones `ea6130c` `fix: plan 3 final review findings`:
  - matriz con `page-size` → `EXPECTED_PAGE_SIZE`;
  - `smoke.sh` registra `ro.build.fingerprint` y falla si `getconf PAGE_SIZE` no coincide;
  - `name:` explícito para que los checks obligatorios conserven su nombre;
  - `CoroutineExceptionHandler` en `HomeViewModel`;
  - comentario de `data_extraction_rules.xml` corregido.
- Re-revisión `final-rereview.md`: todo resuelto y 3 menores nuevos, anotados en pendientes (Plan 4).
- Informes en `docs/superpowers/handoff/sdd-plan-3/auditorias/final-*.md`.
- CI de `ea6130c`: falló solo el emulador API 26 porque esa imagen no trae `getconf`. Se corrigió en `d3a9b57` `fix(ci): guest page size without getconf on API 26`: si `getconf` falta, lee `KernelPageSize` de `/proc/self/smaps`, y si no consigue un número, falla. La revisión quedó aprobada.
- **CI de `d3a9b57` en verde** (android, run 47614067694), con los 5 jobs en `success`:
  - ps16k: `PAGE_SIZE=16384` vía getconf;
  - 37.0: `PAGE_SIZE=4096` vía getconf;
  - API 26: `PAGE_SIZE=4096` vía smaps.
- El fallo de `android` sobre `56bd8d3` (solo docs) fue un 429 de Maven Central al bajar Robolectric. No es un fallo del código.

### Fuentes de datos (decisiones del usuario, 2026-12-06)
- Phishing.Database: se volvió a verificar y **sigue rechazada**. Dictamen en
  `docs/legal/dictamenes/2026-12-06-phishing-database-reverificacion.md`.
- Orden del usuario: «llenar lo máximo posible de bases de datos MIT y Apache v2 que sí se pueda», y además: «Tampoco quiero que me demanden por coger algo que no es posible cogerlo». Ante cualquier duda razonable, la fuente queda fuera.
- **Aprobadas para el Plan 4** (dictamen del 2026-12-06, no publicado: `docs/legal/fuentes-de-datos.md` §10.7; fichas en su §7):
  - durablenapkin/scamblocklist, con resta de NorwegianList;
  - infinitytec scams-and-phishing;
  - ShadowWhisperer Scam;
  - Cisco Talos IOCs (solo hashes; zip con `members: "*.txt"`);
  - hoshsadiq nocoin.
- **Excepción con nombre:** AdGuard cname-trackers (MIT). Solo `combined_disguised_trackers_justdomains.txt`, de tipo `trackers`. La licencia MIT con «Copyright 2021 Adguard Software Ltd» va en NOTICE. No se usa la marca AdGuard para promocionar la app.
- **Rechazadas o fuera:** ShadowWhisperer Typo, Volexity, WithSecure, Echap.
- Cada fuente necesita ficha en `docs/legal/fuentes-de-datos.md` y su entrada en NOTICE cuando se integre.

### Configuración de GitHub (hecha por el usuario)
- Rulesets `main-protected` y `tags-version-protected` activos. Checks obligatorios:
  - `core`, `scripts`, `fuzz-smoke`;
  - `build`, `reproducible`;
  - `emulator (26, google_apis)`, `emulator (37.0, google_apis)`, `emulator (37.2, google_apis_ps16k)`.
- Entorno `release` (etiquetas `v*`; secretos `APK_*`) y entorno `lists` (solo `main`; `LISTS_SIGNING_KEY`): **creados**.
- ⚠️ Hasta fusionar esta rama en `main`, el cron diario de `lists.yml` en `main` fallará al firmar: el secreto ya está en el entorno `lists` y el `lists.yml` de `main` aún no declara `environment: lists`. La release `lists-current` publicada no se pierde.

Avisos de entorno:
- `gh` solo admite REST (`gh api`); `gh pr` y GraphQL no funcionan.
- Las API de ajustes, entornos y secretos devuelven 403 a través del proxy.
- El SDK Android local se instala con `scripts/android-sdk.sh <dir>` en el scratchpad.
- Maven Central devuelve 429 desde el entorno de Claude.

## 7. Lo que queda por hacer

### Plan 3
1. ✅ CI confirmada (ver §6).
2. `superpowers:finishing-a-development-branch` y **preguntar al usuario** si quiere PR a `main`.
3. Tras fusionar: comprobar en la primera ejecución en `main` que `lists.yml` firma con el entorno `lists` y que `fuzz-smoke` funciona con la nightly fijada.

### Planes siguientes (aún sin escribir)
- **Plan 4**: actualizador de listas + VPN DNS, integrando las fuentes aprobadas (§6). Medir el impacto de tamaño de la lista de AdGuard.
- **Plan 5**: escáneres.
- **Plan 6**: interfaz completa, textos legales, auditoría y primera versión publicada. Requisitos previos: DEP-001 y Final M6.

Todo lo que arrastran los planes siguientes está en `docs/superpowers/plans/2026-12-04-pendientes-plan-3.md`, en las secciones «Requisitos de la app», «Para el Plan 4+» y «Fuentes de datos aprobadas para el Plan 4».

## 8. Cómo arrancar la sesión nueva

1. Clonar y situarse en la rama: `git checkout claude/android-antimalware-app-mzchz4`
   (`git fetch origin claude/android-antimalware-app-mzchz4` si hace falta).
2. Comprobar que el commit `ea6130c` (o posterior) está en la rama. Todo está subido; seguir
   por §7.
3. Recrear el espacio SDD (§5.1) con los ficheros de `docs/superpowers/handoff/sdd-plan-3/`.
4. Instalar el entorno: `scripts/android-sdk.sh`, Rust 1.97 + targets Android + `cargo-ndk 4.1.2`
   (versiones en `android/sdk-versions.properties`).
5. Leer `CLAUDE.md`, si existe, la spec, el plan 3 y `docs/android.md`.
6. Seguir con §7, con el mismo método.
7. Si la cuenta nueva no tiene los plugins del usuario, **decírselo al usuario** antes de empezar.
