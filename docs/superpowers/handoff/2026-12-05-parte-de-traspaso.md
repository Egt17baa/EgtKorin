# Parte de traspaso — EgtKorin (5 de diciembre de 2026, actualizado ~10:40 UTC)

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
| 6. CI Android (`.github/workflows/android.yml` + `verification-metadata.yml`) | ✅ CI en verde (run 47498202363) y revisión aprobada | 9712d0b..b680965 |
| 7. Firma y publicación del APK (`release.yml`) | ✅ revisiones limpias; ensayo en verde (run 47501033777) | fe99f60..f87bc0d |
| 8. Revisión de seguridad (auditor + Doctor Rust + fuzzing) | 🔶 auditorías en curso (cripto terminada) | — |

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

## 6. Estado exacto ahora mismo (Tarea 8)

**Todo está commiteado y subido.** Último commit: `f87bc0d`. No hay etiquetas `v*` ni releases de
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

### Tarea 8 — en curso
Primera fase: tres auditorías de solo lectura en paralelo, cada una escribe su informe en el
espacio SDD (`.superpowers/sdd/…/task-8-audit-*.md`, que no está en git; las terminadas se copian a
`docs/superpowers/handoff/sdd-plan-3/auditorias/`; las que falten hay que repetirlas):
1. `auditor-android-cripto:revisor-cripto` → **terminada**: 0 Critical, 2 Important, 4 Minor.
   - Verificación Ed25519 de la app correcta y fail-closed; «Estás protegido» inalcanzable.
   - **CRY-001 (Important)**: `.github/workflows/lists.yml` firma con `LISTS_SIGNING_KEY` y
     publica en `lists-current` desde **cualquier rama** lanzada a mano (no mira `github.ref`);
     `fetchListsSnapshot` mete ese resultado en el APK. Arreglo: comprobar que la ref es `main`
     antes de firmar/publicar, firmar en un job aparte y (usuario) entorno `lists` restringido a
     `main` con `LISTS_SIGNING_KEY` dentro.
   - **CRY-002 (Important)**: secretos `APK_*` a nivel de repositorio (ya pendiente del usuario).
   - Minor: CRY-003 reglas de extracción vacías no desactivan la transferencia entre
     dispositivos; CRY-004 snapshot sin fecha mínima/máxima en el build; CRY-005 clave pública como
     recurso sin comprobación en CI; CRY-006 acciones `@v4` sin fijar a SHA en `lists.yml`.
2. `auditor-android-cripto:revisor-dependencias` → en curso.
3. Doctor Rust (`revisar-codigo-rust` + `unsafe-ffi` + `rust-movil`) sobre `korin-jni`, más el
   diseño del plan de fuzzing/propiedades para `verify_manifest` y `check_list_file` → en curso.

**Pendiente inmediato:** cuando estén los tres informes, un implementador corrige todos los
Critical/Important (incluido CRY-001 y el fuzzing/propiedades que pidió el usuario, con el Doctor
Rust para el código Rust), revisión, CI en verde; los menores van a «Para el Plan 4+» en
`docs/superpowers/plans/2026-12-04-pendientes-plan-3.md`. Commit sugerido:
`fix: plan 3 security review findings`.

### Configuración de GitHub que debe hacer el USUARIO (el proxy de Claude no deja escribir ajustes)
El usuario aprobó («Si hazlo») crear esto, pero la API devolvió 403 desde el entorno de Claude;
se le dieron instrucciones para hacerlo a mano en *Settings*:
1. **Ruleset de etiquetas** `tags-version-protected`: `v*`, Active, bypass *Repository admin*;
   restringir creación, actualización, borrado y force-push.
2. **Ruleset de rama** `main-protected` sobre la rama por defecto, Active, sin bypass: restringir
   borrado y force-push; PR obligatorio con 0 aprobaciones; checks obligatorios de GitHub Actions:
   `core`, `scripts`, `fuzz-smoke`, `build`, `reproducible`, `emulator (26, google_apis)`,
   `emulator (37.0, google_apis)`, `emulator (37.2, google_apis_ps16k)` (**no** `advisories`, que
   solo corre los lunes).
3. **Entorno `release`**: despliegue solo desde etiquetas `v*`; mover ahí los 4 secretos `APK_*`
   (el usuario los vuelve a introducir desde Clavero) y borrarlos de los secretos del repositorio.
4. **Entorno `lists`** (nuevo, por CRY-001; aún no comunicado como paso a paso al usuario):
   despliegue solo desde la rama `main`; mover ahí `LISTS_SIGNING_KEY` y borrarlo de los secretos
   del repositorio. Después, añadir `environment: lists` al job que firma en `lists.yml`.
**Cuando el usuario confirme:** añadir `environment: release` al job `sign` de `release.yml`
(commit + revisión) y comprobar los rulesets en modo lectura con
`gh api repos/Egt17baa/EgtKorin/rulesets` (leer sí funciona; la API de entornos está bloqueada).

Avisos de entorno: `gh` solo admite REST (`gh api`); `gh pr`/GraphQL no funcionan; la API de
escritura de ajustes (rulesets, environments) está bloqueada por el proxy. El SDK Android local se
instala con `scripts/android-sdk.sh <dir>` en el scratchpad. Con el límite de uso de 5 horas los
agentes se cortan: retomarlos con un mensaje cuando se reinicie.

## 7. Lo que queda por hacer

### Plan 3
1. Cuando el usuario configure GitHub (§6), añadir `environment: release` en `release.yml` y
   `environment: lists` en `lists.yml`.
2. **Tarea 8** — revisión de seguridad:
   - `auditor-android-cripto:revisor-dependencias` sobre el catálogo de Gradle;
   - `revisor-cripto` sobre `KorinNative`, `BundledLists`, el manifiesto y `release.yml`;
   - `doctor-rust-phd:revisar-codigo-rust` sobre `korin-jni`;
   - **añadido por el usuario**: el Doctor Rust bombardea con datos aleatorios y corruptos la
     verificación de manifiesto y listas (`verify_manifest`, `check_list_file`): ningún pánico
     ni cierre.
   - **añadido desde la revisión de la Tarea 7**: `scripts/android-sdk.sh` usa sdkmanager, que
     ahora descarga en tiempo de ejecución un «Android CLI» sin fijar y envía telemetría, en todos
     los jobs de CI (sin secretos, pero rompe la regla de herramientas fijadas): fijarlo, desactivar
     métricas o descargar zips con sha256 fijado.
   - Se corrigen los hallazgos Critical e Important; el resto se apunta en «Para el Plan 4+».
3. Revisión final de la rama, una ola de correcciones, re-revisión. **Preguntar al usuario** si
   quiere PR.

### Menores aplazados (los revisa la revisión final)
Ver las líneas `minor (deferred)` de `sdd-plan-3/progress.md`. Entre ellos:
- `verify-signatures` está desactivado (solo sha256);
- la carrera `lstat`/copia en `--from`;
- la exclusión MagicNumber de detekt en `ui/**`;
- `onGlass` y la lectura de `Settings.Global` sin prueba;
- Tarea 6: comprobar `PAGE_SIZE` en el emulador ps16k (prioritario), ABIs duplicadas, wrapper
  validation solo en `build`, `also-trust` en el check de metadatos;
- Tarea 7: `android.yml` duplica las comprobaciones 16 KB/ABI de `scripts/check_apk_native.sh`.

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
2. Comprobar que el commit `f87bc0d` (o posterior) está en la rama. Todo el trabajo hecho está
   subido; seguir por el «Pendiente inmediato» de §6 y preguntar al usuario si ya configuró
   rulesets y entorno `release`.
3. Recrear el espacio SDD (§5.1) con los ficheros de `docs/superpowers/handoff/sdd-plan-3/`.
4. Instalar el entorno: `scripts/android-sdk.sh`, Rust 1.97 + targets Android + `cargo-ndk 4.1.2`
   (versiones en `android/sdk-versions.properties`).
5. Leer `CLAUDE.md`, si existe, la spec, el plan 3 y `docs/android.md`.
6. Seguir con la Tarea 6, con el mismo método.
7. Si la cuenta nueva no tiene los plugins del usuario, **decírselo al usuario** antes de empezar.
