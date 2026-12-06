# Tarea 8b — Revisión (c13ba7e..46c71fa, `fix(ci): plan 3 security review findings`)

Revisor: solo lectura. Skill: `ingeniero-movil-senior:seguridad-criptografia-movil`. Comprobaciones propias
fuera del diff: `git ls-remote` de los cuatro SHA de acciones, `Dockerfile`/`action.yml` de
cargo-deny-action en el SHA fijado, `package.xml` generado en `scratchpad/sdk2`, `grep` de `secrets.` y
`environment:` en `.github/workflows/`, nombres de jobs de `core.yml`, mensaje del commit.

### Spec Compliance  ✅

1. **CRY-001** ✅ — `.github/workflows/lists.yml`:
   - `build` ya no ve el secreto; `plan` calcula `sign` = no-push ∧ `github.ref == refs/heads/main` ∧
     `data/keys/lists.pub` (vale también para schedule/workflow_dispatch) y `publish` = `sign` ∧ no `dry_run`.
   - `sign` (`lists.yml:266-…`) es el único job que referencia `secrets.LISTS_SIGNING_KEY` (único `secrets.`
     del fichero, línea 314). Lleva `environment: lists` (línea 269) y su `if:` repite `ref == main` y no-push.
     Escribe la clave con `umask 077` en `$RUNNER_TEMP`, la borra en el mismo paso y en un paso `if: always()`,
     no la imprime y solo descarga `manifest.json` (comprueba que es la única entrada, fichero regular, ≤ 1 MiB).
   - `publish` (único con `contents: write`, sin secretos) exige `signed == 'true'` y `ref == main`, une la firma
     (exactamente `manifest.sig`) con las listas, vuelve a verificar con `lists.pub` y publica.
   - **Ningún job con `environment: lists` se ejecuta fuera de main:** `sign` depende de `needs.build.outputs.sign`
     (falso fuera de main) y además comprueba `github.ref`. Un job omitido por `if:` no crea despliegue, así que
     no se queda bloqueado ni falla.
   - **Ensayo en ramas:** push, o schedule/dispatch fuera de main ⇒ `SIGN=false`, `PUBLISH=false`: el job `build`
     firma y verifica con una clave desechable y ejecuta `publish_lists.py --dry-run` con el token de solo lectura;
     `sign` y `publish` se omiten. El orden de pasos impide que la firma desechable llegue a un artefacto (las
     subidas exigen `SIGN`/`PUBLISH`, y la firma desechable solo corre con `PUBLISH != true`).
2. **CRY-002** ✅ — `release.yml:160` `environment: release` solo en `sign`; `sign-dry-run` sin entorno ni
   secretos. Los `APK_*` siguen apareciendo solo en `sign` (líneas 192-203).
3. **DEP-002 / CRY-006** ✅ — todos los `uses:` de `core.yml` y `lists.yml` van por SHA con comentario.
   Comprobado con `git ls-remote`: `dtolnay/rust-toolchain` 39008827… = `refs/heads/stable` (la acción no tiene
   etiquetas; el comentario lo dice), `cargo-deny-action` bb119f76… = `v2.1.5^{}`, `upload-artifact` cf430e03… =
   `v7.0.2`, `download-artifact` 90008276… = `v8.0.2`. `toolchain:` explícito (`"1.97"` y `nightly-2026-12-06`
   vía `env.NIGHTLY`, usado también en todos los `cargo "+$NIGHTLY"`). `cargo install cargo-fuzz --version 0.13.2
   --locked`.
4. **DEP-003** ✅ — el contexto del diff confirma que el job `core` ya ejecutaba `command: check` (completo) en
   push/PR; la auditoría confundió el job semanal `advisories`. Comentario añadido. El informe da `cargo deny
   check` local verde (no lo repito).
5. **sdkmanager** ✅ — `scripts/android-sdk.sh` ya no usa sdkmanager ni command-line tools: plataforma,
   build-tools y NDK por `curl --proto '=https' --tlsv1.2`, SHA-256 fijado en `android/sdk-versions.properties`
   (con el SHA-1 de Google en comentario), marcador `.pinned-sha256`, comprobación de ApiLevel/revisiones y
   `package.xml` mínimo. He inspeccionado el `package.xml` generado en `scratchpad/sdk2` (`api-level` 37.2,
   `extension-level` 24, `revision` 2) y coincide con lo descrito. No queda ningún uso de sdkmanager en los
   scripts del repositorio (los workflows `android.yml`, `release.yml` y `verification-metadata.yml` solo llaman al
   script; la clave de caché incluye el hash del script).
6. **DEP-004** ✅ — dependencias resueltas y `checkReleaseDuplicateClasses` ejecutados; los artefactos
   `org.jetbrains.*` son redirecciones vacías. Sin cambios, como corresponde.
7. **Pendientes «Para el Plan 4+»** ✅ — `docs/superpowers/plans/2026-12-04-pendientes-plan-3.md`: DEP-001
   marcado «Obligatorio antes de la primera versión publicada (Plan 6)»; DEP-003 resto (escaneo OWASP/OSV de
   Gradle), DEP-005..010, CRY-001/002 restos, CRY-003..005, RUST-M1, M3, M4, M6, M7, M8 resto, M9, Minor 2-5 de 8a
   (1 y 6 fusionados en M4 y M8, con referencia explícita), y CI-8b-1..3. Una línea por hallazgo con ID, fichero
   y arreglo.
- **Restricciones globales:** nombres de los checks obligatorios intactos (`core.yml`: `core`, `scripts`,
  `fuzz-smoke`; `android.yml` sin cambios). El checkout manual SHA-256 está copiado tal cual en el nuevo job
  `sign`. El commit no tiene Co-Authored-By y termina en la línea `Claude-Session` pedida. Sin código Rust ni
  dependencias nuevas.
- ⚠️ No se puede verificar desde el diff: la ejecución real en GitHub (que el entorno `lists` entregue el secreto
  en main, que `nightly-2026-12-06` y la acción fijada funcionen en `fuzz-smoke`, y los jobs Android con el SDK
  sin sdkmanager). El implementador lo declara como concern 1; hay que confirmarlo en la primera ejecución en main.

### Strengths

- La separación en tres jobs sigue la corrección propuesta en CRY-001, con defensa en profundidad: entorno, `if:`
  del job y comprobación de `ref` en `plan`. El job que procesa datos de terceros ya no comparte runner con la
  clave, y el único job con token de escritura no tiene ningún secreto.
- Las comprobaciones de los artefactos fallan cerradas: entrada única, sin enlaces simbólicos, regex de nombres
  completa, rechazo de un `manifest.sig` previo y nueva verificación con `lists.pub` antes de publicar.
- Si el secreto falta, el job solo avisa y no publica. Se mantiene así a propósito, porque `docs/claves.md` §1.9
  («retire el secreto para que deje de publicar») depende de ese comportamiento.
- `android-sdk.sh` sustituye sdkmanager por zips fijados, sin `licenses/`, de modo que AGP no puede descargar
  nada sin fijar. Detecta el problema real de `package.xml` y lo documenta.
- `docs/claves.md` y `docs/android.md` están al día: entornos, `gh secret set --env`, los tres jobs y el ensayo
  fuera de main.

### Issues

#### Critical
Ninguno.

#### Important
Ninguno.

#### Minor

1. **`scripts/android-sdk.sh`, llamadas a `package_xml` de la plataforma (diff de `android-sdk.sh`, bloque
   `p="$dir/platforms/$platform"`).**
   - Qué pasa: `$(sp "$p" AndroidVersion.ExtensionLevel)`, `$(sp "$p" Layoutlib.Api)` y
     `"$(sp "$p" Pkg.Revision)"` van como argumentos de un comando, no como asignaciones. Si `sp` falla, `set -e`
     no aborta: el error se imprime, pero se escribe un `package.xml` con el campo vacío y el script termina con
     código 0.
   - Por qué importa: el riesgo es bajo, porque el zip ya está verificado por SHA-256, pero la comprobación
     promete más de lo que hace. Una subida de plataforma con otro formato de `source.properties` produciría un
     SDK roto «instalado».
   - Arreglo: asignar antes a variables locales (`ext="$(sp "$p" AndroidVersion.ExtensionLevel)"`, etc.) y
     pasar las variables.
2. **`lists.yml`, job `sign`, paso `check manifest artifact`.**
   - Qué pasa: el job firma cualquier contenido de ≤ 1 MiB que deje el job `build`, que es justo el que procesa
     datos de terceros. Un `build` comprometido (p. ej. un fallo de parseo en `fetch_sources.py`/`korin lists
     build`) puede conseguir que se firme cualquier contenido con la clave real.
   - Por qué importa: es inherente al diseño que proponía CRY-001, y la firma lleva separación de dominio, así
     que no es una regresión. Aun así, una validación previa en el job mínimo reduce la superficie con poco coste.
   - Arreglo: antes de firmar, validar la estructura en `sign` con `korin`, construido desde el commit de main:
     JSON válido, `format: 1`, nombres con la misma regex y `generated_at` no futuro. Basta con anotarlo en
     pendientes.
3. **`docs/superpowers/plans/2026-12-04-pendientes-plan-3.md`, línea CI-8b-1.**
   - Qué pasa: el `Dockerfile` de cargo-deny-action en el SHA fijado (imagen base fijada por digest) hace además
     `apk update; apk add bash curl git tar openssh` sin fijar, y `curl --silent -L … | tar` sin `-f` ni checksum.
     La línea de pendientes solo menciona el tarball.
   - Por qué importa: contradice la restricción global «descargas con sha256 fijado», aunque sea dentro de una
     acción fijada y solo en CI.
   - Arreglo: completar la línea (apk sin fijar, sin `-f`) y proponer `cargo install cargo-deny --version 0.22.x
     --locked` (verificado por checksums de crates.io) en lugar de la acción Docker.
4. **Mismo fichero, encabezado de «Para el Plan 4+».**
   - Qué pasa: remite a `docs/superpowers/handoff/sdd-plan-3/auditorias/`, pero ahí solo están
     `task-8-audit-cripto.md` y `task-8-audit-rust.md`; `task-8-audit-deps.md` no está en el repositorio.
   - Por qué importa: los IDs DEP-* (incluido DEP-001, obligatorio) no se pueden rastrear desde el repositorio.
   - Arreglo: copiar allí el informe de dependencias o citar su ubicación real.
5. **Pendientes / trazabilidad del emulador.**
   - Qué pasa: los jobs `emulator (…)` de `android.yml` siguen dejando que `reactivecircus/android-emulator-runner`
     use el sdkmanager del runner para instalar el emulador, platform-tools e imágenes del sistema sin fijar.
     Es previo a esta tarea y queda fuera del alcance de 8b; ya está registrado como Task 6 M5 en `progress.md`,
     pero no en el fichero de pendientes.
   - Arreglo: añadir una línea en «Para el Plan 4+» para fijar las revisiones de las imágenes o documentar la
     excepción, de modo que la restricción «sin sdkmanager» tenga su excepción registrada.

### Assessment

**Task quality:** Approved

**Reasoning:** Se cumplen los siete puntos del brief.
- `LISTS_SIGNING_KEY` queda aislado en un job mínimo con `environment: lists`, que nunca se ejecuta fuera de
  main, y el ensayo en ramas sigue funcionando.
- `APK_*` queda tras `environment: release`.
- Todas las acciones van por SHA (verificado) y sdkmanager se ha eliminado con zips fijados.
- Los menores son de robustez y trazabilidad, y pueden ir a pendientes. Queda confirmar en la primera ejecución
  en GitHub.
