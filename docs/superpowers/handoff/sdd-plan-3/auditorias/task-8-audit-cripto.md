# Tarea 8 — Auditoría criptográfica y de seguridad (Plan 3, esqueleto de la app Android)

- Fecha: 2026-12-05. Revisor: `revisor-cripto` (fase 4 de `auditoria-cripto-android`).
- Árbol revisado: `9693f72` (HEAD), solo lectura. Ningún fichero de la app se ha modificado.
- Alcance: `core/` (`KorinNative`, `KorinNativeApi`, `NativeLoader`, `KorinException`), `lists/`
  (`BundledLists`, `BoundedRead`, `MiniJson`, `AndroidAssetSource`, `SnapshotState`),
  `ui/home/HomeViewModel` (+ `HomeState` para la lógica del escudo), `proguard-rules.pro`,
  `AndroidManifest.xml`, `res/xml/*`, `scripts/fetch_snapshot.py`, tareas `fetchListsSnapshot` /
  `generateListsPublicKey` de `android/app/build.gradle.kts`, `.github/workflows/release.yml`,
  `scripts/check_apk_cert.py`, `scripts/build-tools.sh`.
- Contexto leído (no auditado a fondo, lo cubre la revisión Rust): `korin-jni/src/{lib,api}.rs`,
  `korin-core/src/manifest.rs`, `korin-cli` (`manifest verify`). Se ha leído también
  `.github/workflows/lists.yml` porque **es el origen del ancla de confianza del snapshot** que se
  empaqueta en la APK (procedencia, pedida expresamente).
- Artefactos inspeccionados: manifiesto fusionado de release, `mapping.txt` de R8, símbolos dinámicos y
  cabeceras ELF de `libkorin_jni.so` (arm64), contenido de `app-release-unsigned.apk`.

## Resumen

| Severidad | Nº | IDs |
|---|---|---|
| Critical | 0 | — |
| Important | 2 | CRY-001, CRY-002 |
| Minor | 4 | CRY-003, CRY-004, CRY-005, CRY-006 |

El código de la app que verifica la firma es correcto y falla cerrado: la firma Ed25519 cubre un prefijo
de separación de dominio más los bytes exactos del manifiesto, se verifica antes de parsear, la longitud
de firma (64), la clave (64 hex) y los tamaños se comprueban en ambos lados del JNI, los nombres de fichero
están restringidos, y `Shield.Protected` es inalcanzable en este plan. Los dos hallazgos importantes están
**fuera del código de la app**: en la cadena de CI que custodia las dos claves de firma (listas y APK).
El principal es que `lists.yml` firma con la clave de producción **y publica** desde cualquier rama
lanzada a mano, y ese resultado es lo que `fetchListsSnapshot` mete en la APK de release.

---

## Hallazgos

### CRY-001 — `lists.yml` firma con la clave de producción y publica `lists-current` desde cualquier rama (`workflow_dispatch`), y el snapshot de la APK sale de ahí

- **Severidad:** Important. **Estado:** Confirmado.
- **CVSS 3.1:** 7.6 — `CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:C/C:N/I:H/A:L`
- **MASVS:** MASVS-CRYPTO-2 (gestión de claves), MASVS-CODE (cadena de suministro).
- **Ficheros:** `.github/workflows/lists.yml:14-18`, `:69`, `:182-193`, `:262-264`;
  efecto en `android/app/build.gradle.kts:379-383` y `scripts/fetch_snapshot.py:168`.

Evidencia:

```yaml
# lists.yml:14-18
  workflow_dispatch:
    inputs:
      dry_run:
        description: 'Build and sign, but do not publish'
        type: boolean
        default: false
# lists.yml:69
          HAS_SECRET: ${{ github.event_name != 'push' && secrets.LISTS_SIGNING_KEY != '' }}
# lists.yml:182-185
      - name: sign
        if: github.event_name != 'push' && env.HAS_KEY == 'true'
        env:
          LISTS_SIGNING_KEY: ${{ secrets.LISTS_SIGNING_KEY }}
# lists.yml:262-264
  publish:
    needs: build
    if: needs.build.outputs.publish == 'true' && github.event_name != 'push'
```

```kotlin
// build.gradle.kts:379-383
            generatedAt.set(
                providers.of(RemoteManifestStamp::class) {
                    parameters.url.set("https://github.com/$listsRepo/releases/download/lists-current/manifest.json")
```

Por qué es un problema (concreto):

1. Un `workflow_dispatch` se ejecuta con la versión de `lists.yml`, `scripts/**`, `data/**` y `core/**`
   **de la rama elegida** en «Use workflow from». Ningún paso comprueba `github.ref` (el único uso de
   `github.ref` es la clave de `concurrency`, línea 24). Cualquiera con permiso de escritura (o un token
   robado con `contents:write` + `actions:write`) puede empujar una rama sin revisar y lanzarla.
2. En esa ejecución, el paso `sign` entrega `LISTS_SIGNING_KEY` a un binario `korin` **compilado en el
   mismo job a partir del `core/` de la rama** (línea 193, `"$KORIN" manifest sign --secret ...`). Un
   `korin` modificado puede exfiltrar la semilla Ed25519; un `lists.yml` modificado puede hacerlo
   directamente. La «separación» descrita en los comentarios solo vale para el fichero honesto.
3. Aunque no se toque el código, `data/sources.json`, `data/lists` y `data/never-block.txt` de la rama
   acaban firmados con la clave real y el job `publish` los sube a `lists-current`. El ruleset de rama
   `main-protected` previsto en el traspaso (PR obligatoria) **no** lo impide: no se pasa por `main`.
4. `fetchListsSnapshot` descarga precisamente `lists-current` y lo empaqueta en la APK firmada; la
   verificación de `fetch_snapshot.py` y la de `BundledLists` pasan, porque la firma es auténtica.
   Resultado: listas no revisadas (p. ej. sin una familia de malware o bloqueando dominios legítimos)
   llegan, firmadas con las dos claves del proyecto, a todos los usuarios.
5. `LISTS_SIGNING_KEY` se queda deliberadamente en los secretos del repositorio
   (`docs/superpowers/handoff/2026-12-05-parte-de-traspaso.md:196`), así que esto no lo cubre el entorno
   `release` pendiente para la APK.

Corrección:

- En GitHub: entorno `lists` con *deployment branches* = solo la rama por defecto; mover allí
  `LISTS_SIGNING_KEY`; opcionalmente *required reviewer* para las ejecuciones manuales.
- En `lists.yml`, además (defensa en profundidad, no depende de la configuración del repo):

```yaml
  build:
    environment: lists
    # ...
      - name: plan
        env:
          REF: ${{ github.ref }}
          DEFAULT_REF: refs/heads/${{ github.event.repository.default_branch }}
        run: |
          if [ "$EVENT" != push ] && [ "$REF" != "$DEFAULT_REF" ]; then
            echo "::error::the production key is only used on the default branch"; exit 1
          fi
```

  y repetir la comprobación de `github.ref` en el `if:` de `publish`.
- Reducir lo que ve la clave: mover la firma a un job propio que descargue **solo** `manifest.json` del
  artefacto, compile `korin` desde el commit de la rama por defecto y firme. Así el job que parsea datos
  de terceros (`fetch_sources.py`, `lists build`) nunca comparte runner con la clave.
- Ver CRY-004: anclar en el repositorio qué snapshot entra en cada APK rompe la cadena «publicación
  no revisada → APK».

Migración de datos: ninguna (no cambia ningún formato). Si se sospecha que ya ocurrió, seguir
`docs/claves.md` §1.9.

---

### CRY-002 — Secretos `APK_*` con alcance de repositorio y sin `environment:`; nada en el código restringe la firma a etiquetas protegidas

- **Severidad:** Important. **Estado:** Confirmado (en el código; la configuración de GitHub está
  pendiente del usuario según `progress.md:78-82`, se mantiene aquí porque el riesgo sigue abierto).
- **CVSS 3.1:** 8.1 — `CVSS:3.1/AV:N/AC:L/PR:H/UI:R/S:C/C:H/I:H/A:N`
- **MASVS:** MASVS-CRYPTO-2, MASVS-CODE.
- **Ficheros:** `.github/workflows/release.yml:26-37`, `:155-161`, `:187-200`, `:425-442`.

Evidencia:

```yaml
# release.yml:27-31
  push:
    # Branch pushes only when this file changes (paths are not evaluated for tag pushes).
    branches: ['**']
    tags: ['v*']
    paths: ['.github/workflows/release.yml']
# release.yml:155-157 (no hay `environment:` en el job)
  sign:
    needs: build
    if: needs.build.outputs.mode == 'release'
# release.yml:188-189
        env:
          APK_KEYSTORE: ${{ secrets.APK_KEYSTORE }}
```

Por qué es un problema:

- El aislamiento («`sign` es el único job que referencia `APK_*`») lo impone el propio YAML, que es
  editable: un `push` a cualquier rama que cambie `release.yml` **dispara este flujo con la versión de la
  rama** (líneas 29-31) y los secretos de repositorio están disponibles para eventos `push` del propio
  repo. Basta quitar el `if:` de `sign` o añadir un paso para obtener el PKCS12 y sus contraseñas. Con la
  clave de la APK se firman actualizaciones que Android instala encima de la app legítima, y la pérdida es
  irreversible (`docs/claves.md`, tabla inicial: «No se puede actualizar la app»).
- Sin ruleset de etiquetas, cualquier colaborador puede crear `v9.9.9` sobre un commit que nunca pasó
  por `main`, y `publish` lo publica: la comprobación de las líneas 425-442 garantiza que la etiqueta no
  se movió durante la ejecución, no que apunte a un commit revisado.

Corrección:

1. Entorno `release` con *deployment tags* = `v*` (y *required reviewer* si hay más de una persona),
   mover allí los cuatro `APK_*` y borrarlos de los secretos del repositorio.
2. En `release.yml`:

```yaml
  sign:
    needs: build
    if: needs.build.outputs.mode == 'release'
    environment: release
```

3. Ruleset `v*` (crear/actualizar/borrar solo admin) y, en `publish`, comprobar que el commit es
   ancestro de la rama por defecto:

```bash
gh api "repos/$REPO/compare/$DEFAULT_BRANCH...$BUILT_SHA" --jq .status | grep -qx 'behind\|identical' \
  || { echo "::error::tagged commit is not on the default branch"; exit 1; }
```

Migración: ninguna.

---

### CRY-003 — `data_extraction_rules.xml` vacío: en Android 12+ la transferencia entre dispositivos (D2D) **no** queda desactivada, contra lo que dice el comentario

- **Severidad:** Minor (hoy la app no guarda nada; pasa a relevante en el Plan 4).
  **Estado:** Confirmado (configuración).
- **CVSS 3.1:** 1.8 — `CVSS:3.1/AV:P/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N` (efecto real actual 0.0: no hay datos).
- **MASVS:** MASVS-STORAGE-2 (MASTG: pruebas de backup).
- **Ficheros:** `android/app/src/main/res/xml/data_extraction_rules.xml:3-4`,
  `android/app/src/main/AndroidManifest.xml:6-8`.

```xml
<!-- Android 12+: nothing is included in cloud backup or device-to-device transfer. -->
<data-extraction-rules />
```

Por qué: con `targetSdk` 37, `android:allowBackup="false"` desactiva la copia en la nube pero **no** la
migración D2D; para excluir datos en D2D hace falta una sección `<device-transfer>` con `<exclude>`. Un
`<data-extraction-rules />` sin secciones no excluye nada, así que se aplica el comportamiento por defecto
(todo incluido). Cuando el Plan 4 guarde el estado anti-retroceso, listas descargadas, lista blanca o
resultados de análisis, se copiarían a otro dispositivo. El `full_backup_content.xml` vacío es inocuo
porque en API ≤ 30 manda `allowBackup="false"`.

Corrección:

```xml
<data-extraction-rules>
    <cloud-backup>
        <exclude domain="root" path="." />
        <exclude domain="file" path="." />
        <exclude domain="database" path="." />
        <exclude domain="sharedpref" path="." />
        <exclude domain="external" path="." />
        <exclude domain="device_root" path="." />
        <exclude domain="device_file" path="." />
        <exclude domain="device_database" path="." />
        <exclude domain="device_sharedpref" path="." />
    </cloud-backup>
    <device-transfer>
        <!-- mismas exclusiones -->
    </device-transfer>
</data-extraction-rules>
```

Y, en el Plan 4, guardar el estado de seguridad (último `generated_at` aceptado) en
`Context.noBackupFilesDir`. Añadir un test Robolectric/lint que falle si el XML no tiene ambas secciones.
Migración: ninguna.

---

### CRY-004 — El snapshot que entra en la APK no está anclado: se acepta cualquier manifiesto firmado de `lists-current`, sin suelo anti-retroceso, sin techo de fecha y sin registrar cuál se empaquetó

- **Severidad:** Minor. **Estado:** Confirmado.
- **CVSS 3.1:** 2.2 — `CVSS:3.1/AV:N/AC:H/PR:H/UI:N/S:U/C:N/I:L/A:N`
- **MASVS:** MASVS-CODE (integridad de la cadena de build), MASVS-RESILIENCE.
- **Ficheros:** `scripts/fetch_snapshot.py:185-193`, `android/app/build.gradle.kts:237-246` y `:379-383`,
  `.github/workflows/release.yml:457-458`.

```python
# fetch_snapshot.py:185-188
        get("manifest.json", manifest, MAX_MANIFEST)
        get("manifest.sig", sig, SIG_SIZE, exact=SIG_SIZE)
        _verify_manifest(korin, public, sig, manifest)
        entries = _entries(manifest)
```

```kotlin
// build.gradle.kts:243-244
        // Only a cache key: the content is verified by the snapshot task, never trusted from here.
        return Regex("\"generated_at\"\\s*:\\s*\"([^\"]{1,64})\"").find(body.decodeToString())?.groupValues?.get(1)
```

Por qué:

- Cualquier manifiesto firmado vale, aunque sea **antiguo** (alguien con escritura en releases puede
  volver a subir un `manifest.json`+`.sig`+listas de hace meses: el build lo acepta) o tenga un
  `generated_at` **en el futuro lejano** (clave comprometida, `docs/claves.md` §1.9.7). El snapshot de
  la APK será el suelo anti-retroceso de cada instalación nueva en el Plan 4, así que un valor futuro
  congelaría las actualizaciones desde el primer arranque. El rechazo de fechas futuras en el dispositivo
  está diferido; el riesgo concreto ahora es que el build lo **incorpora sin aviso** a un artefacto firmado
  y permanente.
- Un tag de release no es reconstruible después: `lists-current` se mueve a diario y las notas de la
  release (líneas 457-458) solo registran huella del certificado y SHA-256 de la APK, no qué snapshot
  lleva. Un tercero no puede reproducir ni auditar la APK publicada.
- La clave de caché de Gradle es solo `generated_at`: si se sustituyen los assets con el mismo
  `generated_at`, la tarea sigue «al día» con el snapshot anterior (sin impacto de integridad, porque lo
  local ya se verificó, pero es otro punto donde lo empaquetado no es lo publicado).

Corrección (barata y compatible con CRY-001):

1. Fichero versionado `android/lists-snapshot.lock` con `manifest_sha256=<hex>` y
   `generated_at=<YYYY-MM-DDTHH:MM:SSZ>`, actualizado por PR. `fetch_snapshot.py` exige que el SHA-256 de
   `manifest.json` descargado coincida (comparación de hex de 64 en minúsculas); la tarea Gradle usa ese
   hash como `@Input` en lugar de la petición de red, y una release queda reproducible.
2. Si se prefiere no anclar: suelo y techo en `fetch_snapshot.py`, tras `_verify_manifest`:

```python
gen = datetime.strptime(doc["generated_at"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
now = datetime.now(timezone.utc)
if gen > now + timedelta(hours=48):
    raise SnapshotError("manifest.json: generated_at is in the future")
if gen < floor_from_lock_file:          # nunca retroceder respecto a la última release
    raise SnapshotError("manifest.json: older than the last bundled snapshot")
```

3. En `release.yml` (`create release`), añadir a las notas el SHA-256 de `assets/lists/manifest.json`
   extraído de la APK firmada y su `generated_at`.

Migración: ninguna (no cambia el formato de manifiesto ni de assets).

---

### CRY-005 — Ancla de confianza como recurso `raw` resoluble en tiempo de ejecución y sin comprobación cruzada en CI frente a la clave publicada

- **Severidad:** Minor (endurecimiento). **Estado:** Sospechoso en cuanto a explotación (hoy solo existe
  un recurso), Confirmado en cuanto a diseño.
- **CVSS 3.1:** 1.9 — `CVSS:3.1/AV:L/AC:H/PR:H/UI:N/S:U/C:N/I:L/A:N`
- **MASVS:** MASVS-CRYPTO-2.
- **Ficheros:** `android/app/src/main/kotlin/io/github/egt17baa/egtkorin/lists/AndroidAssetSource.kt:24-33`,
  `android/app/build.gradle.kts:327-349`.

```kotlin
    override fun readPublicKeyHex(): String? =
        try {
            resources
                .openRawResource(R.raw.lists_pub)
```

Por qué:

- `R.raw.lists_pub` pasa por la resolución de recursos por configuración. Si alguna vez aparece un
  `raw-<cualificador>/lists_pub.txt` (otra fuente de recursos, una dependencia, un error de copia), se
  usaría **en silencio** otra clave para ese idioma/densidad/API. Una constante de código no tiene ese modo
  de fallo y no depende de `isShrinkResources` (en la APK de release el recurso ya aparece renombrado como
  `res/Ru.txt`, lo cual es correcto pero muestra que su identidad depende de la optimización de recursos).
- La procedencia del ancla es un único commit (`07d7720`, `data/keys/lists.pub`) duplicado a mano en
  `README.md:12`. Para la huella de la APK existe un control automático (`check_apk_cert.py
  --require-in-readme`); para la clave de listas no hay ninguno, así que un cambio de `lists.pub` en un PR
  no rompe ningún check por sí solo.

Corrección:

```kotlin
// GenerateListsPublicKey: además del recurso (o en su lugar), generar código fuente
// build/generated/source/listsKey/io/github/egt17baa/egtkorin/lists/ListsKey.kt
internal object ListsKey { const val PUBLIC_HEX = "a169380b...2080" }
```

  registrado con `variant.sources.kotlin?.addGeneratedSourceDirectory(...)`, y que
  `AndroidAssetSource.readPublicKeyHex()` devuelva `ListsKey.PUBLIC_HEX`. Añadir a `android.yml`/`core.yml`
  un paso que falle si el hex de `data/keys/lists.pub` no aparece literalmente en `README.md` (igual que
  `readme_has`), y un `CODEOWNERS` para `data/keys/**`, `scripts/check_apk_cert.py` y
  `.github/workflows/**`.

Migración: ninguna.

---

### CRY-006 — Acciones sin fijar por SHA (`@v4`) en los jobs de `lists.yml` que manejan la clave y el token de escritura

- **Severidad:** Minor. **Estado:** Confirmado.
- **CVSS 3.1:** 5.8 — `CVSS:3.1/AV:N/AC:H/PR:H/UI:N/S:C/C:N/I:H/A:N` (se clasifica Minor porque son
  acciones de primera parte de GitHub y la clave ya está borrada cuando se suben los artefactos).
- **MASVS:** MASVS-CODE (cadena de suministro).
- **Ficheros:** `.github/workflows/lists.yml:234` y `:286`.

```yaml
        uses: actions/upload-artifact@v4      # :234, job build (recibe LISTS_SIGNING_KEY)
        uses: actions/download-artifact@v4    # :286, job publish (contents: write)
```

Por qué: `release.yml` fija todas las acciones a SHA completo precisamente en los jobs con secretos
(líneas 22-24 del comentario de cabecera). En `lists.yml` el job `publish` tiene `contents: write` sobre
la release que alimenta el snapshot de la APK, y ejecuta una etiqueta mutable; el comentario de la línea
56-57 («no third-party action runs in the job that receives the signing key») tampoco se cumple con una
etiqueta móvil.

Corrección: fijar a los mismos SHA que `release.yml`
(`actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7.0.2`,
`actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333 # v8.0.2`) o a los SHA de la v4 si se
quiere mantener la versión. Migración: ninguna.

---

## Verificaciones con resultado OK (resumen razonado)

**Verificación de firma (app + motor):**
- Qué se firma: `MANIFEST_SIGNING_CONTEXT = "EgtKorin manifest v1\0"` seguido de los bytes exactos
  (`manifest.rs:16`, `:184-189`). Hay separación de dominio y versión de esquema (contexto `v1` +
  `format == 1`, `manifest.rs:272`). Sin canonicalización JSON: se verifica el buffer y **luego** se parsea
  ese mismo buffer (`manifest.rs:189-190`); en Kotlin se lee una sola vez y se pasa el mismo `ByteArray`
  (`BundledLists.kt:47-49`). No hay TOCTOU.
- Parser estricto tras la firma: `deny_unknown_fields`, campos duplicados rechazados por serde, ids y
  nombres de fichero únicos, `sha256` de 64 hex en minúsculas, `generated_at` con formato exacto y fecha
  válida (`manifest.rs:237-306`). `valid_file_name` (`manifest.rs:264-269`) impide `/`, `..` y nombres
  ocultos, así que `assets.open("lists/$name")` (`AndroidAssetSource.kt:19`) no puede salir de `lists/`.
- Longitudes: firma exactamente 64 (Kotlin lee como máximo 64, `BundledLists.kt:48`; JNI rechaza antes de
  copiar, `lib.rs:179-185`; API lo repite, `api.rs:69-71`); manifiesto ≤ 1 MiB en los tres sitios;
  lista ≤ 64 MiB y tamaño exacto (`BundledLists.kt:51-52`, `lib.rs:218-224`, `manifest.rs:56-72`).
- Hex: clave pública con `hex::decode_to_slice` a `[u8; 32]` (exige 64 caracteres), hash con
  `is_lower_hex(…, 64)`. La comparación de hashes con `!=` (`manifest.rs:73`) **no** necesita tiempo
  constante: compara valores públicos (hash firmado vs. hash de un fichero público), no hay secreto ni MAC.
- Ed25519: `ed25519-compact` 2.6.x, verificación incremental que rechaza claves débiles y `S` no canónica;
  la firma no se usa como identificador, así que la maleabilidad no importa.
- `korin manifest verify` devuelve código 1 en rechazo (`main.rs:76-79`) y `fetch_snapshot.py:107`
  comprueba `returncode`. El script reverifica tamaño y SHA-256 de cada lista, no sigue redirecciones a
  http, comprueba TLS (contexto por defecto de `urllib`), escribe solo tras pasar todo y de forma atómica.

**Modos de fallo (fail closed):**
- `BundledLists.verify()` nunca lanza y nunca devuelve `Verified` en error: ausencia de clave, de
  manifiesto, de firma o de una lista ⇒ `Invalid`; motor ausente ⇒ `EngineUnavailable`
  (`BundledLists.kt:25-43`). `ThrowRuntimeExAndDefault` del JNI acaba en la rama `RuntimeException`.
- `HomeViewModel` sale siempre de `Checking` (bloque `finally`, `HomeViewModel.kt:48-51`) y, si algo
  falla, deja `EngineStatus.Unavailable`/`SnapshotState.EngineUnavailable`. `Shield.Protected` exige
  motor listo, listas verificadas y todos los módulos activos (`HomeState.kt:49-57`); con todos los
  módulos `NotActive` es inalcanzable en este plan. El motivo de `Invalid` no se muestra (sin fuga de
  información).

**Plataforma / R8 / binario nativo:**
- Manifiesto fusionado de release: sin `INTERNET` ni otros permisos peligrosos; único componente propio
  exportado es la actividad `LAUNCHER`; `InitializationProvider` no exportado; `ProfileInstallReceiver`
  exportado pero protegido por `android.permission.DUMP` (estándar de AndroidX); `extractNativeLibs=false`.
- `proguard-rules.pro`: conserva solo `KorinException.<init>(String)` y los métodos `native` de
  `KorinNative` (confirmado en `mapping.txt`: el resto de `lists/` y `core/` está ofuscado). La superficie
  nativa expuesta es exactamente la que ya exporta el `.so`.
- `libkorin_jni.so` exporta solo los tres símbolos `Java_…_nativeCheckListFile`, `…_nativeVerifyManifest`,
  `…_nativeVersion` (el de `nativeForcePanic` está tras `jvm-test` y `compile_error!` en Android);
  `BIND_NOW` + `GNU_RELRO` (RELRO completo) y pila no ejecutable. La copia de la APK está despojada de
  símbolos por AGP.

**Firma de la APK (`release.yml`, `check_apk_cert.py`, `build-tools.sh`):**
- Esquemas: v1 desactivado (minSdk 26 lo permite), v2+v3 activados, v4 desactivado; la puerta exige
  `Verifies`, v2 y v3 `true`, v1 y v3.1 `false`, exactamente un firmante, todas las huellas iguales a la
  constante `7F:AA:…:A5:58`, ninguna entrada JAR en `META-INF/`, y la huella publicada en `README.md`.
  Si cambia el formato de salida de `apksigner`, la puerta falla cerrada (sin huellas ⇒ error).
- Manejo del keystore: `umask 077`, en `$RUNNER_TEMP`, borrado con `if: always()`, contraseñas por
  `env:` (`--ks-pass env:…`), nunca en línea de órdenes ni en `echo`; el ensayo usa un keystore
  desechable y comprueba que la puerta rechaza la huella de release. `permissions: {}` a nivel de flujo;
  el único job con escritura (`publish`) no recibe secretos; `REF_NAME` pasa por `env:` y
  `release_version.py` lo valida (sin inyección en `run:`). La etiqueta se resuelve y se pelan etiquetas
  anotadas antes de publicar; `gh release create --verify-tag` no reemplaza releases existentes.
- `build-tools.sh`: zip con SHA-256 fijado y verificado antes de descomprimir; estructura del zip
  comprobada. Punto TOFU documentado (`docs/android.md:179-182`: Google solo publica SHA-1).
- Certificado de release documentado como RSA 4096, validez 10 000 días (`docs/claves.md:248-249`).

---

## Puntos de confianza (TOFU) y procedencia

| Ancla | Dónde vive | Cómo se fijó | Riesgo residual |
|---|---|---|---|
| Clave Ed25519 de listas `a169380b…2080` | `data/keys/lists.pub` → recurso `raw/lists_pub` | Commit `07d7720`, copia manual en `README.md:12` | Sin control CI de coherencia (CRY-005); clave privada en secreto de repo usable desde ramas (CRY-001) |
| Huella del certificado de la APK | `check_apk_cert.py:23` + `README.md` | Constante + comprobación cruzada en CI | Ambas en el mismo repo: protege contra un secreto equivocado, no contra quien escribe en el repo (CRY-002) |
| SHA-256 de build-tools r37 | `sdk-versions.properties` | Calculado en la primera descarga tras cotejar SHA-1 | Aceptado y documentado |
| Snapshot de listas | `lists-current` en el momento del build | Firma Ed25519, sin anclaje de versión | CRY-004 |

## Anti-retroceso y frescura

- Dispositivo: **No aplica todavía**. El único origen es el snapshot dentro de la APK, protegido por la
  firma v2/v3; no se persiste estado. El JSON del motor ya expone `generated_at_unix` para el Plan 4.
- Build: no hay suelo ni techo (CRY-004).
- Requisitos para el Plan 4 (no son hallazgos hoy): guardar el máximo `generated_at` aceptado en
  `noBackupFilesDir` (CRY-003); al actualizar la app, tomar `max(bundled, descargado)`; rechazar fechas
  futuras (> 48 h); usar para el análisis los **mismos bytes** ya verificados (o reverificar al abrir), no
  releer ficheros de disco tras verificarlos; cargar únicamente los ficheros que nombra el manifiesto
  firmado (hoy, un fichero extra en `assets/lists/` se ignora, lo cual es correcto); mostrar la antigüedad
  del snapshot en la UI.

## Observaciones sin severidad

- Memoria: cada lista se tiene a la vez como `ByteArray` de Kotlin y como `Vec` copiado en Rust
  (`lib.rs:139`), hasta 2 × 64 MiB con el límite actual. En Rust un fallo de reserva aborta el proceso (no
  es `OutOfMemoryError` capturable); el resultado sigue siendo «no protegido», pero como cierre. Con listas
  de ~1 MB hoy no ocurre; si el límite se mantiene, valorar `GetPrimitiveArrayCritical` o hash en
  streaming. Lo trata en detalle la revisión Rust.
- `SnapshotState.Invalid` (manipulación o corrupción) y «módulos sin activar» producen ambos
  `Shield.Partial` con el texto de listas; cuando haya módulos, conviene un estado de integridad
  diferenciado y un registro local (sin datos sensibles) del motivo.
- La APK de release incluye `DebugProbesKt.bin` (kotlinx-coroutines); inocuo, se puede excluir en
  `packaging.resources.excludes`.

---

## Checklist completo (fase 4 + composición + alcance de la tarea)

| # | Punto | Estado |
|---|---|---|
| 1 | Claves en Android Keystore, no en código/recursos/prefs | No aplica (no hay claves secretas en la app; la clave pública en recurso es legítima, ver CRY-005) |
| 2 | StrongBox con fallback | No aplica |
| 3 | `setUserAuthenticationRequired` / invalidación biométrica | No aplica |
| 4 | Propósito mínimo / `setRandomizedEncryptionRequired` | No aplica |
| 5 | Claves BC fuera del Keystore envueltas | No aplica (no hay BouncyCastle) |
| 6 | Rotación y versión de clave junto al dato | OK (contexto `v1` + `format`; rotación documentada en `docs/claves.md` §1.8, multiclave diferida) |
| 7 | Algoritmos prohibidos (ECB, DES, RC4, MD5, SHA-1, RSA PKCS1) | OK (solo Ed25519 y SHA-256) |
| 8 | Preferidos (AES-GCM, ChaCha20-Poly1305, Ed25519) | OK (Ed25519 para firmas) |
| 9 | CBC sin MAC | No aplica |
| 10 | AES-GCM: IV 12 B único, IV del Keystore, tag 128, AAD | No aplica (no hay cifrado simétrico) |
| 11 | `AEADBadTagException` tratada | No aplica |
| 12 | Aleatoriedad solo `SecureRandom` | No aplica en la app; la firma usa `Noise::generate()` (fuera de alcance) |
| 13 | Derivación de claves (Argon2id/PBKDF2), sal | No aplica |
| 14 | Resultado de `verify()` comprobado | OK (errores propagados como `KorinException` ⇒ `Invalid`) |
| 15 | ECDH / validación de curva | No aplica |
| 16 | Comparación en tiempo constante | OK / no necesaria (valores públicos) |
| 17 | BouncyCastle: proveedor `"BC"`, versión, mezcla con Keystore | No aplica |
| 18 | Higiene de memoria de secretos | No aplica (no hay secretos en la app) |
| 19 | Qué se firma, separación de dominio, canonicalización | OK |
| 20 | Comprobaciones de longitud/tamaño (firma, clave, manifiesto, listas) | OK |
| 21 | Parseo hex de clave y hashes | OK |
| 22 | Nombres de fichero / path traversal en assets | OK |
| 23 | Anclas de confianza y procedencia | Hallazgo Confirmado (CRY-001, CRY-005) |
| 24 | Puntos TOFU | OK documentados (tabla); CRY-005 |
| 25 | Anti-retroceso / frescura en dispositivo | No aplica todavía (Plan 4) |
| 26 | Anti-retroceso / frescura en el build | Hallazgo Confirmado (CRY-004) |
| 27 | Fallo cerrado; nunca «protegido» en error | OK |
| 28 | Fallback silencioso a datos sin verificar | OK (no existe) |
| 29 | Componentes exportados / permisos | OK |
| 30 | `allowBackup` / reglas de backup y D2D | Hallazgo Confirmado (CRY-003) |
| 31 | Permiso `INTERNET` / red en la app | OK (ausente) |
| 32 | Reglas R8 que exponen superficie nativa | OK |
| 33 | Endurecimiento del `.so` (exports, RELRO, NX) | OK |
| 34 | Esquemas de firma APK v1/v2/v3 | OK |
| 35 | Puerta de huella del certificado | OK |
| 36 | Verificación de la etiqueta antes de publicar | OK (resolución y pelado) / ver CRY-002 para su origen |
| 37 | Aislamiento de secretos en CI (APK) | Hallazgo Confirmado (CRY-002) |
| 38 | Aislamiento de secretos en CI (listas) | Hallazgo Confirmado (CRY-001) |
| 39 | Acciones fijadas por SHA en jobs con secretos/escritura | `release.yml` OK; `lists.yml` Hallazgo Confirmado (CRY-006) |
| 40 | Integridad de herramientas de firma (build-tools) | OK (SHA-256 fijado; TOFU documentado) |
| 41 | Composición: IV que se reinicia / misma clave cifrar+MAC / claves BC sin envolver | No aplica |
| 42 | Composición: texto firmado sin versión de esquema | OK (contexto `v1`, `format: 1`) |
| 43 | Diferidos (multiclave, fecha futura, `trackers.json`) | Fecha futura: riesgo concreto en el build, recogido en CRY-004; el resto sin riesgo actual |
