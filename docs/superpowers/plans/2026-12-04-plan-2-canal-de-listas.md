# Plan 2 — Canal de listas firmadas de EgtKorin

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Un flujo diario de GitHub Actions que descarga solo fuentes aprobadas por el abogado digital, compila las listas al formato del motor (KFL2/KHS1), firma el manifiesto con la clave del usuario y lo publica en GitHub Releases sin dejar nunca a los clientes con un manifiesto roto.

**Architecture:** La red queda fuera de Rust: un script Python (solo biblioteca estándar) descarga las fuentes declaradas en `data/sources.json`; el binario `korin` (mismo código del motor) une, filtra, compila y escribe `manifest.json`; `korin manifest sign` firma; otro script Python publica en una única release `lists-current` (prerelease), subiendo primero las listas con nombre por contenido y el manifiesto al final. Todo lo que el móvil consume se genera con el código de `korin-core`.

**Tech Stack:** Rust 1.97 (edición 2024, crates existentes), Python 3 (solo stdlib, `unittest`), GitHub Actions, API REST de GitHub.

**Spec:** `docs/superpowers/specs/2026-12-04-egtkorin-v1-design.md` (§4, §5, §8.4, §9, §10). Formatos: `docs/formats.md`. Hallazgos aparcados del Plan 1: `.superpowers/sdd/2026-12-04-plan-1-nucleo-rust/final-review.md` (filas «Plan 2»).

> **Enmienda (2026-12-04, revisión final):** se han quitado de este plan las menciones al secreto `ABUSECH_AUTH_KEY`. El dictamen legal rechazó URLhaus y MalwareBazaar (spec §8.4 y §11), así que ninguna fuente aprobada necesita clave de acceso (`auth` siempre `null`) y el secreto no existe.

## Global Constraints

- Datos: solo MIT, Apache-2.0, CC0, dominio público o datos propios (Apache-2.0). **Ninguna fuente entra en `data/sources.json` sin el visto bueno escrito del abogado digital** en `docs/legal/fuentes-de-datos.md`.
- Excluidas siempre: StevenBlack unificada, EasyList, AdGuard, Hagezi, Disconnect, DuckDuckGo Tracker Radar, Phishing Army, OpenPhish, y cualquier fuente GPL/LGPL/AGPL/MPL/CC-BY/CC-BY-SA/NC.
- Dependencias directas Rust nuevas: ninguna salvo aprobación; si hace falta una, solo Apache-2.0/MIT. Scripts: Python 3 solo con biblioteca estándar.
- Formatos sin cambios: KFL2, KHS1 y manifiesto `format: 1` tal como en `docs/formats.md` (firma sobre `EgtKorin manifest v1\0` ‖ bytes).
- La clave privada es del usuario: secreto de repositorio `LISTS_SIGNING_KEY` (64 hex). Nunca se imprime, nunca se escribe fuera de un fichero temporal con modo 0600, nunca en artefactos.
- Clave pública versionada en `data/keys/lists.pub` (formato de `korin keygen`).
- Firma de la app (decisión del usuario 2026-12-04: «Me refiero a GitHub»): las APK de GitHub Releases se firman en GitHub Actions con una clave de firma Android del usuario guardada como secretos de repositorio `APK_KEYSTORE` (keystore PKCS12 en base64), `APK_KEYSTORE_PASSWORD`, `APK_KEY_ALIAS` y `APK_KEY_PASSWORD`. Es una clave distinta de la de las listas. La APK nunca contiene secretos: solo la clave pública de las listas. El flujo que firma la APK es del Plan 3; aquí solo se documenta la clave.
- El repositorio usa objetos SHA-256: todo flujo hace el checkout manual de `core.yml`.
- Todo el trabajo Rust lo hace el Doctor Rust PhD (`doctor-rust-phd:doctor-rust` + módulo pertinente). Mensajes de commit sin `Co-Authored-By`; terminan solo con la línea `Claude-Session`.
- Nada de malware real en el repositorio: las pruebas usan datos fabricados (dominios `*.example`, hashes inventados, EICAR construido en tiempo de ejecución).

## Review Focus

1. **Una fuente devuelve una página de error, un fichero vacío o truncado** → no se publica una lista casi vacía: cada lista debe tener entradas y no encoger por debajo de `--min-ratio` (0,5) respecto a la publicada; si no, el flujo falla y los clientes conservan la anterior. (Task 3)
2. **Una fuente incluye un dominio imprescindible** (github.com, objects.githubusercontent.com, el propio resolvedor, google.com…) → `data/never-block.txt` lo elimina, incluidas las reglas de sufijo que lo cubrirían; bloquear GitHub rompería las propias actualizaciones. (Task 3)
3. **Publicación interrumpida a mitad** → en ningún momento existe un `manifest.json` publicado que apunte a ficheros ausentes: listas primero, firma y manifiesto al final, y solo se borran ficheros que no referencia ni el manifiesto nuevo ni el anterior. (Task 5)
4. **Falta el secreto o es incorrecto** → no se publica nada, el log no contiene el secreto, y la firma se verifica con `data/keys/lists.pub` antes de subir. (Task 6)
5. **Reejecución o reloj** → `generated_at` debe ser estrictamente posterior al del manifiesto publicado; si no, `korin lists build` falla (anti-rollback coherente con el cliente). (Task 3)

---

## Estructura de archivos

- `docs/legal/fuentes-de-datos.md` — dictamen del abogado digital por fuente (Task 1).
- `data/sources.json` — fuentes aprobadas (Task 2).
- `data/lists/ads.txt`, `data/lists/trackers.txt` — listas propias, formato `domains`, Apache-2.0 (Task 2).
- `data/never-block.txt` — dominios que nunca se bloquean (Task 2).
- `core/crates/korin-cli/src/build.rs` — `korin lists build` (Task 3). Va en la CLI, no en `korin-core`: el móvil no lo necesita.
- `scripts/fetch_sources.py`, `scripts/test_fetch_sources.py` (Task 4).
- `scripts/publish_lists.py`, `scripts/test_publish_lists.py` (Task 5).
- `.github/workflows/lists.yml` (Task 6); `core.yml` añade un job `scripts` con los tests Python (Task 4).
- `docs/claves.md` — procedimiento de clave (Task 7). `docs/formats.md` ampliado (Tasks 2, 3, 5, 8).

---

### Task 1: Dictamen legal de fuentes (abogado digital)

**Files:** Create `docs/legal/fuentes-de-datos.md`.

**Interfaces:** Produces: la tabla de veredictos que Task 2 copia a `data/sources.json`. Cada fila: `id` propuesto, nombre, URL de descarga exacta, formato (`hosts`/`domains`/`adblock`/`hashes`, y `zip` si viene comprimida), licencia, condiciones de acceso (registro, clave, límites, atribución exigida), veredicto (`aprobada` / `aprobada con condiciones` / `rechazada`) y motivo con enlace a la fuente primaria consultada y fecha de consulta.

- [ ] **Step 1:** Invocar `abogado-digital:despacho-digital` y `abogado-digital:propiedad-intelectual-ia` (licencias de datos y bases de datos, derecho sui generis). Leer §4, §5 y §8.4 del spec.
- [ ] **Step 2:** Verificar, leyendo las páginas primarias (licencia, términos de uso, FAQ de acceso), como mínimo: URLhaus (hostfile; CC0 y condiciones de acceso/Auth-Key de abuse.ch), MalwareBazaar (export de SHA-256; CC0 y Auth-Key), Phishing.Database de mitchellkrogza (MIT del repositorio **y** licencias de sus fuentes de origen, que pueden imponer condiciones), y candidatas permisivas para anuncios/rastreo (al menos tres investigadas; cada una con veredicto). Ninguna de la lista de excluidas del spec.
- [ ] **Step 3:** Para cada fuente aprobada, indicar la atribución exacta que debe aparecer en el manifiesto (`sources[].name`, `license`) y en `NOTICE`.
- [ ] **Step 4:** Conclusión: lista de `id` aprobados para Task 2, y riesgos residuales (p. ej. listas de terceros que acusan a dominios legítimos: cómo se gestiona una reclamación de un dominio bloqueado por error — dirección de contacto del proyecto vía GitHub Issues, sin datos personales; titular Egt17baa).
- [ ] **Step 5:** Commit `docs(legal): data source licence review`.

### Task 2: Configuración de fuentes y listas propias

**Files:** Create `data/sources.json`, `data/lists/ads.txt`, `data/lists/trackers.txt`, `data/never-block.txt`; Modify `NOTICE`, `docs/formats.md`.

**Interfaces:**
- Produces `data/sources.json`:
  ```json
  {"version":1,"sources":[
    {"id":"urlhaus","kind":"malware","format":"hosts","url":"https://…","archive":null,
     "auth":"abusech","max_bytes":67108864,"name":"URLhaus (abuse.ch)","license":"CC0-1.0",
     "legal":"docs/legal/fuentes-de-datos.md#urlhaus"}]}
  ```
  `kind` ∈ `ads|trackers|phishing|malware|hashes`; `format` ∈ `hosts|domains|adblock|hashes`; `archive` ∈ `null|"zip"`; `members` (solo con `archive: "zip"`, opcional): patrón glob de los miembros a extraer y concatenar en orden de nombre, p. ej. `"*/samples.sha256"` (sin `members`, el zip debe tener exactamente un miembro); `auth` ∈ `null` (decisión 2026-12-04: ninguna fuente aprobada necesita clave); `url` solo `https://`; `id` `[a-z0-9-]{1,32}` único. Campos desconocidos: error. Las listas propias **no** van en `sources.json`: `korin lists build` las añade siempre a su `kind` con `name: "EgtKorin"`, `license: "Apache-2.0"`, `url` al fichero en el repositorio.
- `data/never-block.txt`: un dominio por línea (formato `domains`), `#` comentarios.

- [ ] **Step 1:** Escribir `sources.json` solo con las fuentes aprobadas en Task 1 (si una no está aprobada, no aparece; si `hashes` no tiene ninguna, el plan sigue y la lista `hashes` queda solo con lo propio, ver Task 3).
- [ ] **Step 2:** `data/lists/ads.txt` y `trackers.txt`: dominios de publicidad y rastreo documentados públicamente, redactados por el proyecto (no copiados de listas excluidas), coherentes con los SDK de `data/trackers.json`; cabecera con licencia Apache-2.0 y criterio de inclusión.
- [ ] **Step 3:** `data/never-block.txt`: al menos `github.com`, `api.github.com`, `objects.githubusercontent.com`, `release-assets.githubusercontent.com`, `raw.githubusercontent.com`, `dns.quad9.net`, `one.one.one.one`, `cloudflare-dns.com`, `f-droid.org`, `connectivitycheck.gstatic.com`, `clients3.google.com`, `google.com`, `apple.com`, `microsoft.com`, `wikipedia.org`, con comentario del motivo de cada grupo.
- [ ] **Step 4:** `NOTICE`: sección «Datos» con la atribución de cada fuente aprobada. `docs/formats.md`: sección «sources.json».
- [ ] **Step 5:** Commit `feat(data): approved list sources, own lists and never-block list`.

### Task 3: `korin lists build`

**Files:** Create `core/crates/korin-cli/src/build.rs`; Modify `core/crates/korin-cli/src/main.rs`, `core/crates/korin-cli/tests/cli.rs`, `docs/formats.md`.

**Interfaces:**
- Consumes: `korin_core::lists::{parse_list, ListFormat}`, `filter::DomainSet::build`, `hashset::{parse_hash_lines, HashSet256}`, `manifest::{Manifest, ListEntry, ListKind, SourceInfo, validate_manifest_json}`.
- Produces CLI:
  `korin lists build --sources <sources.json> --downloads <dir> --own <data/lists> --never-block <file> --out <dir> --generated-at <YYYY-MM-DDTHH:MM:SSZ> [--previous <manifest.json>] [--min-ratio <f64, default 0.5>]`
  Lee `<downloads>/<id>` (ya descomprimido por el fetcher). Escribe en `<out>`: una lista por `kind` con entradas, nombre `<kind>-<16 primeros hex del sha256>.kfl|.khs`, y `manifest.json` (listas en orden fijo `ads, trackers, phishing, malware, hashes`; `id` = `kind`). Imprime por lista `id entries skipped removed_never_block bytes`. Salidas: 0 ok; 1 error de uso/E/S; 2 comprobación de seguridad fallida (vacía, encoge, `generated_at` no posterior).

- [ ] **Step 1: tests (fallan)** en `tests/cli.rs`, con fuentes fabricadas en un tempdir:
  - `build_unions_sources_and_own_lists`: dos fuentes `ads` (hosts y adblock) + `own/ads.txt` → `ads-*.kfl` carga con `DomainSet::from_bytes` y bloquea un dominio de cada origen; manifest válido (`validate_manifest_json`), `sources` contiene ambas fuentes y «EgtKorin».
  - `never_block_removes_exact_and_covering_suffix`: fuente adblock con `||example.com^` y `www.example.com` en never-block → la lista no bloquea `www.example.com`; sí bloquea `other.example.com` **solo si** existe además una entrada exacta para él (la regla de sufijo que cubría el nombre protegido se elimina entera). Cuenta `removed_never_block` = 1.
  - `hashes_from_plain_and_csv_lines`: fuente `hashes` → `.khs` con los hashes; líneas estilo `sha256sum` se cuentan como `skipped` (comportamiento del Plan 1).
  - `empty_list_fails_with_2`, `shrink_below_ratio_fails_with_2` (con `--previous` cuyo `size` para `ads` es > 2× el nuevo), `not_newer_than_previous_fails_with_2`.
  - `missing_download_fails_with_1`, `unknown_field_in_sources_fails_with_1`, `http_url_rejected_with_1`.
  - `output_is_deterministic_except_kfl_key`: dos builds con la misma entrada dan el mismo `manifest.json` salvo `sha256`/`size`/`file` de los `.kfl` (clave aleatoria KFL2) y mismo `.khs` byte a byte.
- [ ] **Step 2:** Implementar `build.rs` (tipos `SourcesFile`, `SourceSpec` con `serde(deny_unknown_fields)`; una función `pub fn run(args) -> Result<Report, BuildError>` con `BuildError` que distingue uso/E/S de seguridad). Never-block: tras normalizar, se elimina toda entrada cuyo nombre sea igual a un nombre protegido, y toda entrada de sufijo que sea padre de uno. Escritura de cada fichero de salida atómica (temporal + rename).
- [ ] **Step 3:** Tests pasan; `cargo fmt --check`, `cargo clippy --locked --all-targets -- -D warnings`, `cargo test --locked`.
- [ ] **Step 4:** `docs/formats.md`: sección «Compilación de listas» (nombres de fichero, orden, reglas never-block, códigos de salida).
- [ ] **Step 5:** Commit `feat(cli): korin lists build`.

### Task 4: Descarga de fuentes (`fetch_sources.py`)

**Files:** Create `scripts/fetch_sources.py`, `scripts/test_fetch_sources.py`; Modify `.github/workflows/core.yml` (job `scripts`: `python3 -m unittest discover -s scripts -p 'test_*.py'`).

**Interfaces:** `python3 scripts/fetch_sources.py --sources data/sources.json --out <dir> [--allow-insecure-localhost]` → escribe `<dir>/<id>` por fuente (descomprimido si `archive: "zip"`), sale 0 si todas, 1 si alguna falla (y entonces no deja ficheros a medias). Funciones testeables: `load_sources(path) -> list[Source]`, `fetch(source, out_dir, opener) -> Path`.

- [ ] **Step 1: tests (fallan)** con `http.server` local en un hilo y `--allow-insecure-localhost`:
  - descarga correcta; `max_bytes` superado → falla sin fichero; HTTP 404/500 → reintenta 3 veces con espera corta (inyectable) y falla; zip con un miembro → se extrae; zip sin `members` con 0 o >1 miembros → falla; zip con `members` → concatena (separados por salto de línea, en orden de nombre) solo los miembros que casan con el patrón, rechaza nombres con `..` o absolutos, falla si ninguno casa y si el total descomprimido supera `max_bytes` (comprobado mientras se descomprime, no por la cabecera); URL `http://` no local → rechazada; el valor del secreto nunca aparece en stdout/stderr (capturados).
- [ ] **Step 2:** Implementar con `urllib.request`, timeout 60 s, `User-Agent: EgtKorin-lists` (sin datos personales), escritura a temporal + `os.replace`.
- [ ] **Step 3:** Tests pasan; commit `feat(scripts): fetch approved list sources`.

### Task 5: Publicación (`publish_lists.py`)

**Files:** Create `scripts/publish_lists.py`, `scripts/test_publish_lists.py`; Modify `docs/formats.md` (sección «Publicación»).

**Interfaces:** `python3 scripts/publish_lists.py --repo Egt17baa/EgtKorin --dir <out> [--dry-run]` con `GITHUB_TOKEN` en el entorno. Release única con tag `lists-current`, `prerelease: true` (nunca «latest», para no tapar las releases de la app). Clase `GitHubApi` inyectable con: `get_release_by_tag`, `create_release`, `list_assets`, `upload_asset`, `delete_asset`.

Orden obligatorio:
1. Crear la release si no existe.
2. Subir cada fichero de lista nuevo que no exista ya con ese nombre (los nombres llevan su hash: nunca se sobrescribe un fichero).
3. Borrar `manifest.sig` y `manifest.json` antiguos y subir los nuevos (firma primero). Un cliente que descargue entre medias obtiene firma y manifiesto que no casan y conserva sus listas (fallo seguro).
4. Borrar solo los ficheros que no referencia ni el manifiesto nuevo ni el anterior.

- [ ] **Step 1: tests (fallan)** con una API falsa que registra llamadas: orden exacto de las operaciones; release inexistente → se crea como prerelease; fichero ya presente → no se resube; ficheros del manifiesto anterior se conservan, los más antiguos se borran; un fallo en el paso 2 → no se toca el manifiesto publicado; `--dry-run` no hace escrituras; el token no aparece en ninguna salida.
- [ ] **Step 2:** Implementar sobre `urllib.request` (`api.github.com` y `uploads.github.com`), con reintento en 5xx.
- [ ] **Step 3:** Tests pasan; commit `feat(scripts): publish signed lists to the lists-current release`.

### Task 6: Flujo `lists.yml`

**Files:** Create `.github/workflows/lists.yml`.

**Interfaces:** Consumes Tasks 3–5, `data/keys/lists.pub`, secreto `LISTS_SIGNING_KEY`.

Pasos: `schedule` diario (`41 4 * * *`) + `workflow_dispatch`; `concurrency: lists` sin cancelar en curso; `permissions: contents: write` solo en este job; checkout SHA-256 manual (igual que `core.yml`); toolchain 1.97; `cargo build --locked --release -p korin-cli`; descargar `manifest.json`/`manifest.sig` publicados si existen y verificarlos con `korin manifest verify --public data/keys/lists.pub` (si no verifican, fallar: no se construye sobre un estado desconocido); `fetch_sources.py`; `korin lists build --generated-at $(date -u +%Y-%m-%dT%H:%M:%SZ) --previous …`; escribir la clave con `umask 077` en `$RUNNER_TEMP/lists.key`, `korin manifest sign`, borrar el fichero (`if: always()`); `korin manifest verify` con la clave pública del repositorio; `publish_lists.py`. Si falta `LISTS_SIGNING_KEY` o `data/keys/lists.pub`: compilar igualmente, escribir un resumen en `$GITHUB_STEP_SUMMARY` y terminar sin publicar (éxito, con aviso).

- [ ] **Step 1:** Escribir el flujo; validar el YAML (`python3 -c 'import yaml…'` si PyYAML está, si no `actionlint` si está disponible) y ensayar localmente la secuencia de comandos con fuentes fabricadas y `publish_lists.py --dry-run`.
- [ ] **Step 2:** Commit `ci: daily signed list pipeline`.
- [ ] **Step 3 (tras subir):** lanzarlo con `workflow_dispatch` sin secretos → debe terminar en verde sin publicar. La ejecución real se hace cuando el usuario haya completado Task 7.

### Task 7: Claves de firma (listas y APK) y procedimiento (`docs/claves.md`)

**Files:** Create `docs/claves.md`; Create `data/keys/lists.pub` (lo genera el usuario).

- [ ] **Step 1:** Invocar `doctor-rust-phd:seguridad-cripto-rust`. Redactar `docs/claves.md`: generar la clave en un equipo de confianza con `korin keygen`; guardar el contenido del fichero secreto como secreto `LISTS_SIGNING_KEY` (Settings → Secrets and variables → Actions); dos copias de respaldo fuera de línea; borrar el fichero del equipo; commit de `lists.pub`. Rotación planificada (nueva clave; la app del Plan 3 aceptará una lista de claves públicas, así que primero se publica una app con ambas claves y después se cambia el secreto). Compromiso de la clave: retirar el secreto, publicar app con la clave revocada, nota en `SECURITY.md`. Instantánea inicial de la APK (Plan 3): debe ser un artefacto descargado y verificado de `lists-current`, nunca compilado en el build de la app (KFL2 usa clave aleatoria y rompería la reproducibilidad).
- [ ] **Step 2:** Sección «Clave de firma de la APK» en `docs/claves.md`: generarla con `keytool -genkeypair -keystore egtkorin-release.p12 -storetype PKCS12 -keyalg RSA -keysize 4096 -validity 10000 -alias egtkorin` (o EC P-256), sin nombre real en el certificado (CN=Egt17baa); codificar el keystore en base64 y crear los secretos `APK_KEYSTORE`, `APK_KEYSTORE_PASSWORD`, `APK_KEY_ALIAS`, `APK_KEY_PASSWORD`; publicar la huella SHA-256 del certificado en el README para que los usuarios verifiquen la APK; dos copias de respaldo fuera de línea (perderla impide actualizar la app: los usuarios tendrían que desinstalar); rotación con APK Signature Scheme v3 (`apksigner rotate`); compromiso: retirar secretos, rotar, aviso en `SECURITY.md`. Advertencia: los secretos de Actions no están disponibles en PR de forks; el flujo de firma solo corre en tags del repositorio. Relación con F-Droid: queda para el Plan 3 (firma propia de F-Droid o compilación reproducible con la firma del usuario).
- [ ] **Step 3:** Commit `docs: signing keys runbook (lists and APK)`.
- [ ] **Step 4 (acción del usuario, no la hace un agente):** el usuario genera ambas claves y crea los secretos `LISTS_SIGNING_KEY`, y los cuatro `APK_*`; sube `data/keys/lists.pub`. Después, `workflow_dispatch` de `lists.yml` debe publicar la primera release `lists-current` y un cliente de prueba (`korin manifest verify` + `ListEntry::check` sobre cada fichero descargado) debe validarla.

### Task 8: Limpieza aparcada del Plan 1

**Files:** `docs/formats.md`, `core/crates/korin-cli/src/main.rs`, `core/crates/korin-core/src/{dns/response.rs,dns/packet.rs,scan/archive.rs,scan/rules.rs}`, tests correspondientes.

- [ ] **Step 1:** `docs/formats.md`: `data/trackers.json` (campos, `license` obligatorio, categorías, reglas de prefijo), línea JSON de `korin scan` (`Finding`/`Verdict` con etiqueta externa) y códigos de salida (m7).
- [ ] **Step 2:** `korin scan a b`: test que fija la precedencia — malware (2) gana a error de E/S (3); 3 solo si no se analizó nada (m9).
- [ ] **Step 3:** Tests aparcados: upstream < 12 bytes a nivel de motor, EDNS idéntico byte a byte, carga útil v6 (T8); fichero que crece durante la lectura (T12); nombre de 255 bytes con carácter inválido (C2b).
- [ ] **Step 4:** `delimit_question` reutiliza el recorrido de `parse_name` (C2b); `EOCD64_MIN_RECORD_SIZE = 40` (wave D m1); el test denso de firmas ZIP64 sin aserción de tiempo de reloj, con contador de trabajo (wave D m3); byte de tope contado en el presupuesto documentado (T9).
- [ ] **Step 5:** `cargo fmt --check`, clippy, `cargo test --locked`, fuzz 60 s de `dns_engine` y `zip_walk`. Commit por grupo (`docs:`, `fix(cli):`, `test(core):`, `refactor(core):`).
