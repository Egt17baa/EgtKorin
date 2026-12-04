# Plan 1 — Núcleo Rust de EgtKorin

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Construir el motor en Rust (filtro DNS, listas compiladas, firmas, análisis de APK y archivos) y la herramienta `korin` de línea de comandos, probados en el host y listos para enlazarse con Android en el Plan 3 y con el canal de listas en el Plan 2.

**Architecture:** Workspace Cargo en `core/` con una librería `korin-core` (módulos `domain`, `filter`, `lists`, `hashset`, `manifest`, `dns`, `scan`) y un binario `korin-cli`. Todo lo que procesa datos hostiles (paquetes, listas descargadas, APK, comprimidos) vive aquí, sin `unsafe` (el `unsafe` de JNI llega en el Plan 3). Los formatos binarios son propios, versionados y validados al cargar.

**Tech Stack:** Rust 1.97 (edición 2024), `sha2`, `ed25519-compact`, `zip` (sin features por defecto, solo `deflate`), `serde` + `serde_json`, `hex`, `thiserror`; tests con `proptest`; `cargo-deny`, `cargo-fuzz`, clippy, rustfmt; GitHub Actions.

**Spec:** `docs/superpowers/specs/2026-12-04-egtkorin-v1-design.md`

**Planes hermanos (se escriben después):** Plan 2 — canal de listas (Actions + Releases + fuentes verificadas por el abogado digital). Plan 3 — app Android (Kotlin/Compose, JNI, VPN, escáneres, UI Aurora).

## Global Constraints

- Código propio bajo **Apache-2.0**; cada archivo fuente nuevo empieza con `// SPDX-License-Identifier: Apache-2.0`.
- **Dependencias directas: solo `MIT`, `Apache-2.0` o `MIT OR Apache-2.0`.** Indirectas o de compilación: además `BSD-2-Clause`, `BSD-3-Clause`, `ISC`, `Zlib`, `0BSD`, `Unicode-3.0`. Ninguna otra.
- Por eso: **`ed25519-compact` (MIT), no `ed25519-dalek` (BSD-3)**; **no UniFFI**.
- **Sin `unsafe`** en este plan: `#![forbid(unsafe_code)]` en ambas crates.
- **Nunca malware real en el repositorio.** Las pruebas usan la cadena EICAR y archivos fabricados por los tests.
- "Malware" solo por coincidencia exacta de hash; las reglas producen "riesgo".
- Ningún código de este plan hace peticiones de red salvo el reenvío DNS (`Upstream`), que es inyectable.
- El código nunca entra en pánico con entradas externas: parsers y cargadores devuelven `Result`/`Option`.
- `cargo clippy --all-targets -- -D warnings` y `cargo fmt --check` limpios en cada commit.

## Review Focus

1. **Paquete DNS truncado o malformado** (IP corta, longitud UDP falsa, QNAME sin terminador, punteros de compresión en la pregunta) → se descarta (`None`), nunca pánico. Tests en Task 6 y fuzz en Task 13.
2. **Bomba ZIP / comprimido enorme o anidado** → el análisis se detiene en los límites y el veredicto se marca `incomplete = true`, sin agotar memoria. Test en Task 9.
3. **Dominio con mayúsculas, punto final o subdominio** (`WWW.Ads.Example.COM.`) → coincide con la entrada `ads.example.com`; `notads.example.com` no coincide. Test en Task 2.
4. **Archivo de lista o de hashes corrupto, truncado o manipulado** → error tipado al cargar (nunca un conjunto vacío silencioso ni pánico); un manifiesto con firma inválida se rechaza. Tests en Tasks 2, 4 y 5.
5. **El DNS de salida no responde** → se devuelve SERVFAIL al cliente en el tiempo del `Upstream` (no se cuelga el móvil). Test en Task 8.

---

## Estructura de archivos

```
core/
  Cargo.toml                    workspace
  deny.toml                     política de licencias y advisories
  rust-toolchain.toml           1.97, rustfmt, clippy
  crates/korin-core/
    Cargo.toml
    src/lib.rs                  re-exports, forbid(unsafe_code)
    src/domain.rs               normalización + hash FNV-1a 64
    src/filter.rs               formato KFL1: build/load/lookup
    src/lists.rs                parsers hosts/domains/adblock
    src/hashset.rs              formato KHS1 + sha256 en streaming
    src/manifest.rs             manifiesto JSON + firma Ed25519
    src/dns/mod.rs              re-exports
    src/dns/packet.rs           parseo IPv4/IPv6/UDP/pregunta DNS
    src/dns/response.rs         construcción de respuestas + checksums
    src/dns/engine.rs           DnsEngine: decidir y responder
    src/scan/mod.rs             scan_file, veredictos
    src/scan/archive.rs         recorrido de ZIP con límites
    src/scan/axml.rs            AndroidManifest binario
    src/scan/dex.rs             tipos de clases en DEX
    src/scan/trackers.rs        firmas de rastreadores
    src/scan/rules.rs           reglas de archivos
    tests/                      tests de integración por módulo
  crates/korin-cli/
    Cargo.toml
    src/main.rs                 subcomandos
    tests/cli.rs
  fuzz/                         cargo-fuzz (fuera del workspace)
data/trackers.json              firmas de rastreadores (Apache-2.0, del proyecto)
scripts/check_direct_licenses.py
.github/workflows/core.yml
NOTICE
.gitignore
```

---

### Task 1: Workspace, política de licencias y CI

**Files:**
- Create: `core/Cargo.toml`, `core/rust-toolchain.toml`, `core/deny.toml`, `core/crates/korin-core/{Cargo.toml,src/lib.rs}`, `core/crates/korin-cli/{Cargo.toml,src/main.rs}`, `scripts/check_direct_licenses.py`, `.github/workflows/core.yml`, `NOTICE`, `.gitignore`

**Interfaces:**
- Produces: crates `korin-core` (lib, `edition = "2024"`, `license = "Apache-2.0"`) y `korin-cli` (bin `korin`); el comando de verificación de licencias que usan todas las tareas.

- [ ] **Step 1:** Crear el workspace con las dos crates vacías (`lib.rs` con `#![forbid(unsafe_code)]` y la cabecera SPDX; `main.rs` que imprime la versión con `--version`). `.gitignore`: `target/`, `core/fuzz/target/`, `core/fuzz/corpus/`, `core/fuzz/artifacts/`, `.superpowers/`, `*.kfl`, `*.khs`, `*.key`. `NOTICE`: nombre del proyecto, copyright `2026 EgtKorin contributors`, sección vacía "Third-party notices" que se completa al añadir dependencias.
- [ ] **Step 2:** `deny.toml`: `[licenses] allow = ["MIT","Apache-2.0","Apache-2.0 WITH LLVM-exception","BSD-2-Clause","BSD-3-Clause","ISC","Zlib","0BSD","Unicode-3.0"]`, `confidence-threshold = 0.9`; `[advisories]` con `yanked = "deny"`; `[bans] multiple-versions = "warn"`; `[sources] unknown-registry = "deny"`, `unknown-git = "deny"`.
- [ ] **Step 3:** `scripts/check_direct_licenses.py`: ejecuta `cargo metadata --format-version 1 --manifest-path core/Cargo.toml`, toma las dependencias **directas** (normales, dev y build) de los miembros del workspace y falla (exit 1, listando el crate y su licencia) si alguna licencia no es exactamente `MIT`, `Apache-2.0`, `MIT OR Apache-2.0` o `Apache-2.0 OR MIT`. Solo stdlib de Python.
- [ ] **Step 4:** Ejecutar:
  `cd core && cargo build && cargo test && cargo clippy --all-targets -- -D warnings && cargo fmt --check`
  `python3 scripts/check_direct_licenses.py` → `OK: 0 direct dependencies checked`
  Si `cargo-deny` está instalado o se puede instalar (`cargo install cargo-deny --locked`): `cargo deny --manifest-path core/Cargo.toml check` → sin errores.
- [ ] **Step 5:** `.github/workflows/core.yml`: en `push` y `pull_request`, en `ubuntu-latest`, job `core` que ejecuta fmt, clippy, test, `cargo deny check` (con `EmbarkStudios/cargo-deny-action`, Apache/MIT) y el script de licencias directas.
- [ ] **Step 6:** Commit `build(core): scaffold Rust workspace with licence policy and CI`.

---

### Task 2: Dominios y formato de lista `KFL1`

**Files:**
- Create: `core/crates/korin-core/src/domain.rs`, `core/crates/korin-core/src/filter.rs`, `core/crates/korin-core/tests/filter.rs`

**Interfaces:**
- Produces:
  - `pub fn normalize(raw: &str) -> Option<String>` — minúsculas ASCII, quita un punto final, rechaza vacío, >253 bytes, etiquetas vacías o >63, y caracteres fuera de `[a-z0-9-_.]` (el IDN llega ya en `xn--`).
  - `pub fn fnv1a64(bytes: &[u8]) -> u64` (offset `0xcbf29ce484222325`, primo `0x100000001b3`).
  - `pub struct DomainSet` con `pub fn build(domains: impl IntoIterator<Item = String>) -> DomainSet` (normaliza, descarta inválidos, ordena y deduplica hashes), `pub fn len(&self) -> usize`, `pub fn to_bytes(&self) -> Vec<u8>`, `pub fn from_bytes(b: &[u8]) -> Result<DomainSet, FilterError>`, `pub fn matches(&self, domain: &str) -> bool` (el dominio normalizado o cualquiera de sus sufijos de ≥2 etiquetas está en el conjunto).
  - `pub enum FilterError { BadMagic, UnsupportedVersion(u16), Truncated, NotSorted }` (con `thiserror`).
- Formato `KFL1` (little-endian): `b"KFL1"` · `version: u16 = 1` · `reserved: u16 = 0` · `count: u32` · `count × u64` hashes ordenados ascendentes sin duplicados. Longitud exacta `12 + 8·count`.

- [ ] **Step 1: Tests que fallan**
```rust
#[test] fn normalize_cases() {
    assert_eq!(normalize("WWW.Ads.Example.COM."), Some("www.ads.example.com".into()));
    assert_eq!(normalize(""), None);
    assert_eq!(normalize("a..b"), None);
    assert_eq!(normalize("bad domain.com"), None);
    assert_eq!(normalize(&"a".repeat(64)), None);
}
#[test] fn suffix_matching() {
    let s = DomainSet::build(["ads.example.com".to_string()]);
    assert!(s.matches("ads.example.com"));
    assert!(s.matches("WWW.Ads.Example.COM."));
    assert!(!s.matches("notads.example.com"));
    assert!(!s.matches("example.com"));
}
#[test] fn roundtrip_and_corruption() {
    let s = DomainSet::build(["a.com".into(), "b.com".into(), "a.com".into()]);
    assert_eq!(s.len(), 2);
    let b = s.to_bytes();
    assert!(DomainSet::from_bytes(&b).unwrap().matches("x.a.com"));
    assert!(matches!(DomainSet::from_bytes(&b[..b.len()-1]), Err(FilterError::Truncated)));
    let mut bad = b.clone(); bad[0] = b'X';
    assert!(matches!(DomainSet::from_bytes(&bad), Err(FilterError::BadMagic)));
    let mut unsorted = b.clone(); let n = unsorted.len(); unsorted.swap(n-1, n-9);
    assert!(matches!(DomainSet::from_bytes(&unsorted), Err(FilterError::NotSorted)));
}
```
Más un `proptest`: para cualquier lista de dominios válidos, `from_bytes(to_bytes(s))` coincide en `matches` para cada uno.
- [ ] **Step 2:** `cd core && cargo test -p korin-core --test filter` → FAIL (no compila).
- [ ] **Step 3:** Implementar en `domain.rs` y `filter.rs`. Búsqueda: `binary_search` del hash de cada sufijo, de más largo a más corto, deteniéndose en 2 etiquetas.
- [ ] **Step 4:** `cargo test -p korin-core --test filter` → PASS; clippy y fmt limpios.
- [ ] **Step 5:** Commit `feat(core): domain normalisation and KFL1 domain set`.

---

### Task 3: Parsers de listas y `korin lists compile`

**Files:**
- Create: `core/crates/korin-core/src/lists.rs`, `core/crates/korin-core/tests/lists.rs`, `core/crates/korin-cli/tests/cli.rs`
- Modify: `core/crates/korin-cli/src/main.rs`

**Interfaces:**
- Consumes: `normalize`, `DomainSet::build/to_bytes` (Task 2).
- Produces:
  - `pub enum ListFormat { Hosts, Domains, Adblock }`
  - `pub struct ParseReport { pub domains: Vec<String>, pub skipped: usize }`
  - `pub fn parse_list(text: &str, format: ListFormat) -> ParseReport`
  - CLI: `korin lists compile --format <hosts|domains|adblock> --out <file.kfl> <input>...` → escribe KFL1 y imprime `domains=<n> skipped=<m>`.
- Reglas: líneas vacías y comentarios (`#`, y `!` en adblock) se ignoran sin contar como `skipped`. Hosts: `IP dominio [dominio…]` con IP `0.0.0.0`, `127.0.0.1`, `::`, `::1`; se ignoran `localhost`, `localhost.localdomain`, `local`, `broadcasthost`, `ip6-*`, `0.0.0.0`. Domains: un dominio por línea (comentario final `#` permitido). Adblock: solo líneas exactamente `||dominio^` (opcionalmente `$third-party` ignorado); cualquier otra regla cuenta como `skipped`.

- [ ] **Step 1: Tests que fallan**
```rust
#[test] fn hosts_format() {
    let r = parse_list("# c\n0.0.0.0 ads.a.com t.b.com # x\n127.0.0.1 localhost\n1.2.3.4 evil.com\nnot a line\n", ListFormat::Hosts);
    assert_eq!(r.domains, vec!["ads.a.com", "t.b.com"]);
    assert_eq!(r.skipped, 2);
}
#[test] fn adblock_format() {
    let r = parse_list("! c\n||ads.a.com^\n||t.b.com^$third-party\n##.banner\n@@||ok.com^\n", ListFormat::Adblock);
    assert_eq!(r.domains, vec!["ads.a.com", "t.b.com"]);
    assert_eq!(r.skipped, 2);
}
#[test] fn domains_format() {
    let r = parse_list("A.com\n\nb.com # note\nbad_..\n", ListFormat::Domains);
    assert_eq!(r.domains, vec!["a.com", "b.com"]);
    assert_eq!(r.skipped, 1);
}
```
En `cli.rs` (con `std::process::Command` y `env!("CARGO_BIN_EXE_korin")`, archivos en un directorio temporal creado con `std::env::temp_dir()` + nombre único): compilar un archivo hosts de 2 dominios → salida contiene `domains=2`, el `.kfl` carga con `DomainSet::from_bytes` y `matches("ads.a.com")`. Un formato desconocido → código de salida ≠ 0.
- [ ] **Step 2:** `cargo test -p korin-core --test lists && cargo test -p korin-cli` → FAIL.
- [ ] **Step 3:** Implementar `parse_list` y el subcomando (parseo de argumentos a mano con `std::env::args`, sin crates de CLI).
- [ ] **Step 4:** Tests → PASS.
- [ ] **Step 5:** Commit `feat(core): list parsers and korin lists compile`.

---

### Task 4: Conjunto de hashes `KHS1` y SHA-256 en streaming

**Files:**
- Create: `core/crates/korin-core/src/hashset.rs`, `core/crates/korin-core/tests/hashset.rs`
- Modify: `core/crates/korin-cli/src/main.rs`, `core/crates/korin-cli/tests/cli.rs`

**Interfaces:**
- Produces:
  - `pub type Sha256 = [u8; 32];`
  - `pub fn sha256_reader(r: impl std::io::Read) -> std::io::Result<Sha256>` (búfer de 64 KiB).
  - `pub struct HashSet256` con `build(impl IntoIterator<Item = Sha256>)`, `len`, `contains(&Sha256) -> bool`, `to_bytes`, `from_bytes(&[u8]) -> Result<HashSet256, HashSetError>`.
  - `pub enum HashSetError { BadMagic, UnsupportedVersion(u16), Truncated, NotSorted }`.
  - `pub fn parse_hash_lines(text: &str) -> (Vec<Sha256>, usize)` — acepta una línea por hash en hex (64 caracteres, mayúsculas o minúsculas) y también líneas CSV en las que algún campo entre comillas o sin ellas sea un hex de 64; ignora `#`; devuelve los hashes y el número de líneas no vacías saltadas.
  - CLI: `korin hashes compile --out <file.khs> <input>...` → imprime `hashes=<n> skipped=<m>`.
- Formato `KHS1`: `b"KHS1"` · `version: u16 = 1` · `reserved: u16 = 0` · `count: u32` · `count × [u8;32]` ordenados ascendentes sin duplicados.

- [ ] **Step 1: Tests que fallan**
```rust
const EICAR: &[u8] = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
const EICAR_SHA256: &str = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";
#[test] fn eicar_hash() {
    assert_eq!(hex::encode(sha256_reader(EICAR).unwrap()), EICAR_SHA256);
}
#[test] fn set_roundtrip_and_corruption() {
    let h: Sha256 = hex::decode(EICAR_SHA256).unwrap().try_into().unwrap();
    let s = HashSet256::build([h, h, [0u8; 32]]);
    assert_eq!(s.len(), 2);
    let b = s.to_bytes();
    assert!(HashSet256::from_bytes(&b).unwrap().contains(&h));
    assert!(matches!(HashSet256::from_bytes(&b[..b.len()-3]), Err(HashSetError::Truncated)));
}
#[test] fn csv_and_plain_lines() {
    let txt = format!("# h\n{EICAR_SHA256}\n\"2024-01-01\",\"{}\",\"x\"\nnope\n", EICAR_SHA256.to_uppercase());
    let (v, skipped) = parse_hash_lines(&txt);
    assert_eq!(v.len(), 2); assert_eq!(skipped, 1);
}
```
CLI: `korin hashes compile` con esas líneas → `hashes=1 skipped=1` (deduplicado).
- [ ] **Step 2:** Tests → FAIL.
- [ ] **Step 3:** Implementar. Añadir `sha2` y `hex` a `korin-core` y su atribución en `NOTICE`.
- [ ] **Step 4:** Tests → PASS; `python3 scripts/check_direct_licenses.py` → OK.
- [ ] **Step 5:** Commit `feat(core): KHS1 hash set and streaming sha256`.

---

### Task 5: Manifiesto firmado (Ed25519)

**Files:**
- Create: `core/crates/korin-core/src/manifest.rs`, `core/crates/korin-core/tests/manifest.rs`
- Modify: `core/crates/korin-cli/src/main.rs`, `core/crates/korin-cli/tests/cli.rs`

**Interfaces:**
- Produces:
  - ```rust
    #[derive(Serialize, Deserialize, Debug, PartialEq)]
    pub struct Manifest { pub format: u32 /* = 1 */, pub generated_at: String /* RFC 3339 UTC */, pub lists: Vec<ListEntry> }
    #[derive(Serialize, Deserialize, Debug, PartialEq)]
    pub struct ListEntry { pub id: String, pub kind: ListKind, pub file: String, pub sha256: String, pub size: u64, pub sources: Vec<SourceInfo> }
    #[derive(Serialize, Deserialize, Debug, PartialEq)] #[serde(rename_all = "lowercase")]
    pub enum ListKind { Ads, Trackers, Phishing, Malware, Hashes }
    #[derive(Serialize, Deserialize, Debug, PartialEq)]
    pub struct SourceInfo { pub name: String, pub url: String, pub license: String }
    ```
  - `pub fn verify_manifest(manifest_bytes: &[u8], signature: &[u8], public_key: &[u8; 32]) -> Result<Manifest, ManifestError>` — verifica la firma sobre los **bytes exactos** y después parsea; rechaza `format != 1`, `file` con `/`, `\` o `..`, y `sha256` que no sea hex de 64.
  - `pub fn sign_manifest(manifest_bytes: &[u8], secret_key: &[u8; 64]) -> [u8; 64]`
  - `pub fn generate_keypair() -> ([u8; 32], [u8; 64])` (pública, secreta) usando `ed25519_compact::KeyPair::generate()`.
  - `pub enum ManifestError { BadSignature, BadKey, Json(String), Invalid(&'static str) }`.
  - CLI: `korin keygen --public <out.pub> --secret <out.key>` (hex, secreto con permisos `0o600` en Unix); `korin manifest sign --secret <key> --out <m.sig> <manifest.json>` (firma de 64 bytes en binario); `korin manifest verify --public <pub> --sig <m.sig> <manifest.json>` → imprime `OK lists=<n>` o sale con código 1.

- [ ] **Step 1: Tests que fallan**
```rust
#[test] fn sign_verify_and_tamper() {
    let (pk, sk) = generate_keypair();
    let m = br#"{"format":1,"generated_at":"2026-12-04T00:00:00Z","lists":[{"id":"ads","kind":"ads","file":"ads.kfl","sha256":"275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f","size":12,"sources":[]}]}"#;
    let sig = sign_manifest(m, &sk);
    assert_eq!(verify_manifest(m, &sig, &pk).unwrap().lists[0].kind, ListKind::Ads);
    let mut t = m.to_vec(); t[20] ^= 1;
    assert!(matches!(verify_manifest(&t, &sig, &pk), Err(ManifestError::BadSignature)));
    let (pk2, _) = generate_keypair();
    assert!(matches!(verify_manifest(m, &sig, &pk2), Err(ManifestError::BadSignature)));
}
#[test] fn rejects_path_traversal() {
    let (pk, sk) = generate_keypair();
    let m = br#"{"format":1,"generated_at":"x","lists":[{"id":"a","kind":"ads","file":"../x","sha256":"275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f","size":1,"sources":[]}]}"#;
    assert!(matches!(verify_manifest(m, &sign_manifest(m, &sk), &pk), Err(ManifestError::Invalid(_))));
}
```
CLI: keygen → sign → verify imprime `OK lists=1`; verify con un byte cambiado → código 1.
- [ ] **Step 2:** Tests → FAIL.
- [ ] **Step 3:** Implementar con `ed25519-compact` (features por defecto: `random`), `serde`, `serde_json`. Atribuciones en `NOTICE`.
- [ ] **Step 4:** Tests → PASS; licencias directas OK.
- [ ] **Step 5:** Commit `feat(core): signed list manifest with Ed25519`.

---

### Task 6: Parseo de paquetes DNS

**Files:**
- Create: `core/crates/korin-core/src/dns/{mod.rs,packet.rs}`, `core/crates/korin-core/tests/dns_packet.rs`

**Interfaces:**
- Produces:
  - ```rust
    pub enum IpAddrPair { V4 { src: [u8;4], dst: [u8;4] }, V6 { src: [u8;16], dst: [u8;16] } }
    pub struct DnsQuery<'a> {
        pub ip: IpAddrPair, pub src_port: u16, pub dst_port: u16,
        pub dns: &'a [u8],          // payload DNS completo
        pub id: u16, pub name: String /* normalizado */, pub qtype: u16, pub qclass: u16,
        pub question_end: usize,    // offset en `dns` tras la pregunta
    }
    pub fn parse_query(packet: &[u8]) -> Option<DnsQuery<'_>>
    ```
- Acepta solo: IPv4 (versión 4, IHL ≥ 5, sin fragmentar: MF = 0 y offset 0, protocolo 17, longitud total ≤ tamaño del búfer) o IPv6 (versión 6, next header 17 directo, payload length ≤ búfer); UDP con `dst_port == 53` y longitud coherente; cabecera DNS con QR = 0, `QDCOUNT == 1`, opcode 0; QNAME con etiquetas ≤ 63, total ≤ 255, **sin punteros de compresión**; el nombre pasa por `normalize`. Cualquier otra cosa → `None`.

- [ ] **Step 1: Tests que fallan.** Un helper de test `build_query_v4(name, qtype) -> Vec<u8>` y `build_query_v6` que fabrican paquetes válidos (checksums a cero). Casos:
  - consulta A IPv4 de `Ads.Example.com` → `name == "ads.example.com"`, `qtype == 1`, `dst_port == 53`;
  - consulta AAAA IPv6 → `qtype == 28`;
  - **cada prefijo truncado** del paquete válido (`for n in 0..len`) → `None`;
  - puerto destino 80 → `None`; QR = 1 → `None`; QDCOUNT = 2 → `None`; etiqueta con byte `0xC0` → `None`; IPv4 con MF activo → `None`; IPv6 con next header 0 (hop-by-hop) → `None`.
- [ ] **Step 2:** `cargo test -p korin-core --test dns_packet` → FAIL.
- [ ] **Step 3:** Implementar con lectura acotada (`get(..)`, nunca indexado directo).
- [ ] **Step 4:** Tests → PASS.
- [ ] **Step 5:** Commit `feat(core): strict DNS query packet parser`.

---

### Task 7: Construcción de respuestas DNS

**Files:**
- Create: `core/crates/korin-core/src/dns/response.rs`, `core/crates/korin-core/tests/dns_response.rs`

**Interfaces:**
- Consumes: `DnsQuery` (Task 6).
- Produces:
  - `pub enum BlockMode { NullIp, NxDomain }`
  - `pub fn block_response(q: &DnsQuery, mode: BlockMode) -> Vec<u8>` — paquete IP+UDP completo con origen y destino intercambiados. `NullIp`: si `qtype` es A (1) responde `0.0.0.0`; si es AAAA (28), `::`; en ambos casos TTL 300, RCODE 0 y nombre de la respuesta como puntero `0xC00C`. Si es otro tipo, NOERROR sin respuestas. `NxDomain`: RCODE 3 sin respuestas. Flags: QR = 1, RD copiado, RA = 1.
  - `pub fn servfail_response(q: &DnsQuery) -> Vec<u8>` — RCODE 2.
  - `pub fn wrap_upstream(q: &DnsQuery, dns_reply: &[u8]) -> Option<Vec<u8>>` — envuelve la respuesta del DNS de salida en IP+UDP de vuelta; `None` si `dns_reply` tiene menos de 12 bytes o su ID no coincide con `q.id`.
  - `pub fn ipv4_checksum(header: &[u8]) -> u16` y `pub fn udp_checksum(ip: &IpAddrPair, udp: &[u8]) -> u16` (el checksum UDP es obligatorio en IPv6 y se calcula también en IPv4).
- Las respuestas copian la sección de pregunta de la consulta y respetan longitudes y checksums válidos. TTL del IPv4 64; hop limit del IPv6 64.

- [ ] **Step 1: Tests que fallan.** Para consultas A, AAAA y TXT, tanto en IPv4 como en IPv6:
  - `block_response` produce un paquete con **IP/UDP válidos (recomputar checksums == 0 al verificar)**, puertos y direcciones intercambiados, el mismo ID, `ANCOUNT` 1/1/0 y el RDATA `0.0.0.0` / `::`;
  - el modo `NxDomain` produce RCODE 3;
  - `servfail_response` produce RCODE 2;
  - `wrap_upstream` con un ID distinto → `None`, y con una respuesta de 11 bytes → `None`.
- [ ] **Step 2:** Tests → FAIL.
- [ ] **Step 3:** Implementar.
- [ ] **Step 4:** Tests → PASS.
- [ ] **Step 5:** Commit `feat(core): DNS block/servfail/upstream responses with checksums`.

---

### Task 8: Motor DNS (`DnsEngine`)

**Files:**
- Create: `core/crates/korin-core/src/dns/engine.rs`, `core/crates/korin-core/tests/dns_engine.rs`

**Interfaces:**
- Consumes: Tasks 2, 6 y 7.
- Produces:
  - ```rust
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Category { Malware, Phishing, Trackers, Ads }
    pub trait Upstream { fn query(&self, dns: &[u8]) -> Option<Vec<u8>>; } // None = timeout/error
    #[derive(Debug, PartialEq)]
    pub enum Decision { Blocked(Category), Allowed, AllowedByUser, Invalid }
    pub struct HandleResult { pub response: Option<Vec<u8>>, pub decision: Decision, pub domain: Option<String> }
    pub struct DnsEngine { /* sets por categoría, allowlist, mode */ }
    impl DnsEngine {
        pub fn new(mode: BlockMode) -> Self;
        pub fn set_list(&mut self, cat: Category, set: DomainSet);
        pub fn set_allowlist(&mut self, domains: Vec<String>);
        pub fn handle(&self, packet: &[u8], upstream: &dyn Upstream) -> HandleResult;
    }
    ```
- Orden de decisión: paquete inválido → `Invalid` sin respuesta; dominio en la allowlist del usuario (por sufijo, como `DomainSet`) → reenviar y devolver `AllowedByUser`; si no, se comprueban las categorías en orden de prioridad `Malware`, `Phishing`, `Trackers`, `Ads` y la primera que coincida da `Blocked(cat)` con `block_response`; si ninguna coincide → reenviar y devolver `Allowed`. Al reenviar: si `upstream` devuelve `None` o `wrap_upstream` falla → `servfail_response` (la decisión se mantiene).

- [ ] **Step 1: Tests que fallan** (con un `Upstream` falso que registra llamadas y devuelve una respuesta fija con el mismo ID, y otro que devuelve `None`):
  - un dominio solo en Ads → `Blocked(Ads)` y el upstream no se llama;
  - un dominio en Ads y en Phishing → `Blocked(Phishing)`;
  - `x.ok.com` en Ads con `ok.com` en la allowlist → `AllowedByUser` y el upstream se llama una vez;
  - un dominio limpio → `Allowed` y la respuesta es la del upstream envuelta;
  - **upstream `None` → la respuesta tiene RCODE 2** y la decisión es `Allowed`;
  - basura de 3 bytes → `Invalid` y `response == None`.
- [ ] **Step 2:** Tests → FAIL.
- [ ] **Step 3:** Implementar.
- [ ] **Step 4:** Tests → PASS.
- [ ] **Step 5:** Commit `feat(core): DNS engine with categories, allowlist and servfail fallback`.

---

### Task 9: Recorrido de comprimidos con límites

**Files:**
- Create: `core/crates/korin-core/src/scan/{mod.rs,archive.rs}`, `core/crates/korin-core/tests/archive.rs`

**Interfaces:**
- Consumes: `sha256_reader` (Task 4).
- Produces:
  - ```rust
    pub struct Limits { pub max_depth: u32, pub max_entries: u32, pub max_total_uncompressed: u64, pub max_entry_size: u64, pub max_ratio: u64 }
    impl Default for Limits { /* 3, 10_000, 512 MiB, 128 MiB, 100 */ }
    pub struct Entry { pub path: String /* "outer.zip!/inner/a.apk!/classes.dex" */, pub size: u64, pub sha256: Sha256, pub head: Vec<u8> /* primeros 4 KiB */ }
    pub struct Walk { pub entries: Vec<Entry>, pub incomplete: bool }
    pub fn walk_zip(bytes: &[u8], name: &str, limits: &Limits, visit: &mut dyn FnMut(&Entry, &[u8])) -> Walk
    ```
- `visit` recibe cada entrada con su contenido completo solo si `size <= max_entry_size`; las entradas cuyos primeros bytes son `PK\x03\x04` se recorren recursivamente mientras `depth < max_depth`. Al superar cualquier límite, o si una entrada está cifrada o corrupta, se deja de leer **esa** entrada o rama y `incomplete = true`. El tamaño se cuenta **leyendo** (con `Read::take(limit + 1)`), nunca fiándose del tamaño declarado en la cabecera. El ratio es descomprimido/comprimido por entrada.
- Dependencia: `zip` con `default-features = false, features = ["deflate"]` (comprobar que la licencia directa sea MIT y las indirectas estén en la allowlist de `deny.toml`).

- [ ] **Step 1: Tests que fallan.** Los ZIP se fabrican en el test con `zip::ZipWriter`:
  - un ZIP con `a.txt` y `b/c.txt` → 2 entradas con sus sha256 y `incomplete == false`;
  - un ZIP dentro de otro ZIP → la ruta contiene `"outer.zip!/inner.zip!/x.txt"`;
  - **bomba ZIP**: una entrada de 50 MiB de ceros con `max_total_uncompressed = 10 MiB` → `incomplete == true` y el test termina en menos de 2 s;
  - anidación de 5 niveles con `max_depth = 3` → `incomplete == true` y la entrada más profunda no aparece;
  - bytes que no son un ZIP → `entries` vacío, `incomplete == true`, sin pánico.
- [ ] **Step 2:** Tests → FAIL.
- [ ] **Step 3:** Implementar.
- [ ] **Step 4:** Tests → PASS; `cargo deny check` y licencias directas OK; atribución de `zip` en `NOTICE`.
- [ ] **Step 5:** Commit `feat(core): bounded recursive zip walker`.

---

### Task 10: AndroidManifest binario (AXML)

**Files:**
- Create: `core/crates/korin-core/src/scan/axml.rs`, `core/crates/korin-core/tests/axml.rs`, `core/crates/korin-core/tests/support/axml_writer.rs`

**Interfaces:**
- Produces:
  - `pub struct ManifestInfo { pub package: Option<String>, pub permissions: Vec<String> }`
  - `pub fn parse_axml(bytes: &[u8]) -> Option<ManifestInfo>`
- Soporta: chunk `RES_XML_TYPE` (0x0003), string pool (0x0001) en UTF-8 y UTF-16, resource map (0x0180, se ignora), start element (0x0102). Toma el atributo `package` de `<manifest>` y el atributo `name` de `<uses-permission>` y `<uses-permission-sdk-23>`, cuando son de tipo string (`dataType 0x03` o `rawValue` válido). Cualquier offset o tamaño fuera de rango → `None` (o se ignora ese elemento). Las permisos van ordenados y sin duplicados.
- El test incluye un **escritor mínimo de AXML** (`tests/support/axml_writer.rs`) que genera un manifiesto con `package="com.example.app"` y dos `uses-permission`, en UTF-8 y en UTF-16.

- [ ] **Step 1: Tests que fallan:**
  - el AXML en UTF-16 → `package == Some("com.example.app")` y `permissions == ["android.permission.INTERNET", "android.permission.READ_SMS"]`;
  - lo mismo en UTF-8;
  - cada truncado del buffer válido → sin pánico (`None` o un resultado parcial);
  - `proptest` con bytes aleatorios → sin pánico.
- [ ] **Step 2:** Tests → FAIL.
- [ ] **Step 3:** Implementar.
- [ ] **Step 4:** Tests → PASS.
- [ ] **Step 5:** Commit `feat(core): binary AndroidManifest parser`.

---

### Task 11: Rastreadores en DEX

**Files:**
- Create: `core/crates/korin-core/src/scan/{dex.rs,trackers.rs}`, `data/trackers.json`, `core/crates/korin-core/tests/trackers.rs`

**Interfaces:**
- Produces:
  - `pub fn dex_type_names(bytes: &[u8]) -> Option<Vec<String>>` — valida la cabecera `dex\n0NN\0` (`035`–`041`), lee `string_ids` y `type_ids` y devuelve los descriptores (`"Lcom/foo/Bar;"`) decodificando MUTF-8 con pérdidas aceptables. Los offsets fuera de rango → `None`.
  - ```rust
    #[derive(Deserialize)] pub struct TrackerSig { pub id: String, pub name: String, pub category: String, pub prefixes: Vec<String> /* "Lcom/facebook/ads/" */ }
    pub struct TrackerDb { /* … */ }
    impl TrackerDb { pub fn from_json(s: &str) -> Result<TrackerDb, String>; pub fn detect(&self, type_names: &[String]) -> Vec<String> /* ids ordenados, únicos */ }
    ```
- `data/trackers.json`: el formato es `{"format":1,"trackers":[TrackerSig…]}`. Lista **inicial propia** (Apache-2.0) con los prefijos de paquete públicos de SDK muy conocidos. Ejemplos: Google AdMob (`Lcom/google/android/gms/ads/`), Firebase Analytics (`Lcom/google/firebase/analytics/`), Facebook SDK/Audience Network (`Lcom/facebook/ads/`, `Lcom/facebook/appevents/`), AppsFlyer (`Lcom/appsflyer/`), Adjust (`Lcom/adjust/sdk/`), Unity Ads (`Lcom/unity3d/ads/`), AppLovin (`Lcom/applovin/`), Branch (`Lio/branch/`), OneSignal (`Lcom/onesignal/`), Sentry (`Lio/sentry/`) y Mixpanel (`Lcom/mixpanel/`). Son nombres de paquete escritos por el proyecto, **sin copiar la base de Exodus** (pendiente de dictamen del abogado). Categorías: `ads`, `analytics`, `crash`, `marketing`.

- [ ] **Step 1: Tests que fallan.** El test fabrica un DEX mínimo válido con 3 strings y 3 type_ids (`Lcom/appsflyer/AppsFlyerLib;`, `Lcom/example/Main;`, `Ljava/lang/Object;`) mediante un helper de test. Casos:
  - `dex_type_names` → los 3 descriptores;
  - `TrackerDb::from_json(include_str!("../../../../data/trackers.json"))` carga y `detect` → `["appsflyer"]`;
  - una cabecera `dex\n099\0` → `None`;
  - cada truncado del buffer → sin pánico.
- [ ] **Step 2:** Tests → FAIL.
- [ ] **Step 3:** Implementar.
- [ ] **Step 4:** Tests → PASS.
- [ ] **Step 5:** Commit `feat(core): DEX type scan and project tracker signatures`.

---

### Task 12: Reglas de archivos, `scan_file` y `korin scan`

**Files:**
- Create: `core/crates/korin-core/src/scan/rules.rs`, `core/crates/korin-core/tests/scan.rs`
- Modify: `core/crates/korin-core/src/scan/mod.rs`, `core/crates/korin-cli/src/main.rs`, `core/crates/korin-cli/tests/cli.rs`

**Interfaces:**
- Consumes: Tasks 4, 9, 10 y 11.
- Produces:
  - ```rust
    #[derive(Debug, Clone, PartialEq, Eq, Serialize)]
    pub enum Finding {
        KnownMalware { path: String, sha256: String },
        DoubleExtension { path: String },
        OfficeMacro { path: String },
        EmbeddedApk { path: String },
        EmbeddedExecutable { path: String },   // cabecera ELF "\x7fELF" o PE "MZ" dentro de un contenedor
        PdfJavaScript { path: String },
    }
    #[derive(Debug, PartialEq, Eq, Serialize)]
    pub enum Verdict { Clean, Risk, Malware }
    #[derive(Debug, Serialize)]
    pub struct ScanReport { pub verdict: Verdict, pub sha256: String, pub findings: Vec<Finding>, pub apk: Option<ApkReport>, pub incomplete: bool }
    #[derive(Debug, Serialize)]
    pub struct ApkReport { pub package: Option<String>, pub permissions: Vec<String>, pub trackers: Vec<String> }
    pub struct ScanContext<'a> { pub hashes: &'a HashSet256, pub trackers: &'a TrackerDb, pub limits: Limits }
    pub fn scan_bytes(name: &str, bytes: &[u8], ctx: &ScanContext) -> ScanReport
    pub fn scan_path(path: &std::path::Path, ctx: &ScanContext, max_full_scan: u64) -> std::io::Result<ScanReport>
    ```
- Reglas:
  - **Doble extensión:** el nombre de un archivo o entrada coincide sin distinguir mayúsculas con `\.(pdf|docx?|xlsx?|pptx?|jpe?g|png|gif|mp[34]|txt|zip)\.(apk|exe|scr|bat|cmd|com|js|vbs|jar|sh)$`. Se implementa sin crate de regex: se compara la penúltima y la última extensión.
  - **Macros de Office:** hay una entrada que termina en `vbaProject.bin`.
  - **APK incrustado:** hay una entrada `*.apk` o una entrada ZIP que contiene `AndroidManifest.xml`, siempre que el archivo de nivel superior no sea él mismo un APK.
  - **Ejecutable incrustado:** cabecera ELF o PE en una entrada a profundidad ≥ 1, excepto los `lib/*/*.so` dentro de un APK.
  - **JavaScript en PDF:** el archivo empieza por `%PDF-` y contiene `/JavaScript` o `/JS`.
- Veredicto: cualquier `KnownMalware` (hash del archivo completo o de cualquier entrada) da `Malware`; cualquier otro hallazgo da `Risk`; si no hay ninguno, `Clean`. `incomplete` viene del recorrido. Un archivo es APK si el nivel superior es un ZIP con `AndroidManifest.xml`. En ese caso, `apk` se rellena con `parse_axml` y con los rastreadores de todos los `classes*.dex`.
- `scan_path`: si el tamaño supera `max_full_scan`, solo se calcula el hash en streaming (`incomplete = true`).
- CLI: `korin scan --hashes <file.khs> [--trackers <trackers.json>] <path>...` imprime un JSON por archivo. Código de salida: 0 limpio, 1 riesgo, 2 malware, 3 error.

- [ ] **Step 1: Tests que fallan:**
  - archivo EICAR con su hash en el `HashSet256` → `Malware`;
  - EICAR dentro de un ZIP → `Malware` con `path` `"t.zip!/eicar.com"`;
  - `factura.pdf.apk` → `Risk` con `DoubleExtension`;
  - un ZIP con `word/vbaProject.bin` → `OfficeMacro`;
  - `%PDF-1.7 … /JavaScript` → `PdfJavaScript`;
  - un ZIP con `x.apk` dentro → `EmbeddedApk`;
  - un APK fabricado (ZIP con el AXML del helper de Task 10 y el DEX de Task 11) → `Clean` con `apk.package == Some("com.example.app")` y `trackers == ["appsflyer"]`;
  - un texto normal → `Clean`;
  - CLI: código 2 para EICAR y 0 para un texto limpio.
- [ ] **Step 2:** Tests → FAIL.
- [ ] **Step 3:** Implementar.
- [ ] **Step 4:** Tests → PASS.
- [ ] **Step 5:** Commit `feat(core): file rules, scan orchestration and korin scan`.

---

### Task 13: Fuzzing y revisión final del núcleo

**Files:**
- Create: `core/fuzz/Cargo.toml`, `core/fuzz/fuzz_targets/{dns_parse.rs,dns_engine.rs,list_parse.rs,kfl_load.rs,axml.rs,dex.rs,zip_walk.rs,manifest_verify.rs}`
- Modify: `.github/workflows/core.yml`

**Interfaces:**
- Consumes: todas las funciones públicas anteriores.

- [ ] **Step 1:** Crear los objetivos de fuzzing con `libfuzzer-sys` (MIT/Apache/NCSA: es una herramienta de fuzzing que **no se distribuye** y su crate no forma parte del workspace). Cada objetivo llama a la función correspondiente con los bytes de entrada. `dns_engine` usa un `Upstream` que devuelve `None`, y `zip_walk` usa límites pequeños.
- [ ] **Step 2:** Si hay nightly disponible: `cd core/fuzz && cargo +nightly fuzz run <target> -- -max_total_time=60` para cada objetivo → sin crashes. Si no hay nightly en el entorno, se deja documentado y se confía en CI.
- [ ] **Step 3:** CI: añadir el job `fuzz-smoke` (nightly, `cargo install cargo-fuzz --locked`, 60 s por objetivo) en `pull_request` y en un `schedule` semanal.
- [ ] **Step 4:** Verificación completa: `cd core && cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test` → todo verde; `python3 scripts/check_direct_licenses.py` → OK; `cargo deny check` → OK.
- [ ] **Step 5:** Revisión por agentes: **doctor-rust-phd** (`revisar-codigo-rust`: robustez de los parsers, rendimiento del motor DNS) y **auditor-android-cripto** (`revisor-cripto` sobre `manifest.rs` y `hashset.rs`; `revisor-dependencias` sobre `Cargo.lock`). Corregir lo que salga, con un test por cada fallo real.
- [ ] **Step 6:** Commit `test(core): fuzz targets and CI fuzz smoke`.
