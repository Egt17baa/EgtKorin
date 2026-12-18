// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
//! Safe, JNI-free API behind the native entry points. Every function takes
//! untrusted input from the app and reports failures as `Err(`[`ApiError`]`)`:
//! a stable [`ErrorKind`] and a message, which become the code and the text of
//! the `KorinException` thrown to Kotlin. Kotlin decides by the kind, never by
//! the text (spec 5b §6).
//!
//! The DNS filter bridge ([`filter_start`] and the rest) keeps every running
//! filter in a global registry: Kotlin only ever holds a numeric id, never a
//! pointer. Ids start at 1, grow by one per start and are never reused, so an
//! id below the next one to hand out is known (running, or stopped and
//! forgotten) and any other id is unknown.

use std::io::Read;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use korin_core::dns::{AllowEntry, BlockMode, Category};
use korin_core::hashset::HashSet256;
use korin_core::manifest::{self, ListEntry, ListKind, ManifestError, SourceInfo};
use korin_core::tunnel::{EnabledCategories, FilterConfig, ListFile, TunnelError, load_engine};
use serde::de::{self, Deserializer, SeqAccess, Visitor};
use serde::{Deserialize, Serialize};

/// Largest manifest accepted, checked before any signature work.
pub const MAX_MANIFEST_BYTES: usize = 1024 * 1024;
/// Exact length of an Ed25519 signature.
pub const SIGNATURE_BYTES: usize = 64;
/// Largest list file accepted (64 MiB), checked from the declared size before
/// anything is read. Mirrors `BundledLists.MAX_LIST_BYTES` in the app.
pub const MAX_LIST_BYTES: u64 = 64 << 20;
/// Most public keys `nativeVerifyManifest` takes (key rotation, `docs/claves.md`).
pub const MAX_PUBLIC_KEYS: usize = 8;
/// Exact length of a hex public key, and the most MUTF-8 bytes copied from
/// each key string.
pub const PUBLIC_KEY_HEX_CHARS: usize = 64;
/// Largest `configJson` / `upstreamJson`, in bytes.
pub const MAX_CONFIG_BYTES: usize = 1024 * 1024;
/// Most user allowlist entries in a `configJson`.
pub const MAX_ALLOW_ENTRIES: usize = 10_000;
/// Longest list path, in bytes.
pub const MAX_PATH_BYTES: usize = 4096;
/// Longest list kind (`trackers`, `phishing`...), in bytes.
pub const MAX_KIND_BYTES: usize = 16;

/// What kind of failure an [`ApiError`] is: the stable code Kotlin decides by
/// (`KorinErrorKind`), independent of the message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ErrorKind {
    /// A file could not be opened or read (storage: worth another try).
    Io,
    /// A size, hash, format, signature or JSON that does not match.
    Content,
    /// Over a limit: too many items, too large, a count or budget out of range.
    Limit,
    /// A reservation failed: not enough memory right now.
    Memory,
    /// A bad argument from the app: `null`, a relative or too long path, a
    /// hash or key of the wrong form, an unknown kind, descriptor or handle.
    Argument,
    /// A panic, a JNI failure or anything else that should never happen.
    Internal,
}

impl ErrorKind {
    /// The code passed to `KorinException(code, message)`.
    #[must_use]
    pub fn code(self) -> &'static str {
        match self {
            ErrorKind::Io => "io",
            ErrorKind::Content => "content",
            ErrorKind::Limit => "limit",
            ErrorKind::Memory => "memory",
            ErrorKind::Argument => "argument",
            ErrorKind::Internal => "internal",
        }
    }
}

/// A failure of the API: its [`ErrorKind`] and the message thrown to Kotlin
/// (the texts are documented in `docs/formats.md`, «Errores»).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiError {
    pub kind: ErrorKind,
    pub message: String,
}

impl ApiError {
    pub fn new(kind: ErrorKind, message: impl Into<String>) -> ApiError {
        ApiError {
            kind,
            message: message.into(),
        }
    }

    pub fn io(message: impl Into<String>) -> ApiError {
        ApiError::new(ErrorKind::Io, message)
    }

    pub fn content(message: impl Into<String>) -> ApiError {
        ApiError::new(ErrorKind::Content, message)
    }

    pub fn limit(message: impl Into<String>) -> ApiError {
        ApiError::new(ErrorKind::Limit, message)
    }

    pub fn argument(message: impl Into<String>) -> ApiError {
        ApiError::new(ErrorKind::Argument, message)
    }

    pub fn internal(message: impl Into<String>) -> ApiError {
        ApiError::new(ErrorKind::Internal, message)
    }
}

impl std::fmt::Display for ApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ApiError {}

/// Compares the message only (tests pin the texts, which do not change).
impl PartialEq<str> for ApiError {
    fn eq(&self, other: &str) -> bool {
        self.message == other
    }
}

/// Compares the message only.
impl PartialEq<&str> for ApiError {
    fn eq(&self, other: &&str) -> bool {
        self.message == *other
    }
}

/// Compares the message only.
impl PartialEq<String> for ApiError {
    fn eq(&self, other: &String) -> bool {
        self.message == *other
    }
}

/// The kind of a list read error: a failed reservation (`OutOfMemory`) is
/// [`ErrorKind::Memory`], any other is [`ErrorKind::Io`].
fn io_kind(e: &std::io::Error) -> ErrorKind {
    if e.kind() == std::io::ErrorKind::OutOfMemory {
        ErrorKind::Memory
    } else {
        ErrorKind::Io
    }
}

/// The kind of an error of the filter's list loading and loop, same text.
fn tunnel_error(e: &TunnelError) -> ApiError {
    use korin_core::filter::FilterError;
    let kind = match e {
        TunnelError::ListIo { source, .. } => io_kind(source),
        TunnelError::ListTooLarge { .. } => ErrorKind::Limit,
        TunnelError::InvalidList { source, .. } => match source {
            FilterError::OutOfMemory => ErrorKind::Memory,
            FilterError::Rng => ErrorKind::Internal,
            _ => ErrorKind::Content,
        },
        TunnelError::InvalidConfig(_) | TunnelError::DuplicateList(_) => ErrorKind::Content,
        // The filter thread could not be set up, or its loop has ended: not the app's input.
        _ => ErrorKind::Internal,
    };
    ApiError::new(kind, e.to_string())
}

/// Summary of a verified manifest, serialised to compact JSON for the app.
#[derive(Serialize, Debug, PartialEq)]
pub struct ManifestInfo {
    /// `generated_at` as Unix seconds (for the anti-rollback check).
    pub generated_at_unix: i64,
    /// Published lists.
    pub lists: Vec<ListInfo>,
}

/// One list of the manifest, with exactly the per-list fields the manifest
/// has (the JSON mirrors the manifest's list entries).
#[derive(Serialize, Debug, PartialEq)]
pub struct ListInfo {
    /// Stable identifier.
    pub id: String,
    /// Kind; serialised lowercase as in the manifest.
    pub kind: ListKind,
    /// File name (no path components).
    pub file: String,
    /// Lowercase hex SHA-256 of the file.
    pub sha256: String,
    /// Size of the file in bytes.
    pub size: u64,
    /// Upstream sources (name, URL, licence), shown in the app.
    pub sources: Vec<SourceInfo>,
}

/// Workspace version.
#[must_use]
pub fn version() -> String {
    korin_core::VERSION.to_owned()
}

fn is_lower_hex(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Length gate for the signature, usable before the bytes are copied.
///
/// # Errors
///
/// `signature must be 64 bytes` unless `len` is [`SIGNATURE_BYTES`].
pub fn check_sig_len(len: usize) -> Result<(), ApiError> {
    if len == SIGNATURE_BYTES {
        Ok(())
    } else {
        Err(ApiError::content("signature must be 64 bytes"))
    }
}

/// Length gate for the manifest, usable before the bytes are copied.
///
/// # Errors
///
/// `manifest larger than 1 MiB` if `len` is over [`MAX_MANIFEST_BYTES`].
pub fn check_manifest_len(len: usize) -> Result<(), ApiError> {
    if len <= MAX_MANIFEST_BYTES {
        Ok(())
    } else {
        Err(ApiError::limit("manifest larger than 1 MiB"))
    }
}

/// Checks that a list hash is 64 lowercase hex characters.
///
/// # Errors
///
/// `sha256 must be 64 lowercase hex characters` otherwise.
pub fn check_sha256_hex(sha256_hex: &str) -> Result<(), ApiError> {
    if is_lower_hex(sha256_hex, 64) {
        Ok(())
    } else {
        Err(ApiError::argument(
            "sha256 must be 64 lowercase hex characters",
        ))
    }
}

/// Size gate of `nativeCheckListFile`: converts the Kotlin `Long` size and
/// checks it against [`MAX_LIST_BYTES`] and the Java array length, before
/// any byte of the array is read. The comparison is done in `u64`, so a
/// 32-bit `usize` (armeabi-v7a) never truncates `size`.
///
/// # Errors
///
/// `negative size`, `list file larger than 64 MiB` or `file size does not
/// match manifest`, in that order.
pub fn check_list_size(size: i64, array_len: usize) -> Result<u64, ApiError> {
    let size = check_declared_list_size(size)?;
    if u64::try_from(array_len).ok() != Some(size) {
        return Err(ApiError::content("file size does not match manifest"));
    }
    Ok(size)
}

/// Text of the error for a malformed public key (also used by the JNI layer
/// for a key string that is too long to copy).
pub const BAD_KEY_MESSAGE: &str = "public key must be 64 lowercase hex characters";

/// Error for a manifest or list that fails to verify or validate. JSON errors
/// get a fixed text: the parser's message quotes the signed bytes, which must
/// not reach the app's interface. A key that is not a usable curve point is
/// the app's ([`ErrorKind::Argument`]); a failed read is [`ErrorKind::Io`];
/// everything else is content that does not match.
fn manifest_error(e: &ManifestError) -> ApiError {
    match e {
        ManifestError::Json(_) => ApiError::content("invalid manifest JSON"),
        ManifestError::BadKey => ApiError::argument(e.to_string()),
        ManifestError::Io(_) => ApiError::io(e.to_string()),
        other => ApiError::content(other.to_string()),
    }
}

/// Verifies `sig` over `manifest` against a set of 1 to [`MAX_PUBLIC_KEYS`]
/// hex public keys (the signature is valid if any key verifies it), then
/// parses and validates the manifest and summarises it.
///
/// Every key must be 64 lowercase hex characters, even if another key of the
/// set verifies: a malformed key is a bug in the app and is reported.
///
/// # Errors
///
/// In this order: `manifest larger than 1 MiB`, `signature must be 64 bytes`,
/// `need 1 to 8 public keys`, [`BAD_KEY_MESSAGE`], then `bad signature` if no
/// key verifies (`bad public key` if every key is an invalid curve point), or
/// the manifest validation error (`invalid manifest JSON`, `invalid
/// manifest: ...`).
pub fn verify_manifest(
    public_keys: &[impl AsRef<str>],
    sig: &[u8],
    manifest: &[u8],
) -> Result<ManifestInfo, ApiError> {
    check_manifest_len(manifest.len())?;
    check_sig_len(sig.len())?;
    if public_keys.is_empty() || public_keys.len() > MAX_PUBLIC_KEYS {
        return Err(ApiError::limit("need 1 to 8 public keys"));
    }
    let mut keys = Vec::with_capacity(public_keys.len());
    for hex_key in public_keys {
        let hex_key = hex_key.as_ref();
        let mut key = [0u8; 32];
        if !is_lower_hex(hex_key, PUBLIC_KEY_HEX_CHARS)
            || hex::decode_to_slice(hex_key, &mut key).is_err()
        {
            return Err(ApiError::argument(BAD_KEY_MESSAGE));
        }
        keys.push(key);
    }
    let mut all_bad_keys = true;
    let mut verified = None;
    for key in &keys {
        match manifest::verify_manifest(manifest, sig, key) {
            Ok(m) => {
                verified = Some(m);
                break;
            }
            Err(ManifestError::BadKey) => {}
            Err(ManifestError::BadSignature) => all_bad_keys = false,
            // The signature verified; the content is wrong whatever the key.
            Err(e) => return Err(manifest_error(&e)),
        }
    }
    let Some(m) = verified else {
        return Err(manifest_error(&if all_bad_keys {
            ManifestError::BadKey
        } else {
            ManifestError::BadSignature
        }));
    };
    let generated_at_unix = m
        .generated_at_unix()
        .ok_or_else(|| ApiError::content("invalid manifest: generated_at"))?;
    let lists = m
        .lists
        .into_iter()
        .map(|l| ListInfo {
            id: l.id,
            kind: l.kind,
            file: l.file,
            sha256: l.sha256,
            size: l.size,
            sources: l.sources,
        })
        .collect();
    Ok(ManifestInfo {
        generated_at_unix,
        lists,
    })
}

/// Checks that `bytes` has exactly `size` bytes and SHA-256 `sha256_hex`.
/// Same as [`check_list_reader`] over the slice.
///
/// # Errors
///
/// As [`check_list_reader`].
pub fn check_list_file(sha256_hex: &str, size: u64, bytes: &[u8]) -> Result<(), ApiError> {
    check_list_reader(sha256_hex, size, bytes)
}

/// Checks that `r` yields exactly `size` bytes with SHA-256 `sha256_hex`,
/// hashing in fixed 64 KiB chunks (memory use does not grow with `size`).
/// The hash format and [`MAX_LIST_BYTES`] are checked before the first read,
/// and at most `size + 1` bytes are ever read.
///
/// # Errors
///
/// `sha256 must be 64 lowercase hex characters`, `list file larger than 64
/// MiB`, `file size does not match manifest`, `file hash does not match
/// manifest`, or `read error: ...` if `r` fails.
pub fn check_list_reader(sha256_hex: &str, size: u64, r: impl Read) -> Result<(), ApiError> {
    check_sha256_hex(sha256_hex)?;
    if size > MAX_LIST_BYTES {
        return Err(ApiError::limit("list file larger than 64 MiB"));
    }
    let entry = ListEntry {
        id: String::new(),
        kind: ListKind::Ads,
        file: String::new(),
        sha256: sha256_hex.to_owned(),
        size,
        sources: Vec::new(),
    };
    entry.check(r).map_err(|e| manifest_error(&e))
}

// ---------------------------------------------------------------------------
// DNS filter bridge
// ---------------------------------------------------------------------------

/// `Vec<T>` deserialiser that fails as soon as the sequence has more than
/// `MAX` elements, so an oversized array is never collected.
fn bounded_vec<'de, D, T, const MAX: usize>(d: D, field: &'static str) -> Result<Vec<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    struct Bounded<T, const MAX: usize> {
        field: &'static str,
        _t: std::marker::PhantomData<T>,
    }
    impl<'de, T: Deserialize<'de>, const MAX: usize> Visitor<'de> for Bounded<T, MAX> {
        type Value = Vec<T>;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "an array of at most {MAX} elements")
        }
        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Vec<T>, A::Error> {
            let mut out = Vec::new();
            while let Some(item) = seq.next_element()? {
                if out.len() == MAX {
                    return Err(de::Error::custom(format_args!(
                        "{} has more than {MAX} entries",
                        self.field
                    )));
                }
                out.push(item);
            }
            Ok(out)
        }
    }
    d.deserialize_seq(Bounded::<T, MAX> {
        field,
        _t: std::marker::PhantomData,
    })
}

/// Bound of `upstream` and `lists` before validation (the real rules are
/// 1..=4 resolvers and one list per category; this only stops a huge array
/// from being collected).
const MAX_SMALL_ARRAY: usize = 16;

fn de_upstream<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<String>, D::Error> {
    bounded_vec::<D, String, MAX_SMALL_ARRAY>(d, "upstream")
}

fn de_lists<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<ListJson>, D::Error> {
    bounded_vec::<D, ListJson, MAX_SMALL_ARRAY>(d, "lists")
}

fn de_allow<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<AllowJson>, D::Error> {
    bounded_vec::<D, AllowJson, MAX_ALLOW_ENTRIES>(d, "allow")
}

fn de_grant<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<DomainKind>, D::Error> {
    bounded_vec::<D, DomainKind, 4>(d, "categories")
}

/// One `allow` entry: a plain name, granted for trackers and ads only, or
/// `{"domain": …, "categories": [kind…]}`, granted for exactly those
/// categories (audit stale-trust M5: an exception covers only what it was
/// granted for).
#[derive(Deserialize)]
#[serde(untagged)]
enum AllowJson {
    Plain(String),
    Granted(GrantedJson),
}

#[derive(Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
struct GrantedJson {
    domain: String,
    #[serde(deserialize_with = "de_grant")]
    categories: Vec<DomainKind>,
}

impl From<AllowJson> for AllowEntry {
    fn from(a: AllowJson) -> AllowEntry {
        match a {
            AllowJson::Plain(domain) => AllowEntry::from(domain),
            AllowJson::Granted(g) => AllowEntry {
                domain: g.domain,
                categories: g.categories.into_iter().map(Category::from).collect(),
            },
        }
    }
}

/// `configJson` as sent by the app. Every field is required; unknown fields
/// are an error (a typo in the app must not silently disable a category).
#[derive(Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
struct ConfigJson {
    #[serde(deserialize_with = "de_upstream")]
    upstream: Vec<String>,
    block_mode: BlockModeJson,
    categories: CategoriesJson,
    paused: bool,
    #[serde(deserialize_with = "de_lists")]
    lists: Vec<ListJson>,
    #[serde(deserialize_with = "de_allow")]
    allow: Vec<AllowJson>,
}

#[derive(Deserialize)]
#[serde(remote = "Self", rename_all = "lowercase")]
enum BlockModeJson {
    /// `0.0.0.0` / `::` for A/AAAA.
    Zero,
    Nxdomain,
}

#[derive(Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
struct CategoriesJson {
    ads: bool,
    trackers: bool,
    phishing: bool,
    malware: bool,
}

#[derive(Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
struct ListJson {
    kind: DomainKind,
    path: String,
}

/// List kinds the filter loads (KFL2 domain sets).
#[derive(Deserialize, Clone, Copy)]
#[serde(remote = "Self", rename_all = "lowercase")]
enum DomainKind {
    Ads,
    Trackers,
    Phishing,
    Malware,
}

// Objects and plain strings only: not the array of field values, nor the `{"zero":null}`
// variant, that a derive also accepts (korin_core::strict_json).
korin_core::strict_json!(object GrantedJson);
korin_core::strict_json!(object ConfigJson);
korin_core::strict_json!(name BlockModeJson);
korin_core::strict_json!(object CategoriesJson);
korin_core::strict_json!(object ListJson);
korin_core::strict_json!(name DomainKind);

impl From<DomainKind> for Category {
    fn from(k: DomainKind) -> Category {
        match k {
            DomainKind::Ads => Category::Ads,
            DomainKind::Trackers => Category::Trackers,
            DomainKind::Phishing => Category::Phishing,
            DomainKind::Malware => Category::Malware,
        }
    }
}

/// A parsed and validated `configJson`: everything needed to build the
/// engine and start or update the filter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FilterSpec {
    /// Loop configuration (validated: 1..=4 resolvers on port 53).
    pub config: FilterConfig,
    /// KFL2 lists, at most one per category.
    pub lists: Vec<ListFile>,
    /// User allowlist, each entry with the categories it was granted for
    /// (invalid names are dropped by the engine).
    pub allow: Vec<AllowEntry>,
}

/// Longest serde error text kept in a message (it may quote app input).
const MAX_DETAIL_CHARS: usize = 200;

fn config_error(e: &serde_json::Error) -> ApiError {
    let detail: String = e.to_string().chars().take(MAX_DETAIL_CHARS).collect();
    ApiError::content(format!("invalid filter config: {detail}"))
}

fn parse_socket_addrs(upstream: &[String]) -> Result<Vec<SocketAddr>, ApiError> {
    upstream
        .iter()
        .map(|a| {
            a.parse::<SocketAddr>()
                .map_err(|_| ApiError::content("invalid filter config: upstream address"))
        })
        .collect()
}

/// Checks a list path from the app: absolute, at most [`MAX_PATH_BYTES`].
fn list_path(path: &str) -> Result<PathBuf, ApiError> {
    if path.len() > MAX_PATH_BYTES {
        return Err(ApiError::argument("list path too long"));
    }
    let p = Path::new(path);
    if !p.is_absolute() {
        return Err(ApiError::argument("list path must be absolute"));
    }
    Ok(p.to_path_buf())
}

/// Parses and validates `configJson` (see `docs/formats.md`, «Interfaz JNI»).
///
/// # Errors
///
/// `configJson larger than 1 MiB`; `invalid filter config: ...` for JSON that
/// does not match the format (unknown or missing field, wrong type, more
/// than [`MAX_ALLOW_ENTRIES`] allowlist entries, an upstream that is not
/// `ip:port`, a relative list path); `invalid filter configuration: ...` for
/// upstream rules (1..=4 resolvers, port 53); `more than one list for
/// category ...`.
pub fn parse_filter_config(json: &str) -> Result<FilterSpec, ApiError> {
    if json.len() > MAX_CONFIG_BYTES {
        return Err(ApiError::limit("configJson larger than 1 MiB"));
    }
    let raw: ConfigJson = serde_json::from_str(json).map_err(|e| config_error(&e))?;
    let config = FilterConfig {
        upstream: parse_socket_addrs(&raw.upstream)?,
        block_mode: match raw.block_mode {
            BlockModeJson::Zero => BlockMode::NullIp,
            BlockModeJson::Nxdomain => BlockMode::NxDomain,
        },
        categories: EnabledCategories {
            ads: raw.categories.ads,
            trackers: raw.categories.trackers,
            phishing: raw.categories.phishing,
            malware: raw.categories.malware,
        },
        paused: raw.paused,
    };
    config.validate().map_err(|e| tunnel_error(&e))?;
    let mut lists: Vec<ListFile> = Vec::with_capacity(raw.lists.len());
    for l in raw.lists {
        let category = Category::from(l.kind);
        if lists.iter().any(|x| x.category == category) {
            return Err(ApiError::content(format!(
                "more than one list for category {category:?}"
            )));
        }
        let path = list_path(&l.path)
            .map_err(|e| ApiError::new(e.kind, format!("invalid filter config: {}", e.message)))?;
        lists.push(ListFile { category, path });
    }
    Ok(FilterSpec {
        config,
        lists,
        allow: raw.allow.into_iter().map(AllowEntry::from).collect(),
    })
}

/// Parses `upstreamJson` of `nativePassthroughStart`: a JSON array of 1 to 4
/// `ip:53` strings.
///
/// # Errors
///
/// `upstreamJson larger than 1 MiB` (same cap as `configJson`), `invalid
/// filter config: ...` or `invalid filter configuration: ...` as in
/// [`parse_filter_config`].
pub fn parse_upstream(json: &str) -> Result<Vec<SocketAddr>, ApiError> {
    if json.len() > MAX_CONFIG_BYTES {
        return Err(ApiError::limit("upstreamJson larger than 1 MiB"));
    }
    let mut de = serde_json::Deserializer::from_str(json);
    let raw = de_upstream(&mut de)
        .and_then(|v| de.end().map(|()| v))
        .map_err(|e| config_error(&e))?;
    let upstream = parse_socket_addrs(&raw)?;
    let check = FilterConfig {
        upstream,
        block_mode: BlockMode::NullIp,
        categories: EnabledCategories {
            ads: false,
            trackers: false,
            phishing: false,
            malware: false,
        },
        paused: true,
    };
    check.validate().map_err(|e| tunnel_error(&e))?;
    Ok(check.upstream)
}

/// Reads at most [`MAX_LIST_BYTES`] from `path`.
fn read_bounded(path: &Path) -> Result<Vec<u8>, ApiError> {
    let io =
        |e: std::io::Error| ApiError::new(io_kind(&e), format!("cannot read list {path:?}: {e}"));
    let file = std::fs::File::open(path).map_err(io)?;
    let hint = file.metadata().map_err(io)?.len();
    if hint > MAX_LIST_BYTES {
        return Err(ApiError::limit(format!(
            "list {path:?} is larger than {MAX_LIST_BYTES} bytes"
        )));
    }
    // Fallible, exact reservation: failing to allocate is an error (kind `Memory`), not a process
    // abort.
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(usize::try_from(hint + 1).unwrap_or(usize::MAX))
        .map_err(|_| io(std::io::ErrorKind::OutOfMemory.into()))?;
    file.take(hint + 1).read_to_end(&mut bytes).map_err(io)?;
    if bytes.len() as u64 > hint {
        return Err(ApiError::limit(format!(
            "list {path:?} is larger than {MAX_LIST_BYTES} bytes"
        )));
    }
    Ok(bytes)
}

/// Reads and parses the KHS1 hash list at `path` (at most [`MAX_LIST_BYTES`]).
/// A list whose hashes cannot be held in the memory left is
/// [`ErrorKind::Memory`] (`HashSetError::OutOfMemory`); any other parse error
/// is [`ErrorKind::Content`].
fn load_hash_list(path: &str) -> Result<HashSet256, ApiError> {
    use korin_core::hashset::HashSetError;
    let path = list_path(path)?;
    let bytes = read_bounded(&path)?;
    HashSet256::from_bytes(&bytes).map_err(|e| {
        let kind = match e {
            HashSetError::OutOfMemory => ErrorKind::Memory,
            _ => ErrorKind::Content,
        };
        ApiError::new(kind, format!("invalid list {path:?}: {e}"))
    })
}

/// Size gate of `nativeCheckListFileAt`: the Kotlin `Long` size, converted
/// and checked against [`MAX_LIST_BYTES`] (the first two checks of
/// [`check_list_size`], which has an array length to compare as well).
///
/// # Errors
///
/// `negative size` or `list file larger than 64 MiB`.
pub fn check_declared_list_size(size: i64) -> Result<u64, ApiError> {
    let size = u64::try_from(size).map_err(|_| ApiError::argument("negative size"))?;
    if size > MAX_LIST_BYTES {
        return Err(ApiError::limit("list file larger than 64 MiB"));
    }
    Ok(size)
}

/// Checks the list file at `path` exactly as [`check_list_file`] checks its
/// bytes (same messages), streaming it from disk in 64 KiB chunks: the
/// file is never loaded whole. `size` is the Kotlin `Long` of the manifest.
///
/// Checked in this order, before the file is opened: the hash format, the
/// size (`negative size`, `list file larger than 64 MiB`), then the path
/// (`list path too long`, `list path must be absolute`). The file must be a
/// regular file (checked on the path, then on the open handle; the path is
/// in the app's private storage, so the window between the two is the
/// app's own); at most `size + 1` bytes are read.
///
/// # Errors
///
/// The messages of [`check_list_file`] and [`check_list_size`], the path
/// errors above, `cannot read list ...` if it cannot be opened or is not a
/// regular file, and `read error: ...` if a read fails.
pub fn check_list_path(sha256_hex: &str, size: i64, path: &str) -> Result<(), ApiError> {
    check_sha256_hex(sha256_hex)?;
    let size = check_declared_list_size(size)?;
    let path = list_path(path)?;
    let io =
        |e: std::io::Error| ApiError::new(io_kind(&e), format!("cannot read list {path:?}: {e}"));
    let not_file = || io(std::io::Error::other("not a regular file"));
    // Checked on the path first, so a FIFO is refused before an open that
    // would block, then on the handle, which is what is read.
    if !std::fs::metadata(&path).map_err(io)?.is_file() {
        return Err(not_file());
    }
    let file = std::fs::File::open(&path).map_err(io)?;
    if !file.metadata().map_err(io)?.is_file() {
        return Err(not_file());
    }
    check_list_reader(sha256_hex, size, file)
}

/// Loads the list at `path` exactly as the filter (or the scanner, for
/// `hashes`) would, and discards it: `ads`, `trackers`, `phishing` and
/// `malware` are KFL2 domain sets loaded with
/// [`korin_core::tunnel::load_engine`]; `hashes` is a KHS1 hash set.
///
/// # Errors
///
/// In this order: `unknown list kind`, `list path too long`, `list path must
/// be absolute`, `cannot read list ...`, `list ... is larger than 67108864
/// bytes`, `invalid list ...`.
pub fn validate_list_file(kind: &str, path: &str) -> Result<(), ApiError> {
    let category = match kind {
        "ads" => Some(Category::Ads),
        "trackers" => Some(Category::Trackers),
        "phishing" => Some(Category::Phishing),
        "malware" => Some(Category::Malware),
        "hashes" => None,
        _ => return Err(ApiError::argument("unknown list kind")),
    };
    let Some(category) = category else {
        return load_hash_list(path).map(drop);
    };
    let path = list_path(path)?;
    let cfg = FilterConfig {
        upstream: Vec::new(),
        block_mode: BlockMode::NullIp,
        categories: EnabledCategories {
            ads: true,
            trackers: true,
            phishing: true,
            malware: true,
        },
        paused: false,
    };
    load_engine(&[ListFile { category, path }], Vec::new(), &cfg)
        .map(drop)
        .map_err(|e| tunnel_error(&e))
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub use registry::{
    filter_poll_events, filter_start, filter_status, filter_stop, filter_update, passthrough_start,
};

#[cfg(any(target_os = "linux", target_os = "android"))]
mod registry {
    use std::collections::BTreeMap;
    use std::os::fd::OwnedFd;
    use std::sync::{Mutex, MutexGuard, PoisonError};

    use korin_core::dns::Category;
    use korin_core::tunnel::{
        EVENT_CAPACITY, FilterHandle, FilterStatus, Retired, load_engine, spawn_filter,
        spawn_passthrough,
    };
    use serde::Serialize;

    use super::{ApiError, parse_filter_config, parse_upstream, tunnel_error};

    const UNKNOWN: &str = "unknown filter handle";

    fn unknown() -> ApiError {
        ApiError::argument(UNKNOWN)
    }

    /// What a live id runs.
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Kind {
        /// The DNS filter (`spawn_filter`).
        Filter,
        /// The unfiltered fallback (`spawn_passthrough`), which has no engine to update.
        Passthrough,
    }

    struct Registry {
        /// Next id to hand out; every id in `1..next` has been handed out.
        next: i64,
        /// Filters not stopped yet.
        live: BTreeMap<i64, (Kind, FilterHandle)>,
    }

    static REGISTRY: Mutex<Registry> = Mutex::new(Registry {
        next: 1,
        live: BTreeMap::new(),
    });

    /// The registry; a panic while it was locked cannot leave it inconsistent
    /// (every mutation is a single map or counter operation), so poisoning is
    /// ignored.
    fn registry() -> MutexGuard<'static, Registry> {
        REGISTRY.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Frees engines a filter replaced (up to 128 MiB of lists each). Called only after the
    /// registry guard is gone, so freeing them never holds up the other filter calls.
    fn release(retired: Retired) {
        #[cfg(test)]
        observe_release(&retired);
        drop(retired);
    }

    #[cfg(test)]
    thread_local! {
        /// Per `release` on this thread: how many engines it frees and whether the registry
        /// lock was free at that moment.
        static RELEASES: std::cell::RefCell<Vec<(usize, bool)>> =
            const { std::cell::RefCell::new(Vec::new()) };
    }

    #[cfg(test)]
    fn observe_release(retired: &Retired) {
        let free = REGISTRY.try_lock().is_ok();
        RELEASES.with(|r| r.borrow_mut().push((retired.len(), free)));
    }

    #[cfg(test)]
    fn take_releases() -> Vec<(usize, bool)> {
        RELEASES.with(|r| std::mem::take(&mut *r.borrow_mut()))
    }

    impl Registry {
        fn is_known(&self, id: i64) -> bool {
            id >= 1 && id < self.next
        }

        fn insert(&mut self, kind: Kind, handle: FilterHandle) -> Result<i64, ApiError> {
            let id = self.next;
            // Exhaustion needs i64::MAX starts (unreachable): the handle is then dropped,
            // and its thread joined, while the lock is held.
            self.next = id
                .checked_add(1)
                .ok_or_else(|| ApiError::limit("filter ids exhausted"))?;
            self.live.insert(id, (kind, handle));
            Ok(id)
        }
    }

    /// Registers a started handle. If that fails the handle is dropped here,
    /// which stops its thread and closes its tun descriptor.
    fn register(kind: Kind, handle: FilterHandle) -> Result<i64, ApiError> {
        let mut reg = registry();
        reg.insert(kind, handle)
    }

    /// Starts the DNS filter on `tun` with `config_json` and returns its id
    /// (> 0). `tun` is owned from here on: on any error it is closed (once,
    /// when it is dropped); on success the filter thread closes it when it
    /// ends.
    ///
    /// # Errors
    ///
    /// Any error of [`parse_filter_config`], a list that cannot be loaded, or
    /// `filter setup failed: ...`.
    pub fn filter_start(tun: OwnedFd, config_json: &str) -> Result<i64, ApiError> {
        let spec = parse_filter_config(config_json)?;
        let engine =
            load_engine(&spec.lists, spec.allow, &spec.config).map_err(|e| tunnel_error(&e))?;
        let handle = spawn_filter(tun, engine, spec.config).map_err(|e| tunnel_error(&e))?;
        register(Kind::Filter, handle)
    }

    /// Starts the unfiltered pass-through fallback on `tun` (same ownership
    /// rules as [`filter_start`]) and returns its id.
    ///
    /// # Errors
    ///
    /// Any error of [`parse_upstream`], or `filter setup failed: ...`.
    pub fn passthrough_start(tun: OwnedFd, upstream_json: &str) -> Result<i64, ApiError> {
        let upstream = parse_upstream(upstream_json)?;
        let handle = spawn_passthrough(tun, upstream).map_err(|e| tunnel_error(&e))?;
        register(Kind::Passthrough, handle)
    }

    /// Fails with `unknown filter handle`, `filter is stopped` or `filter is
    /// a pass-through` unless `id` names a live DNS filter.
    fn check_live_filter(reg: &Registry, id: i64) -> Result<&FilterHandle, ApiError> {
        if !reg.is_known(id) {
            return Err(unknown());
        }
        match reg.live.get(&id) {
            None => Err(ApiError::argument("filter is stopped")),
            Some((Kind::Passthrough, _)) => Err(ApiError::argument("filter is a pass-through")),
            Some((Kind::Filter, h)) => Ok(h),
        }
    }

    /// Reloads the lists, allowlist and configuration of a running filter
    /// without stopping it. The lists are read before anything changes and
    /// without holding the registry lock; on any error the filter keeps its
    /// current engine and configuration.
    ///
    /// # Errors
    ///
    /// `unknown filter handle`, `filter is stopped`, `filter is a
    /// pass-through` (it has no engine: the update would be ignored), any error of
    /// [`parse_filter_config`], a list that cannot be loaded, or the
    /// rejection of the update by the filter.
    ///
    /// Engines the filter has replaced since the last update or poll are
    /// freed here, after the registry lock is released. On an error from the
    /// filter (`the filter is not running`, or a configuration it rejects) the
    /// new engine is freed inside the call, under the lock.
    pub fn filter_update(id: i64, config_json: &str) -> Result<(), ApiError> {
        check_live_filter(&registry(), id)?;
        let spec = parse_filter_config(config_json)?;
        let engine =
            load_engine(&spec.lists, spec.allow, &spec.config).map_err(|e| tunnel_error(&e))?;
        let retired = {
            let reg = registry();
            check_live_filter(&reg, id)?
                .update(engine, spec.config)
                .map_err(|e| tunnel_error(&e))?
        };
        release(retired);
        Ok(())
    }

    #[derive(Serialize)]
    struct EventsJson {
        dropped: u64,
        events: Vec<EventJson>,
    }

    #[derive(Serialize)]
    struct EventJson {
        t: i64,
        domain: String,
        category: &'static str,
        src: String,
        dst: String,
    }

    fn category_name(c: Category) -> &'static str {
        match c {
            Category::Ads => "ads",
            Category::Trackers => "trackers",
            Category::Phishing => "phishing",
            Category::Malware => "malware",
        }
    }

    /// Takes up to `max` block events (capped at the queue capacity, 1024)
    /// and returns them as compact JSON:
    /// `{"dropped":n,"events":[{"t":ms,"domain":"…","category":"ads","src":"ip:port","dst":"ip:port"}]}`.
    /// A stopped filter has no events.
    ///
    /// Also frees, after the registry lock is released, the engines the
    /// filter has replaced since the last update or poll (the app polls about
    /// once a second, so a replaced engine does not stay allocated long).
    ///
    /// # Errors
    ///
    /// `unknown filter handle`, `max must not be negative`.
    pub fn filter_poll_events(id: i64, max: i32) -> Result<String, ApiError> {
        let max =
            usize::try_from(max).map_err(|_| ApiError::argument("max must not be negative"))?;
        let ((events, dropped), retired) = {
            let reg = registry();
            if !reg.is_known(id) {
                return Err(unknown());
            }
            match reg.live.get(&id) {
                Some((_, h)) => (h.drain_events(max.min(EVENT_CAPACITY)), h.take_retired()),
                None => ((Vec::new(), 0), Retired::default()),
            }
        };
        release(retired);
        let out = EventsJson {
            dropped,
            events: events
                .into_iter()
                .map(|e| EventJson {
                    t: e.unix_ms,
                    domain: e.domain,
                    category: category_name(e.category),
                    src: e.src.to_string(),
                    dst: e.dst.to_string(),
                })
                .collect(),
        };
        serde_json::to_string(&out).map_err(|e| ApiError::internal(e.to_string()))
    }

    /// `0` running, `1` stopped (asked to stop, or stopped through
    /// [`filter_stop`]), `2` failed.
    ///
    /// # Errors
    ///
    /// `unknown filter handle`.
    pub fn filter_status(id: i64) -> Result<i32, ApiError> {
        let reg = registry();
        if !reg.is_known(id) {
            return Err(unknown());
        }
        Ok(match reg.live.get(&id).map(|(_, h)| h.status()) {
            Some(FilterStatus::Running) => 0,
            None | Some(FilterStatus::Stopped) => 1,
            Some(FilterStatus::Failed) => 2,
        })
    }

    /// Stops the filter, waits for its thread to end (which closes the tun
    /// descriptor) and forgets it. Stopping a filter that is already stopped
    /// does nothing. Only the call that actually stops the filter waits: a
    /// concurrent second call on the same id returns at once, possibly before
    /// the thread has ended and the descriptor is closed.
    ///
    /// # Errors
    ///
    /// `unknown filter handle`.
    pub fn filter_stop(id: i64) -> Result<(), ApiError> {
        let handle = {
            let mut reg = registry();
            if !reg.is_known(id) {
                return Err(unknown());
            }
            reg.live.remove(&id)
        };
        // Joined outside the lock: other filters stay usable meanwhile.
        if let Some((_, h)) = handle {
            h.stop();
        }
        Ok(())
    }

    #[cfg(test)]
    mod tests {
        use std::os::fd::OwnedFd;
        use std::time::{Duration, Instant};

        use super::*;

        fn config_json() -> String {
            serde_json::json!({
                "upstream": ["192.0.2.53:53"],
                "block_mode": "zero",
                "categories": {"ads": true, "trackers": true, "phishing": true, "malware": true},
                "paused": false,
                "lists": [],
                "allow": [],
            })
            .to_string()
        }

        /// The only test of this binary that touches the filter registry: another test running in
        /// parallel could hold `REGISTRY` and make the observer's `try_lock` fail.
        #[test]
        fn filter_update_drops_previous_outside_registry_lock() {
            let (tun, _peer) = std::os::unix::net::UnixDatagram::pair().expect("socketpair");
            let id = filter_start(OwnedFd::from(tun), &config_json()).expect("start");
            take_releases();
            filter_update(id, &config_json()).expect("update");
            let after_update = take_releases();
            assert_eq!(after_update.len(), 1, "one release per update");
            // `update` wakes the loop before it reads `retired`, so the loop may already have
            // applied the update and the replaced engine left with `filter_update` itself.
            // Otherwise polls release nothing until the loop publishes it in `retired`.
            let poll = || {
                filter_poll_events(id, 10).expect("poll");
                let r = take_releases();
                assert_eq!(r.len(), 1, "one release per poll");
                assert!(r.iter().all(|&(_, free)| free), "released outside the lock");
                r.iter().map(|&(n, _)| n).sum::<usize>()
            };
            let start = Instant::now();
            let mut freed = after_update.iter().map(|&(n, _)| n).sum::<usize>();
            while freed == 0 && start.elapsed() < Duration::from_secs(5) {
                freed += poll();
                std::thread::sleep(Duration::from_millis(5));
            }
            assert_eq!(freed, 1, "the replaced engine reaches `release`, once");
            assert_eq!(poll(), 0, "nothing more to release");
            assert!(
                after_update.iter().all(|&(_, free)| free),
                "update: outside the lock"
            );
            filter_stop(id).expect("stop");
        }
    }
}

// ---------------------------------------------------------------------------
// App scan contexts
// ---------------------------------------------------------------------------

#[cfg(any(target_os = "linux", target_os = "android"))]
pub use scans::{analyze_app_fds, analyze_file_fd, hash_fd};
pub use scans::{check_fd_count, check_raw_fds, hash_app, match_hashes, scan_close, scan_open};
pub(crate) use scans::{check_hash_count, check_path_count};

/// Most paths (base APK and splits) one `nativeHashApp` call takes.
pub const MAX_SCAN_PATHS: usize = 64;
/// Most descriptors (base APK and splits) one `nativeAnalyzeAppFds` call takes.
pub const MAX_APP_FDS: usize = 64;
/// Longest budget of one app call, in milliseconds (`budgetMs` is 1 to this).
pub const MAX_BUDGET_MS: i64 = 600_000;
/// Largest DEX budget of one tracker call, in bytes (`dexBudgetBytes` is 0 to this): the
/// 512 MiB of one app.
pub const MAX_DEX_BUDGET_BYTES: i64 = 512 << 20;
/// Longest reply kind (`app`, `file`) copied from Java, in bytes.
pub const MAX_REPLY_KIND_BYTES: usize = 16;
/// Largest `trackersJson`, in bytes: the parser's own cap, measured here before copying.
pub const MAX_TRACKERS_JSON_BYTES: usize = korin_core::scan::MAX_TRACKER_JSON_BYTES;
/// Most hashes one `nativeMatchHashes` call takes.
pub const MAX_MATCH_HASHES: usize = 200_000;
/// Most scan contexts open at once.
pub const MAX_SCAN_CONTEXTS: usize = 4;
/// Longest hash of one file in the app's process (`nativeHashFd`): 4 GiB on
/// slow storage takes more than 60 s [N6].
pub const MAX_HASH_FD_MS: u64 = 120_000;
/// Longest file name `nativeNameFindings` takes, in UTF-16 units (review
/// I3). The app cuts a longer display name to its last 4096 units and
/// calls the result partial; within this bound the rule reads the whole
/// name ([`korin_core::scan::MAX_NAME_BYTES`]).
pub const MAX_NAME_UNITS: usize = 4096;
const _: () = assert!(3 * MAX_NAME_UNITS <= korin_core::scan::MAX_NAME_BYTES);

/// The app scan bridge. Like the filter registry, every open context lives
/// in a global registry and Kotlin holds only its numeric id. Ids start at 1,
/// grow by one per open and are never reused: an id below the next one is
/// known (open, or closed) and any other id is unknown. The registry holds an
/// `Arc` of each context; a call clones it under the lock and does all its
/// work after releasing it, so a long scan never blocks the other calls, and
/// closing a context during a scan only frees it when the scan ends.
mod scans {
    use std::collections::BTreeMap;
    use std::path::Path;
    use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
    use std::time::Duration;

    use korin_core::hashset::HashSet256;
    use korin_core::scan::{AppLimits, FileResult, TrackerDb, TrackerDbError, hash_app_files};
    use serde::Serialize;

    use super::{
        ApiError, ErrorKind, MAX_APP_FDS, MAX_BUDGET_MS, MAX_DETAIL_CHARS, MAX_MATCH_HASHES,
        MAX_PATH_BYTES, MAX_SCAN_CONTEXTS, MAX_SCAN_PATHS, MAX_TRACKERS_JSON_BYTES, load_hash_list,
    };

    const UNKNOWN: &str = "unknown scan handle";

    fn unknown() -> ApiError {
        ApiError::argument(UNKNOWN)
    }

    /// What one context holds: the validated tracker signatures and, if
    /// given, the `hashes` list. Read-only once built.
    struct ScanContext {
        trackers: TrackerDb,
        hashes: Option<HashSet256>,
    }

    struct Registry {
        /// Next id to hand out; every id in `1..next` has been handed out.
        next: i64,
        /// Contexts not closed yet.
        live: BTreeMap<i64, Arc<ScanContext>>,
    }

    static REGISTRY: Mutex<Registry> = Mutex::new(Registry {
        next: 1,
        live: BTreeMap::new(),
    });

    /// The registry; every mutation is a single map or counter operation, so
    /// a panic while it was locked cannot leave it inconsistent and poisoning
    /// is ignored.
    fn registry() -> MutexGuard<'static, Registry> {
        REGISTRY.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The context `id`, cloned out of the registry (the lock is released
    /// when this returns).
    fn context(id: i64) -> Result<Arc<ScanContext>, ApiError> {
        registry().live.get(&id).cloned().ok_or_else(unknown)
    }

    fn too_many() -> ApiError {
        ApiError::limit("too many scan contexts")
    }

    /// Opens a scan context: validates `trackers_json` (`docs/formats.md`,
    /// format and licence) and loads the KHS1 list at `hashes_path`, if
    /// any. Returns its id (> 0).
    ///
    /// # Errors
    ///
    /// In this order: `trackersJson larger than 1 MiB`, `too many scan
    /// contexts` (checked again when the context is registered), `invalid
    /// trackers: ...` (the [`korin_core::scan::TrackerDbError`] text, cut
    /// at 200 characters), then the errors of the hash list (`list path too
    /// long`, `list path must be absolute`, `cannot read list ...`, `list
    /// ... is larger than 67108864 bytes`, `invalid list ...`).
    pub fn scan_open(trackers_json: &str, hashes_path: Option<&str>) -> Result<i64, ApiError> {
        if trackers_json.len() > MAX_TRACKERS_JSON_BYTES {
            return Err(ApiError::limit("trackersJson larger than 1 MiB"));
        }
        // Early refusal, before any parsing; the authoritative check is below.
        if registry().live.len() >= MAX_SCAN_CONTEXTS {
            return Err(too_many());
        }
        let trackers = TrackerDb::from_json(trackers_json).map_err(|e| {
            let kind = match e {
                TrackerDbError::TooManyTrackers(_) | TrackerDbError::TooLarge(_) => {
                    ErrorKind::Limit
                }
                _ => ErrorKind::Content,
            };
            let detail: String = e.to_string().chars().take(MAX_DETAIL_CHARS).collect();
            ApiError::new(kind, format!("invalid trackers: {detail}"))
        })?;
        let hashes = hashes_path.map(load_hash_list).transpose()?;
        let ctx = Arc::new(ScanContext { trackers, hashes });
        let mut reg = registry();
        if reg.live.len() >= MAX_SCAN_CONTEXTS {
            return Err(too_many());
        }
        let id = reg.next;
        reg.next = id
            .checked_add(1)
            .ok_or_else(|| ApiError::limit("scan ids exhausted"))?;
        reg.live.insert(id, ctx);
        Ok(id)
    }

    /// Closes the context and forgets it. Closing a context that is already
    /// closed does nothing; a scan still running on it keeps it alive until
    /// it ends.
    ///
    /// # Errors
    ///
    /// `unknown scan handle` for an id never handed out.
    pub fn scan_close(id: i64) -> Result<(), ApiError> {
        let ctx = {
            let mut reg = registry();
            if !(id >= 1 && id < reg.next) {
                return Err(unknown());
            }
            reg.live.remove(&id)
        };
        // Dropped outside the lock (it may hold a 64 MiB hash list).
        drop(ctx);
        Ok(())
    }

    /// `nativeHashApp` output (`docs/formats.md`, «Análisis de apps»): the
    /// hash step only, so it has no tracker field.
    #[derive(Serialize)]
    struct HashJson {
        hashes: bool,
        files: Vec<FileJson>,
    }

    #[derive(Serialize)]
    struct FileJson {
        sha256: Option<String>,
        size: u64,
        known: bool,
        issue: Option<&'static str>,
    }

    fn to_json(has_hashes: bool, files: Vec<FileResult>) -> Result<String, ApiError> {
        let out = HashJson {
            hashes: has_hashes,
            files: files
                .into_iter()
                .map(|f| FileJson {
                    sha256: f.sha256.map(hex::encode),
                    size: f.size,
                    known: f.known,
                    issue: f.issue.map(|i| i.code()),
                })
                .collect(),
        };
        serde_json::to_string(&out).map_err(|e| ApiError::internal(e.to_string()))
    }

    /// Checks the path list of [`hash_app`] (shared with the JNI layer,
    /// which applies the count before reading any element).
    ///
    /// # Errors
    ///
    /// `need 1 to 64 paths`.
    pub(crate) fn check_path_count(n: usize) -> Result<(), ApiError> {
        if n == 0 || n > MAX_SCAN_PATHS {
            return Err(ApiError::limit("need 1 to 64 paths"));
        }
        Ok(())
    }

    /// Checks the descriptor count of [`analyze_app_fds`] (shared with the
    /// JNI layer, which applies it before copying the array).
    ///
    /// # Errors
    ///
    /// `need 1 to 64 fds`.
    pub fn check_fd_count(n: usize) -> Result<(), ApiError> {
        if n == 0 || n > MAX_APP_FDS {
            return Err(ApiError::limit("need 1 to 64 fds"));
        }
        Ok(())
    }

    /// The checks of the raw descriptors of `nativeAnalyzeAppFds`, before
    /// any of them is used: their count, then that none is negative.
    ///
    /// # Errors
    ///
    /// `need 1 to 64 fds`, then `invalid fd`.
    pub fn check_raw_fds(fds: &[i32]) -> Result<(), ApiError> {
        check_fd_count(fds.len())?;
        if fds.iter().any(|&fd| fd < 0) {
            return Err(ApiError::argument("invalid fd"));
        }
        Ok(())
    }

    /// `budgetMs` of an app call: 1 to [`MAX_BUDGET_MS`] milliseconds.
    pub(super) fn check_budget_ms(ms: i64) -> Result<Duration, ApiError> {
        if !(1..=MAX_BUDGET_MS).contains(&ms) {
            return Err(ApiError::limit("budget out of range"));
        }
        Ok(Duration::from_millis(ms.unsigned_abs()))
    }

    /// Step 1 of an app scan (`nativeHashApp`): the hash of each APK file
    /// of one app (base and splits), read by Rust from its path with
    /// [`hash_app_files`] and the default [`AppLimits`], matched against the
    /// context's `hashes` list, as compact JSON. No file is read as a ZIP:
    /// the tracker step runs in the isolated analyzer
    /// ([`analyze_app_fds`]). Blocking: at most `budget_ms` (and 90 s),
    /// checked before every 64 KiB, so a file still being hashed then gets
    /// `time_limit` and no hash.
    ///
    /// # Errors
    ///
    /// In this order: `need 1 to 64 paths`; for each path, `path too long`
    /// (over 4096 bytes) or `path must be absolute`; `budget out of range`
    /// (not 1 to 600 000); `unknown scan handle` (never handed out, or
    /// closed). A file that cannot be read is not an error: it is reported
    /// in the JSON.
    pub fn hash_app(
        id: i64,
        paths: &[impl AsRef<str>],
        budget_ms: i64,
    ) -> Result<String, ApiError> {
        check_path_count(paths.len())?;
        let mut checked: Vec<&Path> = Vec::with_capacity(paths.len());
        for p in paths {
            let p = p.as_ref();
            if p.len() > MAX_PATH_BYTES {
                return Err(ApiError::argument("path too long"));
            }
            let p = Path::new(p);
            if !p.is_absolute() {
                return Err(ApiError::argument("path must be absolute"));
            }
            checked.push(p);
        }
        let budget = check_budget_ms(budget_ms)?;
        let ctx = context(id)?;
        let files = hash_app_files(&checked, ctx.hashes.as_ref(), &AppLimits::default(), budget);
        to_json(ctx.hashes.is_some(), files)
    }

    /// Step 2 of an app scan (`nativeAnalyzeAppFds`, in the isolated
    /// analyzer): the trackers in the top-level DEX of the APK files behind
    /// `fds`, with [`korin_core::scan::app_trackers`], the default
    /// [`AppLimits`] and what is left of the app's budget (`budget_ms`,
    /// `dex_budget_bytes`). Returns the reply of
    /// [`korin_core::scan::encode_app_reply`], which the app validates with
    /// [`super::parse_analysis`].
    ///
    /// Each descriptor is duplicated (`try_clone_to_owned`) and read with
    /// positional reads ([`PositionalFile`]): the caller's descriptors are
    /// never closed and their offsets never used or moved. A descriptor that
    /// cannot be duplicated or is not a regular file is not read and gives
    /// the issue `unreadable`; the others are still analysed.
    ///
    /// # Errors
    ///
    /// In this order: `need 1 to 64 fds`, `budget out of range` (not 1 to
    /// 600 000), `dex budget out of range` (not 0 to 512 MiB), `unknown scan
    /// handle`.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub fn analyze_app_fds(
        id: i64,
        fds: &[std::os::fd::BorrowedFd<'_>],
        budget_ms: i64,
        dex_budget_bytes: i64,
    ) -> Result<Vec<u8>, ApiError> {
        use korin_core::scan::{
            AppBudget, PositionalFile, ScanIssue, app_trackers, encode_app_reply,
        };
        check_fd_count(fds.len())?;
        let duration = check_budget_ms(budget_ms)?;
        if !(0..=super::MAX_DEX_BUDGET_BYTES).contains(&dex_budget_bytes) {
            return Err(ApiError::limit("dex budget out of range"));
        }
        let ctx = context(id)?;
        let mut unreadable = false;
        let mut files: Vec<PositionalFile> = Vec::with_capacity(fds.len());
        for fd in fds {
            match fd
                .try_clone_to_owned()
                .map(std::fs::File::from)
                .and_then(PositionalFile::new)
            {
                Ok(f) => files.push(f),
                Err(_) => unreadable = true,
            }
        }
        let budget = AppBudget {
            duration,
            dex_bytes: dex_budget_bytes.unsigned_abs(),
        };
        let mut found = app_trackers(&mut files, &ctx.trackers, &AppLimits::default(), &budget);
        if unreadable && !found.issues.contains(&ScanIssue::Unreadable) {
            found.issues.insert(0, ScanIssue::Unreadable);
        }
        Ok(encode_app_reply(&found))
    }

    /// The hash step of one file (`nativeHashFd`, in the app's process):
    /// [`korin_core::scan::hash_file`] over a duplicate of `fd`, with the
    /// default [`AppLimits`] (4 GiB) and `budget_ms` capped at 120 s
    /// ([`super::MAX_HASH_FD_MS`]), matched against the context's `hashes`
    /// list. A regular file is read with positional reads from 0 (the
    /// caller's offset is neither used nor moved [S5]); a pipe or FIFO in
    /// order. The caller's descriptor is never closed. Returns compact JSON
    /// `{"hashes":b,"sha256":"<64 hex>"|null,"size":n,"known":b,"issue":…}`.
    ///
    /// # Errors
    ///
    /// In this order: `budget out of range` (not 1 to 600 000), `unknown
    /// scan handle`. A descriptor that cannot be duplicated or read is not
    /// an error: `issue` is `unreadable`.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub fn hash_fd(
        id: i64,
        fd: std::os::fd::BorrowedFd<'_>,
        budget_ms: i64,
    ) -> Result<String, ApiError> {
        let budget = check_budget_ms(budget_ms)?;
        let ctx = context(id)?;
        let limits = AppLimits {
            max_duration: Duration::from_millis(super::MAX_HASH_FD_MS),
            ..AppLimits::default()
        };
        let r = match fd.try_clone_to_owned() {
            Ok(owned) => korin_core::scan::hash_file(
                std::fs::File::from(owned),
                ctx.hashes.as_ref(),
                &limits,
                budget,
            ),
            Err(_) => FileResult {
                sha256: None,
                size: 0,
                known: false,
                issue: Some(korin_core::scan::ScanIssue::Unreadable),
            },
        };
        let out = FdHashJson {
            hashes: ctx.hashes.is_some(),
            sha256: r.sha256.map(hex::encode),
            size: r.size,
            known: r.known,
            issue: r.issue.map(|i| i.code()),
        };
        serde_json::to_string(&out).map_err(|e| ApiError::internal(e.to_string()))
    }

    /// `nativeHashFd` output.
    #[derive(Serialize)]
    struct FdHashJson {
        hashes: bool,
        sha256: Option<String>,
        size: u64,
        known: bool,
        issue: Option<&'static str>,
    }

    /// The analysis of one file (`nativeAnalyzeFileFd`, in the isolated
    /// analyzer): [`korin_core::scan::analyze_file`] over a duplicate of
    /// `fd`, read with positional reads ([`PositionalFile`]), with the
    /// default [`korin_core::scan::FileLimits`] (60 s at most) and
    /// `budget_ms`, and the context's tracker signatures. Returns the reply
    /// of [`korin_core::scan::encode_file_reply`] (at most 256 KiB), which
    /// the app validates with [`super::parse_analysis`]. A descriptor that
    /// cannot be duplicated or is not a regular file gives a reply whose
    /// only issue is `unreadable`. The caller's descriptor is never closed,
    /// and its offset is neither used nor moved.
    ///
    /// # Errors
    ///
    /// In this order: `budget out of range` (not 1 to 600 000), `unknown
    /// scan handle`.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub fn analyze_file_fd(
        id: i64,
        fd: std::os::fd::BorrowedFd<'_>,
        budget_ms: i64,
    ) -> Result<Vec<u8>, ApiError> {
        use korin_core::scan::{
            FileAnalysis, FileFormat, FileIssue, FileLimits, PositionalFile, analyze_file,
            encode_file_reply,
        };
        let budget = check_budget_ms(budget_ms)?;
        let ctx = context(id)?;
        let file = fd
            .try_clone_to_owned()
            .map(std::fs::File::from)
            .and_then(PositionalFile::new);
        let analysis = match file {
            Ok(mut f) => {
                let size = f.len();
                let deadline = Until(std::time::Instant::now().checked_add(budget));
                analyze_file(
                    &mut f,
                    size,
                    &ctx.trackers,
                    &FileLimits::default(),
                    &deadline,
                )
            }
            Err(_) => FileAnalysis {
                format: FileFormat::Other,
                findings: Vec::new(),
                entries: Vec::new(),
                executable: Vec::new(),
                apk: None,
                issues: vec![FileIssue::Unreadable.code().to_string()],
            },
        };
        Ok(encode_file_reply(&analysis))
    }

    /// The caller's deadline of [`analyze_file_fd`] (`None`: none).
    #[cfg(any(target_os = "linux", target_os = "android"))]
    struct Until(Option<std::time::Instant>);

    #[cfg(any(target_os = "linux", target_os = "android"))]
    impl korin_core::scan::Deadline for Until {
        fn expired(&self) -> bool {
            self.0.is_some_and(|u| std::time::Instant::now() >= u)
        }
    }

    /// Checks the hash list of [`match_hashes`] by its length.
    ///
    /// # Errors
    ///
    /// `too many hashes`.
    pub(crate) fn check_hash_count(n: usize) -> Result<(), ApiError> {
        if n > MAX_MATCH_HASHES {
            return Err(ApiError::limit("too many hashes"));
        }
        Ok(())
    }

    /// Whether each hash is in the context's `hashes` list, in the same
    /// order (stored hashes re-matched against a new list, without reading
    /// any APK again).
    ///
    /// # Errors
    ///
    /// In this order: `too many hashes` (over 200 000), `hash must be 32
    /// bytes`, `unknown scan handle`, `scan has no hash list`.
    pub fn match_hashes(id: i64, hashes: &[impl AsRef<[u8]>]) -> Result<Vec<bool>, ApiError> {
        check_hash_count(hashes.len())?;
        let mut parsed: Vec<[u8; 32]> = Vec::with_capacity(hashes.len());
        for h in hashes {
            parsed.push(
                h.as_ref()
                    .try_into()
                    .map_err(|_| ApiError::argument("hash must be 32 bytes"))?,
            );
        }
        let ctx = context(id)?;
        let set = ctx
            .hashes
            .as_ref()
            .ok_or_else(|| ApiError::argument("scan has no hash list"))?;
        Ok(parsed.iter().map(|h| set.contains(h)).collect())
    }
}

// ---------------------------------------------------------------------------
// The name rule
// ---------------------------------------------------------------------------

/// The rule on a file's own name (`nativeNameFindings`, in the app's
/// process; the analyzer never gets a name): bit 0, a misleading double
/// extension; bit 1, a direction control (U+202A–U+202E, U+2066–U+2069).
/// The whole name is read ([`korin_core::scan::name_findings`] reads up to
/// [`korin_core::scan::MAX_NAME_BYTES`], what [`MAX_NAME_UNITS`] units take
/// at most; audit F3).
///
/// # Errors
///
/// `name too long` over [`MAX_NAME_UNITS`] UTF-16 units (the JNI layer
/// checks the length before copying the string), and for a name the rule
/// did not read whole (a valid name within that bound is read whole): a
/// result is never given for part of a name. A Java name with a lone
/// surrogate reaches here decoded with loss (each bad MUTF-8 sequence
/// becomes U+FFFD, a supplementary char of the same name six of them), so
/// it can measure over the bound and fail although it had fewer units
/// (review N5): an error, never a result.
pub fn name_findings(name: &str) -> Result<i32, ApiError> {
    if name.encode_utf16().count() > MAX_NAME_UNITS {
        return Err(name_too_long());
    }
    let f = korin_core::scan::name_findings(name);
    if f.unread {
        return Err(name_too_long());
    }
    Ok(i32::from(f.double_extension) | (i32::from(f.direction_controls) << 1))
}

/// `name too long`, kind [`ErrorKind::Limit`].
#[must_use]
pub fn name_too_long() -> ApiError {
    ApiError::limit("name too long")
}

// ---------------------------------------------------------------------------
// The analyzer's reply
// ---------------------------------------------------------------------------

/// `ANALYZER_VERSION` of the engine (`nativeAnalyzerVersion`): the app keeps
/// no copy of its own [N8].
#[must_use]
pub fn analyzer_version() -> i32 {
    i32::try_from(korin_core::scan::ANALYZER_VERSION).unwrap_or(i32::MAX)
}

/// Size gate of a reply, applied by the JNI layer to the array length
/// before anything is copied.
///
/// # Errors
///
/// `reply too large` over 256 KiB.
pub fn check_reply_len(len: usize) -> Result<(), ApiError> {
    korin_core::scan::reply::check_reply_len(len).map_err(|e| reply_error(&e))
}

/// Validates a reply of the isolated analyzer (`nativeParseAnalysis`) with
/// [`korin_core::scan::parse_reply`] and returns it as canonical JSON. `kind`
/// is `app` or `file`.
///
/// # Errors
///
/// In this order: `reply too large`; `unknown reply kind`; then the
/// [`korin_core::scan::ReplyError`] text (`invalid reply JSON: ...`, cut at
/// 200 characters, `wrong reply kind`, ...).
pub fn parse_analysis(reply: &[u8], kind: &str) -> Result<String, ApiError> {
    use korin_core::scan::{ReplyKind, parse_reply};
    check_reply_len(reply.len())?;
    let kind =
        ReplyKind::from_code(kind).ok_or_else(|| ApiError::argument("unknown reply kind"))?;
    parse_reply(reply, kind)
        .map(|r| r.to_json())
        .map_err(|e| reply_error(&e))
}

/// A reply over 256 KiB is [`ErrorKind::Limit`]; any other reply that does
/// not validate is [`ErrorKind::Content`].
fn reply_error(e: &korin_core::scan::reply::ReplyError) -> ApiError {
    use korin_core::scan::reply::ReplyError;
    let kind = match e {
        ReplyError::TooLarge => ErrorKind::Limit,
        _ => ErrorKind::Content,
    };
    ApiError::new(kind, e.to_string())
}
