// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
//! Ed25519-signed list manifest.
//!
//! The signature covers [`MANIFEST_SIGNING_CONTEXT`] followed by the exact
//! manifest bytes; the manifest is only parsed (and validated) after the
//! signature has been verified.

use ed25519_compact::{Error as EdError, KeyPair, Noise, PublicKey, Seed, Signature};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io::Read;

/// Domain-separation prefix: signatures cover `MANIFEST_SIGNING_CONTEXT ||
/// manifest bytes`, so a signature the same key makes over any other artefact
/// is never a valid manifest signature.
pub const MANIFEST_SIGNING_CONTEXT: &[u8] = b"EgtKorin manifest v1\0";

/// Signed manifest describing the published lists.
///
/// Read only through [`verify_manifest`] or [`validate_manifest_json`]: an entry whose `kind` is
/// a string this version does not know is ignored whole (any other fields, nothing required, no
/// part in any rule but strict JSON), left out of [`Manifest::lists`] and counted in
/// [`Manifest::ignored`] (forward compatibility: a newer channel can add a kind,
/// with new fields, without breaking older apps, which never read nor install it).
#[derive(Serialize, Debug, PartialEq)]
#[serde(remote = "Self", deny_unknown_fields)]
pub struct Manifest {
    /// Manifest format version; must be 1.
    pub format: u32,
    /// Generation time, exactly `YYYY-MM-DDTHH:MM:SSZ` (UTC). Anti-rollback:
    /// consumers must reject a manifest whose [`Manifest::generated_at_unix`]
    /// is not newer than the one already installed (enforced by the Android
    /// downloader).
    pub generated_at: String,
    /// Published lists of a known kind.
    pub lists: Vec<ListEntry>,
    /// Kinds the channel withheld in this publication (plan 5c Task FP-3, amendment 66):
    /// a fault, never «this generation does not carry that kind». Never
    /// also in [`Manifest::lists`]; written only when not empty.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub withheld: Vec<ListKind>,
    /// Published kinds whose list lacks a source that gave much of it, or that nobody can say how
    /// much it gave (`docs/formats.md`, «Lista incompleta»): the app takes the list as partial.
    /// Always also in [`Manifest::lists`]; written only when not empty.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub incomplete: Vec<ListKind>,
    /// Published kinds whose list is the one of an earlier publication, each with the date of that
    /// one: what the app takes as the age of the list. Always also in [`Manifest::lists`], and at
    /// most [`MAX_CARRIED_SECONDS`] older than the manifest; written only when not empty.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub carried: Vec<CarriedList>,
    /// Entries of `lists` of a kind this version does not know: a count only, never a list (not
    /// written). A `withheld` kind this version does not know is dropped: it names nothing the
    /// app could install.
    #[serde(skip)]
    pub ignored: usize,
    /// Names of `incomplete` this version does not know, which are dropped: a count for the strict
    /// check before signing, never written.
    #[serde(skip)]
    pub incomplete_ignored: usize,
    /// Elements of `carried` of a kind this version does not know, which are dropped: as
    /// [`Manifest::incomplete_ignored`].
    #[serde(skip)]
    pub carried_ignored: usize,
}

/// The oldest a list may be when it is published again: 7 days before its manifest.
pub const MAX_CARRIED_SECONDS: i64 = 7 * 86_400;

/// A list published again as it was in an earlier publication.
#[derive(Serialize, Deserialize, Debug, PartialEq)]
#[serde(remote = "Self", deny_unknown_fields)]
pub struct CarriedList {
    /// Which list.
    pub kind: ListKind,
    /// The `generated_at` of the first manifest with this list, in the same form.
    pub generated_at: String,
}

impl CarriedList {
    /// `generated_at` as seconds since the Unix epoch, as [`Manifest::generated_at_unix`].
    pub fn generated_at_unix(&self) -> Option<i64> {
        parse_timestamp(&self.generated_at)
    }
}

/// One downloadable list.
#[derive(Serialize, Deserialize, Debug, PartialEq)]
#[serde(remote = "Self", deny_unknown_fields)]
pub struct ListEntry {
    /// Stable identifier of the list.
    pub id: String,
    /// What the list blocks.
    pub kind: ListKind,
    /// File name (no path components).
    pub file: String,
    /// Hex SHA-256 of the file.
    pub sha256: String,
    /// Size of the file in bytes.
    pub size: u64,
    /// Upstream sources the list was built from.
    pub sources: Vec<SourceInfo>,
}

impl ListEntry {
    /// Checks that `r` yields exactly `size` bytes whose SHA-256 equals
    /// `sha256`. Reads at most `size + 1` bytes.
    pub fn check(&self, r: impl Read) -> Result<(), ManifestError> {
        let mut hasher = Sha256::new();
        let mut limited = r.take(self.size.saturating_add(1));
        let mut buf = vec![0u8; 64 * 1024];
        let mut total: u64 = 0;
        loop {
            match limited.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    total += n as u64;
                    hasher.update(buf.get(..n).unwrap_or_default());
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => return Err(ManifestError::Io(e.to_string())),
            }
        }
        if total != self.size {
            return Err(ManifestError::SizeMismatch);
        }
        if hex::encode(hasher.finalize()) != self.sha256 {
            return Err(ManifestError::HashMismatch);
        }
        Ok(())
    }
}

/// Category of a list.
#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[serde(remote = "Self", rename_all = "lowercase")]
pub enum ListKind {
    /// Advertising domains.
    Ads,
    /// Tracking domains.
    Trackers,
    /// Phishing domains.
    Phishing,
    /// Malware domains.
    Malware,
    /// Malware file hashes.
    Hashes,
    /// URL shortener domains (KFL2): a «Caution» signal of the link checker, never blocked.
    Shorteners,
    /// Free hosting domains (KFL2), with the exact user-content sites: «Caution» only, never
    /// blocked.
    Hosting,
    /// The Public Suffix List as KPS1, for the link checker's registrable domain.
    Psl,
    /// Known stalkerware, apart from [`ListKind::Hashes`] (KHS1): SHA-256 of files, and values of
    /// [`package_certificate_value`](crate::hashset::package_certificate_value).
    Stalkerware,
}

impl ListKind {
    /// The «Caution» kinds of the link checker: they block nothing, so they never go through the
    /// never-block list nor into the DNS filter's configuration.
    #[must_use]
    pub fn is_caution(self) -> bool {
        matches!(
            self,
            ListKind::Shorteners | ListKind::Hosting | ListKind::Psl
        )
    }
}

/// Upstream source of a list.
#[derive(Serialize, Deserialize, Debug, PartialEq)]
#[serde(remote = "Self", deny_unknown_fields)]
pub struct SourceInfo {
    /// Human-readable name.
    pub name: String,
    /// Source URL.
    pub url: String,
    /// Licence of the source.
    pub license: String,
}

// Objects and plain strings only: not the array of field values, nor the `{"ads":null}` variant,
// that a derive also accepts (strict_json).
crate::strict_json!(serialize Manifest);
crate::strict_json!(object ListEntry);
crate::strict_json!(serialize ListEntry);
crate::strict_json!(object CarriedList);
crate::strict_json!(serialize CarriedList);
crate::strict_json!(name ListKind);
crate::strict_json!(serialize ListKind);
crate::strict_json!(object SourceInfo);
crate::strict_json!(serialize SourceInfo);

/// The manifest as read, before entries of an unknown kind are set aside.
#[derive(Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
struct RawManifest {
    format: u32,
    generated_at: String,
    lists: Vec<RawItem<ListEntry>>,
    #[serde(default)]
    withheld: Vec<RawKind>,
    #[serde(default)]
    incomplete: Vec<RawKind>,
    #[serde(default)]
    carried: Vec<RawItem<CarriedList>>,
}

/// One element of `withheld` or `incomplete`: a kind this version knows, or a string it does not
/// (dropped).
enum RawKind {
    Known(ListKind),
    Unknown,
}

/// The kinds this version knows, in order.
fn known_kinds(raw: Vec<RawKind>) -> Vec<ListKind> {
    raw.into_iter()
        .filter_map(|k| match k {
            RawKind::Known(kind) => Some(kind),
            RawKind::Unknown => None,
        })
        .collect()
}

impl<'de> Deserialize<'de> for RawKind {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let name = String::deserialize(d)?;
        Ok(
            match ListKind::deserialize(
                serde::de::value::StrDeserializer::<serde::de::value::Error>::new(&name),
            ) {
                Ok(kind) => RawKind::Known(kind),
                Err(_) => RawKind::Unknown,
            },
        )
    }
}

/// One element of `lists` or `carried`: one of a known kind (a strict [`ListEntry`] or
/// [`CarriedList`]), or one whose `kind` is a string this version does not know, ignored whole
/// (any other fields, nothing else required, never read). Either way the element is a JSON object
/// with no repeated key (at any depth) and a string `kind`.
enum RawItem<T> {
    Known(T),
    Unknown,
}

/// The elements of a known kind, in order, and how many were not.
fn known_items<T>(raw: Vec<RawItem<T>>) -> (Vec<T>, usize) {
    let all = raw.len();
    let known: Vec<T> = raw
        .into_iter()
        .filter_map(|item| match item {
            RawItem::Known(item) => Some(item),
            RawItem::Unknown => None,
        })
        .collect();
    let ignored = all - known.len();
    (known, ignored)
}

impl<'de, T: serde::de::DeserializeOwned> Deserialize<'de> for RawItem<T> {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        use serde::de::Error as _;
        let crate::strict_json::Unique(value) = crate::strict_json::Unique::deserialize(d)?;
        let serde_json::Value::Object(obj) = &value else {
            return Err(D::Error::custom("a list must be a JSON object"));
        };
        let Some(serde_json::Value::String(kind)) = obj.get("kind") else {
            return Err(D::Error::custom("a list needs a string \"kind\""));
        };
        // The inherent function of `#[serde(remote = "Self")]`: exact names only.
        let known = ListKind::deserialize(serde::de::value::StrDeserializer::<
            serde::de::value::Error,
        >::new(kind))
        .is_ok();
        if !known {
            return Ok(RawItem::Unknown);
        }
        // The strict `Deserialize` of `T` (`strict_json!(object ...)`).
        <T as Deserialize>::deserialize(value)
            .map(RawItem::Known)
            .map_err(D::Error::custom)
    }
}

crate::strict_json!(object RawManifest);

/// Why a manifest was rejected.
#[derive(Debug, PartialEq, thiserror::Error)]
pub enum ManifestError {
    /// The signature is malformed or does not match.
    #[error("bad signature")]
    BadSignature,
    /// The public key is invalid.
    #[error("bad public key")]
    BadKey,
    /// The signed bytes are not a well-formed manifest.
    #[error("invalid manifest JSON: {0}")]
    Json(String),
    /// The manifest parsed but violates a rule.
    #[error("invalid manifest: {0}")]
    Invalid(&'static str),
    /// A downloaded file does not have the size the manifest declares.
    #[error("file size does not match manifest")]
    SizeMismatch,
    /// A downloaded file does not have the SHA-256 the manifest declares.
    #[error("file hash does not match manifest")]
    HashMismatch,
    /// Reading the file failed.
    #[error("read error: {0}")]
    Io(String),
}

/// Generates a new Ed25519 key pair: `(public, seed)`. The secret is the
/// 32-byte seed only; the public key is always re-derived from it.
pub fn generate_keypair() -> ([u8; 32], [u8; 32]) {
    let kp = KeyPair::generate();
    let mut seed = kp.sk.seed();
    let out = (*kp.pk, *seed);
    seed.wipe_mut();
    out
}

/// The message actually signed: the context prefix, then the manifest bytes.
/// Used only on the (offline) signing side, where the copy is harmless; the
/// streaming signer would derive its nonce without the message, unlike the
/// one-shot hedged signer used here.
fn signed_message(manifest_bytes: &[u8]) -> Vec<u8> {
    [MANIFEST_SIGNING_CONTEXT, manifest_bytes].concat()
}

/// Signs [`MANIFEST_SIGNING_CONTEXT`] followed by the exact manifest bytes
/// with the key derived from `seed`, using
/// hedged (noise) signing, and verifies the result with the derived public
/// key before returning it. Fails with [`ManifestError::BadKey`] for an
/// all-zero seed.
pub fn sign_manifest(manifest_bytes: &[u8], seed: &[u8; 32]) -> Result<[u8; 64], ManifestError> {
    let mut s = Seed::new(*seed);
    let kp = KeyPair::try_from_seed(s);
    s.wipe_mut();
    let kp = kp.map_err(|_| ManifestError::BadKey)?;
    let msg = signed_message(manifest_bytes);
    let sig = kp.sk.sign(&msg, Some(Noise::generate()));
    kp.pk
        .verify(&msg, &sig)
        .map_err(|_| ManifestError::BadSignature)?;
    Ok(*sig)
}

/// Verifies the signature over [`MANIFEST_SIGNING_CONTEXT`] followed by the
/// exact bytes, then parses and validates.
pub fn verify_manifest(
    manifest_bytes: &[u8],
    signature: &[u8],
    public_key: &[u8; 32],
) -> Result<Manifest, ManifestError> {
    let sig = Signature::from_slice(signature).map_err(|_| ManifestError::BadSignature)?;
    let map = |e| match e {
        EdError::InvalidPublicKey | EdError::WeakPublicKey => ManifestError::BadKey,
        _ => ManifestError::BadSignature,
    };
    // Streamed into the verifier: the (untrusted, caller-sized) manifest is
    // not copied behind the prefix.
    let mut state = PublicKey::new(*public_key)
        .verify_incremental(&sig)
        .map_err(map)?;
    state.absorb(MANIFEST_SIGNING_CONTEXT);
    state.absorb(manifest_bytes);
    state.verify().map_err(map)?;
    validate_manifest_json(manifest_bytes)
}

/// Parses and validates manifest JSON without any signature check. Use only
/// for unsigned input you are about to sign yourself; consumers must call
/// [`verify_manifest`].
pub fn validate_manifest_json(manifest_bytes: &[u8]) -> Result<Manifest, ManifestError> {
    let raw: RawManifest =
        serde_json::from_slice(manifest_bytes).map_err(|e| ManifestError::Json(e.to_string()))?;
    let (lists, ignored) = known_items(raw.lists);
    let (carried, carried_ignored) = known_items(raw.carried);
    let incomplete_names = raw.incomplete.len();
    let incomplete = known_kinds(raw.incomplete);
    let manifest = Manifest {
        format: raw.format,
        generated_at: raw.generated_at,
        lists,
        withheld: known_kinds(raw.withheld),
        incomplete_ignored: incomplete_names - incomplete.len(),
        incomplete,
        carried,
        carried_ignored,
        ignored,
    };
    validate(&manifest)?;
    Ok(manifest)
}

impl Manifest {
    /// `generated_at` as seconds since the Unix epoch, or `None` if the
    /// string is not a valid timestamp (never the case for a manifest returned
    /// by [`verify_manifest`] or [`validate_manifest_json`]).
    pub fn generated_at_unix(&self) -> Option<i64> {
        parse_timestamp(&self.generated_at)
    }
}

fn is_leap(y: i64) -> bool {
    (y % 4 == 0 && y % 100 != 0) || y % 400 == 0
}

fn days_in_month(y: i64, m: i64) -> i64 {
    match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        _ if is_leap(y) => 29,
        _ => 28,
    }
}

/// Days since 1970-01-01 for a proleptic Gregorian date (Hinnant's algorithm).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Parses exactly `YYYY-MM-DDTHH:MM:SSZ` into Unix seconds.
fn parse_timestamp(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    if b.len() != 20 {
        return None;
    }
    for (i, c) in b.iter().enumerate() {
        let ok = match i {
            4 | 7 => *c == b'-',
            10 => *c == b'T',
            13 | 16 => *c == b':',
            19 => *c == b'Z',
            _ => c.is_ascii_digit(),
        };
        if !ok {
            return None;
        }
    }
    let num = |r: std::ops::Range<usize>| -> Option<i64> { s.get(r)?.parse().ok() };
    let (y, mo, d) = (num(0..4)?, num(5..7)?, num(8..10)?);
    let (h, mi, sec) = (num(11..13)?, num(14..16)?, num(17..19)?);
    if !(1..=12).contains(&mo) || d < 1 || d > days_in_month(y, mo) || h > 23 || mi > 59 || sec > 59
    {
        return None;
    }
    Some(days_from_civil(y, mo, d) * 86_400 + h * 3600 + mi * 60 + sec)
}

fn valid_file_name(f: &str) -> bool {
    (1..=128).contains(&f.len())
        && !f.starts_with('.')
        && f.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// The rules of the manifest and of its entries of a known kind (an ignored entry takes no part,
/// not even in the uniqueness of ids and files).
fn validate(m: &Manifest) -> Result<(), ManifestError> {
    if m.format != 1 {
        return Err(ManifestError::Invalid("unsupported format"));
    }
    let Some(generated_at) = m.generated_at_unix() else {
        return Err(ManifestError::Invalid(
            "generated_at must be YYYY-MM-DDTHH:MM:SSZ",
        ));
    };
    let mut ids = std::collections::HashSet::new();
    let mut files = std::collections::HashSet::new();
    for l in &m.lists {
        if l.id.is_empty() {
            return Err(ManifestError::Invalid("empty list id"));
        }
        if !valid_file_name(&l.file) {
            return Err(ManifestError::Invalid("unsafe file name"));
        }
        if l.sha256.len() != 64
            || !l
                .sha256
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(ManifestError::Invalid(
                "sha256 must be 64 lowercase hex characters",
            ));
        }
        if !ids.insert(l.id.as_str()) {
            return Err(ManifestError::Invalid("duplicate list id"));
        }
        if !files.insert(l.file.as_str()) {
            return Err(ManifestError::Invalid("duplicate file name"));
        }
    }
    let mut withheld = std::collections::HashSet::new();
    for kind in &m.withheld {
        if !withheld.insert(kind) {
            return Err(ManifestError::Invalid("duplicate withheld kind"));
        }
        if m.lists.iter().any(|l| l.kind == *kind) {
            return Err(ManifestError::Invalid("a kind both listed and withheld"));
        }
    }
    let mut incomplete = std::collections::HashSet::new();
    for kind in &m.incomplete {
        if !incomplete.insert(kind) {
            return Err(ManifestError::Invalid("duplicate incomplete kind"));
        }
        // So never a withheld one either.
        if !m.lists.iter().any(|l| l.kind == *kind) {
            return Err(ManifestError::Invalid(
                "an incomplete kind that is not listed",
            ));
        }
    }
    let mut carried = std::collections::HashSet::new();
    for list in &m.carried {
        if !carried.insert(list.kind) {
            return Err(ManifestError::Invalid("duplicate carried kind"));
        }
        // So never a withheld one either.
        if !m.lists.iter().any(|l| l.kind == list.kind) {
            return Err(ManifestError::Invalid("a carried kind that is not listed"));
        }
        let Some(at) = list.generated_at_unix() else {
            return Err(ManifestError::Invalid(
                "carried generated_at must be YYYY-MM-DDTHH:MM:SSZ",
            ));
        };
        if at >= generated_at {
            return Err(ManifestError::Invalid(
                "a carried kind not older than the manifest",
            ));
        }
        if generated_at - at > MAX_CARRIED_SECONDS {
            return Err(ManifestError::Invalid("a carried kind over 7 days old"));
        }
    }
    Ok(())
}
