// SPDX-License-Identifier: Apache-2.0
//! Safe, JNI-free API behind the native entry points. Every function takes
//! untrusted input from the app and reports failures as `Err(message)`; the
//! message becomes the text of the `KorinException` thrown to Kotlin.

use korin_core::manifest::{self, ListEntry, ListKind, SourceInfo};
use serde::Serialize;

/// Largest manifest accepted, checked before any signature work.
pub const MAX_MANIFEST_BYTES: usize = 1024 * 1024;
/// Exact length of an Ed25519 signature.
pub const SIGNATURE_BYTES: usize = 64;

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

/// Verifies `sig` over `manifest` with the hex public key, then parses and
/// validates the manifest and summarises it.
///
/// # Errors
///
/// A message if the manifest is over [`MAX_MANIFEST_BYTES`], the signature is
/// not [`SIGNATURE_BYTES`] long, the key is not 64 hex characters, or
/// `korin_core::manifest::verify_manifest` rejects it.
pub fn verify_manifest(
    public_hex: &str,
    sig: &[u8],
    manifest: &[u8],
) -> Result<ManifestInfo, String> {
    if manifest.len() > MAX_MANIFEST_BYTES {
        return Err("manifest larger than 1 MiB".into());
    }
    if sig.len() != SIGNATURE_BYTES {
        return Err("signature must be 64 bytes".into());
    }
    let mut public = [0u8; 32];
    hex::decode_to_slice(public_hex, &mut public)
        .map_err(|_| "public key must be 64 hex characters".to_owned())?;
    let m = manifest::verify_manifest(manifest, sig, &public).map_err(|e| e.to_string())?;
    let generated_at_unix = m
        .generated_at_unix()
        .ok_or_else(|| "invalid manifest: generated_at".to_owned())?;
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
///
/// # Errors
///
/// A message if `sha256_hex` is not 64 lowercase hex characters, or the size
/// or hash does not match.
pub fn check_list_file(sha256_hex: &str, size: u64, bytes: &[u8]) -> Result<(), String> {
    if !is_lower_hex(sha256_hex, 64) {
        return Err("sha256 must be 64 lowercase hex characters".into());
    }
    let entry = ListEntry {
        id: String::new(),
        kind: ListKind::Ads,
        file: String::new(),
        sha256: sha256_hex.to_owned(),
        size,
        sources: Vec::new(),
    };
    entry.check(bytes).map_err(|e| e.to_string())
}
