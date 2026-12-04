// SPDX-License-Identifier: Apache-2.0
//! Ed25519-signed list manifest.
//!
//! The signature covers the exact manifest bytes; the manifest is only parsed
//! (and validated) after the signature has been verified.

use ed25519_compact::{Error as EdError, KeyPair, PublicKey, SecretKey, Signature};
use serde::{Deserialize, Serialize};

/// Signed manifest describing the published lists.
#[derive(Serialize, Deserialize, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    /// Manifest format version; must be 1.
    pub format: u32,
    /// Generation time, RFC 3339 UTC.
    pub generated_at: String,
    /// Published lists.
    pub lists: Vec<ListEntry>,
}

/// One downloadable list.
#[derive(Serialize, Deserialize, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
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

/// Category of a list.
#[derive(Serialize, Deserialize, Debug, PartialEq)]
#[serde(rename_all = "lowercase")]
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
}

/// Upstream source of a list.
#[derive(Serialize, Deserialize, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct SourceInfo {
    /// Human-readable name.
    pub name: String,
    /// Source URL.
    pub url: String,
    /// Licence of the source.
    pub license: String,
}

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
}

/// Generates a new Ed25519 key pair: `(public, secret)`.
pub fn generate_keypair() -> ([u8; 32], [u8; 64]) {
    let kp = KeyPair::generate();
    (*kp.pk, *kp.sk)
}

/// Signs the exact manifest bytes.
pub fn sign_manifest(manifest_bytes: &[u8], secret_key: &[u8; 64]) -> [u8; 64] {
    *SecretKey::new(*secret_key).sign(manifest_bytes, None)
}

/// Verifies the signature over the exact bytes, then parses and validates.
pub fn verify_manifest(
    manifest_bytes: &[u8],
    signature: &[u8],
    public_key: &[u8; 32],
) -> Result<Manifest, ManifestError> {
    let sig = Signature::from_slice(signature).map_err(|_| ManifestError::BadSignature)?;
    PublicKey::new(*public_key)
        .verify(manifest_bytes, &sig)
        .map_err(|e| match e {
            EdError::InvalidPublicKey | EdError::WeakPublicKey => ManifestError::BadKey,
            _ => ManifestError::BadSignature,
        })?;
    let manifest: Manifest =
        serde_json::from_slice(manifest_bytes).map_err(|e| ManifestError::Json(e.to_string()))?;
    validate(&manifest)?;
    Ok(manifest)
}

fn validate(m: &Manifest) -> Result<(), ManifestError> {
    if m.format != 1 {
        return Err(ManifestError::Invalid("unsupported format"));
    }
    for l in &m.lists {
        if l.id.is_empty() {
            return Err(ManifestError::Invalid("empty list id"));
        }
        if l.file.is_empty()
            || l.file == "."
            || l.file == ".."
            || l.file.contains(['/', '\\'])
            || l.file.contains("..")
        {
            return Err(ManifestError::Invalid("unsafe file name"));
        }
        if l.sha256.len() != 64 || !l.sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(ManifestError::Invalid("sha256 must be 64 hex characters"));
        }
    }
    Ok(())
}
