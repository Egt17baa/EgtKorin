// SPDX-License-Identifier: Apache-2.0
//! `KFL1` domain set: sorted 64-bit hashes of domains, matched by suffix.

use crate::domain::{fnv1a64, normalize};

const MAGIC: &[u8; 4] = b"KFL1";
const VERSION: u16 = 1;
const HEADER: usize = 12;

/// Errors when parsing a `KFL1` blob.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum FilterError {
    #[error("bad magic")]
    BadMagic,
    #[error("unsupported version {0}")]
    UnsupportedVersion(u16),
    #[error("truncated or wrong length")]
    Truncated,
    #[error("hashes not strictly ascending")]
    NotSorted,
    #[error("reserved header field is not zero")]
    ReservedNonZero,
}

/// Set of domain hashes (sorted, unique).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DomainSet {
    hashes: Vec<u64>,
}

impl DomainSet {
    /// Normalises, drops invalid entries, sorts and deduplicates.
    pub fn build(domains: impl IntoIterator<Item = String>) -> DomainSet {
        let mut hashes: Vec<u64> = domains
            .into_iter()
            .filter_map(|d| normalize(&d))
            .map(|d| fnv1a64(d.as_bytes()))
            .collect();
        hashes.sort_unstable();
        hashes.dedup();
        DomainSet { hashes }
    }

    /// Number of unique domains in the set.
    pub fn len(&self) -> usize {
        self.hashes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.hashes.is_empty()
    }

    /// Serialises to the `KFL1` format (little-endian).
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(HEADER + 8 * self.hashes.len());
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&VERSION.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        let count =
            u32::try_from(self.hashes.len()).expect("KFL1 supports at most u32::MAX domains");
        out.extend_from_slice(&count.to_le_bytes());
        for h in &self.hashes {
            out.extend_from_slice(&h.to_le_bytes());
        }
        out
    }

    /// Parses a `KFL1` blob: the reserved field must be zero, length must be exactly `12 + 8 * count` and
    /// hashes strictly ascending.
    pub fn from_bytes(b: &[u8]) -> Result<DomainSet, FilterError> {
        let header = b.get(..HEADER).ok_or(FilterError::Truncated)?;
        if header.get(..4) != Some(MAGIC.as_slice()) {
            return Err(FilterError::BadMagic);
        }
        let version = u16::from_le_bytes([header[4], header[5]]);
        if version != VERSION {
            return Err(FilterError::UnsupportedVersion(version));
        }
        if header.get(6..8) != Some([0u8, 0].as_slice()) {
            return Err(FilterError::ReservedNonZero);
        }
        let count = u32::from_le_bytes([header[8], header[9], header[10], header[11]]) as usize;
        let expected = count
            .checked_mul(8)
            .and_then(|n| n.checked_add(HEADER))
            .ok_or(FilterError::Truncated)?;
        if b.len() != expected {
            return Err(FilterError::Truncated);
        }
        let hashes: Vec<u64> = b[HEADER..]
            .chunks_exact(8)
            .map(|c| u64::from_le_bytes([c[0], c[1], c[2], c[3], c[4], c[5], c[6], c[7]]))
            .collect();
        if hashes.windows(2).any(|w| w[0] >= w[1]) {
            return Err(FilterError::NotSorted);
        }
        Ok(DomainSet { hashes })
    }

    /// True if the normalised domain, or any suffix with at least two labels, is in the set.
    pub fn matches(&self, domain: &str) -> bool {
        let Some(d) = normalize(domain) else {
            return false;
        };
        let mut s = d.as_str();
        loop {
            if self.hashes.binary_search(&fnv1a64(s.as_bytes())).is_ok() {
                return true;
            }
            match s.split_once('.') {
                Some((_, rest)) if rest.contains('.') => s = rest,
                _ => return false,
            }
        }
    }
}
