// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
//! `KFL2` domain set: sorted keyed 64-bit hashes of domains, each tagged as an exact or a suffix
//! entry. The format is specified in `docs/formats.md`.
//!
//! Each entry is `v = (SipHash-2-4(key, name) & !1) | kind`, where `kind` is 1 for
//! [`MatchKind::Suffix`] and 0 for [`MatchKind::Exact`]. The 128-bit key is drawn at random for every
//! build and stored in the header, so a name submitted to a source list is fixed before the key
//! exists and cannot be crafted to collide with another name.
//!
//! The one exception is [`DomainSet::rebuild_unchanged`]: it reuses the key of a set that is
//! already published, and returns a set only when the result is that same published set. A new
//! set of entries never gets a known key, so the published bytes do not change and phones do not
//! download the list again (`docs/formats.md`, «Nombres estables»).

use crate::domain::{name_and_parents, normalize};
use crate::siphash::siphash24;
use std::borrow::Cow;
use std::collections::HashSet;

const MAGIC: &[u8; 4] = b"KFL2";
const VERSION: u16 = 2;
/// magic(4) + version(2) + reserved(2) + count(4) + key(16) + max_labels(1) + reserved(7).
const HEADER: usize = 36;
const KEY_AT: usize = 12;
const MAX_LABELS_AT: usize = 28;

/// Errors when building or parsing a `KFL2` set.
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
    #[error("max_labels is zero but the set has entries")]
    MaxLabelsZero,
    #[error("system random number generator failed")]
    Rng,
    /// The memory for the entries could not be allocated (reported, never an abort).
    #[error("not enough memory for the list")]
    OutOfMemory,
    /// The set cannot be serialised: `KFL2` stores the count as a u32.
    #[error("set has more than u32::MAX entries")]
    TooLarge,
}

/// How a list entry matches query names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MatchKind {
    /// Only the name itself (hosts files and plain domain lists).
    Exact,
    /// The name and all its subdomains (adblock `||name^`).
    Suffix,
}

impl MatchKind {
    fn bit(self) -> u64 {
        match self {
            MatchKind::Exact => 0,
            MatchKind::Suffix => 1,
        }
    }
}

/// Keyed set of domain entries (values sorted, unique).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DomainSet {
    key: [u8; 16],
    /// Label count of the deepest entry; parents with more labels are never probed.
    max_labels: u8,
    values: Vec<u64>,
}

fn label_count(normalized: &str) -> usize {
    normalized.bytes().filter(|&b| b == b'.').count() + 1
}

fn depth(labels: usize) -> u8 {
    u8::try_from(labels).unwrap_or(u8::MAX)
}

/// The name that is the same site as the normalised `name` in the danger lists: without its `www.`,
/// or with one before it. What is after that one `www.` has at least two labels (`www.com` is not
/// `com`) and no other `www.` of its own, so the pair of the pair is `name` again. `None` if it has
/// no pair.
#[must_use]
pub fn www_pair(name: &str) -> Option<Cow<'_, str>> {
    let bare = |name| str::strip_prefix(name, "www.").filter(|rest| rest.contains('.'));
    match bare(name) {
        Some(rest) => bare(rest).is_none().then_some(Cow::Borrowed(rest)),
        None => name
            .contains('.')
            .then(|| Cow::Owned(format!("www.{name}"))),
    }
}

impl DomainSet {
    /// Builds a set under a fresh random key from the operating system.
    ///
    /// Entries are normalised (invalid ones dropped), sorted and deduplicated. Fails only if the
    /// system random number generator fails.
    pub fn build(
        entries: impl IntoIterator<Item = (String, MatchKind)>,
    ) -> Result<DomainSet, FilterError> {
        let mut key = [0u8; 16];
        getrandom::fill(&mut key).map_err(|_| FilterError::Rng)?;
        Ok(DomainSet::build_with_key(key, entries))
    }

    /// Like [`DomainSet::build`] with a caller-chosen key.
    ///
    /// **For tests and fuzzing only.** A key known before the source lists are fixed lets anyone
    /// who can submit a name to a source list craft collisions with other names, which defeats the
    /// purpose of the keyed hash. Production sets must use [`DomainSet::build`].
    #[doc(hidden)]
    pub fn build_with_key(
        key: [u8; 16],
        entries: impl IntoIterator<Item = (String, MatchKind)>,
    ) -> DomainSet {
        let mut max_labels = 0u8;
        let mut values: Vec<u64> = entries
            .into_iter()
            .filter_map(|(raw, kind)| {
                let name = normalize(&raw)?;
                max_labels = max_labels.max(depth(label_count(&name)));
                Some((siphash24(&key, name.as_bytes()) & !1) | kind.bit())
            })
            .collect();
        values.sort_unstable();
        values.dedup();
        DomainSet {
            key,
            max_labels,
            values,
        }
    }

    /// Rebuilds `entries` under the key of `previous`, a set that is already published, and
    /// returns it only if the result is identical to `previous` (same key, `max_labels` and
    /// values, so [`DomainSet::to_bytes`] gives the same bytes).
    ///
    /// Returns `None`, so the caller draws a fresh key with [`DomainSet::build`], if anything
    /// differs, and also if two distinct normalised entries hash to the same value under that key:
    /// the key is public once published, so a name crafted to collide with a published entry must
    /// never make a changed set pass for the old one.
    pub fn rebuild_unchanged(
        previous: &DomainSet,
        entries: impl IntoIterator<Item = (String, MatchKind)>,
    ) -> Option<DomainSet> {
        let distinct: HashSet<(String, MatchKind)> = entries
            .into_iter()
            .filter_map(|(raw, kind)| Some((normalize(&raw)?, kind)))
            .collect();
        let n = distinct.len();
        let set = DomainSet::build_with_key(previous.key, distinct);
        (set.values.len() == n && set == *previous).then_some(set)
    }

    /// Number of unique entries in the set (an exact and a suffix entry for the same name count
    /// as two).
    pub fn len(&self) -> usize {
        self.values.len()
    }

    pub fn is_empty(&self) -> bool {
        self.values.is_empty()
    }

    /// Number of `(exact, suffix)` entries.
    pub fn kind_counts(&self) -> (usize, usize) {
        let suffix = self.values.iter().filter(|&&v| v & 1 == 1).count();
        (self.values.len() - suffix, suffix)
    }

    /// The hashing key stored in the header.
    pub fn key(&self) -> [u8; 16] {
        self.key
    }

    /// Label count of the deepest entry (0 for an empty set).
    pub fn max_labels(&self) -> u8 {
        self.max_labels
    }

    /// Serialises to the `KFL2` format (little-endian). Fails with [`FilterError::TooLarge`] if
    /// the set holds more than `u32::MAX` entries.
    pub fn to_bytes(&self) -> Result<Vec<u8>, FilterError> {
        let count = u32::try_from(self.values.len()).map_err(|_| FilterError::TooLarge)?;
        let mut out = Vec::with_capacity(HEADER + 8 * self.values.len());
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&VERSION.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&count.to_le_bytes());
        out.extend_from_slice(&self.key);
        out.push(self.max_labels);
        out.extend_from_slice(&[0u8; 7]);
        for v in &self.values {
            out.extend_from_slice(&v.to_le_bytes());
        }
        Ok(out)
    }

    /// Parses a `KFL2` blob. Rejects a bad magic or version, any non-zero reserved byte,
    /// `max_labels == 0` with entries, a length other than exactly `36 + 8 * count`, and values
    /// that are not strictly ascending.
    pub fn from_bytes(b: &[u8]) -> Result<DomainSet, FilterError> {
        let header: &[u8; HEADER] = b.first_chunk().ok_or(FilterError::Truncated)?;
        if header[..4] != *MAGIC {
            return Err(FilterError::BadMagic);
        }
        let version = u16::from_le_bytes([header[4], header[5]]);
        if version != VERSION {
            return Err(FilterError::UnsupportedVersion(version));
        }
        if header[6..8] != [0, 0] || header[MAX_LABELS_AT + 1..] != [0; 7] {
            return Err(FilterError::ReservedNonZero);
        }
        let count = u32::from_le_bytes([header[8], header[9], header[10], header[11]]) as usize;
        let mut key = [0u8; 16];
        key.copy_from_slice(&header[KEY_AT..MAX_LABELS_AT]);
        let max_labels = header[MAX_LABELS_AT];
        if max_labels == 0 && count > 0 {
            return Err(FilterError::MaxLabelsZero);
        }
        let expected = count
            .checked_mul(8)
            .and_then(|n| n.checked_add(HEADER))
            .ok_or(FilterError::Truncated)?;
        if b.len() != expected {
            return Err(FilterError::Truncated);
        }
        // Fallible reservation: a failed allocation of a huge (but valid) list is an error the
        // caller can survive, not an abort of the process.
        let mut values: Vec<u64> = Vec::new();
        values
            .try_reserve_exact(count)
            .map_err(|_| FilterError::OutOfMemory)?;
        let (entries, _) = b[HEADER..].as_chunks::<8>();
        values.extend(entries.iter().map(|c| u64::from_le_bytes(*c)));
        if values.windows(2).any(|w| w[0] >= w[1]) {
            return Err(FilterError::NotSorted);
        }
        Ok(DomainSet {
            key,
            max_labels,
            values,
        })
    }

    fn contains(&self, v: u64) -> bool {
        self.values.binary_search(&v).is_ok()
    }

    /// Normalises `domain` and reports whether any entry matches it.
    pub fn matches(&self, domain: &str) -> bool {
        normalize(domain).is_some_and(|d| self.matches_normalized(&d).is_some())
    }

    /// Matches an already normalised name `q` (see [`normalize`]) and returns the label count of
    /// the most specific matching entry.
    ///
    /// `q` itself matches an exact or a suffix entry; each proper parent of `q` with at least two
    /// labels and at most `max_labels` labels matches a suffix entry. Each candidate is hashed once.
    /// A name that is not normalised gives an unspecified result (never a panic).
    pub fn matches_normalized(&self, q: &str) -> Option<u8> {
        if self.values.is_empty() {
            return None;
        }
        let max = usize::from(self.max_labels);
        for (i, (name, labels)) in name_and_parents(q).enumerate() {
            let is_self = i == 0;
            if !is_self && labels > max {
                continue;
            }
            #[cfg(test)]
            tests::PROBES.with(|c| c.set(c.get() + 1));
            let h = siphash24(&self.key, name.as_bytes());
            let hit = self.contains(h | 1) || (is_self && self.contains(h & !1));
            if hit {
                return Some(depth(labels));
            }
        }
        None
    }

    /// Whether the [`www_pair`] of the already normalised name `q` is itself an entry of either kind,
    /// as the label count of the shorter name of the two, the one without `www.`: whoever allows
    /// that one allows both. For the danger lists only. A name that is not normalised gives an
    /// unspecified result (never a panic).
    pub fn matches_www_pair(&self, q: &str) -> Option<u8> {
        if self.values.is_empty() {
            return None;
        }
        let pair = www_pair(q)?;
        let labels = label_count(&pair);
        if labels > usize::from(self.max_labels) {
            return None;
        }
        let h = siphash24(&self.key, pair.as_bytes());
        (self.contains(h | 1) || self.contains(h & !1)).then(|| depth(labels.min(label_count(q))))
    }

    /// Matches only the proper parents of an already normalised name `q` and returns the label
    /// count of the most specific matching parent.
    ///
    /// Each proper parent of `q` with at least two labels and at most `max_labels` labels matches
    /// an entry of **either** kind; `q` itself is never looked up. So an entry `duckdns.org`
    /// (exact or suffix) matches `x.duckdns.org` but not `duckdns.org`. For lists whose entries
    /// only name the subdomains under them (the checker's free hosting and dynamic DNS lists,
    /// spec 5c §6). A name that is not normalised gives an unspecified result (never a panic).
    pub fn matches_proper_parent(&self, q: &str) -> Option<u8> {
        if self.values.is_empty() {
            return None;
        }
        let max = usize::from(self.max_labels);
        name_and_parents(q)
            .skip(1)
            .filter(|&(_, labels)| labels <= max)
            .find(|(name, _)| {
                let h = siphash24(&self.key, name.as_bytes()) & !1;
                self.contains(h) || self.contains(h | 1)
            })
            .map(|(_, labels)| depth(labels))
    }

    /// Whether the already normalised name `q` is itself an [`MatchKind::Exact`] entry. A suffix
    /// entry for `q`, and any entry for a parent of `q`, is not. A name that is not normalised
    /// gives an unspecified result (never a panic).
    pub fn matches_exact_entry(&self, q: &str) -> bool {
        !self.values.is_empty()
            && self.contains((siphash24(&self.key, q.as_bytes()) & !1) | MatchKind::Exact.bit())
    }
}

#[cfg(test)]
mod tests {
    use super::{DomainSet, MatchKind};
    use std::cell::Cell;

    thread_local! {
        /// Names hashed by `matches_normalized` on this thread.
        pub(super) static PROBES: Cell<usize> = const { Cell::new(0) };
    }

    fn probes_for(s: &DomainSet, q: &str) -> usize {
        PROBES.with(|c| c.set(0));
        assert_eq!(s.matches_normalized(q), None);
        PROBES.with(Cell::get)
    }

    #[test]
    fn deep_query_hashes_only_names_up_to_max_labels() {
        let entries = (0..1000).map(|i| (format!("host{i}.example{i}.com"), MatchKind::Suffix));
        let s = DomainSet::build_with_key([3; 16], entries);
        assert_eq!(s.max_labels(), 3);
        // 127 one-character labels: the name itself plus its 3- and 2-label parents are hashed;
        // the 123 deeper parents are skipped without hashing.
        let q = vec!["a"; 127].join(".");
        assert_eq!(probes_for(&s, &q), 3);
        assert_eq!(probes_for(&s, "x.y.z.w.example.com"), 3);
        assert_eq!(probes_for(&DomainSet::default(), &q), 0);
    }
}
