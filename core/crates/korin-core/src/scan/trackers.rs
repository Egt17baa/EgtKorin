// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
//! Project-owned tracker SDK signature list matched against DEX descriptors.

use super::reply::{MAX_TRACKER_ID_BYTES, MAX_TRACKERS};
use serde::Deserialize;
use std::collections::HashSet;

const CATEGORIES: [&str; 4] = ["ads", "analytics", "crash", "marketing"];

#[derive(Debug, Clone, Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
pub struct TrackerSig {
    pub id: String,
    pub name: String,
    pub category: String,
    /// Descriptor prefixes such as `"Lcom/facebook/ads/"`.
    pub prefixes: Vec<String>,
}

#[derive(Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
struct File {
    format: u32,
    license: String,
    trackers: Vec<TrackerSig>,
}

// Objects only: not the array of field values a derive also accepts (strict_json).
crate::strict_json!(object TrackerSig);
crate::strict_json!(object File);

/// The largest trackers.json [`TrackerDb::from_json`] reads: 1 MiB, the cap of the APK asset
/// (`TrackerSignatures`) and of `nativeScanOpen` (decisions-7 §20.2).
pub const MAX_TRACKER_JSON_BYTES: usize = 1 << 20;

/// Why a tracker signature file was rejected.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TrackerDbError {
    /// Longer than [`MAX_TRACKER_JSON_BYTES`] (the length, in bytes); not parsed.
    #[error("tracker JSON larger than 1 MiB: {0} bytes")]
    TooLarge(usize),
    /// Not well-formed JSON, or unknown or missing fields.
    #[error("invalid tracker JSON: {0}")]
    Json(String),
    #[error("unsupported format {0}")]
    UnsupportedFormat(u32),
    #[error("unexpected license {0:?}")]
    UnexpectedLicense(String),
    /// An id that is empty, longer than 64 bytes or not made of `[a-z0-9-]`
    /// (the ids the analyzer's reply accepts).
    #[error("invalid id {0:?}")]
    InvalidId(String),
    /// More signatures than an analyzer reply can name (256).
    #[error("too many trackers: {0}")]
    TooManyTrackers(usize),
    #[error("{0}: empty name")]
    EmptyName(String),
    #[error("{id}: unknown category {category:?}")]
    UnknownCategory { id: String, category: String },
    #[error("{0}: no prefixes")]
    NoPrefixes(String),
    /// A prefix that is not an ASCII descriptor prefix `L.../`.
    #[error("{id}: invalid prefix {prefix:?}")]
    InvalidPrefix { id: String, prefix: String },
    #[error("duplicate id {0:?}")]
    DuplicateId(String),
}

#[derive(Debug, Clone)]
pub struct TrackerDb {
    sigs: Vec<TrackerSig>,
    /// Every `(prefix, index into sigs)`, sorted by prefix bytes. A prefix
    /// ends in `/`, so the prefixes of a name are its slices up to each `/`,
    /// each found by binary search.
    index: Vec<(String, usize)>,
}

fn validate(t: &TrackerSig) -> Result<(), TrackerDbError> {
    let id = &t.id;
    if id.is_empty()
        || id.len() > MAX_TRACKER_ID_BYTES
        || !id
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
    {
        return Err(TrackerDbError::InvalidId(id.clone()));
    }
    if t.name.is_empty() {
        return Err(TrackerDbError::EmptyName(id.clone()));
    }
    if !CATEGORIES.contains(&t.category.as_str()) {
        return Err(TrackerDbError::UnknownCategory {
            id: id.clone(),
            category: t.category.clone(),
        });
    }
    if t.prefixes.is_empty() {
        return Err(TrackerDbError::NoPrefixes(id.clone()));
    }
    for p in &t.prefixes {
        if !(p.len() >= 3 && p.is_ascii() && p.starts_with('L') && p.ends_with('/')) {
            return Err(TrackerDbError::InvalidPrefix {
                id: id.clone(),
                prefix: p.clone(),
            });
        }
    }
    Ok(())
}

impl TrackerDb {
    /// Parses and validates a tracker signature file (`data/trackers.json` format).
    /// At most [`MAX_TRACKER_JSON_BYTES`], checked before anything is parsed.
    pub fn from_json(s: &str) -> Result<TrackerDb, TrackerDbError> {
        if s.len() > MAX_TRACKER_JSON_BYTES {
            return Err(TrackerDbError::TooLarge(s.len()));
        }
        let f: File = serde_json::from_str(s).map_err(|e| TrackerDbError::Json(e.to_string()))?;
        if f.format != 1 {
            return Err(TrackerDbError::UnsupportedFormat(f.format));
        }
        if f.license != "Apache-2.0" {
            return Err(TrackerDbError::UnexpectedLicense(f.license));
        }
        if f.trackers.len() > MAX_TRACKERS {
            return Err(TrackerDbError::TooManyTrackers(f.trackers.len()));
        }
        let mut seen = HashSet::new();
        for t in &f.trackers {
            validate(t)?;
            if !seen.insert(t.id.as_str()) {
                return Err(TrackerDbError::DuplicateId(t.id.clone()));
            }
        }
        let mut index: Vec<(String, usize)> = f
            .trackers
            .iter()
            .enumerate()
            .flat_map(|(i, t)| t.prefixes.iter().map(move |p| (p.clone(), i)))
            .collect();
        index.sort_unstable();
        index.dedup();
        Ok(TrackerDb {
            sigs: f.trackers,
            index,
        })
    }

    /// Sorted, unique ids of trackers having a prefix of any type name.
    ///
    /// O(names x slashes per name x log prefixes): each `/` of a name ends
    /// one candidate prefix, looked up in the sorted table.
    pub fn detect(&self, type_names: &[String]) -> Vec<String> {
        let mut hit = vec![false; self.sigs.len()];
        for name in type_names {
            let n = name.as_bytes();
            for (k, _) in n.iter().enumerate().filter(|&(_, &b)| b == b'/') {
                let cand = &n[..=k];
                let from = self.index.partition_point(|(p, _)| p.as_bytes() < cand);
                for (_, i) in self.index[from..]
                    .iter()
                    .take_while(|(p, _)| p.as_bytes() == cand)
                {
                    hit[*i] = true;
                }
            }
        }
        let mut ids: Vec<String> = self
            .sigs
            .iter()
            .zip(hit)
            .filter(|&(_, h)| h)
            .map(|(t, _)| t.id.clone())
            .collect();
        ids.sort();
        ids.dedup();
        ids
    }
}
