// SPDX-License-Identifier: Apache-2.0
//! Project-owned tracker SDK signature list matched against DEX descriptors.

use serde::Deserialize;
use std::collections::HashSet;

const CATEGORIES: [&str; 4] = ["ads", "analytics", "crash", "marketing"];

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrackerSig {
    pub id: String,
    pub name: String,
    pub category: String,
    /// Descriptor prefixes such as `"Lcom/facebook/ads/"`.
    pub prefixes: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    format: u32,
    license: String,
    trackers: Vec<TrackerSig>,
}

#[derive(Debug, Clone)]
pub struct TrackerDb {
    sigs: Vec<TrackerSig>,
}

fn validate(t: &TrackerSig) -> Result<(), String> {
    let id = &t.id;
    if id.is_empty()
        || !id
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
    {
        return Err(format!("invalid id {id:?}"));
    }
    if t.name.is_empty() {
        return Err(format!("{id}: empty name"));
    }
    if !CATEGORIES.contains(&t.category.as_str()) {
        return Err(format!("{id}: unknown category {:?}", t.category));
    }
    if t.prefixes.is_empty() {
        return Err(format!("{id}: no prefixes"));
    }
    for p in &t.prefixes {
        if !(p.len() >= 3 && p.is_ascii() && p.starts_with('L') && p.ends_with('/')) {
            return Err(format!("{id}: invalid prefix {p:?}"));
        }
    }
    Ok(())
}

impl TrackerDb {
    pub fn from_json(s: &str) -> Result<TrackerDb, String> {
        let f: File = serde_json::from_str(s).map_err(|e| e.to_string())?;
        if f.format != 1 {
            return Err(format!("unsupported format {}", f.format));
        }
        if f.license != "Apache-2.0" {
            return Err(format!("unexpected license {:?}", f.license));
        }
        let mut seen = HashSet::new();
        for t in &f.trackers {
            validate(t)?;
            if !seen.insert(t.id.as_str()) {
                return Err(format!("duplicate id {:?}", t.id));
            }
        }
        Ok(TrackerDb { sigs: f.trackers })
    }

    /// Sorted, unique ids of trackers having a prefix of any type name.
    pub fn detect(&self, type_names: &[String]) -> Vec<String> {
        let mut ids: Vec<String> = self
            .sigs
            .iter()
            .filter(|t| {
                t.prefixes.iter().any(|p| {
                    type_names
                        .iter()
                        .any(|n| n.as_bytes().starts_with(p.as_bytes()))
                })
            })
            .map(|t| t.id.clone())
            .collect();
        ids.sort();
        ids.dedup();
        ids
    }
}
