// SPDX-License-Identifier: Apache-2.0
//! Bounded, recursive ZIP walker. Treats the archive as hostile: uncompressed
//! sizes are counted while reading, and header values are only ever used to
//! *tighten* limits. The declared entry count is checked against the remaining
//! entry budget before the central directory is parsed, and every claimed
//! compressed size must lie inside the buffer (and their sum must fit in it)
//! before it is allowed to widen the ratio cap.

use std::io::{Cursor, Read};

use crate::hashset::{Sha256, sha256_reader};

/// Number of leading bytes kept in [`Entry::head`].
const HEAD_LEN: usize = 4096;
/// Minimum ratio-based cap: tiny entries that compress extremely well (a few
/// KB of text deflating to tens of bytes) must not trip `max_ratio`.
const RATIO_FLOOR: u64 = 1024 * 1024;
const ZIP_MAGIC: &[u8] = b"PK\x03\x04";
/// Longest entry name accepted; longer names are skipped (walk incomplete).
const MAX_NAME: usize = 1024;
/// Longest full `outer!/inner!/name` path accepted.
const MAX_PATH: usize = 4096;
/// Per-entry size cap inside nested archives (depth >= 2).
const NESTED_ENTRY_CAP: u64 = 32 * 1024 * 1024;
/// Entries the top-level archive may declare regardless of `max_entries`.
const TOP_LEVEL_ENTRY_CEILING: u64 = 0xFFFF;
/// Size of the fixed part of the classic end-of-central-directory record.
const EOCD_LEN: usize = 22;
/// Tail searched for end records: the record, a maximal comment and slack
/// beyond the zip crate's own window, so no candidate it may use is missed.
const EOCD_WINDOW: usize = EOCD_LEN + (1 << 16) + 1024;
const EOCD_MAGIC: &[u8] = b"PK\x05\x06";
const EOCD64_LOCATOR_MAGIC: &[u8] = b"PK\x06\x07";
const EOCD64_MAGIC: &[u8] = b"PK\x06\x06";
/// Signature and record-size field preceding a ZIP64 end record's body.
const EOCD64_OVERHEAD: u64 = 12;

/// Resource limits applied to a walk.
#[derive(Debug, Clone)]
pub struct Limits {
    /// Maximum archive nesting levels walked (the top-level archive is level 1).
    pub max_depth: u32,
    /// Maximum recorded entries across the whole walk.
    pub max_entries: u32,
    /// Maximum uncompressed bytes read across the whole walk.
    pub max_total_uncompressed: u64,
    /// Maximum uncompressed size of a single entry.
    pub max_entry_size: u64,
    /// Maximum uncompressed/compressed ratio of a single entry.
    pub max_ratio: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_depth: 3,
            max_entries: 10_000,
            max_total_uncompressed: 512 * 1024 * 1024,
            max_entry_size: 128 * 1024 * 1024,
            max_ratio: 100,
        }
    }
}

/// A fully read file entry.
#[derive(Debug, Clone)]
pub struct Entry {
    /// `outer.zip!/inner/a.apk!/classes.dex`.
    pub path: String,
    /// Actual uncompressed size (as read).
    pub size: u64,
    pub sha256: Sha256,
    /// First 4 KiB of the content.
    pub head: Vec<u8>,
}

/// Result of a walk.
#[derive(Debug, Clone, Default)]
pub struct Walk {
    pub entries: Vec<Entry>,
    /// True when any limit was hit or any entry/branch could not be read.
    pub incomplete: bool,
    /// True when the top-level archive repeats an entry name. The ZIP reader
    /// keeps only one of them, and Android may pick another, so callers must
    /// not trust name-based lookups (for example the manifest).
    pub top_level_duplicates: bool,
    /// Entries skipped because their name or path was too long. They are
    /// hashed (so known-malware lookups still work) but never visited or
    /// recursed into; `path` is truncated for display and `head` is empty.
    pub unrecorded: Vec<Entry>,
}

struct State<'a> {
    limits: &'a Limits,
    walk: Walk,
    total_read: u64,
    stop: bool,
}

/// Walk `bytes` as a ZIP named `name`, calling `visit` for every recorded
/// entry with its full contents. Never panics on malformed input.
pub fn walk_zip(
    bytes: &[u8],
    name: &str,
    limits: &Limits,
    visit: &mut dyn FnMut(&Entry, &[u8]),
) -> Walk {
    let mut st = State {
        limits,
        walk: Walk::default(),
        total_read: 0,
        stop: false,
    };
    walk_level(bytes, name, 1, &mut st, visit);
    st.walk
}

/// Longest prefix of `s` that fits in `n` bytes on a char boundary.
fn truncate_str(s: &str, n: usize) -> &str {
    let mut end = n.min(s.len());
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// First 256 bytes of `prefix!/name` followed by an ellipsis.
fn display_path(prefix: &str, name: &str) -> String {
    let mut d = String::with_capacity(264);
    for part in [prefix, "!/", name] {
        let room = 256 - d.len();
        d.push_str(truncate_str(part, room));
    }
    d.push('…');
    d
}

fn le_u16(b: &[u8], at: usize) -> Option<u64> {
    let v = b.get(at..at.checked_add(2)?)?;
    Some(u64::from(u16::from_le_bytes(v.try_into().ok()?)))
}

fn le_u32(b: &[u8], at: usize) -> Option<u64> {
    let v = b.get(at..at.checked_add(4)?)?;
    Some(u64::from(u32::from_le_bytes(v.try_into().ok()?)))
}

fn le_u64(b: &[u8], at: usize) -> Option<u64> {
    let v = b.get(at..at.checked_add(8)?)?;
    Some(u64::from_le_bytes(v.try_into().ok()?))
}

/// Largest entry count declared by any end record the zip crate could select.
///
/// The crate tries every classic end record in the tail (falling back to
/// earlier ones when a later one is inconsistent) and, for records that may be
/// ZIP64, any ZIP64 end record whose length abuts the locator. It then parses
/// exactly that many central-directory records, so taking the maximum over all
/// candidates bounds its work from above. Returns 0 when there is no candidate
/// (the crate then fails on its own).
fn declared_entry_count(bytes: &[u8]) -> u64 {
    let start = bytes.len().saturating_sub(EOCD_WINDOW);
    let mut max = 0u64;
    let mut locators = Vec::new();
    let tail = bytes.get(start..).unwrap_or_default();
    for (i, w) in tail.windows(4).enumerate() {
        if w != EOCD_MAGIC {
            continue;
        }
        let at = start + i;
        let on_disk = le_u16(bytes, at + 8).unwrap_or(0);
        let total = le_u16(bytes, at + 10).unwrap_or(0);
        let maybe_zip64 = on_disk == 0xFFFF
            || total == 0xFFFF
            || le_u32(bytes, at + 12).is_none_or(|v| v == 0xFFFF_FFFF)
            || le_u32(bytes, at + 16).is_none_or(|v| v == 0xFFFF_FFFF);
        match at.checked_sub(20) {
            // With a locator the crate takes the ZIP64 path and never uses
            // the 16-bit counts of this record (it moves to the next
            // candidate if the ZIP64 record is unusable).
            Some(loc) if maybe_zip64 && bytes.get(loc..loc + 4) == Some(EOCD64_LOCATOR_MAGIC) => {
                locators.push(loc as u64);
            }
            _ => max = max.max(on_disk).max(total),
        }
    }
    if locators.is_empty() {
        return max;
    }
    // The crate searches the whole range before a locator for a ZIP64 end
    // record whose declared length ends exactly at that locator.
    for (at, w) in bytes.windows(4).enumerate() {
        if w != EOCD64_MAGIC {
            continue;
        }
        let abuts = le_u64(bytes, at + 4)
            .and_then(|size| size.checked_add(EOCD64_OVERHEAD))
            .and_then(|len| len.checked_add(at as u64))
            .is_some_and(|end| locators.contains(&end));
        if abuts {
            let on_disk = le_u64(bytes, at + 24).unwrap_or(u64::MAX);
            let total = le_u64(bytes, at + 32).unwrap_or(u64::MAX);
            max = max.max(on_disk).max(total);
        }
    }
    max
}

fn walk_level(
    bytes: &[u8],
    prefix: &str,
    depth: u32,
    st: &mut State<'_>,
    visit: &mut dyn FnMut(&Entry, &[u8]),
) {
    // Parsing the central directory costs about 210 B of heap per record
    // before any entry is read. A nested archive is inflated data, so its
    // directory can be ~50x smaller in the input than in memory (N1: a
    // deflated 1 M-record directory is a 6.7 MB APK): refuse nested archives
    // that declare more entries than the walk may still record. The top-level
    // archive is the caller's own buffer (each record is >= 46 real bytes),
    // so it may exceed the budget (its first entries are still walked) up to
    // the ZIP32 maximum, which legitimate APKs never pass.
    let recorded = st.walk.entries.len() + st.walk.unrecorded.len();
    let mut budget = u64::from(st.limits.max_entries).saturating_sub(recorded as u64);
    if depth == 1 {
        budget = budget.max(TOP_LEVEL_ENTRY_CEILING);
    }
    if declared_entry_count(bytes) > budget {
        st.walk.incomplete = true;
        if depth == 1 {
            st.stop = true;
        }
        return;
    }
    let Ok(mut archive) = zip::ZipArchive::new(Cursor::new(bytes)) else {
        st.walk.incomplete = true;
        return;
    };
    if archive.has_duplicate_names() {
        st.walk.incomplete = true;
        if depth == 1 {
            st.walk.top_level_duplicates = true;
        }
    }
    let buffer_len = bytes.len() as u64;
    // Sum of the compressed sizes claimed so far in this archive.
    let mut claimed_total = 0u64;
    for i in 0..archive.len() {
        if st.stop {
            return;
        }
        let mut file = match archive.by_index(i) {
            Ok(f) => f,
            Err(_) => {
                // Encrypted, unsupported method, bad header...
                st.walk.incomplete = true;
                continue;
            }
        };
        if file.is_dir() {
            continue;
        }
        let recorded = st.walk.entries.len() + st.walk.unrecorded.len();
        if recorded as u64 >= u64::from(st.limits.max_entries) {
            st.walk.incomplete = true;
            st.stop = true;
            return;
        }
        // The claimed compressed size widens the ratio cap, so it must
        // describe bytes that exist: inside the buffer, and not shared with
        // other entries (their sum cannot exceed the buffer).
        let claimed = file.compressed_size();
        let in_bounds = file
            .data_start()
            .and_then(|start| start.checked_add(claimed))
            .is_some_and(|end| end <= buffer_len);
        if !in_bounds {
            st.walk.incomplete = true;
            continue;
        }
        claimed_total = claimed_total.saturating_add(claimed);
        if claimed_total > buffer_len {
            // Overlapping entries: nothing in this archive can be trusted.
            st.walk.incomplete = true;
            return;
        }
        let Ok(entry_name) = file.name() else {
            st.walk.incomplete = true;
            continue;
        };
        let too_long = entry_name.len() > MAX_NAME
            || prefix
                .len()
                .saturating_add(2)
                .saturating_add(entry_name.len())
                > MAX_PATH;
        let path = if too_long {
            display_path(prefix, &entry_name)
        } else {
            format!("{prefix}!/{entry_name}")
        };
        let remaining = st
            .limits
            .max_total_uncompressed
            .saturating_sub(st.total_read);
        let size_cap = if depth >= 2 {
            st.limits.max_entry_size.min(NESTED_ENTRY_CAP)
        } else {
            st.limits.max_entry_size
        };
        let cap = size_cap
            .min(
                file.compressed_size()
                    .max(1)
                    .saturating_mul(st.limits.max_ratio)
                    .max(RATIO_FLOOR),
            )
            .min(remaining);
        // The declared size is only a capacity hint, bounded by `cap`.
        let hint = usize::try_from(file.size().min(cap)).unwrap_or(0);
        let mut data = Vec::with_capacity(hint.saturating_add(1));
        let read = (&mut file)
            .take(cap.saturating_add(1))
            .read_to_end(&mut data);
        st.total_read = st.total_read.saturating_add(data.len() as u64);
        if read.is_err() {
            st.walk.incomplete = true;
            continue;
        }
        if data.len() as u64 > cap {
            st.walk.incomplete = true;
            if cap == remaining {
                // The total budget was the binding limit: stop the whole walk.
                st.stop = true;
                return;
            }
            continue;
        }
        drop(file);

        let Ok(sha256) = sha256_reader(&data[..]) else {
            st.walk.incomplete = true;
            continue;
        };
        if too_long {
            st.walk.incomplete = true;
            st.walk.unrecorded.push(Entry {
                path,
                size: data.len() as u64,
                sha256,
                head: Vec::new(),
            });
            continue;
        }
        let entry = Entry {
            path,
            size: data.len() as u64,
            sha256,
            head: data[..data.len().min(HEAD_LEN)].to_vec(),
        };
        visit(&entry, &data);
        let nested = data.starts_with(ZIP_MAGIC);
        let path = entry.path.clone();
        st.walk.entries.push(entry);
        if nested {
            if depth < st.limits.max_depth {
                walk_level(&data, &path, depth + 1, st, visit);
            } else {
                st.walk.incomplete = true;
            }
        }
    }
}
