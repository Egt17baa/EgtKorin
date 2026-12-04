// SPDX-License-Identifier: Apache-2.0
//! Bounded, recursive ZIP walker. Treats the archive as hostile: uncompressed
//! sizes are counted while reading, and header values are only ever used to
//! *tighten* limits. The declared entry count is checked against the remaining
//! entry budget before the central directory is parsed, and every claimed
//! compressed size must lie inside the buffer (and their sum must fit in it)
//! before it is allowed to widen the ratio cap.

use std::collections::{HashMap, HashSet};
use std::io::{Cursor, Read};

use crate::hashset::{Sha256, sha256_reader};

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
/// Size of the fixed part of the classic end-of-central-directory record.
const EOCD_LEN: usize = 22;
/// Tail searched for end records: the record, a maximal comment and slack
/// beyond the zip crate's own window, so no candidate it may use is missed.
const EOCD_WINDOW: usize = EOCD_LEN + (1 << 16) + 1024;
const EOCD_MAGIC: &[u8] = b"PK\x05\x06";
const EOCD64_LOCATOR_MAGIC: &[u8] = b"PK\x06\x07";
const EOCD64_LOCATOR_LEN: usize = 20;
const EOCD64_MAGIC: &[u8] = b"PK\x06\x06";
/// Fixed part of a ZIP64 end record, signature included.
const EOCD64_FIXED_LEN: usize = 56;
/// Signature and record-size field preceding a ZIP64 end record's body.
const EOCD64_OVERHEAD: u64 = 12;
/// Smallest `record_size` zip accepts in a ZIP64 end record.
const EOCD64_MIN_RECORD_SIZE: u64 = 44;
const CDFH_MAGIC: &[u8] = b"PK\x01\x02";
/// Smallest central-directory record (signature and fixed part).
const CDFH_MIN_LEN: u64 = 46;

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
    /// recursed into; `path` is truncated for display.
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

/// The fields of a ZIP64 end record that the bound needs.
struct Eocd64 {
    disk_with_cd: u64,
    total: u64,
    cd_size: u64,
    cd_offset: u64,
}

/// Parses the ZIP64 end record at `at` if zip 9.9 would accept it for a
/// locator at `locator` (the locator's own fields aside): its declared length
/// ends exactly at the locator, it is single-disk, and the declared records
/// fit between the directory offset and the record (zip rejects the record
/// otherwise, before reading any directory).
fn eocd64_at(bytes: &[u8], at: usize, locator: usize) -> Option<Eocd64> {
    if bytes.get(at..at.checked_add(4)?)? != EOCD64_MAGIC {
        return None;
    }
    bytes.get(at..at.checked_add(EOCD64_FIXED_LEN)?)?;
    let record_size = le_u64(bytes, at + 4)?;
    let end = record_size
        .checked_add(EOCD64_OVERHEAD)?
        .checked_add(at as u64)?;
    if record_size < EOCD64_MIN_RECORD_SIZE || end != locator as u64 {
        return None;
    }
    let r = Eocd64 {
        disk_with_cd: le_u32(bytes, at + 20)?,
        total: le_u64(bytes, at + 32)?,
        cd_size: le_u64(bytes, at + 40)?,
        cd_offset: le_u64(bytes, at + 48)?,
    };
    let single_disk = le_u32(bytes, at + 16)? == 0 && le_u64(bytes, at + 24)? == r.total;
    let room = r
        .total
        .saturating_mul(CDFH_MIN_LEN)
        .saturating_add(r.cd_offset);
    (single_disk && room <= at as u64).then_some(r)
}

/// For every locator position in `locators`, the largest entry count of any
/// acceptable ZIP64 end record ending there. One pass over the buffer with
/// O(1) lookups; at most one map entry per locator.
fn eocd64_counts_by_locator(bytes: &[u8], locators: &HashSet<u64>) -> HashMap<u64, u64> {
    let mut counts = HashMap::new();
    for (at, w) in bytes.windows(4).enumerate() {
        if w != EOCD64_MAGIC {
            continue;
        }
        let Some(end) = le_u64(bytes, at + 4)
            .and_then(|size| size.checked_add(EOCD64_OVERHEAD))
            .and_then(|len| len.checked_add(at as u64))
            .filter(|end| locators.contains(end))
        else {
            continue;
        };
        if let Some(r) = usize::try_from(end)
            .ok()
            .and_then(|loc| eocd64_at(bytes, at, loc))
        {
            let c = counts.entry(end).or_insert(0);
            *c = r.total.max(*c);
        }
    }
    counts
}

/// Upper bound on the central-directory records zip 9.9 parses for `bytes`.
///
/// Mirrors the crate's selection: classic end records are tried from the
/// last one backwards, skipping those it rejects outright. The first record
/// it accepts *whose directory ends exactly where the record starts* is
/// final (the crate never falls back past such a record), so earlier
/// candidates, including fake ones in stored data, are not consulted. Records
/// it might use and then fall back from all count. Each count is clamped by
/// the bytes that could hold its records (at least 46 each). Linear in
/// `bytes.len()`. Returns 0 when there is no candidate (the crate then
/// fails on its own).
fn nested_entry_bound(bytes: &[u8]) -> u64 {
    let len = bytes.len() as u64;
    let start = bytes.len().saturating_sub(EOCD_WINDOW);
    let tail = bytes.get(start..).unwrap_or_default();
    let candidates: Vec<usize> = tail
        .windows(4)
        .enumerate()
        .filter(|(_, w)| *w == EOCD_MAGIC)
        .map(|(i, _)| start + i)
        .collect();
    let locator_of = |at: usize| -> Option<usize> {
        let total = le_u16(bytes, at + 10)?;
        let cd_size = le_u32(bytes, at + 12)?;
        let cd_offset = le_u32(bytes, at + 16)?;
        let maybe_zip64 = total == 0xFFFF || cd_size == 0xFFFF_FFFF || cd_offset == 0xFFFF_FFFF;
        let loc = at.checked_sub(EOCD64_LOCATOR_LEN)?;
        (maybe_zip64 && bytes.get(loc..loc + 4) == Some(EOCD64_LOCATOR_MAGIC)).then_some(loc)
    };
    let mut by_locator: Option<HashMap<u64, u64>> = None;
    let mut max = 0u64;
    for &at in candidates.iter().rev() {
        let Some(comment_len) = le_u16(bytes, at + 20) else {
            continue;
        };
        if (at as u64) + EOCD_LEN as u64 + comment_len > len {
            continue;
        }
        if let Some(loc) = locator_of(at) {
            // ZIP64 path: the 16-bit counts of this record are never used.
            let (Some(disk_with_cd), Some(eocd64_offset), Some(disks)) = (
                le_u32(bytes, loc + 4),
                le_u64(bytes, loc + 8),
                le_u32(bytes, loc + 16),
            ) else {
                continue;
            };
            if eocd64_offset >= loc as u64 || disks > 1 {
                continue;
            }
            // The crate first tries the record where the locator points.
            let guess = usize::try_from(eocd64_offset)
                .ok()
                .and_then(|p| eocd64_at(bytes, p, loc))
                .filter(|r| r.disk_with_cd == disk_with_cd);
            if let Some(r) = guess {
                max = max.max(r.total);
                if r.cd_offset.checked_add(r.cd_size) == Some(eocd64_offset) {
                    return max;
                }
                continue;
            }
            // Otherwise any acceptable record ending at the locator.
            let counts = by_locator.get_or_insert_with(|| {
                let locators = candidates
                    .iter()
                    .filter_map(|&a| locator_of(a))
                    .map(|l| l as u64)
                    .collect();
                eocd64_counts_by_locator(bytes, &locators)
            });
            if let Some(&c) = counts.get(&(loc as u64)) {
                max = max.max(c);
            }
            continue;
        }
        let field = |off| le_u16(bytes, at + off).unwrap_or(u64::MAX);
        let (disk, cd_disk, on_disk, total) = (field(4), field(6), field(8), field(10));
        let (Some(cd_size), Some(cd_offset)) = (le_u32(bytes, at + 12), le_u32(bytes, at + 16))
        else {
            continue;
        };
        if disk != 0 || cd_disk != 0 || on_disk != total {
            continue;
        }
        if total == 0 {
            if cd_offset > at as u64 {
                continue;
            }
            return max;
        }
        if cd_offset >= at as u64 {
            continue;
        }
        // Records are read from at or after `cd_offset`, each >= 46 bytes.
        max = max.max(total.min((len - cd_offset) / CDFH_MIN_LEN));
        let abutting = (at as u64)
            .checked_sub(cd_size)
            .filter(|&s| s >= cd_offset && s + 4 <= at as u64)
            .and_then(|s| usize::try_from(s).ok());
        if abutting.is_some_and(|s| bytes.get(s..s + 4) == Some(CDFH_MAGIC)) {
            return max;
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
    // whose directory may exceed what the walk can still record. A fake end
    // record can at worst skip that nested archive (which is itself recorded
    // and hashed). The top level gets no pre-check: it is the caller's own
    // buffer, zip bounds its directory by the real bytes (>= 46 per record),
    // and its first `max_entries` entries are always walked.
    if depth >= 2 {
        let recorded = st.walk.entries.len() + st.walk.unrecorded.len();
        let budget = u64::from(st.limits.max_entries).saturating_sub(recorded as u64);
        if nested_entry_bound(bytes) > budget {
            st.walk.incomplete = true;
            return;
        }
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
            });
            continue;
        }
        let entry = Entry {
            path,
            size: data.len() as u64,
            sha256,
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
