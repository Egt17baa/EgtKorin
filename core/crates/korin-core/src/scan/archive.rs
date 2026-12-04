// SPDX-License-Identifier: Apache-2.0
//! Bounded, recursive ZIP walker. Treats the archive as hostile: sizes are
//! counted while reading, never trusted from headers.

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

fn walk_level(
    bytes: &[u8],
    prefix: &str,
    depth: u32,
    st: &mut State<'_>,
    visit: &mut dyn FnMut(&Entry, &[u8]),
) {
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
        if st.walk.entries.len() as u64 >= u64::from(st.limits.max_entries) {
            st.walk.incomplete = true;
            st.stop = true;
            return;
        }
        let Ok(entry_name) = file.name() else {
            st.walk.incomplete = true;
            continue;
        };
        if entry_name.len() > MAX_NAME
            || prefix
                .len()
                .saturating_add(2)
                .saturating_add(entry_name.len())
                > MAX_PATH
        {
            st.walk.incomplete = true;
            continue;
        }
        let path = format!("{prefix}!/{entry_name}");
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
