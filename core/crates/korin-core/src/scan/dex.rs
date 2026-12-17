// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
//! Bounded reader for the class descriptors of a DEX file (untrusted input).

const HEADER_SIZE: usize = 0x70;
const ENDIAN_CONSTANT: u32 = 0x1234_5678;
const MAX_TYPE_IDS: usize = 65535;
const MAX_NAME_BYTES: usize = 4096;
/// Cap on total decoded bytes; type_ids may all alias one string.
const MAX_OUTPUT_BYTES: usize = 16 * 1024 * 1024;
/// Floor and ceiling of the string-scan budget (bytes inspected by
/// `read_string`); the budget is `2 * file_size` clamped to this range.
const MIN_SCAN_BUDGET: usize = 1024 * 1024;
const MAX_SCAN_BUDGET: usize = 32 * 1024 * 1024;

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    let s = b.get(at..at.checked_add(4)?)?;
    Some(u32::from_le_bytes(s.try_into().ok()?))
}

fn valid_magic(b: &[u8]) -> bool {
    match b.get(..8) {
        Some(m) => {
            m.starts_with(b"dex\n")
                && m[7] == 0
                && m[4..7].iter().all(u8::is_ascii_digit)
                && m[4..7] >= b"035"[..]
                && m[4..7] <= b"041"[..]
        }
        None => false,
    }
}

/// Returns `(offset, count)` of a u32 table after checking it fits in `b`.
fn table(b: &[u8], size_at: usize) -> Option<(usize, usize)> {
    let size = usize::try_from(u32_at(b, size_at)?).ok()?;
    let off = usize::try_from(u32_at(b, size_at + 4)?).ok()?;
    let end = size.checked_mul(4)?.checked_add(off)?;
    (end <= b.len()).then_some((off, size))
}

/// Reads one string_data_item; `None` for a malformed ULEB128 or when the
/// scan budget is exhausted, `Some(None)` for an overlong or unterminated
/// string. Every byte inspected is charged to `budget`.
fn read_string(b: &[u8], off: usize, budget: &mut usize) -> Option<Option<String>> {
    // The ULEB128 utf16_size value is deliberately skipped; only its length matters.
    let mut p = off;
    let mut terminated = false;
    for _ in 0..5 {
        let byte = *b.get(p)?;
        p += 1;
        if byte & 0x80 == 0 {
            terminated = true;
            break;
        }
    }
    if !terminated {
        return None;
    }
    let rest = b.get(p..)?;
    let window = &rest[..rest.len().min(MAX_NAME_BYTES + 1)];
    let nul = window.iter().position(|&c| c == 0);
    *budget = budget.checked_sub(nul.map_or(window.len(), |n| n + 1).max(1))?;
    Some(match nul {
        Some(n) if n <= MAX_NAME_BYTES => Some(String::from_utf8_lossy(&window[..n]).into_owned()),
        _ => None,
    })
}

/// The class descriptors of a DEX file, and whether some were not read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DexTypes {
    /// Class descriptors (`"Lcom/foo/Bar;"`) in `type_ids` order.
    pub names: Vec<String>,
    /// Some descriptor was longer than 4096 bytes or unterminated and is not
    /// in [`Self::names`]: the list is incomplete (audit M2).
    pub skipped: bool,
}

/// Class descriptors in `type_ids` order, only when every one was read:
/// `None` also when one was skipped (see [`dex_types`]), so a partial list is
/// never taken for the whole.
pub fn dex_type_names(bytes: &[u8]) -> Option<Vec<String>> {
    dex_types(bytes).filter(|t| !t.skipped).map(|t| t.names)
}

/// Class descriptors (`"Lcom/foo/Bar;"`) in `type_ids` order.
///
/// Returns `None` for anything that is not a well-formed DEX 035..=041 file,
/// for unsorted or duplicate `type_ids`, and when the string-scan budget
/// (`2 * file_size`, 1..=32 MiB) is exceeded.
/// Overlong or unterminated names are left out and reported in
/// [`DexTypes::skipped`].
pub fn dex_types(bytes: &[u8]) -> Option<DexTypes> {
    if !valid_magic(bytes) || bytes.len() < HEADER_SIZE {
        return None;
    }
    if u32_at(bytes, 0x24)? != HEADER_SIZE as u32 || u32_at(bytes, 0x28)? != ENDIAN_CONSTANT {
        return None;
    }
    let file_size = usize::try_from(u32_at(bytes, 0x20)?).ok()?;
    if file_size > bytes.len() || file_size < HEADER_SIZE {
        return None;
    }
    let b = &bytes[..file_size];
    let (str_off, str_n) = table(b, 0x38)?;
    let (type_off, type_n) = table(b, 0x40)?;
    if type_n > MAX_TYPE_IDS {
        return None;
    }
    let mut budget = file_size
        .saturating_mul(2)
        .clamp(MIN_SCAN_BUDGET, MAX_SCAN_BUDGET);
    let mut out = Vec::with_capacity(type_n);
    let mut total = 0usize;
    let mut prev: Option<usize> = None;
    let mut skipped = false;
    for i in 0..type_n {
        let idx = usize::try_from(u32_at(b, type_off + i * 4)?).ok()?;
        // The spec requires type_ids sorted by strictly increasing descriptor
        // index, which makes aliasing one string many times impossible.
        if idx >= str_n || prev.is_some_and(|p| idx <= p) {
            return None;
        }
        prev = Some(idx);
        let data_off = usize::try_from(u32_at(b, str_off + idx * 4)?).ok()?;
        if let Some(name) = read_string(b, data_off, &mut budget)? {
            total = total.checked_add(name.len())?;
            if total > MAX_OUTPUT_BYTES {
                return None;
            }
            out.push(name);
        } else {
            skipped = true;
        }
    }
    Some(DexTypes {
        names: out,
        skipped,
    })
}
