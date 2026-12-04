// SPDX-License-Identifier: Apache-2.0
//! Bounded reader for the class descriptors of a DEX file (untrusted input).

const HEADER_SIZE: usize = 0x70;
const ENDIAN_CONSTANT: u32 = 0x1234_5678;
const MAX_TYPE_IDS: usize = 65535;
const MAX_NAME_BYTES: usize = 4096;
/// Cap on total decoded bytes; type_ids may all alias one string.
const MAX_OUTPUT_BYTES: usize = 16 * 1024 * 1024;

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

/// Reads one string_data_item; `None` for a malformed ULEB128,
/// `Some(None)` for an overlong or unterminated string.
fn read_string(b: &[u8], off: usize) -> Option<Option<String>> {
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
    Some(match window.iter().position(|&c| c == 0) {
        Some(n) if n <= MAX_NAME_BYTES => Some(String::from_utf8_lossy(&window[..n]).into_owned()),
        _ => None,
    })
}

/// Class descriptors (`"Lcom/foo/Bar;"`) in `type_ids` order.
///
/// Returns `None` for anything that is not a well-formed DEX 035..=041 file.
/// Overlong or unterminated names are skipped.
pub fn dex_type_names(bytes: &[u8]) -> Option<Vec<String>> {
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
    let mut out = Vec::with_capacity(type_n);
    let mut total = 0usize;
    for i in 0..type_n {
        let idx = usize::try_from(u32_at(b, type_off + i * 4)?).ok()?;
        if idx >= str_n {
            return None;
        }
        let data_off = usize::try_from(u32_at(b, str_off + idx * 4)?).ok()?;
        if let Some(name) = read_string(b, data_off)? {
            total = total.checked_add(name.len())?;
            if total > MAX_OUTPUT_BYTES {
                return None;
            }
            out.push(name);
        }
    }
    Some(out)
}
