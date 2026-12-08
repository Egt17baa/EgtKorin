// SPDX-License-Identifier: Apache-2.0
//! Bounded parser for binary `AndroidManifest.xml` (AXML).
//!
//! The input is attacker-controlled: every offset is bounds-checked and
//! nothing is allocated from declared counts.

use std::collections::{BTreeSet, HashSet};

const RES_XML: u16 = 0x0003;
const RES_STRING_POOL: u16 = 0x0001;
const RES_XML_START_ELEMENT: u16 = 0x0102;
const RES_XML_RESOURCE_MAP: u16 = 0x0180;
const UTF8_FLAG: u32 = 0x100;
const TYPE_STRING: u8 = 0x03;
const NO_VALUE: u32 = 0xFFFF_FFFF;
const ANDROID_NAME_RES_ID: u32 = 0x0101_0003;
const ATTR_MIN_SIZE: usize = 20;
/// Longest string (code units for UTF-16, bytes for UTF-8) that is decoded.
const MAX_STR: usize = 4096;
/// Budget for decoded attribute values per parse; each distinct value index
/// is charged its decoded length plus `VALUE_COST`. Parsing stops, keeping
/// what was found, when it is exhausted.
const MAX_DECODED: usize = 4 * 1024 * 1024;
const VALUE_COST: usize = 16;
/// Maximum distinct permissions kept.
const MAX_PERMISSIONS: usize = 1024;

/// Facts extracted from a binary manifest.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ManifestInfo {
    pub package: Option<String>,
    /// Sorted, deduplicated, non-empty (at most 1024 distinct).
    pub permissions: Vec<String>,
    /// Parsing stopped collecting early: the decode budget ran out, more than 1024 distinct
    /// permissions were declared, or a malformed chunk ended the walk. What was found is kept,
    /// but the list may be incomplete.
    pub truncated: bool,
}

fn u16_at(b: &[u8], off: usize) -> Option<u16> {
    let s = b.get(off..off.checked_add(2)?)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

fn u32_at(b: &[u8], off: usize) -> Option<u32> {
    let s = b.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

struct StringPool<'a> {
    chunk: &'a [u8],
    count: u32,
    utf8: bool,
    offsets_start: usize,
    strings_start: usize,
}

impl<'a> StringPool<'a> {
    fn parse(chunk: &'a [u8], header_size: usize) -> Option<Self> {
        if header_size < 28 {
            return None;
        }
        let count = u32_at(chunk, 8)?;
        let flags = u32_at(chunk, 16)?;
        let strings_start = usize::try_from(u32_at(chunk, 20)?).ok()?;
        Some(StringPool {
            chunk,
            count,
            utf8: flags & UTF8_FLAG != 0,
            offsets_start: header_size,
            strings_start,
        })
    }

    /// Absolute position of string `idx` in the chunk.
    fn locate(&self, idx: u32) -> Option<usize> {
        if idx >= self.count {
            return None;
        }
        let off_pos = self
            .offsets_start
            .checked_add((idx as usize).checked_mul(4)?)?;
        let rel = usize::try_from(u32_at(self.chunk, off_pos)?).ok()?;
        self.strings_start.checked_add(rel)
    }

    /// Raw bytes of the UTF-16 string at `pos` (two bytes per unit).
    fn raw_utf16(&self, pos: usize) -> Option<&'a [u8]> {
        let first = u16_at(self.chunk, pos)?;
        let (len, data) = if first & 0x8000 != 0 {
            let second = u16_at(self.chunk, pos.checked_add(2)?)?;
            (
                (usize::from(first & 0x7fff) << 16) | usize::from(second),
                pos.checked_add(4)?,
            )
        } else {
            (usize::from(first), pos.checked_add(2)?)
        };
        if len > MAX_STR {
            return None;
        }
        self.chunk.get(data..data.checked_add(len.checked_mul(2)?)?)
    }

    fn varint8(&self, pos: usize) -> Option<(usize, usize)> {
        let b0 = *self.chunk.get(pos)?;
        if b0 & 0x80 != 0 {
            let b1 = *self.chunk.get(pos.checked_add(1)?)?;
            Some(((usize::from(b0 & 0x7f) << 8) | usize::from(b1), 2))
        } else {
            Some((usize::from(b0), 1))
        }
    }

    /// Raw bytes of the UTF-8 string at `pos`.
    fn raw_utf8(&self, pos: usize) -> Option<&'a [u8]> {
        let (_chars, n1) = self.varint8(pos)?;
        let p2 = pos.checked_add(n1)?;
        let (blen, n2) = self.varint8(p2)?;
        let data = p2.checked_add(n2)?;
        if blen > MAX_STR {
            return None;
        }
        self.chunk.get(data..data.checked_add(blen)?)
    }

    /// Decodes string `idx`. Only call this for values that are kept.
    fn get(&self, idx: u32) -> Option<String> {
        let pos = self.locate(idx)?;
        if self.utf8 {
            std::str::from_utf8(self.raw_utf8(pos)?)
                .ok()
                .map(str::to_owned)
        } else {
            let (pairs, _) = self.raw_utf16(pos)?.as_chunks::<2>();
            let units: Vec<u16> = pairs.iter().map(|c| u16::from_le_bytes(*c)).collect();
            String::from_utf16(&units).ok()
        }
    }

    /// True when string `idx` equals the ASCII bytes `want`, compared in
    /// place without allocating (cost is bounded by `want.len()`).
    fn eq_ascii(&self, idx: u32, want: &[u8]) -> bool {
        let Some(pos) = self.locate(idx) else {
            return false;
        };
        if self.utf8 {
            self.raw_utf8(pos).is_some_and(|raw| raw == want)
        } else {
            self.raw_utf16(pos).is_some_and(|raw| {
                raw.len() == want.len() * 2
                    && raw
                        .as_chunks::<2>()
                        .0
                        .iter()
                        .zip(want)
                        .all(|(&[lo, hi], &w)| lo == w && hi == 0)
            })
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Kind {
    Manifest,
    Permission,
}

fn element_kind(pool: &StringPool<'_>, idx: u32) -> Option<Kind> {
    if pool.eq_ascii(idx, b"manifest") {
        Some(Kind::Manifest)
    } else if pool.eq_ascii(idx, b"uses-permission")
        || pool.eq_ascii(idx, b"uses-permission-sdk-23")
    {
        Some(Kind::Permission)
    } else {
        None
    }
}

fn res_id(map: Option<&[u8]>, name_idx: u32) -> Option<u32> {
    let off = (name_idx as usize).checked_mul(4)?;
    u32_at(map?, off)
}

/// Tracks value string indices already decoded and the decode budget spent.
#[derive(Default)]
struct Decoded {
    seen: HashSet<(Kind, u32)>,
    spent: usize,
}

impl Decoded {
    fn exhausted(&self) -> bool {
        self.spent > MAX_DECODED
    }
}

fn handle_start(
    chunk: &[u8],
    header_size: usize,
    pool: &StringPool<'_>,
    res_map: Option<&[u8]>,
    info: &mut ManifestInfo,
    perms: &mut BTreeSet<String>,
    dec: &mut Decoded,
) -> Option<()> {
    let ext = header_size;
    let kind = element_kind(pool, u32_at(chunk, ext.checked_add(4)?)?)?;
    let attr_start = usize::from(u16_at(chunk, ext.checked_add(8)?)?);
    let attr_size = usize::from(u16_at(chunk, ext.checked_add(10)?)?);
    let attr_count = usize::from(u16_at(chunk, ext.checked_add(12)?)?);
    if attr_size < ATTR_MIN_SIZE {
        return None;
    }
    let base = ext.checked_add(attr_start)?;
    for i in 0..attr_count {
        let a = match i.checked_mul(attr_size).and_then(|o| base.checked_add(o)) {
            Some(a) if a.checked_add(ATTR_MIN_SIZE)? <= chunk.len() => a,
            _ => break,
        };
        let name_idx = u32_at(chunk, a + 4)?;
        let raw = u32_at(chunk, a + 8)?;
        let data_type = *chunk.get(a + 15)?;
        let data = u32_at(chunk, a + 16)?;
        let wanted = match kind {
            Kind::Manifest => pool.eq_ascii(name_idx, b"package"),
            Kind::Permission => {
                pool.eq_ascii(name_idx, b"name")
                    || res_id(res_map, name_idx) == Some(ANDROID_NAME_RES_ID)
            }
        };
        if !wanted {
            continue;
        }
        // When dataType is 0x03 and the data index is invalid there is no
        // rawValue fallback: the attribute is skipped.
        let value_idx = if data_type == TYPE_STRING {
            data
        } else if raw != NO_VALUE {
            raw
        } else {
            continue;
        };
        if dec.exhausted() {
            info.truncated = true;
            return None;
        }
        // A repeated value index yields the same string: skip it undecoded.
        if !dec.seen.insert((kind, value_idx)) {
            continue;
        }
        dec.spent = dec.spent.saturating_add(VALUE_COST);
        let Some(value) = pool.get(value_idx) else {
            continue;
        };
        dec.spent = dec.spent.saturating_add(value.len());
        match kind {
            Kind::Manifest => {
                if info.package.is_none() {
                    info.package = Some(value);
                }
            }
            Kind::Permission if value.is_empty() => {}
            Kind::Permission => {
                if perms.len() < MAX_PERMISSIONS || perms.contains(&value) {
                    perms.insert(value);
                } else {
                    info.truncated = true;
                }
            }
        }
    }
    Some(())
}

/// Parse a binary AndroidManifest. Returns `None` when the buffer is not a
/// valid AXML file header, or when parsing stopped early with nothing found.
pub fn parse_axml(bytes: &[u8]) -> Option<ManifestInfo> {
    if u16_at(bytes, 0)? != RES_XML {
        return None;
    }
    let file_header = usize::from(u16_at(bytes, 2)?);
    let total = usize::try_from(u32_at(bytes, 4)?).ok()?;
    if file_header < 8 || total > bytes.len() || total < file_header {
        return None;
    }
    let buf = &bytes[..total];

    let mut info = ManifestInfo::default();
    let mut perms = BTreeSet::new();
    let mut pool: Option<StringPool<'_>> = None;
    let mut res_map: Option<&[u8]> = None;
    let mut dec = Decoded::default();
    let mut pos = file_header;
    let mut clean = true;

    while pos < total {
        let (Some(ty), Some(hs), Some(sz)) =
            (u16_at(buf, pos), u16_at(buf, pos + 2), u32_at(buf, pos + 4))
        else {
            clean = false;
            break;
        };
        let hs = usize::from(hs);
        let end = usize::try_from(sz)
            .ok()
            .filter(|&s| s >= 8)
            .and_then(|s| pos.checked_add(s))
            .filter(|&e| e <= total);
        let Some(end) = end else {
            clean = false;
            break;
        };
        let chunk = &buf[pos..end];
        if hs < 8 || hs > chunk.len() {
            clean = false;
            break;
        }
        if dec.exhausted() {
            info.truncated = true;
            break; // stop collecting, keep what was found
        }
        match ty {
            RES_STRING_POOL => {
                if pool.is_none() {
                    pool = StringPool::parse(chunk, hs);
                }
            }
            RES_XML_RESOURCE_MAP => res_map = chunk.get(hs..),
            RES_XML_START_ELEMENT if hs >= 16 => {
                if let Some(p) = pool.as_ref() {
                    let _ = handle_start(chunk, hs, p, res_map, &mut info, &mut perms, &mut dec);
                }
            }
            _ => {}
        }
        pos = end;
    }

    info.permissions = perms.into_iter().collect();
    if !clean && info.package.is_none() && info.permissions.is_empty() {
        return None;
    }
    // A malformed chunk stopped the walk: whatever followed it was never seen.
    info.truncated |= !clean;
    Some(info)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Builds a string-pool chunk from pre-encoded string records.
    fn pool_chunk(utf8: bool, records: &[Vec<u8>]) -> Vec<u8> {
        let strings_start = 28 + 4 * records.len();
        let mut data = Vec::new();
        let mut offs = Vec::new();
        for r in records {
            offs.push(data.len() as u32);
            data.extend_from_slice(r);
        }
        let mut c = Vec::new();
        c.extend_from_slice(&1u16.to_le_bytes());
        c.extend_from_slice(&28u16.to_le_bytes());
        c.extend_from_slice(&((strings_start + data.len()) as u32).to_le_bytes());
        c.extend_from_slice(&(records.len() as u32).to_le_bytes());
        c.extend_from_slice(&0u32.to_le_bytes());
        c.extend_from_slice(&(if utf8 { UTF8_FLAG } else { 0 }).to_le_bytes());
        c.extend_from_slice(&(strings_start as u32).to_le_bytes());
        c.extend_from_slice(&0u32.to_le_bytes());
        for o in offs {
            c.extend_from_slice(&o.to_le_bytes());
        }
        c.extend_from_slice(&data);
        c
    }

    fn utf8_rec(s: &str, long_form: bool) -> Vec<u8> {
        let n = s.len();
        let mut r = Vec::new();
        for _ in 0..2 {
            // char count, then byte count
            if long_form {
                r.push(0x80 | (n >> 8) as u8);
            }
            r.push((n & 0xff) as u8);
        }
        r.extend_from_slice(s.as_bytes());
        r.push(0);
        r
    }

    fn utf16_rec(units: &[u16], long_form: bool) -> Vec<u8> {
        let mut r = Vec::new();
        if long_form {
            r.extend_from_slice(&(0x8000u16 | (units.len() >> 16) as u16).to_le_bytes());
            r.extend_from_slice(&(units.len() as u16).to_le_bytes());
        } else {
            r.extend_from_slice(&(units.len() as u16).to_le_bytes());
        }
        for u in units {
            r.extend_from_slice(&u.to_le_bytes());
        }
        r.extend_from_slice(&0u16.to_le_bytes());
        r
    }

    #[test]
    fn eq_ascii_utf8() {
        for long_form in [false, true] {
            let chunk = pool_chunk(
                true,
                &[
                    utf8_rec("name", long_form),
                    utf8_rec("names", long_form),
                    utf8_rec("héllo", long_form),
                ],
            );
            let pool = StringPool::parse(&chunk, 28).unwrap();
            assert!(pool.eq_ascii(0, b"name"));
            assert!(!pool.eq_ascii(1, b"name"));
            assert!(!pool.eq_ascii(2, b"hello"));
            assert!(!pool.eq_ascii(0, b"nam"));
            assert!(!pool.eq_ascii(9, b"name"));
            assert_eq!(pool.get(0).as_deref(), Some("name"));
        }
    }

    #[test]
    fn eq_ascii_utf16_short_and_0x8000_prefix() {
        let name: Vec<u16> = "name".encode_utf16().collect();
        let wide: Vec<u16> = vec![u16::from(b'n') | 0x0100, 97, 109, 101];
        for long_form in [false, true] {
            let chunk = pool_chunk(
                false,
                &[
                    utf16_rec(&name, long_form),
                    utf16_rec(&wide, long_form),
                    utf16_rec(&name[..3], long_form),
                ],
            );
            let pool = StringPool::parse(&chunk, 28).unwrap();
            assert!(pool.eq_ascii(0, b"name"), "long_form={long_form}");
            // A unit with a non-zero high byte never matches an ASCII byte.
            assert!(!pool.eq_ascii(1, b"name"));
            assert!(!pool.eq_ascii(2, b"name"));
            assert!(pool.eq_ascii(2, b"nam"));
            assert!(!pool.eq_ascii(7, b"name"));
            assert_eq!(pool.get(0).as_deref(), Some("name"));
        }
    }
}
