// SPDX-License-Identifier: Apache-2.0
//! Bounded parser for binary `AndroidManifest.xml` (AXML).
//!
//! The input is attacker-controlled: every offset is bounds-checked and
//! nothing is allocated from declared counts.

use std::collections::BTreeSet;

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
/// Maximum distinct permissions kept.
const MAX_PERMISSIONS: usize = 1024;

/// Facts extracted from a binary manifest.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ManifestInfo {
    pub package: Option<String>,
    /// Sorted, deduplicated, non-empty (at most 1024 distinct).
    pub permissions: Vec<String>,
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

    fn get(&self, idx: u32) -> Option<String> {
        if idx >= self.count {
            return None;
        }
        let off_pos = self
            .offsets_start
            .checked_add((idx as usize).checked_mul(4)?)?;
        let rel = usize::try_from(u32_at(self.chunk, off_pos)?).ok()?;
        let pos = self.strings_start.checked_add(rel)?;
        if self.utf8 {
            self.get_utf8(pos)
        } else {
            self.get_utf16(pos)
        }
    }

    fn get_utf16(&self, pos: usize) -> Option<String> {
        let first = u16_at(self.chunk, pos)?;
        let (len, data) = if first & 0x8000 != 0 {
            let second = u16_at(self.chunk, pos.checked_add(2)?)?;
            (
                (usize::from(first & 0x7fff) << 16) | usize::from(second),
                pos + 4,
            )
        } else {
            (usize::from(first), pos + 2)
        };
        if len > MAX_STR {
            return None;
        }
        let bytes = self
            .chunk
            .get(data..data.checked_add(len.checked_mul(2)?)?)?;
        let units: Vec<u16> = bytes
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        String::from_utf16(&units).ok()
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

    fn get_utf8(&self, pos: usize) -> Option<String> {
        let (_chars, n1) = self.varint8(pos)?;
        let p2 = pos.checked_add(n1)?;
        let (blen, n2) = self.varint8(p2)?;
        let data = p2.checked_add(n2)?;
        if blen > MAX_STR {
            return None;
        }
        let bytes = self.chunk.get(data..data.checked_add(blen)?)?;
        std::str::from_utf8(bytes).ok().map(str::to_owned)
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Manifest,
    Permission,
}

fn element_kind(name: &str) -> Option<Kind> {
    match name {
        "manifest" => Some(Kind::Manifest),
        "uses-permission" | "uses-permission-sdk-23" => Some(Kind::Permission),
        _ => None,
    }
}

fn res_id(map: Option<&[u8]>, name_idx: u32) -> Option<u32> {
    let off = (name_idx as usize).checked_mul(4)?;
    u32_at(map?, off)
}

fn handle_start(
    chunk: &[u8],
    header_size: usize,
    pool: &StringPool<'_>,
    res_map: Option<&[u8]>,
    info: &mut ManifestInfo,
    perms: &mut BTreeSet<String>,
) -> Option<()> {
    let ext = header_size;
    let el_name = pool.get(u32_at(chunk, ext.checked_add(4)?)?)?;
    let kind = element_kind(&el_name)?;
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
        let attr_name = pool.get(name_idx).unwrap_or_default();
        let wanted = match kind {
            Kind::Manifest => attr_name == "package",
            Kind::Permission => {
                attr_name == "name" || res_id(res_map, name_idx) == Some(ANDROID_NAME_RES_ID)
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
        let Some(value) = pool.get(value_idx) else {
            continue;
        };
        match kind {
            Kind::Manifest => {
                if info.package.is_none() {
                    info.package = Some(value);
                }
            }
            Kind::Permission => {
                if !value.is_empty() && (perms.len() < MAX_PERMISSIONS || perms.contains(&value)) {
                    perms.insert(value);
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
        match ty {
            RES_STRING_POOL => {
                if pool.is_none() {
                    pool = StringPool::parse(chunk, hs);
                }
            }
            RES_XML_RESOURCE_MAP => res_map = chunk.get(hs..),
            RES_XML_START_ELEMENT if hs >= 16 => {
                if let Some(p) = pool.as_ref() {
                    let _ = handle_start(chunk, hs, p, res_map, &mut info, &mut perms);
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
    Some(info)
}
