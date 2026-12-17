// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
#![no_main]
use libfuzzer_sys::fuzz_target;

fn u16_at(b: &[u8], at: usize) -> Option<usize> {
    Some(usize::from(u16::from_le_bytes(
        b.get(at..at.checked_add(2)?)?.try_into().ok()?,
    )))
}

fn u32_at(b: &[u8], at: usize) -> Option<usize> {
    usize::try_from(u32::from_le_bytes(
        b.get(at..at.checked_add(4)?)?.try_into().ok()?,
    ))
    .ok()
}

/// Whether some start element the parser walks over has attributes that
/// cannot all be read: an `attributeSize` under 20, or an attribute that
/// does not fit in its chunk (audit F1). Walks the chunks as `parse_axml`
/// does, stopping where it stops on a malformed chunk.
fn has_unreadable_attributes(data: &[u8]) -> bool {
    let (Some(header), Some(total)) = (u16_at(data, 2), u32_at(data, 4)) else {
        return false;
    };
    let total = total.min(data.len());
    let mut pos = header;
    while pos < total {
        let (Some(ty), Some(hs), Some(sz)) = (
            u16_at(data, pos),
            u16_at(data, pos + 2),
            u32_at(data, pos + 4),
        ) else {
            return false;
        };
        let Some(end) = pos.checked_add(sz).filter(|&e| sz >= 8 && e <= total) else {
            return false;
        };
        let chunk = &data[pos..end];
        if hs < 8 || hs > chunk.len() {
            return false;
        }
        if ty == 0x0102 && hs >= 16 {
            let geometry = (
                u16_at(chunk, hs + 8),
                u16_at(chunk, hs + 10),
                u16_at(chunk, hs + 12),
            );
            let unreadable = match geometry {
                (Some(start), Some(size), Some(count)) => {
                    size < 20 || (count > 0 && hs + start + (count - 1) * size + 20 > chunk.len())
                }
                _ => true,
            };
            if unreadable {
                return true;
            }
        }
        pos = end;
    }
    false
}

/// Review N1 (fix round 4): whether the chunks the parser walks over
/// differ from the canonical layout (an 8-byte file header, one string pool
/// first with a 28-byte header, at most one resource map right after it
/// with an 8-byte header, then only XML nodes 0x0100..=0x0104 with 16-byte
/// headers). Says nothing of which pool or map anyone picks: any such
/// layout must leave the manifest truncated.
fn has_non_canonical_layout(data: &[u8]) -> bool {
    let (Some(header), Some(total)) = (u16_at(data, 2), u32_at(data, 4)) else {
        return false;
    };
    let total = total.min(data.len());
    let mut odd = header != 8;
    let mut pos = header;
    let mut index = 0;
    while pos < total {
        let (Some(ty), Some(hs), Some(sz)) = (
            u16_at(data, pos),
            u16_at(data, pos + 2),
            u32_at(data, pos + 4),
        ) else {
            break;
        };
        let Some(end) = pos.checked_add(sz).filter(|&e| sz >= 8 && e <= total) else {
            break;
        };
        if hs < 8 || hs > sz {
            break;
        }
        odd |= match ty {
            0x0001 => index != 0 || hs != 28,
            0x0180 => index != 1 || hs != 8,
            0x0100..=0x0104 => index == 0 || hs != 16,
            _ => true,
        };
        index += 1;
        pos = end;
    }
    odd
}

/// Decodes strict UTF-8 by hand (no overlong form, no surrogate, nothing
/// past U+10FFFF, no NUL) into UTF-16 code units (review S1).
fn strict_utf8(b: &[u8]) -> Option<Vec<u16>> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        let (n, lo, hi, init) = match c {
            0x01..=0x7f => (0, 0x80, 0xbf, u32::from(c)),
            0xc2..=0xdf => (1, 0x80, 0xbf, u32::from(c & 0x1f)),
            0xe0 => (2, 0xa0, 0xbf, 0),
            0xe1..=0xec | 0xee..=0xef => (2, 0x80, 0xbf, u32::from(c & 0x0f)),
            0xed => (2, 0x80, 0x9f, 0x0d),
            0xf0 => (3, 0x90, 0xbf, 0),
            0xf1..=0xf3 => (3, 0x80, 0xbf, u32::from(c & 0x07)),
            0xf4 => (3, 0x80, 0x8f, 4),
            _ => return None,
        };
        let mut v = init;
        for k in 0..n {
            let t = *b.get(i + 1 + k)?;
            let (l, h) = if k == 0 { (lo, hi) } else { (0x80, 0xbf) };
            if t < l || t > h {
                return None;
            }
            v = (v << 6) | u32::from(t & 0x3f);
        }
        if v >= 0x1_0000 {
            let w = v - 0x1_0000;
            out.push(0xd800 | (w >> 10) as u16);
            out.push(0xdc00 | (w & 0x3ff) as u16);
        } else {
            out.push(v as u16);
        }
        i += 1 + n;
    }
    Some(out)
}

/// A canonical pool, read by itself (review S1): its strings as UTF-16
/// units, or `None` when the pool or any string is not in the exact form
/// aapt2 writes. Offsets end where strings start, strings end where styles
/// start (or at the chunk end without styles), minimal length prefixes,
/// the terminator at the declared length, no NUL inside, strict UTF-8 with
/// a matching UTF-16 length, UTF-16 at even offsets with paired
/// surrogates, and the strings' bytes no more than the string data.
fn strict_pool(pool: &[u8]) -> Option<Vec<Vec<u16>>> {
    let hs = u16_at(pool, 2)?;
    let (count, styles) = (u32_at(pool, 8)?, u32_at(pool, 12)?);
    let utf8 = u32_at(pool, 16)? & 0x100 != 0;
    let (ss, st) = (u32_at(pool, 20)?, u32_at(pool, 24)?);
    if count == 0 {
        return (styles == 0).then(Vec::new);
    }
    let end = if styles == 0 {
        (st == 0).then_some(pool.len())?
    } else {
        st
    };
    if ss != hs.checked_add(count.checked_add(styles)?.checked_mul(4)?)?
        || end <= ss
        || end > pool.len()
    {
        return None;
    }
    let data = &pool[ss..end];
    let mut spent = 0usize;
    let mut out = Vec::new();
    for i in 0..count {
        let at = u32_at(pool, hs + 4 * i)?;
        let (units, size) = if utf8 {
            let len8 = |p: usize| -> Option<(usize, usize)> {
                let b0 = *data.get(p)?;
                if b0 < 0x80 {
                    Some((usize::from(b0), 1))
                } else {
                    let v = (usize::from(b0 & 0x7f) << 8) | usize::from(*data.get(p + 1)?);
                    (v >= 0x80).then_some((v, 2))
                }
            };
            let (n16, a) = len8(at)?;
            let (n8, b) = len8(at + a)?;
            let s = at + a + b;
            let bytes = data.get(s..s + n8)?;
            if data.get(s + n8) != Some(&0) {
                return None;
            }
            let units = strict_utf8(bytes)?;
            if units.len() != n16 {
                return None;
            }
            (units, a + b + n8 + 1)
        } else {
            if at % 2 == 1 {
                return None;
            }
            let u = |p: usize| u16_at(data, p);
            let f = u(at)?;
            let (n, a) = if f < 0x8000 {
                (f, 2)
            } else {
                let n = ((f & 0x7fff) << 16) | u(at + 2)?;
                if n < 0x8000 {
                    return None;
                }
                (n, 4)
            };
            let units: Vec<u16> = (0..n)
                .map(|k| u(at + a + 2 * k).map(|v| v as u16))
                .collect::<Option<_>>()?;
            if u(at + a + 2 * n)? != 0 || units.contains(&0) {
                return None;
            }
            let mut k = 0;
            while k < n {
                match units[k] {
                    0xd800..=0xdbff if matches!(units.get(k + 1), Some(0xdc00..=0xdfff)) => k += 2,
                    0xd800..=0xdfff => return None,
                    _ => k += 1,
                }
            }
            (units, a + 2 * n + 2)
        };
        spent += size;
        if spent > data.len() {
            return None;
        }
        out.push(units);
    }
    Some(out)
}

/// Whether string `idx` of the strictly read pool is the ASCII `want`.
fn pool_eq(pool: &[Vec<u16>], idx: usize, want: &[u8]) -> bool {
    pool.get(idx)
        .is_some_and(|s| s.iter().copied().eq(want.iter().map(|&b| u16::from(b))))
}

/// Review S1: in a canonical layout, whether the pool is not canonical or
/// a start element or namespace node names a string the pool does not have
/// (element namespace and name; attribute namespace, name, raw value and
/// string value; namespace prefix and URI; `0xFFFFFFFF` allowed where
/// Android allows none). Walks the chunks as `has_non_canonical_layout`.
fn has_non_canonical_strings(data: &[u8]) -> bool {
    const NONE: usize = 0xFFFF_FFFF;
    let Some(total) = u32_at(data, 4) else {
        return false;
    };
    let total = total.min(data.len());
    let mut pos = 8;
    let mut count = None;
    while pos < total {
        let (Some(ty), Some(hs), Some(sz)) = (
            u16_at(data, pos),
            u16_at(data, pos + 2),
            u32_at(data, pos + 4),
        ) else {
            break;
        };
        let Some(end) = pos.checked_add(sz).filter(|&e| sz >= 8 && e <= total) else {
            break;
        };
        if hs < 8 || hs > sz {
            break;
        }
        let c = &data[pos..end];
        let has = |i: Option<usize>, none_ok: bool| {
            i.is_some_and(|i| (none_ok && i == NONE) || count.is_some_and(|n| i < n))
        };
        match ty {
            0x0001 if count.is_none() => match strict_pool(c) {
                Some(p) => count = Some(p.len()),
                None => return true,
            },
            0x0100 | 0x0101 => {
                if !has(u32_at(c, hs), true) || !has(u32_at(c, hs + 4), false) {
                    return true;
                }
            }
            0x0102 => {
                if !has(u32_at(c, hs), true) || !has(u32_at(c, hs + 4), false) {
                    return true;
                }
                if let (Some(start), Some(size), Some(n)) =
                    (u16_at(c, hs + 8), u16_at(c, hs + 10), u16_at(c, hs + 12))
                    && size >= 20
                {
                    for k in 0..n {
                        let a = hs + start + k * size;
                        if a + 20 > c.len() {
                            break; // left to the F1 check
                        }
                        let string = c[a + 15] == 0x03;
                        if !has(u32_at(c, a), true)
                            || !has(u32_at(c, a + 4), false)
                            || !has(u32_at(c, a + 8), true)
                            || (string && !has(u32_at(c, a + 16), false))
                        {
                            return true;
                        }
                    }
                }
            }
            _ => {}
        }
        pos = end;
    }
    false
}

/// Whether a `service`, `receiver` or `application` (whose permission
/// its components inherit, review N1) the parser reads has an attribute
/// that could be `android:permission` (its resource id, or the name
/// `permission` in any namespace) whose type is not a plain value (a
/// reference, an attribute or an unknown type, which only the device
/// resolves; review I1), or several such attributes (review R1). Only
/// asked of a canonical layout (one pool, at most one map before the
/// nodes), where no choice of pool or map is left; elements it cannot read
/// are left to the F1 check.
fn has_referenced_component_permission(data: &[u8]) -> bool {
    let (Some(header), Some(total)) = (u16_at(data, 2), u32_at(data, 4)) else {
        return false;
    };
    let total = total.min(data.len());
    let mut pool: Option<Vec<Vec<u16>>> = None;
    let mut map: Option<&[u8]> = None;
    let mut pos = header;
    while pos < total {
        let (Some(ty), Some(hs), Some(sz)) = (
            u16_at(data, pos),
            u16_at(data, pos + 2),
            u32_at(data, pos + 4),
        ) else {
            return false;
        };
        let Some(end) = pos.checked_add(sz).filter(|&e| sz >= 8 && e <= total) else {
            return false;
        };
        let chunk = &data[pos..end];
        if hs < 8 || hs > chunk.len() {
            return false;
        }
        match ty {
            0x0001 if pool.is_none() => pool = strict_pool(chunk),
            0x0180 => map = chunk.get(hs..),
            0x0102 if hs >= 16 => {
                if let Some(p) = pool.as_deref()
                    && let Some(name) = u32_at(chunk, hs + 4)
                    && [&b"service"[..], b"receiver", b"application"]
                        .iter()
                        .any(|k| pool_eq(p, name, k))
                    && let (Some(start), Some(size), Some(count)) = (
                        u16_at(chunk, hs + 8),
                        u16_at(chunk, hs + 10),
                        u16_at(chunk, hs + 12),
                    )
                    && size >= 20
                {
                    let mut found = 0;
                    for i in 0..count {
                        let a = hs + start + i * size;
                        let (Some(an), Some(&t)) = (u32_at(chunk, a + 4), chunk.get(a + 15)) else {
                            break;
                        };
                        let id = map.and_then(|m| u32_at(m, an.checked_mul(4)?));
                        // Review R1: by resource id, or by name in any
                        // namespace with any id.
                        let is_perm = id == Some(0x0101_0006) || pool_eq(p, an, b"permission");
                        let plain = matches!(t, 0x00 | 0x03..=0x06 | 0x10..=0x1f);
                        if is_perm && !plain {
                            return true;
                        }
                        found += usize::from(is_perm);
                    }
                    // Several attributes that could be the permission are
                    // ambiguous.
                    if found > 1 {
                        return true;
                    }
                }
            }
            _ => {}
        }
        pos = end;
    }
    false
}

fuzz_target!(|data: &[u8]| {
    if let Some(info) = korin_core::scan::parse_axml(data) {
        // "No launcher" is said only of a manifest read whole. The launcher
        // is also unknown (`None`) when the manifest was read whole but the
        // only launchers have an `android:enabled` the device must resolve.
        if info.launcher == Some(false) {
            assert!(!info.truncated);
        }
        assert!(info.permissions.len() <= 1024);
        // Audit F1: attributes that cannot be read never give a manifest
        // read whole (and so never "no launcher").
        if has_unreadable_attributes(data) {
            assert!(info.truncated, "{info:?}");
            assert_ne!(info.launcher, Some(false));
        }
        // Review N1: a chunk layout other than the canonical one leaves the
        // manifest truncated, whichever pool or map Android would take.
        let odd_layout = has_non_canonical_layout(data);
        if odd_layout {
            assert!(info.truncated, "{info:?}");
            assert_eq!(info.launcher, None);
        }
        // Review S1: a string not in aapt2's form, or a node naming a
        // string the pool does not have, leaves it truncated with no
        // launcher fact.
        if !odd_layout && has_non_canonical_strings(data) {
            assert!(info.truncated, "{info:?}");
            assert_eq!(info.launcher, None);
        }
        // Review I1: a component permission only the device resolves
        // leaves the manifest truncated.
        if !odd_layout && has_referenced_component_permission(data) {
            assert!(info.truncated, "{info:?}");
            assert_ne!(info.launcher, Some(false));
        }
    }
});
