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

/// Whether string `idx` of the pool chunk `pool` (header size `hs`) is the
/// ASCII `want`, read as `StringPool::eq_ascii` reads it.
fn pool_eq(pool: &[u8], hs: usize, idx: usize, want: &[u8]) -> bool {
    let utf8 = u32_at(pool, 16).is_some_and(|f| f & 0x100 != 0);
    let (Some(count), Some(start)) = (u32_at(pool, 8), u32_at(pool, 20)) else {
        return false;
    };
    if idx >= count {
        return false;
    }
    let Some(pos) = idx
        .checked_mul(4)
        .and_then(|o| hs.checked_add(o))
        .and_then(|o| u32_at(pool, o))
        .and_then(|rel| start.checked_add(rel))
    else {
        return false;
    };
    if utf8 {
        let skip = |p: usize| -> Option<(usize, usize)> {
            let b0 = *pool.get(p)?;
            if b0 & 0x80 != 0 {
                let b1 = *pool.get(p + 1)?;
                Some(((usize::from(b0 & 0x7f) << 8) | usize::from(b1), 2))
            } else {
                Some((usize::from(b0), 1))
            }
        };
        let Some((_, n1)) = skip(pos) else {
            return false;
        };
        let Some((len, n2)) = skip(pos + n1) else {
            return false;
        };
        let data = pos + n1 + n2;
        len == want.len() && pool.get(data..data + len) == Some(want)
    } else {
        let Some(first) = u16_at(pool, pos) else {
            return false;
        };
        let (len, data) = if first & 0x8000 != 0 {
            let Some(second) = u16_at(pool, pos + 2) else {
                return false;
            };
            (((first & 0x7fff) << 16) | second, pos + 4)
        } else {
            (first, pos + 2)
        };
        len == want.len()
            && want
                .iter()
                .enumerate()
                .all(|(i, &w)| u16_at(pool, data + 2 * i) == Some(usize::from(w)))
    }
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
    let mut pool: Option<(&[u8], usize)> = None;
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
            0x0001 if pool.is_none() && hs >= 28 => pool = Some((chunk, hs)),
            0x0180 => map = chunk.get(hs..),
            0x0102 if hs >= 16 => {
                if let Some((p, phs)) = pool
                    && let Some(name) = u32_at(chunk, hs + 4)
                    && [&b"service"[..], b"receiver", b"application"]
                        .iter()
                        .any(|k| pool_eq(p, phs, name, k))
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
                        let is_perm = id == Some(0x0101_0006) || pool_eq(p, phs, an, b"permission");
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
            assert_ne!(info.launcher, Some(false));
        }
        // Review I1: a component permission only the device resolves
        // leaves the manifest truncated.
        if !odd_layout && has_referenced_component_permission(data) {
            assert!(info.truncated, "{info:?}");
            assert_ne!(info.launcher, Some(false));
        }
    }
});
