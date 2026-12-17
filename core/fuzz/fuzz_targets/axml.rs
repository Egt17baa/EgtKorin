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
    }
});
