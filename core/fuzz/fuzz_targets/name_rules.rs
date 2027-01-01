// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
#![no_main]
//! `scan::names::name_findings` over arbitrary names (bytes read as lossy
//! UTF-8).
use korin_core::scan::{MAX_NAME_BYTES, TAIL_NAME_BYTES, name_findings};
use libfuzzer_sys::fuzz_target;

fn is_control(c: char) -> bool {
    matches!(c, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}')
}

fuzz_target!(|data: &[u8]| {
    let name = String::from_utf8_lossy(data);
    let f = name_findings(&name);
    // Audit F3, review I3: the whole name is read up to MAX_NAME_BYTES
    // (what 4096 UTF-16 units take); past that the result says so, never a
    // complete "no finding".
    assert_eq!(f.unread, name.len() > MAX_NAME_BYTES);
    let controls = name.chars().any(is_control);
    if f.unread {
        assert!(!f.direction_controls || controls);
        // The extensions are read from the last TAIL_NAME_BYTES bytes.
        let mut start = name.len() - TAIL_NAME_BYTES;
        while !name.is_char_boundary(start) {
            start += 1;
        }
        assert_eq!(
            name_findings(&name[start..]).double_extension,
            f.double_extension
        );
    } else {
        assert_eq!(f.direction_controls, controls);
        // CORE-P25: padding after the name never changes the extension rule.
        for pad in [
            " ", ".", "\u{2003}", "\u{200B}", "\u{200D}", "\u{3164}", " . ",
        ] {
            let padded = format!("{name}{pad}");
            if padded.len() <= MAX_NAME_BYTES {
                assert_eq!(
                    name_findings(&padded).double_extension,
                    f.double_extension,
                    "{padded:?}"
                );
            }
        }
    }
    if f.double_extension {
        assert!(name.matches('.').count() >= 2);
    }
});
