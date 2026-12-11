// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
#![no_main]
//! `scan::names::name_findings` over arbitrary names (bytes read as lossy
//! UTF-8).
use korin_core::scan::name_findings;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let name = String::from_utf8_lossy(data);
    let f = name_findings(&name);
    // Only the first 255 bytes count (cut on a char boundary).
    let mut end = name.len().min(255);
    while !name.is_char_boundary(end) {
        end -= 1;
    }
    let head = &name[..end];
    assert_eq!(name_findings(head), f);
    let controls = head
        .chars()
        .any(|c| matches!(c, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'));
    assert_eq!(f.direction_controls, controls);
    if f.double_extension {
        assert!(head.matches('.').count() >= 2);
    }
});
