// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
#![no_main]
//! `check::skeleton`, `check::script_of` and `check::is_mixed_script` over
//! arbitrary text (bytes read as lossy UTF-8): never a panic; a skeleton has
//! no ASCII upper-case letter, is at most `MAX_PROTOTYPE_CHARS` code points per
//! input code point and `MAX_SKELETON_BYTES_PER_INPUT_BYTE` bytes per input
//! byte, and is its own skeleton; an all-Common text and a text of one class
//! are never mixed.
use korin_core::check::limits::{MAX_PROTOTYPE_CHARS, MAX_SKELETON_BYTES_PER_INPUT_BYTE};
use korin_core::check::{ScriptClass, is_mixed_script, script_of, skeleton};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    let skel = skeleton(&text);
    assert!(skel.chars().count() <= text.chars().count() * MAX_PROTOTYPE_CHARS);
    assert!(skel.len() <= text.len() * MAX_SKELETON_BYTES_PER_INPUT_BYTE);
    assert!(!skel.bytes().any(|b| b.is_ascii_uppercase()));
    assert_eq!(skeleton(&skel), skel);

    let mixed = is_mixed_script(&text);
    let mut classes: Vec<ScriptClass> = text
        .chars()
        .map(script_of)
        .filter(|&c| c != ScriptClass::Common)
        .collect();
    classes.sort_by_key(|&c| c as u8);
    classes.dedup();
    if classes.len() < 2 {
        assert!(!mixed);
    }
    if classes.len() >= 2 && classes.contains(&ScriptClass::Other) {
        assert!(mixed);
    }
});
