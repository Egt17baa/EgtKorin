// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
#![no_main]
use korin_core::hashset::{HashSet256, parse_hash_lines};
use libfuzzer_sys::fuzz_target;

fn lower_hex(h: &[u8; 32]) -> String {
    h.iter().map(|b| format!("{b:02x}")).collect()
}

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let (hashes, skipped) = parse_hash_lines(text);
    // At most one hash per line, and every counted line is either a hash or skipped.
    assert!(hashes.len() + skipped <= text.lines().count());
    // Each hash is the decoding of 64 hex characters present in the input.
    let lowered = text.to_ascii_lowercase();
    for h in &hashes {
        let hex = lower_hex(h);
        assert!(lowered.contains(&hex), "{hex}");
    }
    // The set keeps every parsed hash except the empty-file hash, and
    // survives a KHS1 round trip.
    let set = HashSet256::build(hashes.iter().copied());
    assert!(set.len() <= hashes.len());
    for h in &hashes {
        assert!(set.contains(h) || HashSet256::build([*h]).is_empty());
    }
    let bytes = set.to_bytes().expect("small set serialises");
    assert_eq!(HashSet256::from_bytes(&bytes).expect("round trip"), set);
});
