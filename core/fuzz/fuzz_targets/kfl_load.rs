// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
#![no_main]
use korin_core::filter::DomainSet;
use korin_core::hashset::HashSet256;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(set) = DomainSet::from_bytes(data) {
        let _ = set.matches("a.example.com");
        let _ = set.matches_normalized("x.y.z.example.com");
        // A loaded set serialises back to exactly the input.
        assert_eq!(set.to_bytes().ok().as_deref(), Some(data));
    }
    if let Ok(set) = HashSet256::from_bytes(data) {
        assert_eq!(set.to_bytes().ok().as_deref(), Some(data));
    }
});
