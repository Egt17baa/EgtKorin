// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
#![no_main]
//! `check::PublicSuffixes::from_kps1` over arbitrary bytes, and `registrable` /
//! `is_known_suffix` over each line of the input: never a panic; a loaded file
//! is within its limits and every rule in it is what `parse_host` makes of it;
//! a registrable domain is a label-aligned suffix of the host and its own
//! registrable domain. `kps1_from_psl_dat` over the same bytes (lossy UTF-8):
//! what it produces always loads.
use korin_core::check::limits::{MAX_KPS1_BYTES, MAX_PSL_RULES};
use korin_core::check::{HostKind, PublicSuffixes, kps1_from_psl_dat, parse_host};
use libfuzzer_sys::fuzz_target;

fn check_lookups(psl: &PublicSuffixes, text: &str) {
    for host in text.split('\n').take(64) {
        let host = host
            .strip_prefix('!')
            .or_else(|| host.strip_prefix("*."))
            .unwrap_or(host);
        if let Some(reg) = psl.registrable(host) {
            assert!(host.ends_with(reg));
            assert!(reg.len() == host.len() || host[..host.len() - reg.len()].ends_with('.'));
            assert!(reg.contains('.'));
            assert_eq!(psl.registrable(reg), Some(reg));
            assert!(!psl.is_known_suffix(host));
            assert!(!psl.is_known_suffix(reg));
        }
        if psl.is_known_suffix(host) {
            assert_eq!(psl.registrable(host), None);
        }
    }
}

fuzz_target!(|data: &[u8]| {
    if let Ok(psl) = PublicSuffixes::from_kps1(data) {
        assert!(data.len() <= MAX_KPS1_BYTES);
        let text = std::str::from_utf8(data).expect("a loaded KPS1 is UTF-8");
        let rules: Vec<&str> = text.lines().skip(1).collect();
        assert!(!rules.is_empty() && rules.len() <= MAX_PSL_RULES);
        for rule in &rules {
            let name = rule
                .strip_prefix('!')
                .or_else(|| rule.strip_prefix("*."))
                .unwrap_or(rule);
            let host = parse_host(name).expect("a loaded rule parses as a host");
            assert_eq!(host.kind, HostKind::Domain);
            assert_eq!(host.ascii, *name);
        }
        check_lookups(&psl, text);
    }
    let text = String::from_utf8_lossy(data);
    if let Ok(kps1) = kps1_from_psl_dat(&text) {
        let psl = PublicSuffixes::from_kps1(&kps1).expect("converted PSL loads");
        check_lookups(&psl, &text);
    }
});
