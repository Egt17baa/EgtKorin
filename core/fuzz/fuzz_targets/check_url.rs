// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
#![no_main]
//! `check::parse_url` and `check::parse_host` over arbitrary text (bytes read
//! as lossy UTF-8): never a panic; a parsed host is a domain that
//! `domain::normalize` keeps as is, or an IP address.
//!
//! And the oracle of `check_oracle`, shared with the sweep `check_run_oracle.rs`: about a name
//! made from the input, bad news comes from any reading and good news only from the whole.
use std::net::{Ipv4Addr, Ipv6Addr};

use korin_core::check::limits::MAX_HOST_INPUT_BYTES;
use korin_core::check::{CheckLimits, Host, HostKind, UrlError, parse_host, parse_url};
use korin_core::domain::normalize;
use libfuzzer_sys::fuzz_target;

#[path = "../../crates/korin-core/tests/support/check_oracle.rs"]
mod check_oracle;

fn check_host(host: &Host) {
    match host.kind {
        HostKind::Domain => {
            assert_eq!(normalize(&host.ascii).as_deref(), Some(host.ascii.as_str()));
            assert!(!host.unicode.is_empty());
        }
        HostKind::Ipv4(addr) => {
            assert_eq!(host.ascii.parse::<Ipv4Addr>().ok(), Some(addr));
            assert_eq!(host.unicode, host.ascii);
            assert!(!host.typed_xn);
        }
        HostKind::Ipv6(addr) => {
            let inner = host
                .ascii
                .strip_prefix('[')
                .and_then(|s| s.strip_suffix(']'));
            assert_eq!(inner.and_then(|s| s.parse::<Ipv6Addr>().ok()), Some(addr));
            assert_eq!(host.unicode, host.ascii);
            assert!(!host.typed_xn);
        }
    }
    // Only a name with an `xn--` label can have been typed as one (review I-1).
    if host.typed_xn {
        assert!(host.ascii.split('.').any(|l| l.starts_with("xn--")));
    }
    // A parsed host parses again to itself.
    let again = parse_host(&host.ascii).expect("a parsed host parses again");
    assert_eq!(again.ascii, host.ascii);
    assert_eq!(again.kind, host.kind);
}

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    check_oracle::assert_agrees(&text);
    let limits = CheckLimits::default();
    match parse_url(&text, &limits) {
        Ok(url) => {
            assert!(url.input.len() <= text.len());
            if let Some(range) = &url.query {
                assert!(url.input.get(range.clone()).is_some());
            }
            if let Some(host) = &url.host {
                check_host(host);
            }
        }
        Err(UrlError::TooLong) => assert!(text.len() > limits.link_bytes),
        Err(_) => {}
    }
    match parse_host(&text) {
        Ok(host) => check_host(&host),
        Err(UrlError::TooLong) => assert!(text.len() > MAX_HOST_INPUT_BYTES),
        Err(_) => {}
    }
});
