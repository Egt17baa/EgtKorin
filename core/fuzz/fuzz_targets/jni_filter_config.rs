// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
#![no_main]
//! `korin_jni::api::parse_filter_config` and `parse_upstream` (the JNI-free
//! layer behind `nativeFilterStart`, `nativeFilterUpdate` and
//! `nativePassthroughStart`): arbitrary `configJson` / `upstreamJson` never
//! panics and either parses within the documented limits or fails with a
//! documented message and kind (never `io`, `memory` or `internal`: nothing
//! is read or reserved beyond the bounded parse).
use korin_jni::api::{ApiError, ErrorKind, MAX_ALLOW_ENTRIES, parse_filter_config, parse_upstream};
use libfuzzer_sys::fuzz_target;

const ERRORS: &[&str] = &[
    "configJson larger than 1 MiB",
    "upstreamJson larger than 1 MiB",
    "invalid filter config: ",
    "invalid filter configuration: ",
    "more than one list for category ",
];

fn check_err(e: &ApiError) {
    let m = &e.message;
    assert!(ERRORS.iter().any(|p| m.starts_with(p)), "{e:?}");
    assert!(m.len() <= 1024, "unbounded error message");
    // The gates' messages exactly: a parse error may echo the input, "larger than 1 MiB" included.
    // CORE-P09: more allowlist entries than the cap is over a limit, not bad content.
    let expected = if m == "configJson larger than 1 MiB"
        || m == "upstreamJson larger than 1 MiB"
        || m == "invalid filter config: allow has more than 10000 entries"
    {
        ErrorKind::Limit
    } else if m.starts_with("invalid filter config: list path") {
        ErrorKind::Argument
    } else {
        ErrorKind::Content
    };
    assert_eq!(e.kind, expected, "{e:?}");
}

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    match parse_filter_config(text) {
        Ok(spec) => {
            assert!((1..=4).contains(&spec.config.upstream.len()));
            assert!(spec.config.upstream.iter().all(|a| a.port() == 53));
            assert!(spec.lists.len() <= 4);
            assert!(spec.lists.iter().all(|l| l.path.is_absolute()));
            assert!(spec.allow.len() <= MAX_ALLOW_ENTRIES);
        }
        Err(e) => check_err(&e),
    }
    match parse_upstream(text) {
        Ok(up) => assert!((1..=4).contains(&up.len()) && up.iter().all(|a| a.port() == 53)),
        Err(e) => check_err(&e),
    }
});
