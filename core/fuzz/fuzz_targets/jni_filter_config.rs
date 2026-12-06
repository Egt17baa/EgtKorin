// SPDX-License-Identifier: Apache-2.0
#![no_main]
//! `korin_jni::api::parse_filter_config` and `parse_upstream` (the JNI-free
//! layer behind `nativeFilterStart`, `nativeFilterUpdate` and
//! `nativePassthroughStart`): arbitrary `configJson` / `upstreamJson` never
//! panics and either parses within the documented limits or fails with a
//! documented message.
use korin_jni::api::{MAX_ALLOW_ENTRIES, parse_filter_config, parse_upstream};
use libfuzzer_sys::fuzz_target;

const ERRORS: &[&str] = &[
    "configJson larger than 1 MiB",
    "upstreamJson larger than 1 MiB",
    "invalid filter config: ",
    "invalid filter configuration: ",
    "more than one list for category ",
];

fn check_err(e: &str) {
    assert!(ERRORS.iter().any(|p| e.starts_with(p)), "{e:?}");
    assert!(e.len() <= 1024, "unbounded error message");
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
