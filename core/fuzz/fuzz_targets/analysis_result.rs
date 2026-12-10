// SPDX-License-Identifier: Apache-2.0
#![no_main]
//! `korin_core::scan::parse_reply` (the validator `nativeParseAnalysis` runs
//! in the app's process on what the isolated analyzer sends back) on
//! arbitrary bytes, for both reply kinds: it never panics, never accepts more
//! than the schema allows, and what it accepts re-encodes to a reply that
//! validates to the same value (the canonical JSON is stable).
use korin_core::scan::reply::{MAX_APP_ISSUES, MAX_REPLY_BYTES, MAX_TRACKERS};
use korin_core::scan::{Reply, ReplyKind, ScanIssue, parse_reply};
use korin_jni::api::parse_analysis;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    for kind in [ReplyKind::App, ReplyKind::File] {
        let Ok(reply) = parse_reply(data, kind) else {
            continue;
        };
        assert!(data.len() <= MAX_REPLY_BYTES);
        let Reply::App(app) = &reply;
        assert_eq!(kind, ReplyKind::App);
        assert!(app.trackers.len() <= MAX_TRACKERS);
        assert!(app.issues.len() <= MAX_APP_ISSUES);
        assert!(app.issues.iter().all(|c| ScanIssue::from_code(c).is_some()));
        let json = reply.to_json();
        assert_eq!(parse_reply(json.as_bytes(), kind), Ok(reply.clone()));
        assert_eq!(parse_analysis(data, kind.code()), Ok(json.clone()));
        assert_eq!(parse_analysis(json.as_bytes(), kind.code()), Ok(json));
    }
});
