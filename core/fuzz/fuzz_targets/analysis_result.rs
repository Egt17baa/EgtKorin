// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
#![no_main]
//! `korin_core::scan::parse_reply` (the validator `nativeParseAnalysis` runs
//! in the app's process on what the isolated analyzer sends back) on
//! arbitrary bytes, for both reply kinds: it never panics, never accepts more
//! than the schema allows, and what it accepts re-encodes to a reply that
//! validates to the same value (the canonical JSON is stable).
use korin_core::scan::reply::{
    FINDING_CODES, ISSUE_CODES, MAX_APP_ISSUES, MAX_FILE_ENTRIES, MAX_FILE_FINDINGS,
    MAX_FILE_ISSUES, MAX_PACKAGE_BYTES, MAX_PERMISSION_BYTES, MAX_PERMISSIONS, MAX_REPLY_BYTES,
    MAX_REPLY_PATH_BYTES, MAX_TRACKERS,
};
use korin_core::scan::{FileFormat, Reply, ReplyKind, ScanIssue, parse_reply};
use korin_jni::api::parse_analysis;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    for kind in [ReplyKind::App, ReplyKind::File] {
        let Ok(reply) = parse_reply(data, kind) else {
            continue;
        };
        assert!(data.len() <= MAX_REPLY_BYTES);
        match &reply {
            Reply::App(app) => {
                assert_eq!(kind, ReplyKind::App);
                assert!(app.trackers.len() <= MAX_TRACKERS);
                assert!(app.issues.len() <= MAX_APP_ISSUES);
                assert!(app.issues.iter().all(|c| ScanIssue::from_code(c).is_some()));
            }
            Reply::File(file) => {
                assert_eq!(kind, ReplyKind::File);
                assert!(FileFormat::ALL.iter().any(|f| f.code() == file.format));
                assert!(file.findings.len() <= MAX_FILE_FINDINGS);
                assert!(file.findings.iter().all(|f| {
                    FINDING_CODES.contains(&f.code.as_str()) && f.path.len() <= MAX_REPLY_PATH_BYTES
                }));
                assert!(file.entries.len() <= MAX_FILE_ENTRIES);
                assert!(file.entries.iter().all(|e| {
                    e.path.len() <= MAX_REPLY_PATH_BYTES
                        && e.sha256.len() == 64
                        && e.sha256
                            .bytes()
                            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
                }));
                // The fields agree (Task 11 review I1, m1).
                assert_eq!(file.apk.is_some(), file.format == "apk");
                if file.apk.as_ref().is_some_and(|a| a.launcher.is_none()) {
                    assert!(
                        file.issues
                            .iter()
                            .any(|i| i == "launcher_unknown" || i == "manifest")
                    );
                }
                if let Some(apk) = &file.apk {
                    assert!(
                        apk.package
                            .as_ref()
                            .is_none_or(|p| p.len() <= MAX_PACKAGE_BYTES)
                    );
                    assert!(apk.permissions.len() <= MAX_PERMISSIONS);
                    assert!(
                        apk.permissions
                            .iter()
                            .all(|p| { !p.is_empty() && p.len() <= MAX_PERMISSION_BYTES })
                    );
                    assert!(apk.trackers.len() <= MAX_TRACKERS);
                }
                assert!(file.issues.len() <= MAX_FILE_ISSUES);
                // `core/fuzz` never enables `test-hooks`: no `probe_*` code.
                assert!(
                    file.issues
                        .iter()
                        .all(|c| ISSUE_CODES.contains(&c.as_str()))
                );
            }
        }
        let json = reply.to_json();
        assert_eq!(parse_reply(json.as_bytes(), kind), Ok(reply.clone()));
        assert_eq!(parse_analysis(data, kind.code()), Ok(json.clone()));
        assert_eq!(parse_analysis(json.as_bytes(), kind.code()), Ok(json));
    }
});
