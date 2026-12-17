// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
#![no_main]
//! `TrackerDb::from_json` over arbitrary text (general audit M6), and
//! `detect` on what an accepted file declares.
use korin_core::scan::TrackerDb;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(db) = TrackerDb::from_json(text) else {
        return;
    };
    // Accepted: valid JSON whose every tracker has an id and prefixes.
    let doc: serde_json::Value = serde_json::from_str(text).expect("accepted JSON parses");
    for t in doc["trackers"].as_array().expect("trackers array") {
        let id = t["id"].as_str().expect("id");
        assert!(
            id.bytes()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
        );
        for p in t["prefixes"].as_array().expect("prefixes") {
            let p = p.as_str().expect("prefix");
            // A class under the prefix is found, and the ids come sorted, unique.
            let found = db.detect(&[format!("{p}X;")]);
            assert!(found.iter().any(|f| f == id), "{p} -> {found:?}");
            assert!(found.windows(2).all(|w| w[0] < w[1]));
        }
    }
    assert!(db.detect(&[]).is_empty());
});
