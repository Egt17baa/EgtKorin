// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
#![no_main]
//! The two steps of an app scan on arbitrary bytes written to disk:
//! `korin_jni::api::hash_app` (the JNI-free layer behind `nativeHashApp`) from
//! the paths, and `korin_core::scan::app_trackers` over `PositionalFile`s of
//! the same files (what `nativeAnalyzeAppFds` runs in the isolated analyzer)
//! with budgets taken from the input; its reply is encoded and validated as
//! the app would (`encode_app_reply` → `parse_reply`). The scan context is
//! opened once with a minimal `trackers.json` and a one-hash KHS1 list.
use std::path::PathBuf;
use std::sync::OnceLock;
use std::time::Duration;

use korin_core::hashset::{HashSet256, sha256_reader};
use korin_core::scan::{
    AppBudget, AppLimits, PositionalFile, Reply, ReplyKind, TrackerDb, app_trackers,
    encode_app_reply, parse_reply,
};
use korin_jni::api::{hash_app, scan_open};
use libfuzzer_sys::fuzz_target;

const TRACKERS: &str = r#"{"format":1,"license":"Apache-2.0","trackers":[{"id":"fake","name":"Fake","category":"ads","prefixes":["Lio/github/egt17baa/fake/"]}]}"#;

struct Fixture {
    dir: PathBuf,
    scan: i64,
    trackers: TrackerDb,
}

fn fixture() -> &'static Fixture {
    static F: OnceLock<Fixture> = OnceLock::new();
    F.get_or_init(|| {
        let dir =
            std::env::temp_dir().join(format!("korin-fuzz-jni-scan-app-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let hashes = dir.join("hashes.khs");
        let set = HashSet256::build([sha256_reader(&b"fabricated"[..]).expect("in-memory read")]);
        std::fs::write(&hashes, set.to_bytes().expect("khs")).expect("write khs");
        let scan =
            scan_open(TRACKERS, Some(hashes.to_str().expect("utf-8 temp path"))).expect("open");
        let trackers = TrackerDb::from_json(TRACKERS).expect("trackers");
        Fixture {
            dir,
            scan,
            trackers,
        }
    })
}

// Input layout: flags: u8 | dex budget: u8 | file bytes. Flag bit 1: split the
// bytes in two files (base and split) at the middle; bits 2-7: the tracker
// step's time budget in seconds (0 to 63). The DEX budget is the second byte
// times 4 KiB (0 to about 1 MiB), so it runs out on some inputs.
fuzz_target!(|data: &[u8]| {
    let [flags, dex, rest @ ..] = data else {
        return;
    };
    let f = fixture();
    let parts: Vec<&[u8]> = if flags & 2 == 2 {
        let (a, b) = rest.split_at(rest.len() / 2);
        vec![a, b]
    } else {
        vec![rest]
    };
    let mut paths = Vec::new();
    for (i, part) in parts.iter().enumerate() {
        let p = f.dir.join(format!("{i}.apk"));
        std::fs::write(&p, part).expect("write input");
        paths.push(p.to_str().expect("utf-8 temp path").to_owned());
    }

    // Step 1, as the app runs it.
    let json = hash_app(f.scan, &paths, 90_000).expect("valid paths, budget and handle");
    let v: serde_json::Value = serde_json::from_str(&json).expect("json");
    assert_eq!(v["hashes"], true);
    assert!(v.get("trackers").is_none() && v.get("tracker_issues").is_none());
    let files = v["files"].as_array().expect("files");
    assert_eq!(files.len(), parts.len());
    for (file, part) in files.iter().zip(&parts) {
        // Written just now and readable: always hashed, never an issue.
        assert_eq!(file["issue"], serde_json::Value::Null);
        assert_eq!(file["size"], part.len());
        assert_eq!(
            file["sha256"],
            hex::encode(sha256_reader(*part).expect("in-memory read"))
        );
        assert_eq!(file["known"], *part == b"fabricated");
    }

    // Step 2, as the analyzer runs it, with budgets from the input.
    let mut readers: Vec<PositionalFile> = paths
        .iter()
        .map(|p| PositionalFile::new(std::fs::File::open(p).expect("open")).expect("regular"))
        .collect();
    let budget = AppBudget {
        duration: Duration::from_secs(u64::from(flags >> 2)),
        dex_bytes: u64::from(*dex) * 4096,
    };
    let found = app_trackers(&mut readers, &f.trackers, &AppLimits::default(), &budget);
    // At most one probe byte past the DEX budget.
    assert!(found.dex_bytes_read <= budget.dex_bytes + 1);
    let reply = encode_app_reply(&found);
    let parsed = parse_reply(&reply, ReplyKind::App).expect("the analyzer's own reply validates");
    let Reply::App(r) = &parsed else {
        panic!("an app reply parsed with ReplyKind::App must be Reply::App");
    };
    assert_eq!(r.trackers, found.trackers);
    assert_eq!(r.dex_bytes, found.dex_bytes_read);
    assert_eq!(parsed.to_json().into_bytes(), reply);
});
