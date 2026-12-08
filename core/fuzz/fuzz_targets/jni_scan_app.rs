// SPDX-License-Identifier: Apache-2.0
#![no_main]
//! `korin_jni::api::scan_app` (the JNI-free layer behind `nativeScanApp`) on
//! arbitrary bytes written to disk: the whole path from the file to the JSON,
//! hash phase and tracker phase, through a scan context opened once with a
//! minimal `trackers.json` and a one-hash KHS1 list.
use korin_core::hashset::{HashSet256, sha256_reader};
use korin_jni::api::{scan_app, scan_open};
use libfuzzer_sys::fuzz_target;
use std::path::PathBuf;
use std::sync::OnceLock;

const TRACKERS: &str = r#"{"format":1,"license":"Apache-2.0","trackers":[{"id":"fake","name":"Fake","category":"ads","prefixes":["Lio/github/egt17baa/fake/"]}]}"#;

struct Fixture {
    dir: PathBuf,
    scan: i64,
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
        Fixture { dir, scan }
    })
}

// Input layout: flags: u8 | file bytes. Flag bit 0: fullAnalysis; bit 1: split
// the bytes in two files (base and split) at the middle.
fuzz_target!(|data: &[u8]| {
    let Some((&flags, rest)) = data.split_first() else {
        return;
    };
    let f = fixture();
    let full = flags & 1 == 1;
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
    let json = scan_app(f.scan, &paths, full).expect("valid paths and handle");
    let v: serde_json::Value = serde_json::from_str(&json).expect("json");
    assert_eq!(v["hashes"], true);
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
    if !full {
        assert_eq!(v["trackers"], serde_json::json!([]));
        assert_eq!(v["tracker_issues"], serde_json::json!([]));
    }
});
