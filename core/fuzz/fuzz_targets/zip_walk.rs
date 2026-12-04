// SPDX-License-Identifier: Apache-2.0
#![no_main]
use korin_core::hashset::HashSet256;
use korin_core::scan::{Limits, ScanContext, TrackerDb, scan_bytes, walk_zip};
use libfuzzer_sys::fuzz_target;

fn limits() -> Limits {
    Limits {
        max_depth: 3,
        max_entries: 64,
        max_total_uncompressed: 1024 * 1024,
        max_entry_size: 256 * 1024,
        max_ratio: 100,
    }
}

fuzz_target!(|data: &[u8]| {
    let _ = walk_zip(data, "fuzz.zip", &limits(), &mut |_entry, _bytes| {});

    let hashes = HashSet256::build(std::iter::empty());
    let trackers = TrackerDb::from_json(r#"{"format":1,"license":"Apache-2.0","trackers":[]}"#)
        .expect("empty tracker db is valid");
    let ctx = ScanContext {
        hashes: &hashes,
        trackers: &trackers,
        limits: limits(),
    };
    let _ = scan_bytes("fuzz.apk", data, &ctx);
});
