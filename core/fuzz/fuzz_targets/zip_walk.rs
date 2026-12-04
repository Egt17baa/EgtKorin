// SPDX-License-Identifier: Apache-2.0
#![no_main]
use korin_core::hashset::{HashSet256, sha256_reader};
use korin_core::scan::{Finding, Limits, ScanContext, TrackerDb, Verdict, scan_bytes, walk_zip};
use libfuzzer_sys::fuzz_target;
use std::sync::OnceLock;

/// The per-entry cap (64 KiB) is far below the total budget (4 MiB), and the
/// total is above the 1 MiB ratio floor, so the ratio, floor, per-entry and
/// total-budget branches can all bind.
fn limits() -> Limits {
    Limits {
        max_depth: 3,
        max_entries: 64,
        max_total_uncompressed: 4 * 1024 * 1024,
        max_entry_size: 64 * 1024,
        max_ratio: 100,
    }
}

struct Fixtures {
    hashes: HashSet256,
    trackers: TrackerDb,
}

fn fixtures() -> &'static Fixtures {
    static F: OnceLock<Fixtures> = OnceLock::new();
    F.get_or_init(|| Fixtures {
        // Non-empty, so known-malware matches (and the findings cap) are reachable.
        hashes: HashSet256::build([sha256_reader(&b"evil"[..]).expect("in-memory read")]),
        // One prefix, so tracker detection can match a fuzzed DEX.
        trackers: TrackerDb::from_json(
            r#"{"format":1,"license":"Apache-2.0","trackers":[{"id":"x","name":"X","category":"ads","prefixes":["Lcom/x/"]}]}"#,
        )
        .expect("tracker db is valid"),
    })
}

fuzz_target!(|data: &[u8]| {
    let l = limits();
    let mut visited = 0usize;
    let w = walk_zip(data, "fuzz.zip", &l, &mut |e, bytes| {
        visited += 1;
        assert_eq!(e.size, bytes.len() as u64);
    });
    assert_eq!(visited, w.entries.len());
    assert!(w.entries.len() + w.unrecorded.len() <= l.max_entries as usize);
    let total: u64 = w.entries.iter().chain(&w.unrecorded).map(|e| e.size).sum();
    assert!(total <= l.max_total_uncompressed);
    for e in &w.entries {
        assert!(e.path.len() <= 4096, "{}", e.path.len());
        assert!(e.size <= l.max_entry_size);
    }
    for e in &w.unrecorded {
        assert!(e.path.len() <= 256 + '…'.len_utf8());
        assert!(e.size <= l.max_entry_size);
    }
    if w.top_level_duplicates || !w.unrecorded.is_empty() {
        assert!(w.incomplete);
    }

    let f = fixtures();
    let ctx = ScanContext {
        hashes: &f.hashes,
        trackers: &f.trackers,
        limits: l,
    };
    let r = scan_bytes("fuzz.apk", data, &ctx);
    assert!(r.findings.len() <= 2000, "{}", r.findings.len());
    let malware = r
        .findings
        .iter()
        .any(|f| matches!(f, Finding::KnownMalware { .. }));
    assert_eq!(r.verdict == Verdict::Malware, malware);
    assert_eq!(r.verdict == Verdict::Clean, r.findings.is_empty());
});
