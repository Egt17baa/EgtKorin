// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
#![no_main]
use korin_core::hashset::{HashSet256, sha256_reader};
use korin_core::scan::{
    Deadline, Finding, Limits, ScanContext, TopLevel, TrackerDb, Verdict, WalkIssue, scan_bytes,
    walk_zip, walk_zip_reader,
};
use libfuzzer_sys::fuzz_target;
use std::cell::Cell;
use std::io::Cursor;
use std::sync::OnceLock;

/// A deadline that expires at its `n`-th check, or never.
struct Countdown(Cell<Option<u64>>);

impl Deadline for Countdown {
    fn expired(&self) -> bool {
        match self.0.get() {
            Some(0) => true,
            Some(n) => {
                self.0.set(Some(n - 1));
                false
            }
            None => false,
        }
    }
}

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
    assert_eq!(w.incomplete, !w.issues.is_empty());

    // The reader walk, with a deadline taken from the input: the first
    // byte, when odd, expires the clock after `byte / 2` checks.
    let checks = data
        .first()
        .filter(|b| *b & 1 == 1)
        .map(|b| u64::from(b / 2));
    let deadline = Countdown(Cell::new(checks));
    // The CLI walk's top level: the default directory bounds, and the
    // entry cap of `l`.
    let top = TopLevel {
        max_entry: l.max_entry_size,
        ..TopLevel::default()
    };
    let mut seen = Vec::new();
    let r = walk_zip_reader(
        &mut Cursor::new(data),
        "fuzz.zip",
        &l,
        &top,
        &deadline,
        &mut |e, bytes, names| {
            assert_eq!(e.size, bytes.len() as u64);
            assert!(e.path.ends_with(&names.shown));
            seen.push(names.differ);
        },
    );
    assert_eq!(r.incomplete, !r.issues.is_empty());
    assert_eq!(seen.len(), r.entries.len());
    if seen.iter().any(|d| *d) {
        assert!(r.issues.contains(&WalkIssue::UnicodePath));
    }
    if checks.is_none() {
        // Without a deadline both walks see the same entries and issues.
        assert!(!r.issues.contains(&WalkIssue::TimeLimit));
        let a: Vec<_> = w.entries.iter().map(|e| (&e.path, e.sha256)).collect();
        let b: Vec<_> = r.entries.iter().map(|e| (&e.path, e.sha256)).collect();
        assert_eq!(a, b);
        assert_eq!(w.issues, r.issues);
    } else {
        // What a deadline lets through is a prefix of the full walk.
        assert!(r.entries.len() <= w.entries.len());
        for (a, b) in r.entries.iter().zip(&w.entries) {
            assert_eq!((&a.path, a.sha256), (&b.path, b.sha256));
        }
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
    // Clean only for a complete read with no finding (audit F4): an
    // incomplete read without findings is Incomplete, never Clean.
    assert_eq!(
        r.verdict == Verdict::Clean,
        r.findings.is_empty() && !r.incomplete
    );
    assert_eq!(
        r.verdict == Verdict::Incomplete,
        r.findings.is_empty() && r.incomplete
    );
});
