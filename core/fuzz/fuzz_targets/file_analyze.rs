// SPDX-License-Identifier: Apache-2.0
#![no_main]
//! `scan::file::analyze_file` over arbitrary bytes, through a reader, with
//! small limits and a deadline taken from the input (spec 5b §5.13).
use korin_core::scan::reply::{FINDING_CODES, ISSUE_CODES};
use korin_core::scan::{
    Deadline, FileAnalysis, FileLimits, Limits, TopLevel, TrackerDb, analyze_file,
};
use libfuzzer_sys::fuzz_target;
use std::cell::Cell;
use std::io::Cursor;
use std::sync::OnceLock;
use std::time::Duration;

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

/// Small enough for every limit to bind on a fuzzed input.
fn limits() -> FileLimits {
    FileLimits {
        max_structure_bytes: 1024 * 1024,
        walk: Limits {
            max_depth: 3,
            max_entries: 64,
            max_total_uncompressed: 4 * 1024 * 1024,
            max_entry_size: 64 * 1024,
            max_ratio: 100,
        },
        top: TopLevel {
            max_entry: 128 * 1024,
            max_directory_bytes: 1024 * 1024,
            max_searched_directory_bytes: 256 * 1024,
        },
        max_dex_bytes: 1024 * 1024,
        max_total_dex_bytes: 4 * 1024 * 1024,
        max_duration: Duration::from_secs(60),
    }
}

fn trackers() -> &'static TrackerDb {
    static T: OnceLock<TrackerDb> = OnceLock::new();
    T.get_or_init(|| {
        TrackerDb::from_json(
            r#"{"format":1,"license":"Apache-2.0","trackers":[{"id":"x","name":"X","category":"ads","prefixes":["Lcom/x/"]}]}"#,
        )
        .expect("tracker db is valid")
    })
}

fn analyze(bytes: &[u8], size: u64, deadline: &dyn Deadline) -> FileAnalysis {
    analyze_file(
        &mut Cursor::new(bytes),
        size,
        trackers(),
        &limits(),
        deadline,
    )
}

fn check(a: &FileAnalysis) {
    for (i, code) in a.issues.iter().enumerate() {
        assert!(ISSUE_CODES.contains(&code.as_str()), "{code}");
        assert!(!a.issues[..i].contains(code), "repeated {code}");
    }
    assert!(a.findings.len() <= 1000);
    for f in &a.findings {
        assert!(FINDING_CODES.contains(&f.code.code()));
    }
    let l = limits();
    assert!(a.entries.len() <= l.walk.max_entries as usize);
    // An entry's own name may start with "!/"; only the walk's prefix goes.
    for (p, _) in &a.entries {
        assert!(p.len() <= 4096);
    }
    if let Some(apk) = &a.apk {
        // A manifest that was not read gives no facts; a manifest read whole
        // may still leave the launcher unknown (an unresolved `enabled`), but
        // never silently: an unknown launcher always comes with an issue.
        let has = |c: &str| a.issues.iter().any(|i| i == c);
        if has("manifest") {
            assert_eq!(apk.launcher, None);
            assert!(!has("launcher_unknown"));
        }
        if apk.launcher.is_none() {
            assert!(has("manifest") || has("launcher_unknown"));
        }
    }
}

fuzz_target!(|data: &[u8]| {
    // The first byte, when odd, expires the clock after `byte / 2` checks.
    let checks = data
        .first()
        .filter(|b| *b & 1 == 1)
        .map(|b| u64::from(b / 2));
    let a = analyze(data, data.len() as u64, &Countdown(Cell::new(checks)));
    check(&a);
    if checks.is_some() {
        return;
    }
    // Bytes past `size` are never read: the same analysis with junk after.
    let mut longer = data.to_vec();
    longer.extend_from_slice(b"PK\x05\x06 junk past the size");
    let b = analyze(&longer, data.len() as u64, &Countdown(Cell::new(None)));
    assert_eq!(a, b);
    // A source shorter than its size is unreadable, never complete.
    if !data.is_empty() {
        let cut = analyze(
            &data[..data.len() / 2],
            data.len() as u64,
            &Countdown(Cell::new(None)),
        );
        check(&cut);
        assert!(
            cut.issues.iter().any(|i| i == "unreadable"),
            "{:?}",
            cut.issues
        );
    }
});
