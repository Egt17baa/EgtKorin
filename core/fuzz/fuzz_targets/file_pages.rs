// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
#![no_main]
//! `scan::pages` over arbitrary bytes, in pages of a size taken from them:
//! every page is one the app accepts, they end, and together they say the
//! same as `analyze_file`. With entries read as streams they say the same or
//! are not complete. A page that stops, or a cursor with other numbers,
//! never panics, and the arbitrary bytes are never a page with other values.
use korin_core::scan::reply::MAX_REPLY_BYTES;
use korin_core::scan::{
    Deadline, FileLimits, Limits, PageCursor, PageLimits, PageReply, TopLevel, TrackerDb,
    analyze_file, analyze_page, parse_page,
};
use libfuzzer_sys::fuzz_target;
use std::cell::Cell;
use std::collections::BTreeSet;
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

/// What a whole analysis says, in an order of its own. The paths of a page
/// may be shortened: an entry is its hash.
#[derive(Debug, PartialEq, Eq)]
struct Said {
    format: String,
    entries: Vec<String>,
    findings: Vec<String>,
    issues: BTreeSet<String>,
}

fn at_once(bytes: &[u8]) -> Said {
    let size = bytes.len() as u64;
    let clock = Countdown(Cell::new(None));
    let a = analyze_file(&mut Cursor::new(bytes), size, trackers(), &limits(), &clock);
    let findings = a.findings.iter().map(|f| f.code.code().to_string());
    sorted(Said {
        format: a.format.code().to_string(),
        entries: a.entries.iter().map(|(_, s)| hex::encode(s)).collect(),
        findings: findings.collect(),
        issues: a.issues.into_iter().collect(),
    })
}

fn sorted(mut said: Said) -> Said {
    said.entries.sort();
    said.findings.sort();
    said
}

fn page(bytes: &[u8], limits: &PageLimits, at: Option<&str>, checks: Option<u64>) -> PageReply {
    let cursor = at.map(|c| PageCursor::parse(c).expect("a cursor the engine wrote"));
    let clock = Countdown(Cell::new(checks));
    let size = bytes.len() as u64;
    let r = &mut Cursor::new(bytes);
    let page = analyze_page(r, size, trackers(), limits, cursor.as_ref(), &clock);
    let json = page.to_json();
    assert!(json.len() <= MAX_REPLY_BYTES);
    assert_eq!(parse_page(json.as_bytes(), at).as_ref(), Ok(&page));
    page
}

/// All the pages; `stop`: one that the clock stops before each of them.
fn in_pages(bytes: &[u8], limits: &PageLimits, stop: u64) -> Said {
    let mut said = Said {
        format: String::new(),
        entries: Vec::new(),
        findings: Vec::new(),
        issues: BTreeSet::new(),
    };
    let mut at: Option<String> = None;
    loop {
        let stopped = page(bytes, limits, at.as_deref(), Some(stop));
        let p = page(bytes, limits, at.as_deref(), None);
        if stopped != p {
            assert!(stopped.next.is_none());
            assert!(stopped.file.issues.iter().any(|i| i == "time_limit"));
        }
        said.format = p.file.format;
        let entries = p.file.entries.into_iter().map(|e| e.sha256);
        said.entries.extend(entries);
        said.findings
            .extend(p.file.findings.into_iter().map(|f| f.code));
        said.issues.extend(p.file.issues);
        at = p.next;
        if at.is_none() {
            return sorted(said);
        }
    }
}

fuzz_target!(|data: &[u8]| {
    if let Ok(page) = parse_page(data, None) {
        let again = parse_page(page.to_json().as_bytes(), None);
        assert_eq!(again.as_ref(), Ok(&page));
    }
    let seed = data.last().copied().unwrap_or_default();
    let want = at_once(data);
    let whole = PageLimits {
        file: limits(),
        max_streamed: 0,
        max_facts: u64::MAX,
        max_media: u64::MAX,
        page_time: Duration::from_secs(u64::from(seed & 1) * 60),
        page_entries: usize::from(seed >> 1 & 7) + 1,
    };
    assert_eq!(in_pages(data, &whole, u64::from(seed >> 4)), want);
    // The same with every top-level entry over a few bytes as a stream.
    let mut streams = whole.clone();
    streams.max_streamed = limits().top.max_entry;
    streams.file.top.max_entry = u64::from(seed);
    let got = in_pages(data, &streams, 1);
    if got.issues.is_empty() {
        assert_eq!(got, want);
    }
    // Another number in a cursor.
    if let Some(next) = page(data, &whole, None, None).next {
        let mut fields: Vec<String> = next.split('.').map(str::to_string).collect();
        let at = 6 + usize::from(seed) % 6;
        if let Some(field) = fields.get_mut(at) {
            *field = data
                .iter()
                .take(3)
                .fold(0, |n, b| n * 256 + u64::from(*b))
                .to_string();
        }
        if let Ok(c) = PageCursor::parse(&fields.join(".")) {
            let clock = Countdown(Cell::new(None));
            let r = &mut Cursor::new(data);
            let p = analyze_page(r, data.len() as u64, trackers(), &whole, Some(&c), &clock);
            assert!(p.to_json().len() <= MAX_REPLY_BYTES);
        }
    }
});
