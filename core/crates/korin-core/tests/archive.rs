// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
use std::cell::Cell;
use std::collections::BTreeSet;
use std::io::{Cursor, Read, Seek, SeekFrom, Write};

use korin_core::hashset::{HashSet256, sha256_reader};
use korin_core::scan::{
    Deadline, EntryNames, Finding, Limits, ScanContext, TopLevel, TrackerDb, Walk, WalkIssue,
    scan_bytes, walk_zip, walk_zip_reader,
};
use proptest::prelude::*;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

fn build(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut w = ZipWriter::new(Cursor::new(Vec::new()));
    let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
    for (name, data) in files {
        w.start_file(*name, opts).unwrap();
        w.write_all(data).unwrap();
    }
    w.finish().unwrap().into_inner()
}

fn nest(levels: usize, leaf: &[u8]) -> Vec<u8> {
    // level 1 is the outermost archive; the leaf file lives in level `levels`.
    let mut cur = build(&[("leaf.txt", leaf)]);
    for i in (1..levels).rev() {
        cur = build(&[(&format!("l{i}.zip"), &cur)]);
    }
    cur
}

fn noop() -> impl FnMut(&korin_core::scan::Entry, &[u8]) {
    |_, _| {}
}

#[test]
fn flat_zip_two_entries() {
    let z = build(&[("a.txt", b"hello"), ("b/c.txt", b"world")]);
    let w = walk_zip(&z, "x.zip", &Limits::default(), &mut noop());
    assert!(!w.incomplete);
    assert_eq!(w.entries.len(), 2);
    assert_eq!(w.entries[0].path, "x.zip!/a.txt");
    assert_eq!(w.entries[1].path, "x.zip!/b/c.txt");
    assert_eq!(w.entries[0].sha256, sha256_reader(&b"hello"[..]).unwrap());
    assert_eq!(w.entries[1].sha256, sha256_reader(&b"world"[..]).unwrap());
    assert_eq!(w.entries[0].size, 5);
}

#[test]
fn nested_zip_path() {
    let inner = build(&[("x.txt", b"deep")]);
    let outer = build(&[("inner.zip", &inner)]);
    let mut visited = Vec::new();
    let w = walk_zip(&outer, "outer.zip", &Limits::default(), &mut |e, _| {
        visited.push(e.path.clone())
    });
    assert!(!w.incomplete);
    assert!(
        w.entries
            .iter()
            .any(|e| e.path == "outer.zip!/inner.zip!/x.txt")
    );
    assert!(w.entries.iter().any(|e| e.path == "outer.zip!/inner.zip"));
    assert!(visited.contains(&"outer.zip!/inner.zip!/x.txt".to_string()));
}

#[test]
fn zip_bomb_total_budget() {
    let big = vec![0u8; 50 * 1024 * 1024];
    let z = build(&[("bomb.bin", &big), ("after.txt", b"after")]);
    // No ratio cap, so the 10 MiB total budget is the binding limit.
    let limits = Limits {
        max_total_uncompressed: 10 * 1024 * 1024,
        max_ratio: u64::MAX,
        ..Limits::default()
    };
    let mut visited = 0;
    let w = walk_zip(&z, "bomb.zip", &limits, &mut |_, _| visited += 1);
    assert!(w.incomplete);
    // The walk stops once the budget is spent: no later entry is even read.
    assert!(w.entries.is_empty());
    assert_eq!(visited, 0);
}

#[test]
fn high_ratio_entry_rejected() {
    let z = build(&[("z.bin", &vec![0u8; 4 * 1024 * 1024])]);
    let limits = Limits {
        max_ratio: 10,
        max_total_uncompressed: u64::MAX,
        max_entry_size: u64::MAX,
        ..Limits::default()
    };
    let w = walk_zip(&z, "z.zip", &limits, &mut noop());
    assert!(w.incomplete);
    assert!(w.entries.is_empty());
}

#[test]
fn depth_limit_five_levels() {
    let z = nest(5, b"bottom");
    let limits = Limits {
        max_depth: 3,
        ..Limits::default()
    };
    let w = walk_zip(&z, "top.zip", &limits, &mut noop());
    assert!(w.incomplete);
    assert!(!w.entries.iter().any(|e| e.path.ends_with("leaf.txt")));
    // Level 3 archive is walked: its entry l3.zip (level 4 archive) is listed but not entered.
    assert!(
        w.entries
            .iter()
            .any(|e| e.path == "top.zip!/l1.zip!/l2.zip!/l3.zip")
    );
    assert!(!w.entries.iter().any(|e| e.path.contains("l4.zip")));
}

#[test]
fn depth_limit_exact_fit_is_complete() {
    let z = nest(3, b"bottom");
    let limits = Limits {
        max_depth: 3,
        ..Limits::default()
    };
    let w = walk_zip(&z, "top.zip", &limits, &mut noop());
    assert!(!w.incomplete);
    assert!(w.entries.iter().any(|e| e.path.ends_with("leaf.txt")));
}

#[test]
fn not_a_zip() {
    let w = walk_zip(
        b"this is definitely not a zip",
        "x.zip",
        &Limits::default(),
        &mut noop(),
    );
    assert!(w.entries.is_empty());
    assert!(w.incomplete);
    let w = walk_zip(b"", "x.zip", &Limits::default(), &mut noop());
    assert!(w.entries.is_empty());
    assert!(w.incomplete);
}

#[test]
fn max_entries_one() {
    let z = build(&[("a", b"1"), ("b", b"2"), ("c", b"3")]);
    let limits = Limits {
        max_entries: 1,
        ..Limits::default()
    };
    let w = walk_zip(&z, "x.zip", &limits, &mut noop());
    assert_eq!(w.entries.len(), 1);
    assert!(w.incomplete);
}

#[test]
fn truncated_zip() {
    let z = build(&[("a.txt", &vec![7u8; 5000]), ("b.txt", b"bbb")]);
    let w = walk_zip(&z[..z.len() / 2], "x.zip", &Limits::default(), &mut noop());
    assert!(w.incomplete);
}

#[test]
fn entry_size_is_the_actual_size() {
    let data: Vec<u8> = (0..10_000u32).map(|i| (i % 251) as u8).collect();
    let z = build(&[("big.bin", &data), ("small.bin", b"abc")]);
    let w = walk_zip(&z, "x.zip", &Limits::default(), &mut noop());
    assert_eq!(w.entries[0].size, 10_000);
    assert_eq!(w.entries[1].size, 3);
}

#[test]
fn visit_gets_full_contents() {
    let z = build(&[("a.txt", b"hello world")]);
    let mut seen: Vec<(String, Vec<u8>)> = Vec::new();
    let w = walk_zip(&z, "x.zip", &Limits::default(), &mut |e, data| {
        seen.push((e.path.clone(), data.to_vec()))
    });
    assert!(!w.incomplete);
    assert_eq!(
        seen,
        vec![("x.zip!/a.txt".to_string(), b"hello world".to_vec())]
    );
}

#[test]
fn entry_larger_than_max_entry_size_skipped() {
    let z = build(&[("a.bin", &[1u8; 1000]), ("b.bin", b"ok")]);
    let limits = Limits {
        max_entry_size: 100,
        ..Limits::default()
    };
    let w = walk_zip(&z, "x.zip", &limits, &mut noop());
    assert!(w.incomplete);
    assert_eq!(w.entries.len(), 1);
    assert_eq!(w.entries[0].path, "x.zip!/b.bin");
}

#[test]
fn small_well_compressed_entry_not_flagged() {
    let z = build(&[("z.bin", &vec![0u8; 64 * 1024])]);
    let limits = Limits {
        max_ratio: 10,
        ..Limits::default()
    };
    let w = walk_zip(&z, "z.zip", &limits, &mut noop());
    assert!(!w.incomplete);
    assert_eq!(w.entries.len(), 1);
}

#[test]
fn budget_exhaustion_stops_walk() {
    let z = build(&[("big.bin", &[1u8; 5000]), ("empty", b""), ("small", b"x")]);
    let limits = Limits {
        max_total_uncompressed: 100,
        ..Limits::default()
    };
    let w = walk_zip(&z, "x.zip", &limits, &mut noop());
    assert!(w.incomplete);
    assert!(w.entries.is_empty());
}

#[test]
fn exact_budget_fit_is_complete() {
    let z = build(&[("a", &[1u8; 10]), ("b", &[2u8; 20])]);
    let limits = Limits {
        max_total_uncompressed: 30,
        ..Limits::default()
    };
    let w = walk_zip(&z, "x.zip", &limits, &mut noop());
    assert!(!w.incomplete);
    assert_eq!(w.entries.len(), 2);
}

// ---- Plan 5b Task 9: bounded, clocked walk from a reader ------------------

fn build_stored(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut w = ZipWriter::new(Cursor::new(Vec::new()));
    let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
    for (name, data) in files {
        w.start_file(*name, opts).unwrap();
        w.write_all(data).unwrap();
    }
    w.finish().unwrap().into_inner()
}

/// Bytes that do not compress, so ratio caps never bind.
fn noise(n: usize) -> Vec<u8> {
    let mut x = 0x9E37_79B9_7F4A_7C15u64;
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect()
}

/// A deadline that never expires and counts how often it was asked.
#[derive(Default)]
struct Counting(Cell<u64>);

impl Deadline for Counting {
    fn expired(&self) -> bool {
        self.0.set(self.0.get() + 1);
        false
    }
}

/// A deadline that expires at its `n`-th check (0: the first).
struct Countdown(Cell<u64>);

impl Countdown {
    fn after(n: u64) -> Countdown {
        Countdown(Cell::new(n))
    }
}

impl Deadline for Countdown {
    fn expired(&self) -> bool {
        let n = self.0.get();
        if n == 0 {
            return true;
        }
        self.0.set(n - 1);
        false
    }
}

/// A reader that returns at most 7 bytes per read and counts the bytes read.
struct Trickle<R> {
    inner: R,
    read: u64,
}

impl<R: Read> Read for Trickle<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = buf.len().min(7);
        let n = self.inner.read(&mut buf[..n])?;
        self.read += n as u64;
        Ok(n)
    }
}

impl<R: Seek> Seek for Trickle<R> {
    fn seek(&mut self, to: SeekFrom) -> std::io::Result<u64> {
        self.inner.seek(to)
    }
}

fn trickle(bytes: &[u8]) -> Trickle<Cursor<&[u8]>> {
    Trickle {
        inner: Cursor::new(bytes),
        read: 0,
    }
}

/// [`walk_zip_reader`] over `bytes` with `top` and `deadline`, recording
/// what the visitor saw.
fn reader_walk(
    bytes: &[u8],
    limits: &Limits,
    top: &TopLevel,
    deadline: &dyn Deadline,
) -> (Walk, Vec<(String, EntryNames)>) {
    let mut seen = Vec::new();
    let w = walk_zip_reader(
        &mut trickle(bytes),
        "t.zip",
        limits,
        top,
        deadline,
        &mut |e, data, names| {
            assert_eq!(e.size, data.len() as u64);
            seen.push((e.path.clone(), names.clone()));
        },
    );
    (w, seen)
}

fn walk_default(bytes: &[u8]) -> Walk {
    reader_walk(
        bytes,
        &Limits::default(),
        &TopLevel::default(),
        &Counting::default(),
    )
    .0
}

fn issues(list: &[WalkIssue]) -> BTreeSet<WalkIssue> {
    list.iter().copied().collect()
}

#[test]
fn walk_clock_expires_between_entries() {
    let z = build(&[("a.txt", b"a"), ("b.txt", b"b"), ("c.txt", b"c")]);
    let counting = Counting::default();
    let (full, _) = reader_walk(&z, &Limits::default(), &TopLevel::default(), &counting);
    assert!(!full.incomplete);
    assert_eq!(full.entries.len(), 3);
    let checks = counting.0.get();
    // At least one check per entry and one per level.
    assert!(checks >= 4, "{checks}");
    let mut partial = false;
    for n in 0..checks {
        let (w, seen) = reader_walk(
            &z,
            &Limits::default(),
            &TopLevel::default(),
            &Countdown::after(n),
        );
        assert_eq!(w.issues, issues(&[WalkIssue::TimeLimit]), "checks {n}");
        assert!(w.incomplete);
        assert_eq!(seen.len(), w.entries.len());
        // What was walked is a prefix of the full walk.
        for (a, b) in w.entries.iter().zip(&full.entries) {
            assert_eq!((&a.path, a.sha256), (&b.path, b.sha256));
        }
        partial |= (1..3).contains(&w.entries.len());
    }
    assert!(partial, "an expiry between two entries was exercised");
    let (w, _) = reader_walk(
        &z,
        &Limits::default(),
        &TopLevel::default(),
        &Countdown::after(checks),
    );
    assert!(!w.incomplete);
}

#[test]
fn walk_clock_expires_within_a_large_entry() {
    const BLOCK: usize = 64 * 1024;
    let big = noise(16 * BLOCK);
    let z = build_stored(&[("big.bin", &big)]);
    let counting = Counting::default();
    let (full, _) = reader_walk(&z, &Limits::default(), &TopLevel::default(), &counting);
    assert!(!full.incomplete);
    // One check per 64 KiB block of the entry, at least.
    let checks = counting.0.get();
    assert!(checks >= 16, "{checks}");
    // Expiring after a few checks stops inside the entry: nothing recorded.
    let deadline = Countdown::after(checks - 8);
    let (w, seen) = reader_walk(&z, &Limits::default(), &TopLevel::default(), &deadline);
    assert_eq!(w.issues, issues(&[WalkIssue::TimeLimit]));
    assert!(w.entries.is_empty() && seen.is_empty());
}

/// `files` stored entries with 40-byte names: a central directory of about
/// 86 bytes per entry.
fn many_entries(files: usize) -> Vec<u8> {
    let mut w = ZipWriter::new(Cursor::new(Vec::new()));
    let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
    for i in 0..files {
        w.start_file(format!("{i:040}"), opts).unwrap();
    }
    w.finish().unwrap().into_inner()
}

#[test]
fn top_level_directory_over_bound_is_directory_issue_before_parse() {
    let z = many_entries(3000);
    let top = TopLevel {
        max_directory_bytes: 64 * 1024,
        ..TopLevel::default()
    };
    let mut visited = 0;
    let mut r = trickle(&z);
    let w = walk_zip_reader(
        &mut r,
        "t.zip",
        &Limits::default(),
        &top,
        &Counting::default(),
        &mut |_, _, _| visited += 1,
    );
    assert_eq!(w.issues, issues(&[WalkIssue::Directory]));
    assert!(w.entries.is_empty());
    assert_eq!(visited, 0);
    // Only the end window was read, not the 250 KiB directory.
    assert!(r.read < 100 * 1024, "{} bytes read", r.read);
    // Within the default bound it is walked.
    let w = walk_default(&z);
    assert!(!w.incomplete, "{:?}", w.issues);
    assert_eq!(w.entries.len(), 3000);
}

/// A stored archive of one entry of `n` bytes whose end record gives a
/// directory offset of 0 and a size that does not lead to a record: a reader
/// must search `0..end record` for the directory.
fn searched_directory(n: usize) -> Vec<u8> {
    let mut z = build_stored(&[("pad.bin", &noise(n))]);
    let eocd = z.len() - 22;
    assert_eq!(&z[eocd..eocd + 4], b"PK\x05\x06");
    let size = u32::from_le_bytes(z[eocd + 12..eocd + 16].try_into().unwrap());
    z[eocd + 12..eocd + 16].copy_from_slice(&(size + 1).to_le_bytes());
    z[eocd + 16..eocd + 20].copy_from_slice(&0u32.to_le_bytes());
    z
}

#[test]
fn top_level_search_over_256k_is_directory_issue() {
    assert_eq!(TopLevel::default().max_searched_directory_bytes, 256 * 1024);
    let w = walk_default(&searched_directory(300 * 1024));
    assert_eq!(w.issues, issues(&[WalkIssue::Directory]));
    assert!(w.entries.is_empty());
    let w = walk_default(&searched_directory(200 * 1024));
    assert!(!w.issues.contains(&WalkIssue::Directory), "{:?}", w.issues);
    // `korin scan` (`walk_zip`) has the same default bounds (fix round 1, m3).
    let w = walk_zip(
        &searched_directory(300 * 1024),
        "t.zip",
        &Limits::default(),
        &mut noop(),
    );
    assert_eq!(w.issues, issues(&[WalkIssue::Directory]));
}

/// A valid ZIP64 archive behind `prefix` junk bytes whose locator gives the
/// end record's offset relative to the archive, not to the file: zip 9.9
/// searches the whole input for the record (unbounded), so it is refused.
fn misplaced_zip64_locator(prefix: usize) -> Vec<u8> {
    let z = build_stored(&[("a.txt", b"hello")]);
    let eocd = z.len() - 22;
    let u16_at = |at: usize| u64::from(u16::from_le_bytes([z[at], z[at + 1]]));
    let u32_at = |at: usize| u64::from(u32::from_le_bytes(z[at..at + 4].try_into().unwrap()));
    let (total, cd_size, cd_off) = (u16_at(eocd + 10), u32_at(eocd + 12), u32_at(eocd + 16));
    // The junk starts like a ZIP, so that the walk recurses into it.
    let mut f = b"PK\x03\x04".to_vec();
    f.resize(prefix, 0);
    f.extend_from_slice(&z[..eocd]);
    let record = cd_off + cd_size; // relative to the archive
    f.extend_from_slice(b"PK\x06\x06");
    f.extend_from_slice(&44u64.to_le_bytes());
    f.extend_from_slice(&45u16.to_le_bytes());
    f.extend_from_slice(&45u16.to_le_bytes());
    f.extend_from_slice(&0u32.to_le_bytes());
    f.extend_from_slice(&0u32.to_le_bytes());
    f.extend_from_slice(&total.to_le_bytes());
    f.extend_from_slice(&total.to_le_bytes());
    f.extend_from_slice(&cd_size.to_le_bytes());
    f.extend_from_slice(&cd_off.to_le_bytes());
    f.extend_from_slice(b"PK\x06\x07");
    f.extend_from_slice(&0u32.to_le_bytes());
    f.extend_from_slice(&record.to_le_bytes()); // off by `prefix`
    f.extend_from_slice(&1u32.to_le_bytes());
    f.extend_from_slice(b"PK\x05\x06");
    f.extend_from_slice(&[0, 0, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF]);
    f.extend_from_slice(&[0xFF; 8]);
    f.extend_from_slice(&[0, 0]);
    f
}

#[test]
fn nested_displaced_zip64_locator_rejected() {
    let inner = misplaced_zip64_locator(100);
    // Sanity: the ZIP reader accepts it after its search.
    let mut a = zip::ZipArchive::new(Cursor::new(&inner)).expect("zip finds the record");
    assert!(a.by_name("a.txt").is_ok());
    // Nested, through the CLI walk: refused, the nested entry itself kept.
    let outer = build_stored(&[("in.zip", &inner)]);
    let w = walk_zip(&outer, "t.zip", &Limits::default(), &mut noop());
    assert_eq!(w.issues, issues(&[WalkIssue::Zip64Locator]));
    let paths: Vec<&str> = w.entries.iter().map(|e| e.path.as_str()).collect();
    assert_eq!(paths, ["t.zip!/in.zip"]);
    // At the top level too.
    let w = walk_default(&inner);
    assert_eq!(w.issues, issues(&[WalkIssue::Zip64Locator]));
    assert!(w.entries.is_empty());
}

/// CRC-32 (IEEE) of `b`, as the Unicode Path extra field stores it.
fn crc32(b: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &byte in b {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = if crc & 1 == 1 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

/// Entries `(header name, Unicode Path name or none, data)`; the field's CRC
/// matches the header name, so zip 9.9 shows the field's name.
fn zip_with_unicode_paths(entries: &[(&str, Option<&str>, &[u8])]) -> Vec<u8> {
    let mut w = ZipWriter::new(Cursor::new(Vec::new()));
    for (name, upath, data) in entries {
        let mut opts =
            zip::write::FullFileOptions::default().compression_method(CompressionMethod::Deflated);
        if let Some(u) = upath {
            let mut field = vec![1u8];
            field.extend_from_slice(&crc32(name.as_bytes()).to_le_bytes());
            field.extend_from_slice(u.as_bytes());
            opts.add_extra_field(0x7075, field, false).unwrap();
        }
        w.start_file(*name, opts).unwrap();
        w.write_all(data).unwrap();
    }
    w.finish().unwrap().into_inner()
}

#[test]
fn unicode_path_disagreement_reports_both_names_and_issue() {
    let z = zip_with_unicode_paths(&[
        ("factura.pdf.apk", Some("factura.pdf"), b"x"),
        ("same.txt", Some("same.txt"), b"y"),
        ("plain.txt", None, b"z"),
    ]);
    let (w, seen) = reader_walk(
        &z,
        &Limits::default(),
        &TopLevel::default(),
        &Counting::default(),
    );
    assert_eq!(w.issues, issues(&[WalkIssue::UnicodePath]));
    assert_eq!(seen.len(), 3);
    let (path, names) = &seen[0];
    assert_eq!(path, "t.zip!/factura.pdf");
    assert_eq!(names.shown, "factura.pdf");
    assert_eq!(names.raw, "factura.pdf.apk");
    assert_eq!(names.unicode, vec!["factura.pdf".to_string()]);
    assert!(names.differ);
    assert!(!seen[1].1.differ);
    assert!(!seen[2].1.differ);
    // The same archive nested: the issue is reported from level 2 too.
    let outer = build(&[("in.zip", &z)]);
    let w = walk_zip(&outer, "o.zip", &Limits::default(), &mut noop());
    assert_eq!(w.issues, issues(&[WalkIssue::UnicodePath]));
    assert_eq!(w.entries.len(), 4);
    // The name rules see the header name as well: a double extension and
    // an APK name that only the header carries are reported.
    let hashes = HashSet256::build(Vec::new());
    let trackers =
        TrackerDb::from_json(r#"{"format":1,"license":"Apache-2.0","trackers":[]}"#).unwrap();
    let ctx = ScanContext {
        hashes: &hashes,
        trackers: &trackers,
        limits: Limits::default(),
    };
    let r = scan_bytes("t.zip", &z, &ctx);
    assert!(r.incomplete);
    assert!(
        r.findings.iter().any(
            |f| matches!(f, Finding::DoubleExtension { path } if path == "t.zip!/factura.pdf")
        ),
        "{:?}",
        r.findings
    );
    assert!(
        r.findings
            .iter()
            .any(|f| matches!(f, Finding::EmbeddedApk { .. })),
        "{:?}",
        r.findings
    );
}

/// The entries of a walk, comparable across walks.
fn summary(w: &Walk) -> Vec<(String, u64, [u8; 32])> {
    w.entries
        .iter()
        .chain(&w.unrecorded)
        .map(|e| (e.path.clone(), e.size, e.sha256))
        .collect()
}

/// A ZIP of the given entries; an entry flagged `nested` holds a ZIP of
/// the entries before it.
fn fabricated(files: &[(String, Vec<u8>, bool, bool)]) -> Vec<u8> {
    let mut w = ZipWriter::new(Cursor::new(Vec::new()));
    let mut done: Vec<(String, Vec<u8>)> = Vec::new();
    for (name, data, deflate, nested) in files {
        let method = if *deflate {
            CompressionMethod::Deflated
        } else {
            CompressionMethod::Stored
        };
        let opts = SimpleFileOptions::default().compression_method(method);
        let data = if *nested {
            let refs: Vec<(&str, &[u8])> = done
                .iter()
                .map(|(n, d)| (n.as_str(), d.as_slice()))
                .collect();
            build(&refs)
        } else {
            data.clone()
        };
        // Repeated names are left to `each_limit_maps_to_its_issue`.
        if done.iter().any(|(n, _)| n == name) {
            continue;
        }
        w.start_file(name.as_str(), opts).unwrap();
        w.write_all(&data).unwrap();
        done.push((name.clone(), data));
    }
    w.finish().unwrap().into_inner()
}

fn entry_strategy() -> impl Strategy<Value = (String, Vec<u8>, bool, bool)> {
    (
        "[a-z]{1,8}(\\.(txt|apk|zip|exe))?",
        proptest::collection::vec(any::<u8>(), 0..300),
        any::<bool>(),
        proptest::bool::weighted(0.2),
    )
}

fn limits_strategy() -> impl Strategy<Value = Limits> {
    (1u32..4, 1u32..12, 0u64..3000, 0u64..600, 1u64..200).prop_map(
        |(max_depth, max_entries, max_total_uncompressed, max_entry_size, max_ratio)| Limits {
            max_depth,
            max_entries,
            max_total_uncompressed,
            max_entry_size,
            max_ratio,
        },
    )
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    /// The reader walk (short reads, a `Read + Seek` source) and the bytes
    /// walk agree on fabricated archives.
    #[test]
    fn reader_walk_equals_bytes_walk(
        files in proptest::collection::vec(entry_strategy(), 0..8),
        limits in limits_strategy(),
    ) {
        let z = fabricated(&files);
        let mut from_bytes = Vec::new();
        let a = walk_zip(&z, "t.zip", &limits, &mut |e, _| from_bytes.push(e.path.clone()));
        let top = TopLevel {
            max_entry: limits.max_entry_size,
            ..TopLevel::default()
        };
        let mut from_reader = Vec::new();
        let b = walk_zip_reader(
            &mut trickle(&z),
            "t.zip",
            &limits,
            &top,
            &Counting::default(),
            &mut |e, _, _| from_reader.push(e.path.clone()),
        );
        prop_assert_eq!(summary(&a), summary(&b));
        prop_assert_eq!(&a.issues, &b.issues);
        prop_assert_eq!(a.incomplete, b.incomplete);
        prop_assert_eq!(from_bytes, from_reader);
    }

    /// [S15] Every cause of an incomplete walk is named, and only those.
    #[test]
    fn incomplete_iff_issues(
        files in proptest::collection::vec(entry_strategy(), 0..8),
        limits in limits_strategy(),
        flips in proptest::collection::vec((any::<prop::sample::Index>(), any::<u8>()), 0..4),
        cut in any::<prop::sample::Index>(),
        truncate in any::<bool>(),
        checks in proptest::option::of(0u64..40),
    ) {
        let mut z = fabricated(&files);
        if !z.is_empty() {
            for (at, x) in &flips {
                let i = at.index(z.len());
                z[i] ^= x;
            }
            if truncate {
                z.truncate(cut.index(z.len()));
            }
        }
        let a = walk_zip(&z, "t.zip", &limits, &mut |_, _| {});
        prop_assert_eq!(a.incomplete, !a.issues.is_empty(), "{:?}", a.issues);
        let deadline: Box<dyn Deadline> = match checks {
            Some(n) => Box::new(Countdown::after(n)),
            None => Box::new(Counting::default()),
        };
        let (b, _) = reader_walk(&z, &limits, &TopLevel::default(), &*deadline);
        prop_assert_eq!(b.incomplete, !b.issues.is_empty(), "{:?}", b.issues);
        if a.top_level_duplicates {
            prop_assert!(a.issues.contains(&WalkIssue::Duplicates));
        }
        if !a.unrecorded.is_empty() {
            prop_assert!(a.issues.contains(&WalkIssue::NameTooLong));
        }
    }
}

/// Sets bit 0 (encrypted) of the general-purpose flags of the entry named
/// `name`, in its local header and in its directory record.
fn mark_encrypted(z: &mut [u8], name: &[u8]) {
    let mut patched = 0;
    for i in 0..z.len().saturating_sub(4) {
        let (flags, name_at) = match &z[i..i + 4] {
            b"PK\x03\x04" => (i + 6, i + 30),
            b"PK\x01\x02" => (i + 8, i + 46),
            _ => continue,
        };
        if z.get(name_at..name_at + name.len()) == Some(name) {
            z[flags] |= 1;
            patched += 1;
        }
    }
    assert_eq!(patched, 2);
}

#[test]
fn encrypted_entry_is_unreadable() {
    let mut z = build(&[("secret.bin", b"secret"), ("open.txt", b"open")]);
    mark_encrypted(&mut z, b"secret.bin");
    let w = walk_default(&z);
    assert_eq!(w.issues, issues(&[WalkIssue::Unreadable]));
    let paths: Vec<&str> = w.entries.iter().map(|e| e.path.as_str()).collect();
    assert_eq!(paths, ["t.zip!/open.txt"]);
}

/// Two top-level entries named `a.txt` (the second renamed after writing).
fn duplicate_names() -> Vec<u8> {
    let mut z = build_stored(&[("a.txt", b"1"), ("a.txu", b"2")]);
    let pat = b"a.txu";
    let at: Vec<usize> = (0..=z.len() - pat.len())
        .filter(|&i| &z[i..i + pat.len()] == pat)
        .collect();
    assert_eq!(at.len(), 2);
    for i in at {
        z[i + pat.len() - 1] = b't';
    }
    z
}

/// [S15] One archive per issue; each gives exactly its issue.
#[test]
fn each_limit_maps_to_its_issue() {
    let d = Limits::default();
    let t = TopLevel::default();
    let run = |z: &[u8], limits: &Limits, top: &TopLevel, deadline: &dyn Deadline| {
        reader_walk(z, limits, top, deadline).0.issues
    };
    let never = Counting::default();
    let mut encrypted = build(&[("s.bin", b"s")]);
    mark_encrypted(&mut encrypted, b"s.bin");
    let long = "n".repeat(2000);
    let cases: Vec<(WalkIssue, BTreeSet<WalkIssue>)> = vec![
        (
            WalkIssue::Depth,
            run(
                &nest(3, b"leaf"),
                &Limits {
                    max_depth: 2,
                    ..d.clone()
                },
                &t,
                &never,
            ),
        ),
        (
            WalkIssue::Entries,
            run(
                &build(&[("a", b"1"), ("b", b"2")]),
                &Limits {
                    max_entries: 1,
                    ..d.clone()
                },
                &t,
                &never,
            ),
        ),
        (
            WalkIssue::Total,
            run(
                &build_stored(&[("a", &noise(5000))]),
                &Limits {
                    max_total_uncompressed: 100,
                    ..d.clone()
                },
                &t,
                &never,
            ),
        ),
        (
            WalkIssue::EntrySize,
            run(
                &build_stored(&[("a", &noise(1000))]),
                &d,
                &TopLevel {
                    max_entry: 100,
                    ..t.clone()
                },
                &never,
            ),
        ),
        (
            WalkIssue::Ratio,
            run(
                &build(&[("z", &vec![0u8; 2 * 1024 * 1024])]),
                &d,
                &t,
                &never,
            ),
        ),
        (
            WalkIssue::Directory,
            run(
                &build(&[("a", b"1")]),
                &d,
                &TopLevel {
                    max_directory_bytes: 10,
                    ..t.clone()
                },
                &never,
            ),
        ),
        (
            WalkIssue::Zip64Locator,
            run(&misplaced_zip64_locator(100), &d, &t, &never),
        ),
        (WalkIssue::Unreadable, run(&encrypted, &d, &t, &never)),
        (
            WalkIssue::TimeLimit,
            run(&build(&[("a", b"1")]), &d, &t, &Countdown::after(0)),
        ),
        (
            WalkIssue::UnicodePath,
            run(
                &zip_with_unicode_paths(&[("a", Some("b"), b"1")]),
                &d,
                &t,
                &never,
            ),
        ),
        (
            WalkIssue::Duplicates,
            run(&duplicate_names(), &d, &t, &never),
        ),
        (
            WalkIssue::NameTooLong,
            run(&build(&[(long.as_str(), b"1")]), &d, &t, &never),
        ),
    ];
    for (issue, got) in &cases {
        assert_eq!(got, &issues(&[*issue]), "{issue:?}");
    }
    let covered: BTreeSet<WalkIssue> = cases.iter().map(|(i, _)| *i).collect();
    assert_eq!(covered, WalkIssue::ALL.into_iter().collect());
    // [N4] Nested entries follow `Limits::max_entry_size`, not `TopLevel`.
    let nested = build_stored(&[("in.zip", &build_stored(&[("a", &noise(1000))]))]);
    let got = run(
        &nested,
        &Limits {
            max_entry_size: 100,
            ..d.clone()
        },
        &TopLevel {
            max_entry: 1 << 20,
            ..t.clone()
        },
        &never,
    );
    assert_eq!(got, issues(&[WalkIssue::EntrySize]));
    // Duplicates at the top level are also flagged as such.
    let w = walk_zip(&duplicate_names(), "t.zip", &d, &mut noop());
    assert!(w.top_level_duplicates);
}

/// [N4] `korin scan` keeps its 128 MiB top-level entry cap.
#[test]
fn cli_walk_keeps_128mib_top_entry() {
    const MIB128: usize = 128 * 1024 * 1024;
    assert_eq!(TopLevel::default().max_entry, MIB128 as u64);
    let mut data = vec![0x5Au8; MIB128];
    let z = build_stored(&[("big.bin", &data)]);
    let w = walk_zip(&z, "t.zip", &Limits::default(), &mut noop());
    assert!(!w.incomplete, "{:?}", w.issues);
    assert_eq!(w.entries[0].size, MIB128 as u64);
    drop(z);
    data.push(0x5A);
    let z = build_stored(&[("big.bin", &data)]);
    drop(data);
    let w = walk_zip(&z, "t.zip", &Limits::default(), &mut noop());
    assert_eq!(w.issues, issues(&[WalkIssue::EntrySize]));
}

/// Task 9 review I1: zip 9.9 decides "directory" from the Unicode Path
/// name. Header `payload.apk` with a Unicode Path `payload.apk/` is a file
/// for Android; the walk must read and hash it and report the disagreement,
/// never skip it as a directory and call the archive complete.
#[test]
fn unicode_path_directory_name_does_not_hide_a_file() {
    let payload = b"known bad payload".to_vec();
    let z = zip_with_unicode_paths(&[("payload.apk", Some("payload.apk/"), &payload)]);
    let shown: Vec<String> = {
        let mut a = zip::ZipArchive::new(Cursor::new(&z)).unwrap();
        (0..a.len())
            .map(|i| {
                a.by_index(i)
                    .ok()
                    .and_then(|f| f.name().ok().map(|n| n.to_string()))
                    .unwrap_or_default()
            })
            .collect()
    };
    assert_eq!(shown, ["payload.apk/"], "zip shows the Unicode Path name");
    let (w, seen) = reader_walk(
        &z,
        &Limits::default(),
        &TopLevel::default(),
        &Counting::default(),
    );
    assert!(w.issues.contains(&WalkIssue::UnicodePath), "{:?}", w.issues);
    assert_eq!(w.entries.len(), 1);
    assert_eq!(w.entries[0].sha256, sha256_reader(&payload[..]).unwrap());
    assert_eq!(seen[0].1.raw, "payload.apk");
    let w = walk_zip(&z, "t.zip", &Limits::default(), &mut noop());
    assert!(w.issues.contains(&WalkIssue::UnicodePath));
    assert_eq!(w.entries.len(), 1);
    // Through the rules: the known hash is found.
    let hashes = HashSet256::build(vec![sha256_reader(&payload[..]).unwrap()]);
    let trackers =
        TrackerDb::from_json(r#"{"format":1,"license":"Apache-2.0","trackers":[]}"#).unwrap();
    let ctx = ScanContext {
        hashes: &hashes,
        trackers: &trackers,
        limits: Limits::default(),
    };
    let r = scan_bytes("t.zip", &z, &ctx);
    assert_eq!(
        r.verdict,
        korin_core::scan::Verdict::Malware,
        "{:?}",
        r.findings
    );
    assert!(r.incomplete);
    // A real directory, named as one by both its header and its field, is
    // still skipped without an issue.
    let mut w = ZipWriter::new(Cursor::new(Vec::new()));
    w.add_directory("d/", SimpleFileOptions::default()).unwrap();
    let z = w.finish().unwrap().into_inner();
    let w = walk_default(&z);
    assert!(!w.incomplete, "{:?}", w.issues);
    assert!(w.entries.is_empty());
}

/// Replaces the name `from` with `to` (same length) in the local header
/// and/or the directory record of a stored archive.
fn rename(z: &mut [u8], from: &[u8], to: &[u8], local: bool, central: bool) {
    assert_eq!(from.len(), to.len());
    let mut patched = 0;
    for i in 0..z.len().saturating_sub(4) {
        let name_at = match &z[i..i + 4] {
            b"PK\x03\x04" if local => i + 30,
            b"PK\x01\x02" if central => i + 46,
            _ => continue,
        };
        if z.get(name_at..name_at + from.len()) == Some(from) {
            z[name_at..name_at + from.len()].copy_from_slice(to);
            patched += 1;
        }
    }
    assert_eq!(patched, usize::from(local) + usize::from(central));
}

/// Task 9 re-review I2 and n1: no entry holding data that some reader
/// extracts is skipped as a directory while the walk says it is complete.
/// Each case must be hashed (and so found by its known hash), or the walk
/// incomplete; `scan_bytes` never says a complete `Clean`.
#[test]
fn directory_like_names_never_hide_data() {
    let payload = b"known bad payload".to_vec();
    let sha = sha256_reader(&payload[..]).unwrap();
    // D: a header name ending in `\`: a file for Android.
    let mut d = build_stored(&[("p.apkX", &payload)]);
    rename(&mut d, b"p.apkX", b"p.apk\\", true, true);
    // F: a `d/` entry carrying data.
    let mut f = build_stored(&[("dX", &payload)]);
    rename(&mut f, b"dX", b"d/", true, true);
    // G: central `dddd/`, local `p.apk`, data present: a streaming reader
    // extracts `p.apk`.
    let mut g = build_stored(&[("p.apk", &payload)]);
    rename(&mut g, b"p.apk", b"dddd/", false, true);
    // B (n1): a Unicode Path ending in `\`.
    let b = zip_with_unicode_paths(&[("p.apk", Some("p.apk\\"), &payload)]);
    // E: header `p.apk\`, Unicode Path `p.apk/`.
    let mut e = zip_with_unicode_paths(&[("p.apkX", Some("p.apk/"), &payload)]);
    {
        // The field's CRC names `p.apkX`; rename the header after it, so zip
        // keeps the header name (CRC mismatch) or not: both must be safe.
        rename(&mut e, b"p.apkX", b"p.apk\\", true, true);
    }
    let hashes = HashSet256::build(vec![sha]);
    let trackers =
        TrackerDb::from_json(r#"{"format":1,"license":"Apache-2.0","trackers":[]}"#).unwrap();
    let ctx = ScanContext {
        hashes: &hashes,
        trackers: &trackers,
        limits: Limits::default(),
    };
    for (case, z, expect) in [
        ("D", &d, issues(&[])),
        ("F", &f, issues(&[])),
        ("G", &g, issues(&[WalkIssue::UnicodePath])),
        ("B", &b, issues(&[WalkIssue::UnicodePath])),
        ("E", &e, issues(&[WalkIssue::UnicodePath])),
    ] {
        let w = walk_default(z);
        assert_eq!(w.issues, expect, "{case}");
        let hashed = w.entries.iter().any(|x| x.sha256 == sha);
        assert!(hashed, "{case}: the data is hashed");
        let w = walk_zip(z, "t.zip", &Limits::default(), &mut noop());
        assert!(w.entries.iter().any(|x| x.sha256 == sha), "{case}");
        let r = scan_bytes("t.zip", z, &ctx);
        assert_eq!(
            r.verdict,
            korin_core::scan::Verdict::Malware,
            "{case}: {:?}",
            r.findings
        );
    }
}
