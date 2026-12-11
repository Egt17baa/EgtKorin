// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
//! `scan::app`: on-disk analysis of an installed app's APK files (base and
//! splits). Every APK here is fabricated by the test.
use std::io::{Cursor, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use korin_core::hashset::{HashSet256, Sha256, sha256_reader};
use korin_core::scan::{
    AppBudget, AppLimits, AppTrackers, FileResult, PositionalFile, ScanIssue, TrackerDb,
    app_trackers, hash_app_files,
};
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

#[path = "support/dex.rs"]
mod dex;
use dex::build_dex;

const FAKE: &str = "Lio/github/egt17baa/fake/Sdk;";
const OTHER: &str = "Lio/github/egt17baa/other/Sdk;";
const THIRD: &str = "Lio/github/egt17baa/third/Sdk;";

fn trackers() -> TrackerDb {
    TrackerDb::from_json(
        r#"{"format":1,"license":"Apache-2.0","trackers":[
            {"id":"fake","name":"Fake","category":"ads","prefixes":["Lio/github/egt17baa/fake/"]},
            {"id":"other","name":"Other","category":"analytics","prefixes":["Lio/github/egt17baa/other/"]},
            {"id":"third","name":"Third","category":"crash","prefixes":["Lio/github/egt17baa/third/"]}]}"#,
    )
    .unwrap()
}

fn sha(b: &[u8]) -> Sha256 {
    sha256_reader(b).unwrap()
}

fn zip_with(files: &[(&str, &[u8])], method: CompressionMethod) -> Vec<u8> {
    let mut w = ZipWriter::new(Cursor::new(Vec::new()));
    let opts = SimpleFileOptions::default().compression_method(method);
    for (name, data) in files {
        w.start_file(*name, opts).unwrap();
        w.write_all(data).unwrap();
    }
    w.finish().unwrap().into_inner()
}

fn zip_of(files: &[(&str, &[u8])]) -> Vec<u8> {
    zip_with(files, CompressionMethod::Deflated)
}

/// A fresh directory for one test, removed when dropped.
struct TmpDir(PathBuf);

impl std::ops::Deref for TmpDir {
    type Target = Path;
    fn deref(&self) -> &Path {
        &self.0
    }
}

impl Drop for TmpDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn dir() -> TmpDir {
    static N: AtomicU32 = AtomicU32::new(0);
    let d = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "app-scan-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&d).unwrap();
    TmpDir(d)
}

fn write(d: &Path, name: &str, bytes: &[u8]) -> PathBuf {
    let p = d.join(name);
    std::fs::write(&p, bytes).unwrap();
    p
}

/// What the app learns from the two steps over the same paths.
#[derive(Debug, PartialEq)]
struct Scan {
    files: Vec<FileResult>,
    trackers: Vec<String>,
    tracker_issues: Vec<ScanIssue>,
}

/// Both steps as the app runs them: [`hash_app_files`], then
/// [`app_trackers`] over the files that were hashed, each with the whole of
/// `limits.max_duration` and of `limits.max_total_dex_bytes`. A file without
/// a hash is not analysed, and its issue is also a tracker issue.
fn scan(paths: &[&Path], hashes: Option<&HashSet256>, limits: &AppLimits) -> Scan {
    let files = hash_app_files(paths, hashes, limits, limits.max_duration);
    let mut tracker_issues = Vec::new();
    let mut readers = Vec::new();
    for (p, f) in paths.iter().zip(&files) {
        match f.issue {
            Some(issue) if !tracker_issues.contains(&issue) => tracker_issues.push(issue),
            Some(_) => {}
            None => readers.push(PositionalFile::new(std::fs::File::open(p).unwrap()).unwrap()),
        }
    }
    let budget = AppBudget {
        duration: limits.max_duration,
        dex_bytes: limits.max_total_dex_bytes,
    };
    let t = app_trackers(&mut readers, &trackers(), limits, &budget);
    for issue in t.issues {
        if !tracker_issues.contains(&issue) {
            tracker_issues.push(issue);
        }
    }
    Scan {
        files,
        trackers: t.trackers,
        tracker_issues,
    }
}

fn base_apk() -> Vec<u8> {
    base_apk_with("Lcom/example/Main;")
}

fn base_apk_with(class: &str) -> Vec<u8> {
    zip_of(&[
        ("AndroidManifest.xml", b"manifest"),
        ("classes.dex", &build_dex(&[class])),
    ])
}

#[test]
fn defaults_are_the_planned_limits() {
    let l = AppLimits::default();
    assert_eq!(l.max_file_bytes, 4 * 1024 * 1024 * 1024);
    assert_eq!(l.max_dex_bytes, 64 * 1024 * 1024);
    assert_eq!(l.max_total_dex_bytes, 512 * 1024 * 1024);
    assert_eq!(l.max_entries, 65_535);
    assert_eq!(l.max_directory_bytes, 32 * 1024 * 1024);
    assert_eq!(l.max_searched_directory_bytes, 256 * 1024);
    assert_eq!(l.max_ratio, korin_core::scan::Limits::default().max_ratio);
    assert_eq!(l.max_duration, Duration::from_secs(90));
}

#[test]
fn issue_codes_are_stable() {
    let all = [
        (ScanIssue::Unreadable, "unreadable"),
        (ScanIssue::TooLarge, "too_large"),
        (ScanIssue::NotZip, "not_zip"),
        (ScanIssue::ZipLimit, "zip_limit"),
        (ScanIssue::Ambiguous, "ambiguous"),
        (ScanIssue::DexInvalid, "dex_invalid"),
        (ScanIssue::DexTooLarge, "dex_too_large"),
        (ScanIssue::Ratio, "ratio"),
        (ScanIssue::TimeLimit, "time_limit"),
    ];
    for (issue, code) in all {
        assert_eq!(issue.code(), code);
        assert_eq!(ScanIssue::from_code(code), Some(issue));
    }
    assert_eq!(ScanIssue::ALL.map(ScanIssue::code), all.map(|(_, c)| c));
    assert_eq!(ScanIssue::from_code("pending"), None);
}

#[test]
fn base_and_split_hashes_in_path_order() {
    let d = dir();
    let base = base_apk();
    let split = zip_of(&[("res/a.xml", b"split")]);
    let (pb, ps) = (write(&d, "base.apk", &base), write(&d, "split.apk", &split));
    let r = scan(&[&ps, &pb], None, &AppLimits::default());
    assert_eq!(r.files.len(), 2);
    assert_eq!(r.files[0].sha256, Some(sha(&split)));
    assert_eq!(r.files[0].size, split.len() as u64);
    assert_eq!(r.files[1].sha256, Some(sha(&base)));
    assert_eq!(r.files[1].size, base.len() as u64);
    assert!(r.files.iter().all(|f| f.issue.is_none()));
    assert!(r.tracker_issues.is_empty());
    assert!(r.trackers.is_empty());
}

#[test]
fn known_hash_in_split_marks_only_that_file() {
    let d = dir();
    let split = zip_of(&[("res/a.xml", b"bad split")]);
    let (pb, ps) = (
        write(&d, "base.apk", &base_apk()),
        write(&d, "s.apk", &split),
    );
    let set = HashSet256::build([sha(&split)]);
    let r = scan(&[&pb, &ps], Some(&set), &AppLimits::default());
    assert!(!r.files[0].known);
    assert!(r.files[1].known);
}

#[test]
fn no_hash_set_never_marks_known() {
    let d = dir();
    let p = write(&d, "base.apk", &base_apk());
    let r = scan(&[&p], None, &AppLimits::default());
    assert!(r.files[0].sha256.is_some());
    assert!(!r.files[0].known);
}

#[test]
fn trackers_found_in_all_dex_of_base_and_splits() {
    let d = dir();
    let base = zip_of(&[
        ("classes.dex", &build_dex(&["Lcom/example/Main;"])),
        ("classes2.dex", &build_dex(&[FAKE])),
        // Not first-level, and not a DEX name: never read.
        ("assets/classes3.dex", &build_dex(&[OTHER])),
        ("classes.dex.bak", &build_dex(&[OTHER])),
    ]);
    let split = zip_of(&[("classes.dex", &build_dex(&[THIRD, FAKE]))]);
    let (pb, ps) = (write(&d, "base.apk", &base), write(&d, "split.apk", &split));
    let r = scan(&[&pb, &ps], None, &AppLimits::default());
    assert_eq!(r.trackers, vec!["fake".to_string(), "third".to_string()]);
    assert!(r.tracker_issues.is_empty());
}

#[test]
fn split_without_dex_is_not_an_issue() {
    let d = dir();
    let split = zip_of(&[("lib/arm64-v8a/libx.so", b"\x7fELF")]);
    let p = write(&d, "split.apk", &split);
    let r = scan(&[&p], None, &AppLimits::default());
    assert!(r.tracker_issues.is_empty());
    assert!(r.files[0].issue.is_none());
}

#[test]
fn missing_file_is_unreadable_without_hash() {
    let d = dir();
    let pb = write(&d, "base.apk", &base_apk());
    let missing = d.join("gone.apk");
    let r = scan(&[&pb, &missing], None, &AppLimits::default());
    assert!(r.files[0].sha256.is_some());
    assert_eq!(r.files[1].sha256, None);
    assert_eq!(r.files[1].issue, Some(ScanIssue::Unreadable));
    assert!(!r.files[1].known);
    // The missing file's DEX were not analysed either.
    assert_eq!(r.tracker_issues, vec![ScanIssue::Unreadable]);
}

#[test]
fn file_over_max_is_too_large_without_hash() {
    let d = dir();
    let small = write(&d, "small.apk", &[7u8; 1024]);
    let big = write(&d, "big.apk", &[7u8; 1025]);
    let limits = AppLimits {
        max_file_bytes: 1024,
        ..AppLimits::default()
    };
    let r = hash_app_files(&[&small, &big], None, &limits, limits.max_duration);
    assert_eq!(r[0].sha256, Some(sha(&[7u8; 1024])));
    assert_eq!(r[0].issue, None);
    assert_eq!(r[1].sha256, None);
    assert_eq!(r[1].issue, Some(ScanIssue::TooLarge));
}

#[test]
fn dex_over_cap_is_partial_not_clean() {
    let d = dir();
    let mut names: Vec<String> = (0..200).map(|i| format!("Lcom/x/C{i};")).collect();
    names.push(FAKE.into());
    let refs: Vec<&str> = names.iter().map(String::as_str).collect();
    let big_dex = build_dex(&refs);
    let apk = zip_with(&[("classes.dex", &big_dex)], CompressionMethod::Stored);
    let p = write(&d, "base.apk", &apk);
    let limits = AppLimits {
        max_dex_bytes: 1024,
        ..AppLimits::default()
    };
    assert!(big_dex.len() > 1024);
    let r = scan(&[&p], None, &limits);
    assert_eq!(r.files[0].sha256, Some(sha(&apk)));
    assert_eq!(r.files[0].issue, None);
    assert_eq!(r.tracker_issues, vec![ScanIssue::DexTooLarge]);
    assert!(r.trackers.is_empty());
}

#[test]
fn total_dex_budget_is_partial() {
    let d = dir();
    let dex = build_dex(&[FAKE]);
    let apk = zip_with(
        &[("classes.dex", &dex), ("classes2.dex", &dex)],
        CompressionMethod::Stored,
    );
    let p = write(&d, "base.apk", &apk);
    let limits = AppLimits {
        max_total_dex_bytes: dex.len() as u64 + 10,
        ..AppLimits::default()
    };
    let r = scan(&[&p], None, &limits);
    assert_eq!(r.trackers, vec!["fake".to_string()]);
    assert_eq!(r.tracker_issues, vec![ScanIssue::DexTooLarge]);
}

#[test]
fn invalid_dex_is_partial_keeps_hash() {
    let d = dir();
    let apk = zip_of(&[
        ("classes.dex", b"dex\n035\0 not really a dex".as_slice()),
        ("classes2.dex", &build_dex(&[FAKE])),
    ]);
    let p = write(&d, "base.apk", &apk);
    let r = scan(&[&p], None, &AppLimits::default());
    assert_eq!(r.files[0].sha256, Some(sha(&apk)));
    assert_eq!(r.tracker_issues, vec![ScanIssue::DexInvalid]);
    // The valid DEX is still analysed.
    assert_eq!(r.trackers, vec!["fake".to_string()]);
}

#[test]
fn hash_only_mode_does_not_read_dex() {
    let d = dir();
    let apk = zip_with(
        &[
            ("classes.dex", b"corrupt".as_slice()),
            ("classes2.dex", &vec![0u8; 4096]),
            ("classes3.dex", &build_dex(&[FAKE])),
        ],
        CompressionMethod::Stored,
    );
    let p = write(&d, "base.apk", &apk);
    let limits = AppLimits {
        max_dex_bytes: 1024,
        ..AppLimits::default()
    };
    let r = hash_app_files(&[&p], None, &limits, limits.max_duration);
    assert_eq!(r[0].sha256, Some(sha(&apk)));
    assert_eq!(r[0].issue, None);
    // Not a ZIP at all: still nothing reported by the hash step.
    let q = write(&d, "plain.bin", b"not a zip");
    let r = hash_app_files(&[&q], None, &limits, limits.max_duration);
    assert!(r[0].sha256.is_some());
    assert_eq!(r[0].issue, None);
}

#[test]
fn zip_bomb_dex_hits_ratio() {
    let d = dir();
    // 8 MiB of zeros deflate to a few KiB: far above a ratio of 100.
    let apk = zip_of(&[("classes.dex", &vec![0u8; 8 * 1024 * 1024])]);
    assert!(apk.len() < 64 * 1024);
    let p = write(&d, "base.apk", &apk);
    let r = scan(&[&p], None, &AppLimits::default());
    assert_eq!(r.files[0].sha256, Some(sha(&apk)));
    assert_eq!(r.tracker_issues, vec![ScanIssue::Ratio]);
}

/// `n` zeroed "records" followed by a classic end record declaring `n`
/// entries in them: plausible for the pre-check, rejected by the ZIP parser.
fn fake_directory(n: u16) -> Vec<u8> {
    let cd_size = u32::from(n) * 46;
    let mut b = vec![0u8; cd_size as usize];
    b.extend_from_slice(b"PK\x05\x06");
    b.extend_from_slice(&[0, 0, 0, 0]); // disk numbers
    b.extend_from_slice(&n.to_le_bytes());
    b.extend_from_slice(&n.to_le_bytes());
    b.extend_from_slice(&cd_size.to_le_bytes());
    b.extend_from_slice(&0u32.to_le_bytes()); // directory offset
    b.extend_from_slice(&0u16.to_le_bytes()); // comment length
    b
}

#[test]
fn declared_entries_over_cap_is_zip_limit_before_parsing() {
    let d = dir();
    let limits = AppLimits {
        max_entries: 10,
        ..AppLimits::default()
    };
    // The parser would reject this directory (NotZip); the pre-check runs first.
    let over = write(&d, "over.apk", &fake_directory(11));
    let r = scan(&[&over], None, &limits);
    assert!(r.files[0].sha256.is_some());
    assert_eq!(r.tracker_issues, vec![ScanIssue::ZipLimit]);
    let at = write(&d, "at.apk", &fake_directory(10));
    let r = scan(&[&at], None, &limits);
    assert_eq!(r.tracker_issues, vec![ScanIssue::NotZip]);
    // A real archive with more entries than the cap.
    let files: Vec<(String, Vec<u8>)> = (0..11).map(|i| (format!("f{i}"), vec![1])).collect();
    let refs: Vec<(&str, &[u8])> = files.iter().map(|(n, b)| (n.as_str(), &b[..])).collect();
    let real = write(&d, "real.apk", &zip_of(&refs));
    let r = scan(&[&real], None, &limits);
    assert_eq!(r.tracker_issues, vec![ScanIssue::ZipLimit]);
}

/// The classic end record of `z` (no comment): its offset, and the
/// directory size and offset it declares.
fn end_record(z: &[u8]) -> (usize, u64, u64) {
    let eocd = z.len() - 22;
    assert_eq!(&z[eocd..eocd + 4], b"PK\x05\x06");
    let u32_at = |at: usize| u64::from(u32::from_le_bytes(z[at..at + 4].try_into().unwrap()));
    (eocd, u32_at(eocd + 12), u32_at(eocd + 16))
}

/// Task 17 A1 (Rust I1): the directory's bytes are bounded before the ZIP
/// reader parses them, and the file keeps its hash.
#[test]
fn directory_over_limit_is_zip_limit_and_keeps_hash() {
    let d = dir();
    let apk = base_apk_with(FAKE);
    let (eocd, cd_size, cd_off) = end_record(&apk);
    // As written: the directory ends where its end record starts.
    assert_eq!(cd_off + cd_size, eocd as u64);
    // The directory, its end record and the (empty) comment.
    let dir_bytes = apk.len() as u64 - cd_off;
    let p = write(&d, "base.apk", &apk);
    let at = AppLimits {
        max_directory_bytes: dir_bytes,
        ..AppLimits::default()
    };
    let r = scan(&[&p], None, &at);
    assert_eq!(r.trackers, vec!["fake".to_string()]);
    assert!(r.tracker_issues.is_empty(), "{:?}", r.tracker_issues);
    let over = AppLimits {
        max_directory_bytes: dir_bytes - 1,
        ..AppLimits::default()
    };
    let r = scan(&[&p], None, &over);
    assert_eq!(r.files[0].sha256, Some(sha(&apk)));
    assert_eq!(r.files[0].issue, None);
    assert_eq!(r.tracker_issues, vec![ScanIssue::ZipLimit]);
    assert!(r.trackers.is_empty());
}

/// Task 17 A1: zip 9.9 reads the declared number of records from where the
/// directory starts, whatever size the end record declares. With a size that
/// does not lead to a record, it searches for the first one after the
/// declared offset (keeping the position of every signature it meets, about
/// four bytes of heap per byte searched) and parses from there: the size
/// field bounds nothing, so it is not what is measured.
#[test]
fn directory_size_field_does_not_bound_the_parse() {
    let d = dir();
    let mut apk = base_apk_with(FAKE);
    let (eocd, _, cd_off) = end_record(&apk);
    apk[eocd + 12..eocd + 16].copy_from_slice(&0u32.to_le_bytes());
    // Sanity: the reader still finds both entries.
    let a = zip::ZipArchive::new(Cursor::new(&apk)).expect("zip searches for the records");
    assert_eq!(a.len(), 2);
    let searched = 4 * (apk.len() as u64 - cd_off);
    let p = write(&d, "base.apk", &apk);
    let at = AppLimits {
        max_directory_bytes: searched,
        ..AppLimits::default()
    };
    let r = scan(&[&p], None, &at);
    assert_eq!(r.trackers, vec!["fake".to_string()]);
    assert!(r.tracker_issues.is_empty(), "{:?}", r.tracker_issues);
    let over = AppLimits {
        max_directory_bytes: searched - 1,
        ..AppLimits::default()
    };
    let r = scan(&[&p], None, &over);
    assert_eq!(r.files[0].sha256, Some(sha(&apk)));
    assert_eq!(r.tracker_issues, vec![ScanIssue::ZipLimit]);
}

/// Task 17 A1: the default is no false alarm. An archive shaped like a real
/// APK at the entry cap (65 535 entries with resource-like names) is
/// scanned with the default limits.
#[test]
fn real_shaped_directory_at_the_entry_cap_is_under_the_default() {
    let d = dir();
    let mut w = ZipWriter::new(Cursor::new(Vec::new()));
    let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
    for i in 0..65_535u32 {
        w.start_file(
            format!("res/drawable-xxxhdpi-v4/ic_notification_action_{i:05}_background_light.png"),
            opts,
        )
        .unwrap();
    }
    let apk = w.finish().unwrap().into_inner();
    let limits = AppLimits::default();
    // The whole file, directory included, is under the directory limit.
    assert!(
        (apk.len() as u64) < limits.max_directory_bytes,
        "{}",
        apk.len()
    );
    let p = write(&d, "base.apk", &apk);
    let r = scan(&[&p], None, &limits);
    assert_eq!(r.files[0].sha256, Some(sha(&apk)));
    assert!(r.tracker_issues.is_empty(), "{:?}", r.tracker_issues);
}

/// A classic end record declaring `total` entries, directory size 0 and
/// offset `cd_off`: its size never leads to a record, so zip 9.9 searches
/// `[cd_off, record)` for one.
fn searched_end_record(cd_off: u32) -> Vec<u8> {
    let mut b = b"PK\x05\x06".to_vec();
    b.extend_from_slice(&[0, 0, 0, 0]); // disk numbers
    b.extend_from_slice(&1000u16.to_le_bytes());
    b.extend_from_slice(&1000u16.to_le_bytes());
    b.extend_from_slice(&0u32.to_le_bytes()); // directory size
    b.extend_from_slice(&cd_off.to_le_bytes());
    b.extend_from_slice(&0u16.to_le_bytes()); // comment length
    b
}

/// The 17c-A review's shape (I1): `n_b` then `n_a` record signatures, then
/// two end records with directory size 0, the first pointing at offset 0 and
/// the last (tried first) at the `n_a` region. The last one's search finds a
/// "record" that does not parse, so zip falls back to the first, whose
/// search inserts every signature of the `n_b` region in front of those it
/// already holds, one at a time: quadratic. Returns the archive and the
/// bytes searched, summed over both records.
fn twice_searched(n_b: usize, n_a: usize) -> (Vec<u8>, u64) {
    let mut f = b"PK\x01\x02".repeat(n_b);
    let cd_a = f.len();
    f.extend_from_slice(&b"PK\x01\x02".repeat(n_a));
    let first = f.len();
    f.extend(searched_end_record(0));
    let last = f.len();
    f.extend(searched_end_record(u32::try_from(cd_a).unwrap()));
    (f, ((last - cd_a) + first) as u64)
}

/// Task 17 A5 (review I1): the bytes zip would search for the directory are
/// summed over every end record it may try (its signature cache outlives
/// each of them) and bounded before it opens the file; the file keeps its
/// hash.
#[test]
fn searched_directory_bytes_are_summed_over_end_records() {
    let d = dir();
    let (bytes, searched) = twice_searched(1024, 1024);
    assert_eq!(searched, 12 * 1024 + 22);
    let p = write(&d, "base.apk", &bytes);
    let at = AppLimits {
        max_searched_directory_bytes: searched,
        ..AppLimits::default()
    };
    // Not refused by the bound; zip then rejects the filler itself.
    let r = scan(&[&p], None, &at);
    assert_eq!(r.tracker_issues, vec![ScanIssue::NotZip]);
    let over = AppLimits {
        max_searched_directory_bytes: searched - 1,
        ..AppLimits::default()
    };
    let r = scan(&[&p], None, &over);
    assert_eq!(r.files[0].sha256, Some(sha(&bytes)));
    assert_eq!(r.files[0].issue, None);
    assert_eq!(r.tracker_issues, vec![ScanIssue::ZipLimit]);
}

/// Task 17 A5: one searched end record under the limit is scanned (zip finds
/// the records); one byte less is `zip_limit` with the hash.
#[test]
fn one_searched_end_record_under_the_limit_is_scanned() {
    let d = dir();
    let mut apk = base_apk_with(FAKE);
    let (eocd, _, cd_off) = end_record(&apk);
    apk[eocd + 12..eocd + 16].copy_from_slice(&0u32.to_le_bytes());
    let searched = eocd as u64 - cd_off;
    let p = write(&d, "base.apk", &apk);
    let at = AppLimits {
        max_searched_directory_bytes: searched,
        ..AppLimits::default()
    };
    let r = scan(&[&p], None, &at);
    assert_eq!(r.trackers, vec!["fake".to_string()]);
    assert!(r.tracker_issues.is_empty(), "{:?}", r.tracker_issues);
    let over = AppLimits {
        max_searched_directory_bytes: searched - 1,
        ..AppLimits::default()
    };
    let r = scan(&[&p], None, &over);
    assert_eq!(r.files[0].sha256, Some(sha(&apk)));
    assert_eq!(r.tracker_issues, vec![ScanIssue::ZipLimit]);
}

/// Task 17 A5: a directory that abuts its end record is not a search, so it
/// is not counted, however large it and the archive comment are.
#[test]
fn abutting_directory_with_a_large_comment_is_not_searched() {
    let d = dir();
    let mut w = ZipWriter::new(Cursor::new(Vec::new()));
    let opts = SimpleFileOptions::default();
    w.start_file("AndroidManifest.xml", opts).unwrap();
    w.write_all(b"manifest").unwrap();
    w.start_file("classes.dex", opts).unwrap();
    w.write_all(&build_dex(&[FAKE])).unwrap();
    w.set_comment("c".repeat(60_000)).unwrap();
    let apk = w.finish().unwrap().into_inner();
    assert!(apk.len() > 60_000);
    let p = write(&d, "base.apk", &apk);
    let limits = AppLimits {
        max_searched_directory_bytes: 0,
        ..AppLimits::default()
    };
    let r = scan(&[&p], None, &limits);
    assert_eq!(r.trackers, vec!["fake".to_string()]);
    assert!(r.tracker_issues.is_empty(), "{:?}", r.tracker_issues);
}

/// Task 17 A5: at the default limits, the review's measured case (65 536
/// signatures in each region: 0.8 s in zip, release, and 16 s at 262 144) is
/// refused before zip opens it.
#[test]
fn review_search_case_is_zip_limit_at_the_defaults() {
    let d = dir();
    let (bytes, searched) = twice_searched(65_536, 65_536);
    assert!(searched > AppLimits::default().max_searched_directory_bytes);
    let p = write(&d, "base.apk", &bytes);
    let t = std::time::Instant::now();
    let r = scan(&[&p], None, &AppLimits::default());
    let took = t.elapsed();
    assert_eq!(r.files[0].sha256, Some(sha(&bytes)));
    assert_eq!(r.tracker_issues, vec![ScanIssue::ZipLimit]);
    assert!(took < Duration::from_secs(5), "{took:?}");
}

/// Task 17 A5: the bound is about time, so one test measures it. The worst
/// archive the default lets zip search (the two regions sized so that their
/// product is largest for the summed bytes) opens well within the clock.
/// The ceiling is generous for a debug build on a slow CI runner; the time
/// measured is in the Task 17c-A report.
#[test]
fn largest_search_under_the_default_is_fast() {
    let d = dir();
    let limit = AppLimits::default().max_searched_directory_bytes;
    // Sum = 4 n_b + 8 n_a + 22; n_b = 2 n_a maximises n_a * n_b.
    let n_a = usize::try_from((limit - 22) / 16).unwrap();
    let (bytes, searched) = twice_searched(2 * n_a, n_a);
    assert!(searched <= limit && searched + 16 > limit, "{searched}");
    let p = write(&d, "base.apk", &bytes);
    let t = std::time::Instant::now();
    let r = scan(&[&p], None, &AppLimits::default());
    let took = t.elapsed();
    println!("largest searched directory under the default: {searched} B in {took:?}");
    assert_eq!(r.files[0].sha256, Some(sha(&bytes)));
    assert_eq!(r.tracker_issues, vec![ScanIssue::NotZip]);
    assert!(took < Duration::from_secs(20), "{took:?}");
}

#[test]
fn duplicate_dex_name_is_ambiguous() {
    let d = dir();
    let apk = zip_with(
        &[
            ("classes.dex", &build_dex(&["Lcom/example/Main;"])),
            ("classes.dey", &build_dex(&[FAKE])),
        ],
        CompressionMethod::Stored,
    );
    // Rename the second entry in its local header and its directory record.
    let mut dup = apk.clone();
    let pat = b"classes.dey";
    let mut i = 0;
    let mut renamed = 0;
    while i + pat.len() <= dup.len() {
        if &dup[i..i + pat.len()] == pat {
            dup[i + pat.len() - 1] = b'x';
            renamed += 1;
        }
        i += 1;
    }
    assert_eq!(renamed, 2);
    let p = write(&d, "base.apk", &dup);
    let r = scan(&[&p], None, &AppLimits::default());
    assert_eq!(r.files[0].sha256, Some(sha(&dup)));
    assert_eq!(r.tracker_issues, vec![ScanIssue::Ambiguous]);
    assert!(r.trackers.is_empty());
}

#[test]
fn not_a_zip_keeps_hash() {
    let d = dir();
    let p = write(&d, "base.apk", b"this is not a zip file at all");
    let r = scan(&[&p], None, &AppLimits::default());
    assert_eq!(
        r.files[0].sha256,
        Some(sha(b"this is not a zip file at all"))
    );
    assert_eq!(r.files[0].issue, None);
    assert_eq!(r.tracker_issues, vec![ScanIssue::NotZip]);
}

#[test]
fn deadline_stops_with_time_limit() {
    let d = dir();
    let (a, b) = (
        write(&d, "a.apk", &base_apk()),
        write(&d, "b.apk", &base_apk()),
    );
    let limits = AppLimits {
        max_duration: Duration::ZERO,
        ..AppLimits::default()
    };
    let r = scan(&[&a, &b], None, &limits);
    for f in &r.files {
        assert_eq!(f.sha256, None);
        assert_eq!(f.issue, Some(ScanIssue::TimeLimit));
    }
    assert_eq!(r.tracker_issues, vec![ScanIssue::TimeLimit]);
}

#[test]
fn hostile_bytes_never_panic() {
    let d = dir();
    let apk = zip_of(&[("classes.dex", &build_dex(&[FAKE]))]);
    let p = d.join("m.apk");
    for i in (0..apk.len()).step_by(7) {
        for v in [0u8, 0xFF] {
            let mut m = apk.clone();
            m[i] = v;
            std::fs::write(&p, &m).unwrap();
            let r = scan(&[&p], None, &AppLimits::default());
            assert!(r.files[0].sha256.is_some());
        }
        std::fs::write(&p, &apk[..i]).unwrap();
        let _ = scan(&[&p], None, &AppLimits::default());
    }
}

/// A valid ZIP64 archive behind `prefix` junk bytes whose locator gives the
/// end record's offset relative to the archive, not to the file: the record
/// is not where the locator points, so a reader must search for it. zip
/// 9.9.0 does (and finds it), but that search is unbounded in time and
/// memory on hostile input, so the scanner refuses such files.
fn misplaced_zip64_locator(prefix: usize) -> Vec<u8> {
    let z = zip_with(
        &[("classes.dex", &build_dex(&[FAKE]))],
        CompressionMethod::Stored,
    );
    let eocd = z.len() - 22;
    assert_eq!(&z[eocd..eocd + 4], b"PK\x05\x06");
    let u16_at = |at: usize| u64::from(u16::from_le_bytes([z[at], z[at + 1]]));
    let u32_at = |at: usize| u64::from(u32::from_le_bytes(z[at..at + 4].try_into().unwrap()));
    let (total, cd_size, cd_off) = (u16_at(eocd + 10), u32_at(eocd + 12), u32_at(eocd + 16));
    let mut f = vec![0u8; prefix];
    f.extend_from_slice(&z[..eocd]);
    let record = (cd_off + cd_size) as usize; // relative to the archive
    f.extend_from_slice(b"PK\x06\x06");
    f.extend_from_slice(&44u64.to_le_bytes()); // record size
    f.extend_from_slice(&45u16.to_le_bytes()); // made by
    f.extend_from_slice(&45u16.to_le_bytes()); // needed
    f.extend_from_slice(&0u32.to_le_bytes()); // disk
    f.extend_from_slice(&0u32.to_le_bytes()); // disk with the directory
    f.extend_from_slice(&total.to_le_bytes());
    f.extend_from_slice(&total.to_le_bytes());
    f.extend_from_slice(&cd_size.to_le_bytes());
    f.extend_from_slice(&cd_off.to_le_bytes());
    f.extend_from_slice(b"PK\x06\x07");
    f.extend_from_slice(&0u32.to_le_bytes());
    f.extend_from_slice(&(record as u64).to_le_bytes()); // off by `prefix`
    f.extend_from_slice(&1u32.to_le_bytes());
    f.extend_from_slice(b"PK\x05\x06");
    f.extend_from_slice(&[0, 0, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF]);
    f.extend_from_slice(&[0xFF; 8]); // directory size and offset
    f.extend_from_slice(&[0, 0]); // comment length
    f
}

#[test]
fn misplaced_zip64_locator_is_refused_before_parsing() {
    let d = dir();
    let bytes = misplaced_zip64_locator(100);
    // Sanity: the ZIP reader accepts it after its search.
    let mut a = zip::ZipArchive::new(Cursor::new(&bytes)).expect("zip finds the record");
    assert_eq!(a.len(), 1);
    assert!(a.by_name("classes.dex").is_ok());
    let p = write(&d, "base.apk", &bytes);
    let r = scan(&[&p], None, &AppLimits::default());
    assert_eq!(r.files[0].sha256, Some(sha(&bytes)));
    assert_eq!(r.tracker_issues, vec![ScanIssue::NotZip]);
    assert!(r.trackers.is_empty());
}

/// A file whose metadata length is within the cap but that yields more
/// bytes when read (`/proc` files report a length of 0).
#[cfg(target_os = "linux")]
#[test]
fn file_growing_past_max_is_too_large() {
    let p = Path::new("/proc/self/status");
    assert_eq!(std::fs::metadata(p).unwrap().len(), 0);
    let limits = AppLimits {
        max_file_bytes: 16,
        ..AppLimits::default()
    };
    let r = hash_app_files(&[p], None, &limits, limits.max_duration);
    assert_eq!(r[0].sha256, None);
    assert_eq!(r[0].issue, Some(ScanIssue::TooLarge));
}

/// A FIFO is refused without blocking on its open (nobody writes to it).
#[cfg(any(target_os = "linux", target_os = "android"))]
#[test]
fn fifo_is_unreadable_without_blocking() {
    let d = dir();
    let fifo = d.join("pipe.apk");
    let ok = std::process::Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .unwrap()
        .success();
    assert!(ok);
    let (tx, rx) = std::sync::mpsc::channel();
    let path = fifo.clone();
    std::thread::spawn(move || {
        let r = scan(&[&path], None, &AppLimits::default());
        let _ = tx.send(r);
    });
    let r = rx
        .recv_timeout(Duration::from_secs(10))
        .expect("the scan blocked on the FIFO");
    assert_eq!(r.files[0].issue, Some(ScanIssue::Unreadable));
    assert_eq!(r.tracker_issues, vec![ScanIssue::Unreadable]);
}

// ---------------------------------------------------------------------------
// Plan 5b, Task 1: the app scan in two steps. `hash_app_files` (the hash, in
// the app's process) and `app_trackers` (the trackers, over readers, with a
// budget that is the app's, not the call's). Task 2 removed the path scan
// that ran both at once; its oracle test became fixed expected lists [S1].
// ---------------------------------------------------------------------------

fn budget() -> AppBudget {
    AppBudget {
        duration: Duration::from_secs(90),
        dex_bytes: 512 * 1024 * 1024,
    }
}

fn open_all(paths: &[&Path]) -> Vec<PositionalFile> {
    paths
        .iter()
        .map(|p| PositionalFile::new(std::fs::File::open(p).unwrap()).unwrap())
        .collect()
}

fn readers_scan(paths: &[&Path], limits: &AppLimits, budget: &AppBudget) -> AppTrackers {
    let mut files = open_all(paths);
    app_trackers(&mut files, &trackers(), limits, budget)
}

/// The hash step never reads a file as a ZIP: a corrupt archive (and a
/// zip bomb) is only hashed, and nothing about its structure is an issue.
#[test]
fn hash_only_never_opens_zip() {
    let d = dir();
    let mut corrupt = base_apk();
    let n = corrupt.len();
    corrupt[n - 22..n - 18].copy_from_slice(b"XXXX"); // no end record
    let bomb = zip_of(&[("classes.dex", &vec![0u8; 8 * 1024 * 1024])]);
    let (pc, pb) = (
        write(&d, "corrupt.apk", &corrupt),
        write(&d, "bomb.apk", &bomb),
    );
    let set = HashSet256::build([sha(&corrupt)]);
    let r = hash_app_files(
        &[&pc, &pb],
        Some(&set),
        &AppLimits::default(),
        budget().duration,
    );
    assert_eq!(r.len(), 2);
    assert_eq!(r[0].sha256, Some(sha(&corrupt)));
    assert_eq!(r[0].size, corrupt.len() as u64);
    assert!(r[0].known);
    assert_eq!(r[0].issue, None);
    assert_eq!(r[1].sha256, Some(sha(&bomb)));
    assert!(!r[1].known);
    assert_eq!(r[1].issue, None);
    // The tracker step does read it as a ZIP.
    let t = readers_scan(&[&pc], &AppLimits::default(), &budget());
    assert_eq!(t.issues, vec![ScanIssue::NotZip]);
}

#[test]
fn hash_budget_expires_with_time_limit() {
    let d = dir();
    let (a, b) = (
        write(&d, "a.apk", &base_apk()),
        write(&d, "b.apk", &base_apk()),
    );
    let r = hash_app_files(&[&a, &b], None, &AppLimits::default(), Duration::ZERO);
    for f in &r {
        assert_eq!(f.sha256, None);
        assert_eq!(f.size, 0);
        assert!(!f.known);
        assert_eq!(f.issue, Some(ScanIssue::TimeLimit));
    }
    // The caller's budget is capped by `max_duration`: a zero cap expires even a 90 s budget.
    let limits = AppLimits {
        max_duration: Duration::ZERO,
        ..AppLimits::default()
    };
    let r = hash_app_files(&[&a], None, &limits, budget().duration);
    assert_eq!(r[0].issue, Some(ScanIssue::TimeLimit));
    let r = hash_app_files(&[&a], None, &AppLimits::default(), budget().duration);
    assert_eq!(r[0].sha256, Some(sha(&base_apk())));
}

/// Two top-level entries named `classes.dex` (the second renamed in its
/// local header and its directory record after writing).
fn duplicate_dex_apk() -> Vec<u8> {
    let mut z = zip_with(
        &[
            ("classes.dex", &build_dex(&["Lcom/example/Main;"])),
            ("classes.dey", &build_dex(&[FAKE])),
        ],
        CompressionMethod::Stored,
    );
    let pat = b"classes.dey";
    let at: Vec<usize> = (0..=z.len() - pat.len())
        .filter(|&i| &z[i..i + pat.len()] == pat)
        .collect();
    assert_eq!(at.len(), 2);
    for i in at {
        z[i + pat.len() - 1] = b'x';
    }
    z
}

/// [S1] The tracker step over readers, on fabricated APKs, finds fixed
/// expected trackers and issues (these sets were the oracle comparison with
/// the path scan of Plan 5a, removed in Task 2), and the hash step hashes
/// every file.
#[test]
fn fixed_trackers_on_fabricated_apks() {
    let d = dir();
    let small = AppLimits {
        max_dex_bytes: 4096,
        ..AppLimits::default()
    };
    let big_dex = build_dex(&[THIRD, &"Lx/".repeat(2000)]);
    let mut invalid = build_dex(&[OTHER]);
    invalid[0] = b'X';
    let none: [&str; 0] = [];
    type Set = (Vec<Vec<u8>>, AppLimits, Vec<&'static str>, Vec<ScanIssue>);
    let sets: Vec<Set> = vec![
        (
            vec![base_apk_with(FAKE)],
            AppLimits::default(),
            vec!["fake"],
            vec![],
        ),
        (
            vec![
                base_apk_with(FAKE),
                zip_of(&[
                    ("classes.dex", &build_dex(&[OTHER])),
                    ("classes2.dex", &build_dex(&[THIRD, "Lcom/x/Y;"])),
                    (
                        "lib/classes3.dex",
                        &build_dex(&["Lio/github/egt17baa/none/A;"]),
                    ),
                ]),
                zip_of(&[("res/a.xml", b"split")]),
            ],
            AppLimits::default(),
            vec!["fake", "other", "third"],
            vec![],
        ),
        (
            vec![
                b"not a zip".to_vec(),
                zip_of(&[("classes.dex", &invalid)]),
                base_apk_with(OTHER),
            ],
            AppLimits::default(),
            vec!["other"],
            vec![ScanIssue::NotZip, ScanIssue::DexInvalid],
        ),
        (
            vec![zip_of(&[("classes.dex", &big_dex)]), base_apk_with(FAKE)],
            small.clone(),
            vec!["fake"],
            vec![ScanIssue::DexTooLarge],
        ),
        (
            vec![zip_of(&[("classes.dex", &vec![0u8; 4 * 1024 * 1024])])],
            AppLimits::default(),
            none.to_vec(),
            vec![ScanIssue::Ratio],
        ),
        (
            vec![duplicate_dex_apk()],
            AppLimits::default(),
            none.to_vec(),
            vec![ScanIssue::Ambiguous],
        ),
        (
            vec![base_apk_with(FAKE), base_apk_with(OTHER)],
            AppLimits {
                max_total_dex_bytes: build_dex(&[FAKE]).len() as u64 + 10,
                ..AppLimits::default()
            },
            vec!["fake"],
            vec![ScanIssue::DexTooLarge],
        ),
    ];
    for (n, (apks, limits, trackers, issues)) in sets.iter().enumerate() {
        let paths: Vec<PathBuf> = apks
            .iter()
            .enumerate()
            .map(|(i, b)| write(&d, &format!("s{n}-{i}.apk"), b))
            .collect();
        let refs: Vec<&Path> = paths.iter().map(PathBuf::as_path).collect();
        let budget = AppBudget {
            duration: limits.max_duration,
            dex_bytes: limits.max_total_dex_bytes,
        };
        let found = readers_scan(&refs, limits, &budget);
        assert_eq!(found.trackers, *trackers, "set {n}");
        assert_eq!(found.issues, *issues, "set {n}");
        let hashes = hash_app_files(&refs, None, limits, limits.max_duration);
        for (h, apk) in hashes.iter().zip(apks) {
            assert_eq!(h.sha256, Some(sha(apk)), "set {n}");
            assert_eq!(h.size, apk.len() as u64, "set {n}");
            assert_eq!(h.issue, None, "set {n}");
        }
    }
}

/// The deadline is the app's: a later call gets what is left, and with
/// nothing left it reads nothing.
#[test]
fn app_budget_spans_calls() {
    let d = dir();
    let a = write(&d, "a.apk", &base_apk_with(FAKE));
    let b = write(&d, "b.apk", &base_apk_with(OTHER));
    let first = readers_scan(&[&a], &AppLimits::default(), &budget());
    assert_eq!(first.trackers, vec!["fake"]);
    assert!(first.issues.is_empty());
    let rest = AppBudget {
        duration: Duration::ZERO,
        dex_bytes: budget().dex_bytes - first.dex_bytes_read,
    };
    let second = readers_scan(&[&b], &AppLimits::default(), &rest);
    assert_eq!(second.issues, vec![ScanIssue::TimeLimit]);
    assert!(second.trackers.is_empty());
    assert_eq!(second.dex_bytes_read, 0);
    // `max_duration` still caps a larger budget.
    let limits = AppLimits {
        max_duration: Duration::ZERO,
        ..AppLimits::default()
    };
    let capped = readers_scan(&[&b], &limits, &budget());
    assert_eq!(capped.issues, vec![ScanIssue::TimeLimit]);
}

/// The DEX budget is the app's: the bytes read are reported exactly, and a
/// later call with what is left stops at it.
#[test]
fn dex_budget_spans_calls() {
    let d = dir();
    let dex_a = build_dex(&[FAKE]);
    let dex_b = build_dex(&[OTHER, "Lcom/example/Other;"]);
    let dex_c = build_dex(&[THIRD]);
    let a = write(
        &d,
        "a.apk",
        &zip_of(&[("classes.dex", &dex_a), ("classes2.dex", &dex_c)]),
    );
    let b = write(&d, "b.apk", &zip_of(&[("classes.dex", &dex_b)]));
    let total = (dex_a.len() + dex_c.len() + dex_b.len()) as u64;
    let app = AppBudget {
        duration: budget().duration,
        dex_bytes: total - 1,
    };
    let first = readers_scan(&[&a], &AppLimits::default(), &app);
    assert_eq!(first.trackers, vec!["fake", "third"]);
    assert!(first.issues.is_empty());
    assert_eq!(first.dex_bytes_read, (dex_a.len() + dex_c.len()) as u64);
    let rest = AppBudget {
        duration: budget().duration,
        dex_bytes: app.dex_bytes - first.dex_bytes_read,
    };
    let second = readers_scan(&[&b], &AppLimits::default(), &rest);
    assert_eq!(second.issues, vec![ScanIssue::DexTooLarge]);
    assert!(second.trackers.is_empty());
    // Read up to what was left plus the probe byte.
    assert_eq!(second.dex_bytes_read, rest.dex_bytes + 1);
    // With one byte more it fits exactly.
    let enough = AppBudget {
        dex_bytes: rest.dex_bytes + 1,
        ..rest
    };
    let third = readers_scan(&[&b], &AppLimits::default(), &enough);
    assert_eq!(third.trackers, vec!["other"]);
    assert!(third.issues.is_empty());
    assert_eq!(third.dex_bytes_read, dex_b.len() as u64);
    // `max_total_dex_bytes` caps a larger budget for this call.
    let limits = AppLimits {
        max_total_dex_bytes: dex_b.len() as u64 - 1,
        ..AppLimits::default()
    };
    let capped = readers_scan(&[&b], &limits, &budget());
    assert_eq!(capped.issues, vec![ScanIssue::DexTooLarge]);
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

/// An APK whose entries carry an Info-ZIP Unicode Path extra field (0x7075):
/// `(header name, Unicode Path name or none, CRC matches the header name,
/// data)`.
fn zip_with_unicode_paths(entries: &[(&str, Option<&str>, bool, &[u8])]) -> Vec<u8> {
    let mut w = ZipWriter::new(Cursor::new(Vec::new()));
    for (name, upath, crc_ok, data) in entries {
        let mut opts =
            zip::write::FullFileOptions::default().compression_method(CompressionMethod::Deflated);
        if let Some(u) = upath {
            let crc = if *crc_ok {
                crc32(name.as_bytes())
            } else {
                !crc32(name.as_bytes())
            };
            let mut field = vec![1u8];
            field.extend_from_slice(&crc.to_le_bytes());
            field.extend_from_slice(u.as_bytes());
            opts.add_extra_field(0x7075, field, false).unwrap();
        }
        w.start_file(*name, opts).unwrap();
        w.write_all(data).unwrap();
    }
    w.finish().unwrap().into_inner()
}

/// Rust M1: when the Unicode Path field and the header name disagree, a DEX
/// under either name is read (Android reads the header name; the ZIP reader
/// shows the field's), and the file is `ambiguous`.
#[test]
fn unicode_path_disagreeing_on_dex_name_is_ambiguous() {
    let d = dir();
    let fake = build_dex(&[FAKE]);
    let other = build_dex(&[OTHER]);
    let third = build_dex(&[THIRD]);
    let cases: Vec<(Vec<u8>, Vec<&str>)> = vec![
        // The header says DEX, the field (applied by the ZIP reader) not.
        (
            zip_with_unicode_paths(&[
                ("classes.dex", None, true, &fake),
                ("classes2.dex", Some("classes2.bin"), true, &other),
            ]),
            vec!["fake", "other"],
        ),
        // The field says DEX, the header (what Android reads) not.
        (
            zip_with_unicode_paths(&[("assets/a.bin", Some("classes.dex"), true, &third)]),
            vec!["third"],
        ),
        // A field the ZIP reader ignores (bad CRC) still disagrees.
        (
            zip_with_unicode_paths(&[("assets/a.bin", Some("classes.dex"), false, &third)]),
            vec!["third"],
        ),
        // A disagreement on a name that is not a DEX either way.
        (
            zip_with_unicode_paths(&[
                ("classes.dex", None, true, &fake),
                ("res/a.png", Some("res/b.png"), true, b"png"),
            ]),
            vec!["fake"],
        ),
    ];
    // Sanity: the ZIP reader shows the field's name where its CRC matches
    // the header name, and the header name where it does not.
    let shown = |z: &[u8]| -> Vec<String> {
        let a = zip::ZipArchive::new(Cursor::new(z)).unwrap();
        a.file_names().map(|n| n.unwrap().into_owned()).collect()
    };
    assert_eq!(shown(&cases[0].0), vec!["classes.dex", "classes2.bin"]);
    assert_eq!(shown(&cases[1].0), vec!["classes.dex"]);
    assert_eq!(shown(&cases[2].0), vec!["assets/a.bin"]);
    for (n, (apk, want)) in cases.iter().enumerate() {
        let p = write(&d, &format!("u{n}.apk"), apk);
        let t = readers_scan(&[&p], &AppLimits::default(), &budget());
        assert_eq!(t.trackers, *want, "case {n}");
        assert_eq!(t.issues, vec![ScanIssue::Ambiguous], "case {n}");
        // The path scan (the wrapper) agrees.
        let old = scan(&[&p], None, &AppLimits::default());
        assert_eq!(old.trackers, *want, "case {n}");
        assert_eq!(old.tracker_issues, vec![ScanIssue::Ambiguous], "case {n}");
    }
}

#[test]
fn unicode_path_agreeing_is_not_an_issue() {
    let d = dir();
    let apk = zip_with_unicode_paths(&[
        (
            "classes.dex",
            Some("classes.dex"),
            true,
            &build_dex(&[FAKE]),
        ),
        (
            "classes2.dex",
            Some("classes2.dex"),
            false,
            &build_dex(&[OTHER]),
        ),
        ("res/a.xml", Some("res/a.xml"), true, b"xml"),
    ]);
    let p = write(&d, "a.apk", &apk);
    let t = readers_scan(&[&p], &AppLimits::default(), &budget());
    assert_eq!(t.trackers, vec!["fake", "other"]);
    assert!(t.issues.is_empty());
}

/// The positional reader keeps its own cursor: another reader of the same
/// descriptor (in the app, the other end of a Binder call) moving the
/// shared offset between reads changes nothing, and neither do its reads
/// move that offset.
#[test]
fn positional_reader_ignores_shared_offset() {
    use std::io::{Read, Seek, SeekFrom};
    let d = dir();
    let bytes: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
    let p = write(&d, "a.apk", &bytes);
    let file = std::fs::File::open(&p).unwrap();
    let mut other = file.try_clone().unwrap(); // same open file description
    let mut pf = PositionalFile::new(file).unwrap();
    assert_eq!(pf.len(), bytes.len() as u64);
    let mut got = Vec::new();
    let mut buf = [0u8; 4096];
    let mut k = 0u64;
    loop {
        other.seek(SeekFrom::Start((k * 7919) % 150_000)).unwrap();
        let mut junk = [0u8; 13];
        other.read_exact(&mut junk).unwrap();
        let before = other.stream_position().unwrap();
        let n = pf.read(&mut buf).unwrap();
        assert_eq!(other.stream_position().unwrap(), before);
        if n == 0 {
            break;
        }
        got.extend_from_slice(&buf[..n]);
        k += 1;
    }
    assert_eq!(got, bytes);
    // Seeks are its own too, and past the end is end of file.
    assert_eq!(
        pf.seek(SeekFrom::End(-10)).unwrap(),
        bytes.len() as u64 - 10
    );
    let mut tail = Vec::new();
    pf.read_to_end(&mut tail).unwrap();
    assert_eq!(tail, bytes[bytes.len() - 10..]);
    assert_eq!(
        pf.seek(SeekFrom::Current(5)).unwrap(),
        bytes.len() as u64 + 5
    );
    assert_eq!(pf.read(&mut buf).unwrap(), 0);
    assert!(
        pf.seek(SeekFrom::Current(-(bytes.len() as i64) - 6))
            .is_err()
    );
    // Bytes appended after it was opened are past its end.
    std::fs::OpenOptions::new()
        .append(true)
        .open(&p)
        .unwrap()
        .write_all(b"appended")
        .unwrap();
    pf.seek(SeekFrom::Start(0)).unwrap();
    let mut all = Vec::new();
    pf.read_to_end(&mut all).unwrap();
    assert_eq!(all, bytes);
    // And the tracker step over readers works on it.
    let apk = write(&d, "b.apk", &base_apk_with(FAKE));
    let file = std::fs::File::open(&apk).unwrap();
    let mut shared = file.try_clone().unwrap();
    shared.seek(SeekFrom::Start(3)).unwrap();
    let mut files = vec![PositionalFile::new(file).unwrap()];
    let t = app_trackers(&mut files, &trackers(), &AppLimits::default(), &budget());
    assert_eq!(t.trackers, vec!["fake"]);
    assert_eq!(shared.stream_position().unwrap(), 3);
}

/// A file that shrinks while it is read is an error, never a hash of fewer
/// bytes than it had when opened.
#[test]
fn file_truncated_midway_is_unreadable_never_a_hash() {
    use std::io::Read;
    let d = dir();
    let bytes = vec![7u8; 300_000];
    let p = write(&d, "a.apk", &bytes);
    let mut pf = PositionalFile::new(std::fs::File::open(&p).unwrap()).unwrap();
    let mut first = vec![0u8; 100_000];
    pf.read_exact(&mut first).unwrap();
    std::fs::OpenOptions::new()
        .write(true)
        .open(&p)
        .unwrap()
        .set_len(150_000)
        .unwrap();
    let err = sha256_reader(&mut pf).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::UnexpectedEof);
    // The tracker step on a file truncated after it was opened: unreadable.
    let apk = base_apk_with(FAKE);
    let q = write(&d, "b.apk", &apk);
    let mut files = open_all(&[&q]);
    std::fs::OpenOptions::new()
        .write(true)
        .open(&q)
        .unwrap()
        .set_len(apk.len() as u64 / 2)
        .unwrap();
    let t = app_trackers(&mut files, &trackers(), &AppLimits::default(), &budget());
    assert!(t.trackers.is_empty());
    assert_eq!(t.issues, vec![ScanIssue::Unreadable]);
}

/// Only a regular file is hashed or read: a directory (and on Linux a FIFO,
/// above) is `unreadable`, without a hash.
#[test]
fn non_regular_file_is_unreadable() {
    let d = dir();
    let sub = d.join("sub.apk");
    std::fs::create_dir(&sub).unwrap();
    let r = hash_app_files(&[&sub], None, &AppLimits::default(), budget().duration);
    assert_eq!(r[0].sha256, None);
    assert_eq!(r[0].issue, Some(ScanIssue::Unreadable));
    let err = PositionalFile::new(std::fs::File::open(&sub).unwrap()).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
}

/// Replaces the name `from` with `to` (same length) in the local header
/// and/or the directory record of an archive.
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

/// Task 9 re-review o2: the cases that hid data from the ZIP walk (D: a name
/// ending in `\`; G: a directory record and a local header that name the
/// entry differently), in the tracker step. The step reads the DEX Android
/// runs: ART opens `classes*.dex` by its exact directory name through
/// libziparchive, which also refuses an entry whose local name differs from
/// its directory name. So a `classes.dex\` entry, and a DEX that only its
/// local header names, are never run, and are not the app's DEX. A DEX the
/// directory names is read whatever its local header says (more than
/// Android would run, never less).
#[test]
fn directory_like_and_local_names_follow_what_android_runs() {
    let d = dir();
    let dex = build_dex(&[FAKE]);
    let read = |name: &str, z: &[u8]| {
        let p = write(&d, name, z);
        readers_scan(&[&p], &AppLimits::default(), &budget())
    };
    // D: `classes.dex\`.
    let mut z = zip_with(&[("classes.dexX", &dex)], CompressionMethod::Stored);
    rename(&mut z, b"classes.dexX", b"classes.dex\\", true, true);
    let t = read("D.apk", &z);
    assert!(t.trackers.is_empty());
    assert!(t.issues.is_empty(), "{:?}", t.issues);
    // G: directory `aaaaaaaaaa/`, local `classes.dex`, data present.
    let mut g = zip_with(&[("classes.dex", &dex)], CompressionMethod::Stored);
    rename(&mut g, b"classes.dex", b"aaaaaaaaaa/", false, true);
    let t = read("G.apk", &g);
    assert!(t.trackers.is_empty());
    assert!(t.issues.is_empty(), "{:?}", t.issues);
    // The other way round: the directory names the DEX, the local header a
    // directory. It is read.
    let mut g2 = zip_with(&[("classes.dex", &dex)], CompressionMethod::Stored);
    rename(&mut g2, b"classes.dex", b"aaaaaaaaaa/", true, false);
    let t = read("G2.apk", &g2);
    assert_eq!(t.trackers, vec!["fake".to_string()]);
}
