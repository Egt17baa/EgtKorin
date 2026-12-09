// SPDX-License-Identifier: Apache-2.0
//! `scan::app`: on-disk analysis of an installed app's APK files (base and
//! splits). Every APK here is fabricated by the test.
use std::io::{Cursor, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use korin_core::hashset::{HashSet256, Sha256, sha256_reader};
use korin_core::scan::{AppLimits, AppScan, ScanIssue, TrackerDb, scan_app_files};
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

fn scan(paths: &[&Path], hashes: Option<&HashSet256>, limits: &AppLimits) -> AppScan {
    scan_app_files(paths, hashes, &trackers(), limits, true)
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
    }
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
    let r = scan_app_files(&[&small, &big], None, &trackers(), &limits, false);
    assert_eq!(r.files[0].sha256, Some(sha(&[7u8; 1024])));
    assert_eq!(r.files[0].issue, None);
    assert_eq!(r.files[1].sha256, None);
    assert_eq!(r.files[1].issue, Some(ScanIssue::TooLarge));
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
    let r = scan_app_files(&[&p], None, &trackers(), &limits, false);
    assert_eq!(r.files[0].sha256, Some(sha(&apk)));
    assert!(r.trackers.is_empty());
    assert!(r.tracker_issues.is_empty());
    // Not a ZIP at all: still nothing reported in hash-only mode.
    let q = write(&d, "plain.bin", b"not a zip");
    let r = scan_app_files(&[&q], None, &trackers(), &limits, false);
    assert!(r.files[0].sha256.is_some());
    assert!(r.tracker_issues.is_empty());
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
    let r = scan_app_files(&[p], None, &trackers(), &limits, false);
    assert_eq!(r.files[0].sha256, None);
    assert_eq!(r.files[0].issue, Some(ScanIssue::TooLarge));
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
