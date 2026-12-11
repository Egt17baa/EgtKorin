// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
//! Regression tests for resource-exhaustion scenarios (hostile APKs and ZIPs).

use std::io::{Cursor, Write};
use std::time::{Duration, Instant};

use korin_core::hashset::{HashSet256, sha256_reader};
use korin_core::scan::{
    Limits, ScanContext, ScanReport, TrackerDb, Verdict, dex_type_names, parse_axml, scan_bytes,
    walk_zip,
};
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

#[path = "support/axml_writer.rs"]
mod axml_writer;
#[path = "support/dex.rs"]
mod dex;

fn zip_with(files: &[(String, Vec<u8>)], method: CompressionMethod) -> Vec<u8> {
    let mut w = ZipWriter::new(Cursor::new(Vec::new()));
    let opts = SimpleFileOptions::default().compression_method(method);
    for (name, data) in files {
        w.start_file(name.as_str(), opts).unwrap();
        w.write_all(data).unwrap();
    }
    w.finish().unwrap().into_inner()
}

fn zip_of(files: &[(String, Vec<u8>)]) -> Vec<u8> {
    zip_with(files, CompressionMethod::Deflated)
}

fn scan(name: &str, bytes: &[u8]) -> ScanReport {
    let hashes = HashSet256::build(Vec::new());
    let trackers = TrackerDb::from_json(
        r#"{"format":1,"license":"Apache-2.0","trackers":[{"id":"x","name":"X","category":"ads","prefixes":["Lcom/x/"]}]}"#,
    )
    .unwrap();
    let ctx = ScanContext {
        hashes: &hashes,
        trackers: &trackers,
        limits: Limits::default(),
    };
    scan_bytes(name, bytes, &ctx)
}

// ---- C1: DEX ----------------------------------------------------------

#[test]
fn dex_aliased_type_ids_are_rejected() {
    let d = dex::build_dex_aliased("Lcom/a/B;", 100);
    assert_eq!(dex_type_names(&d), None);
}

#[test]
fn dex_unsorted_type_ids_are_rejected() {
    let mut d = dex::build_dex(&["La;", "Lb;", "Lc;"]);
    // Swap the descriptor indices of type 0 and type 1.
    let t = 0x70 + 3 * 4;
    dex::put_u32(&mut d, t, 1);
    dex::put_u32(&mut d, t + 4, 0);
    assert_eq!(dex_type_names(&d), None);
}

/// 65535 distinct string_ids that all share one unterminated string.
fn dex_shared_unterminated(n: usize) -> Vec<u8> {
    let ids_off = 0x70;
    let type_off = ids_off + n * 4;
    let data_off = type_off + n * 4;
    let mut b = vec![0u8; data_off];
    b[..8].copy_from_slice(b"dex\n039\0");
    dex::put_u32(&mut b, 0x24, 0x70);
    dex::put_u32(&mut b, 0x28, 0x1234_5678);
    dex::put_u32(&mut b, dex::STRING_IDS_SIZE, n as u32);
    dex::put_u32(&mut b, dex::STRING_IDS_OFF, ids_off as u32);
    dex::put_u32(&mut b, dex::TYPE_IDS_SIZE, n as u32);
    dex::put_u32(&mut b, dex::TYPE_IDS_OFF, type_off as u32);
    for i in 0..n {
        dex::put_u32(&mut b, ids_off + i * 4, data_off as u32);
        dex::put_u32(&mut b, type_off + i * 4, i as u32);
    }
    b.push(0x05); // utf16_size
    b.extend(std::iter::repeat_n(b'a', 5000)); // never terminated
    let len = b.len() as u32;
    dex::put_u32(&mut b, dex::FILE_SIZE, len);
    b
}

#[test]
fn dex_scan_budget_stops_shared_unterminated_strings() {
    let d = dex_shared_unterminated(65535);
    let t = Instant::now();
    let r = dex_type_names(&d);
    let el = t.elapsed();
    eprintln!(
        "dex budget: {} B -> {:?} in {el:?}",
        d.len(),
        r.as_ref().map(Vec::len)
    );
    assert_eq!(r, None);
    assert!(el < Duration::from_secs(10), "took {el:?}");
}

#[test]
fn forty_aliased_dex_entries_scan_quickly() {
    let name = format!("L{};", "a".repeat(4094));
    let d = dex::build_dex_aliased(&name, 4000);
    assert_eq!(dex_type_names(&d), None);
    let mut files = vec![(
        "AndroidManifest.xml".to_string(),
        vec![3, 0, 8, 0, 8, 0, 0, 0],
    )];
    for i in 0..40 {
        let n = if i == 0 {
            "classes.dex".to_string()
        } else {
            format!("classes{}.dex", i + 1)
        };
        files.push((n, d.clone()));
    }
    let z = zip_of(&files);
    let t = Instant::now();
    let r = scan("a.apk", &z);
    let el = t.elapsed();
    eprintln!("40 aliased dex: {} B apk in {el:?}", z.len());
    assert!(r.apk.is_some_and(|a| a.trackers.is_empty()));
    assert!(el < Duration::from_secs(30), "took {el:?}");
}

// ---- C2: paths and findings --------------------------------------------

#[test]
fn long_nested_entry_names_are_skipped() {
    let leaves: Vec<(String, Vec<u8>)> = (0..1000)
        .map(|i| (format!("{i}.pdf.exe"), b"MZ".to_vec()))
        .collect();
    let inner = zip_of(&leaves);
    let mid = zip_of(&[("b".repeat(60000), inner)]);
    let top = zip_of(&[("a".repeat(60000), mid)]);
    let t = Instant::now();
    let w = walk_zip(&top, "t.zip", &Limits::default(), &mut |_, _| {});
    assert!(w.entries.is_empty(), "{} entries recorded", w.entries.len());
    assert!(w.incomplete);
    let r = scan("t.zip", &top);
    let el = t.elapsed();
    eprintln!("long names: {} B in {el:?}", top.len());
    assert!(r.findings.is_empty());
    assert!(r.incomplete);
    assert!(el < Duration::from_secs(20), "took {el:?}");
}

#[test]
fn path_longer_than_max_path_is_skipped() {
    // 900-byte names at every level: each name is fine, the full path is not.
    let leaf = vec![("leaf.txt".to_string(), b"x".to_vec())];
    let mut cur = zip_of(&leaf);
    for _ in 0..5 {
        cur = zip_of(&[("n".repeat(900), cur)]);
    }
    let w = walk_zip(
        &cur,
        "t.zip",
        &Limits {
            max_depth: 10,
            ..Limits::default()
        },
        &mut |_, _| {},
    );
    assert!(w.incomplete);
    assert!(w.entries.iter().all(|e| e.path.len() <= 4096));
    assert!(w.entries.iter().all(|e| !e.path.ends_with("leaf.txt")));
}

#[test]
fn many_findings_are_capped_and_fast() {
    let leaves: Vec<(String, Vec<u8>)> = (0..9999)
        .map(|i| (format!("{i}.pdf.exe"), b"MZ".to_vec()))
        .collect();
    let z = zip_of(&leaves);
    let t = Instant::now();
    let r = scan("t.zip", &z);
    let el = t.elapsed();
    eprintln!("9999 findings leaves: {} B in {el:?}", z.len());
    assert_eq!(r.findings.len(), 1000);
    assert!(r.incomplete);
    assert!(el < Duration::from_secs(20), "took {el:?}");
}

#[test]
fn duplicate_findings_are_deduplicated_in_order() {
    // `a.apk` is both named like an APK and a ZIP holding a manifest, which
    // yields the same EmbeddedApk finding twice before deduplication.
    let inner = zip_of(&[("AndroidManifest.xml".to_string(), b"x".to_vec())]);
    let files = vec![
        ("z.pdf.exe".to_string(), b"MZ".to_vec()),
        ("a.apk".to_string(), inner),
    ];
    let r = scan("t.zip", &zip_of(&files));
    let apk = korin_core::scan::Finding::EmbeddedApk {
        path: "t.zip!/a.apk".into(),
    };
    assert_eq!(r.findings.iter().filter(|f| **f == apk).count(), 1);
    assert!(matches!(
        r.findings.first(),
        Some(korin_core::scan::Finding::DoubleExtension { .. })
    ));
    assert!(!r.incomplete);
}

#[test]
fn findings_cap_never_hides_known_malware() {
    let payload = b"definitely-bad-payload".to_vec();
    let bad = sha256_reader(&payload[..]).unwrap();
    // 1001 leaves that each yield a risk finding, so the cap of 1000 is hit by risk findings
    // alone before the malware leaf is visited.
    let mut files: Vec<(String, Vec<u8>)> = (0..1001)
        .map(|i| (format!("{i}.pdf.exe"), b"plain".to_vec()))
        .collect();
    files.push((
        "inner.zip".to_string(),
        zip_of(&[("payload.bin".to_string(), payload)]),
    ));
    let z = zip_of(&files);
    let hashes = HashSet256::build(vec![bad]);
    let trackers =
        TrackerDb::from_json(r#"{"format":1,"license":"Apache-2.0","trackers":[]}"#).unwrap();
    let ctx = ScanContext {
        hashes: &hashes,
        trackers: &trackers,
        limits: Limits::default(),
    };
    let r = scan_bytes("t.zip", &z, &ctx);
    assert_eq!(r.verdict, Verdict::Malware);
    assert!(r.incomplete);
    assert!(r.findings.iter().any(|f| matches!(
        f,
        korin_core::scan::Finding::KnownMalware { path, .. } if path == "t.zip!/inner.zip!/payload.bin"
    )));
    let risk = r
        .findings
        .iter()
        .filter(|f| !matches!(f, korin_core::scan::Finding::KnownMalware { .. }))
        .count();
    assert_eq!(risk, 1000, "risk findings are capped");
}

#[test]
fn long_named_entry_is_still_hashed_under_truncated_path() {
    let payload = b"definitely-bad-payload".to_vec();
    let bad = sha256_reader(&payload[..]).unwrap();
    let z = zip_of(&[("x".repeat(5000), payload)]);
    let hashes = HashSet256::build(vec![bad]);
    let trackers =
        TrackerDb::from_json(r#"{"format":1,"license":"Apache-2.0","trackers":[]}"#).unwrap();
    let ctx = ScanContext {
        hashes: &hashes,
        trackers: &trackers,
        limits: Limits::default(),
    };
    let r = scan_bytes("t.zip", &z, &ctx);
    assert_eq!(r.verdict, Verdict::Malware);
    assert!(r.incomplete);
    let path = r
        .findings
        .iter()
        .find_map(|f| match f {
            korin_core::scan::Finding::KnownMalware { path, .. } => Some(path.clone()),
            _ => None,
        })
        .expect("known malware finding");
    assert!(path.starts_with("t.zip!/xxxx") && path.ends_with('…'));
    assert!(path.len() <= 256 + '…'.len_utf8());
}

#[test]
fn undecodable_classes_dex_marks_incomplete() {
    let z = zip_of(&[
        (
            "AndroidManifest.xml".to_string(),
            axml_many_long_attr_names(0),
        ),
        ("classes.dex".to_string(), b"not a dex".to_vec()),
    ]);
    assert!(scan("a.apk", &z).incomplete);
}

#[test]
fn legitimate_sorted_dex_with_many_types_is_read() {
    let names: Vec<String> = (0..65535).map(|i| format!("Lp/C{i:05};")).collect();
    let refs: Vec<&str> = names.iter().map(String::as_str).collect();
    let d = dex::build_dex(&refs);
    let got = dex_type_names(&d).expect("valid dex");
    assert_eq!(got.len(), 65535);
    assert_eq!(got[65534], "Lp/C65534;");
}

// ---- I2: AXML ----------------------------------------------------------

fn p16(v: &mut Vec<u8>, x: u16) {
    v.extend_from_slice(&x.to_le_bytes());
}
fn p32(v: &mut Vec<u8>, x: u32) {
    v.extend_from_slice(&x.to_le_bytes());
}

/// One `uses-permission` element repeated `elems` times, each with 65535
/// attributes `(name_idx, value_idx)` over the UTF-16 string table `strs`.
fn axml_attrs(
    strs: &[Vec<u16>],
    elems: usize,
    name_idx: u32,
    value_idx: impl Fn(u32) -> u32,
) -> Vec<u8> {
    let mut data = Vec::new();
    let mut offs = Vec::new();
    for st in strs {
        offs.push(data.len() as u32);
        p16(&mut data, st.len() as u16);
        for u in st {
            p16(&mut data, *u);
        }
        p16(&mut data, 0);
    }
    let mut pool = Vec::new();
    let start = 28 + 4 * strs.len() as u32;
    p16(&mut pool, 1);
    p16(&mut pool, 28);
    p32(&mut pool, start + data.len() as u32);
    p32(&mut pool, strs.len() as u32);
    p32(&mut pool, 0);
    p32(&mut pool, 0);
    p32(&mut pool, start);
    p32(&mut pool, 0);
    for o in offs {
        p32(&mut pool, o);
    }
    pool.extend_from_slice(&data);
    let mut body = pool;
    for _ in 0..elems {
        let n = 65535u32;
        let mut el = Vec::new();
        p16(&mut el, 0x0102);
        p16(&mut el, 16);
        p32(&mut el, 16 + 20 + 20 * n);
        p32(&mut el, 0);
        p32(&mut el, 0xFFFF_FFFF);
        p32(&mut el, 0xFFFF_FFFF);
        p32(&mut el, 0);
        p16(&mut el, 20);
        p16(&mut el, 20);
        p16(&mut el, n as u16);
        p16(&mut el, 0);
        p16(&mut el, 0);
        p16(&mut el, 0);
        for i in 0..n {
            p32(&mut el, 0xFFFF_FFFF);
            p32(&mut el, name_idx);
            p32(&mut el, 0xFFFF_FFFF);
            p16(&mut el, 8);
            el.push(0);
            el.push(0x03); // TYPE_STRING
            p32(&mut el, value_idx(i));
        }
        body.extend_from_slice(&el);
    }
    let mut f = Vec::new();
    p16(&mut f, 3);
    p16(&mut f, 8);
    p32(&mut f, 8 + body.len() as u32);
    f.extend_from_slice(&body);
    f
}

fn utf16(s: &str) -> Vec<u16> {
    s.encode_utf16().collect()
}

fn axml_many_long_attr_names(elems: usize) -> Vec<u8> {
    let strs = vec![utf16("uses-permission"), vec![u16::from(b'a'); 4000]];
    axml_attrs(&strs, elems, 1, |_| 1)
}

/// Attribute name is the literal `name`; every value is the same 4000-unit string.
fn axml_repeated_long_value(elems: usize) -> Vec<u8> {
    let strs = vec![
        utf16("uses-permission"),
        utf16("name"),
        vec![u16::from(b'a'); 4000],
    ];
    axml_attrs(&strs, elems, 1, |_| 2)
}

#[test]
fn axml_long_attribute_names_are_not_decoded() {
    let f = axml_many_long_attr_names(3);
    let t = Instant::now();
    let r = parse_axml(&f);
    let el = t.elapsed();
    eprintln!("axml long attr names: {} B in {el:?}", f.len());
    assert!(r.is_some_and(|i| i.permissions.is_empty()));
    assert!(el < Duration::from_secs(5), "took {el:?}");
}

#[test]
fn axml_repeated_long_value_is_decoded_once() {
    let f = axml_repeated_long_value(3);
    let t = Instant::now();
    let r = parse_axml(&f).expect("parses");
    let el = t.elapsed();
    eprintln!("axml repeated value: {} B in {el:?}", f.len());
    assert_eq!(r.permissions, vec!["a".repeat(4000)]);
    assert!(!r.truncated);
    assert!(el < Duration::from_secs(5), "took {el:?}");
}

/// 1100 copies of the same 4000-unit value at distinct string indices: each index is charged to
/// the decode budget (over 4 MiB in total) although only one distinct permission results.
fn axml_budget_exhausting() -> Vec<u8> {
    let mut strs = vec![utf16("uses-permission"), utf16("name")];
    strs.extend((0..1100).map(|_| vec![u16::from(b'a'); 4000]));
    axml_attrs(&strs, 1, 1, |i| 2 + i % 1100)
}

#[test]
fn axml_decode_budget_marks_truncated() {
    let r = parse_axml(&axml_budget_exhausting()).expect("parses");
    assert_eq!(r.permissions, vec!["a".repeat(4000)]);
    assert!(r.truncated);
}

fn apk_with_manifest(manifest: Vec<u8>) -> Vec<u8> {
    zip_of(&[("AndroidManifest.xml".to_string(), manifest)])
}

#[test]
fn truncated_manifest_marks_scan_incomplete() {
    let clean = scan(
        "a.apk",
        &apk_with_manifest(axml_writer::build_manifest(true)),
    );
    assert!(!clean.incomplete);
    assert!(clean.apk.is_some());
    let r = scan("a.apk", &apk_with_manifest(axml_budget_exhausting()));
    assert!(r.incomplete, "decode budget hit");
    let names: Vec<&'static str> = (0..1025)
        .map(|i| &*Box::leak(format!("p.{i:05}").into_boxed_str()))
        .collect();
    let mut spec = axml_writer::Spec::standard(true);
    spec.perms = names;
    let r = scan("a.apk", &apk_with_manifest(axml_writer::build(&spec)));
    assert!(r.incomplete, "permissions cap hit");
    assert_eq!(r.apk.unwrap().permissions.len(), 1024);
}

// ---- I3: nested entry cap ----------------------------------------------

#[test]
fn nested_entries_use_a_32_mib_cap() {
    let big = vec![("big.bin".to_string(), vec![7u8; 33 * 1024 * 1024])];
    let inner = zip_with(&big, CompressionMethod::Stored);
    let top = zip_with(
        &[("inner.zip".to_string(), inner)],
        CompressionMethod::Stored,
    );
    let w = walk_zip(&top, "t.zip", &Limits::default(), &mut |_, _| {});
    assert!(w.incomplete);
    assert!(w.entries.iter().any(|e| e.path == "t.zip!/inner.zip"));
    assert!(w.entries.iter().all(|e| !e.path.ends_with("big.bin")));
}

// ---- M8: PDF JavaScript detection ---------------------------------------

#[test]
fn pdf_javascript_detected_among_many_slashes() {
    let mut pdf = b"%PDF-1.4\n".to_vec();
    pdf.extend(std::iter::repeat_n(b'/', 100_000));
    pdf.extend_from_slice(b"/JS ");
    let r = scan("a.pdf", &pdf);
    assert_eq!(r.findings.len(), 1);
    let mut plain = b"%PDF-1.4\n".to_vec();
    plain.extend(std::iter::repeat_n(b'/', 100_000));
    plain.extend_from_slice(b"/JSON");
    assert!(scan("b.pdf", &plain).findings.is_empty());
}

// ---- M9: duplicate names -------------------------------------------------

/// Builds a ZIP with two entries of the same name by renaming in the raw bytes.
fn zip_with_duplicate(name: &str, first: &[u8], second: &[u8]) -> Vec<u8> {
    let mut alt = name.to_string();
    alt.pop();
    alt.push('~');
    let z = zip_of(&[
        (name.to_string(), first.to_vec()),
        (alt.clone(), second.to_vec()),
    ]);
    let (a, b) = (alt.as_bytes(), name.as_bytes());
    let mut out = Vec::with_capacity(z.len());
    let mut i = 0;
    while i < z.len() {
        if z[i..].starts_with(a) {
            out.extend_from_slice(b);
            i += a.len();
        } else {
            out.push(z[i]);
            i += 1;
        }
    }
    out
}

#[test]
fn duplicate_top_level_names_mark_incomplete() {
    let z = zip_with_duplicate("a.txt", b"one", b"two");
    let w = walk_zip(&z, "t.zip", &Limits::default(), &mut |_, _| {});
    // The zip crate keeps one entry per name; it still reports the duplicate.
    assert_eq!(w.entries.len(), 1);
    assert!(w.incomplete);
    assert!(w.top_level_duplicates);
}

#[test]
fn duplicate_manifest_is_not_parsed() {
    let good = axml_many_long_attr_names(0);
    let z = zip_with_duplicate("AndroidManifest.xml", &good, &good);
    let r = scan("a.apk", &z);
    assert!(r.incomplete);
    let apk = r.apk.expect("still reported as apk");
    assert_eq!(apk.package, None);
    assert!(apk.permissions.is_empty());
}

// ---- N1: central-directory entry budget -----------------------------------

fn le16(v: &mut Vec<u8>, x: u16) {
    v.extend_from_slice(&x.to_le_bytes());
}
fn le32(v: &mut Vec<u8>, x: u32) {
    v.extend_from_slice(&x.to_le_bytes());
}
fn le64(v: &mut Vec<u8>, x: u64) {
    v.extend_from_slice(&x.to_le_bytes());
}

/// A hand-built ZIP with `n` empty stored entries named `0000000`, `0000001`...
/// When `zip64` is set, the counts live in a ZIP64 end record (required above
/// 65 535 entries) and the classic end record holds `0xFFFF`.
fn raw_zip(n: u32, zip64: bool) -> Vec<u8> {
    let mut z = Vec::new();
    let mut cd = Vec::new();
    for i in 0..n {
        let name = format!("{i:07}");
        let off = z.len() as u32;
        le32(&mut z, 0x0403_4b50);
        le16(&mut z, 20);
        for _ in 0..4 {
            le16(&mut z, 0); // flags, method, time, date
        }
        for _ in 0..3 {
            le32(&mut z, 0); // crc, compressed, uncompressed
        }
        le16(&mut z, name.len() as u16);
        le16(&mut z, 0);
        z.extend_from_slice(name.as_bytes());

        le32(&mut cd, 0x0201_4b50);
        le16(&mut cd, 20);
        le16(&mut cd, 20);
        for _ in 0..4 {
            le16(&mut cd, 0);
        }
        for _ in 0..3 {
            le32(&mut cd, 0);
        }
        le16(&mut cd, name.len() as u16);
        for _ in 0..4 {
            le16(&mut cd, 0); // extra, comment, disk, internal attrs
        }
        le32(&mut cd, 0); // external attrs
        le32(&mut cd, off);
        cd.extend_from_slice(name.as_bytes());
    }
    let cd_off = z.len() as u64;
    let cd_len = cd.len() as u64;
    z.extend_from_slice(&cd);
    let count16 = if zip64 {
        0xFFFF
    } else {
        u16::try_from(n).expect("zip32 count")
    };
    if zip64 {
        let eocd64 = z.len() as u64;
        le32(&mut z, 0x0606_4b50);
        le64(&mut z, 44);
        le16(&mut z, 45);
        le16(&mut z, 45);
        le32(&mut z, 0);
        le32(&mut z, 0);
        le64(&mut z, u64::from(n));
        le64(&mut z, u64::from(n));
        le64(&mut z, cd_len);
        le64(&mut z, cd_off);
        le32(&mut z, 0x0706_4b50);
        le32(&mut z, 0);
        le64(&mut z, eocd64);
        le32(&mut z, 1);
    }
    le32(&mut z, 0x0605_4b50);
    le16(&mut z, 0);
    le16(&mut z, 0);
    le16(&mut z, count16);
    le16(&mut z, count16);
    le32(&mut z, cd_len as u32);
    le32(&mut z, cd_off as u32);
    le16(&mut z, 0);
    z
}

#[test]
fn raw_zip_builder_is_readable() {
    for zip64 in [false, true] {
        let z = raw_zip(100, zip64);
        let w = walk_zip(&z, "t.zip", &Limits::default(), &mut |_, _| {});
        assert_eq!(w.entries.len(), 100, "zip64 {zip64}");
        assert!(!w.incomplete, "zip64 {zip64}");
    }
}

fn nested(inner: Vec<u8>) -> Vec<u8> {
    zip_of(&[("in.zip".to_string(), inner)])
}

#[test]
fn nested_directory_over_entry_budget_is_skipped() {
    let limits = Limits {
        max_entries: 51,
        ..Limits::default()
    };
    for zip64 in [false, true] {
        // `in.zip` itself is recorded, so 50 entries remain for its contents.
        let mut visited = 0;
        let w = walk_zip(
            &nested(raw_zip(51, zip64)),
            "t.zip",
            &limits,
            &mut |_, _| visited += 1,
        );
        assert!(w.incomplete, "zip64 {zip64}");
        assert_eq!(
            visited, 1,
            "zip64 {zip64}: skipped before any entry is read"
        );
        assert_eq!(w.entries.len(), 1);
        // Exactly at the budget is fine.
        let w = walk_zip(
            &nested(raw_zip(50, zip64)),
            "t.zip",
            &limits,
            &mut |_, _| {},
        );
        assert_eq!(w.entries.len(), 51, "zip64 {zip64}");
        assert!(!w.incomplete, "zip64 {zip64}");
    }
}

#[test]
fn nested_central_directory_counts_against_remaining_budget() {
    let limits = Limits {
        max_entries: 100,
        ..Limits::default()
    };
    let mut files: Vec<(String, Vec<u8>)> =
        (0..40).map(|i| (format!("f{i}"), b"x".to_vec())).collect();
    // 41 entries recorded before the nested one is opened: 59 remain, 60 declared.
    files.push(("in.zip".to_string(), raw_zip(60, false)));
    let w = walk_zip(&zip_of(&files), "t.zip", &limits, &mut |_, _| {});
    assert!(w.incomplete);
    assert_eq!(w.entries.len(), 41);
    assert!(w.entries.iter().all(|e| !e.path.contains("in.zip!/")));
}

#[test]
fn top_level_directory_is_walked_up_to_max_entries() {
    // The top level has no end-record pre-check: whatever it declares, its
    // first `max_entries` entries are walked (zip bounds its directory memory
    // by the real input bytes).
    let limits = Limits {
        max_entries: 50,
        ..Limits::default()
    };
    for n in [100, 70_000] {
        let w = walk_zip(&raw_zip(n, true), "t.zip", &limits, &mut |_, _| {});
        assert_eq!(w.entries.len(), 50, "{n} entries");
        assert!(w.incomplete);
    }
}

/// A later, unparsable end record in the comment must not hide the real one:
/// the zip crate falls back to the earlier record, so the pre-check must too.
#[test]
fn entry_budget_uses_largest_end_record_candidate() {
    let mut z = raw_zip(100, false);
    let comment_len_at = z.len() - 2;
    let mut fake = Vec::new();
    le32(&mut fake, 0x0605_4b50);
    le16(&mut fake, 0);
    le16(&mut fake, 0);
    le16(&mut fake, 1);
    le16(&mut fake, 1);
    le32(&mut fake, 46);
    le32(&mut fake, 0xFFFF_FF00); // offset past the record: rejected by the crate
    le16(&mut fake, 0);
    z[comment_len_at..].copy_from_slice(&(fake.len() as u16).to_le_bytes());
    z.extend_from_slice(&fake);
    // The crate still reads the archive through the real record.
    let w = walk_zip(&z, "t.zip", &Limits::default(), &mut |_, _| {});
    assert_eq!(w.entries.len(), 100);
    assert!(!w.incomplete);
    let limits = Limits {
        max_entries: 51,
        ..Limits::default()
    };
    let w = walk_zip(&nested(z), "t.zip", &limits, &mut |_, _| {});
    assert!(w.incomplete);
    assert_eq!(w.entries.len(), 1);
}

/// Peak RSS growth (KiB) of `f`, measured in a fresh single-test child process
/// so other tests' allocations do not interfere. Linux only.
#[cfg(target_os = "linux")]
fn peak_rss_growth_kib(test_name: &str, f: impl FnOnce() -> Box<dyn FnOnce()>) -> Option<u64> {
    fn status_kib(field: &str) -> u64 {
        let s = std::fs::read_to_string("/proc/self/status").unwrap();
        let line = s.lines().find(|l| l.starts_with(field)).unwrap();
        line.split_whitespace().nth(1).unwrap().parse().unwrap()
    }
    if std::env::var_os("KORIN_RSS_CHILD").is_some() {
        let run = f();
        // Resetting the high-water mark needs Linux >= 4.0 and may be denied
        // by a sandbox; the walk still runs (and asserts) either way.
        let reset = std::fs::write("/proc/self/clear_refs", "5").is_ok();
        let base = status_kib("VmRSS:");
        run();
        if reset {
            println!("\nKORIN_PEAK_GROWTH_KIB={}", status_kib("VmHWM:") - base);
        }
        return None;
    }
    let out = std::process::Command::new(std::env::current_exe().unwrap())
        .args([test_name, "--exact", "--nocapture", "--test-threads=1"])
        .env("KORIN_RSS_CHILD", "1")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "child failed: {stdout}");
    stdout
        .lines()
        .find_map(|l| l.split_once("KORIN_PEAK_GROWTH_KIB=").map(|(_, v)| v))
        .and_then(|v| v.parse().ok())
}

/// N1 regression: a deflated nested ZIP declaring 1 M entries used to be
/// parsed in full (about 300 MB) before `max_entries` applied.
#[test]
fn nested_million_entry_directory_stays_small() {
    let build = || {
        let inner = raw_zip(1_000_000, true);
        let top = zip_of(&[("in.zip".to_string(), inner)]);
        Box::new(move || {
            let w = walk_zip(&top, "t.apk", &Limits::default(), &mut |_, _| {});
            assert!(w.incomplete);
            assert_eq!(w.entries.len(), 1);
            assert_eq!(w.entries[0].path, "t.apk!/in.zip");
        }) as Box<dyn FnOnce()>
    };
    #[cfg(target_os = "linux")]
    {
        let peak = peak_rss_growth_kib("nested_million_entry_directory_stays_small", build);
        if std::env::var_os("KORIN_RSS_CHILD").is_none() && peak.is_none() {
            eprintln!("nested 1M-entry directory: peak RSS not measurable here");
        }
        if let Some(kib) = peak {
            eprintln!("nested 1M-entry directory: peak growth {kib} KiB");
            // The inflated 90 MB entry buffer is unavoidable; the parsed
            // directory (about 210 MB more) is not.
            assert!(kib < 140 * 1024, "peak growth {kib} KiB");
        }
    }
    #[cfg(not(target_os = "linux"))]
    build()();
}

// ---- N2: compressed sizes are checked against the buffer -------------------

/// 4 MiB of zeros deflated, with both headers claiming `claimed` compressed bytes.
fn zip_with_claimed_compressed(claimed: u32) -> Vec<u8> {
    let mut z = zip_of(&[("z.bin".to_string(), vec![0u8; 4 * 1024 * 1024])]);
    let cd = z.windows(4).position(|w| w == b"PK\x01\x02").unwrap();
    z[18..22].copy_from_slice(&claimed.to_le_bytes());
    z[cd + 20..cd + 24].copy_from_slice(&claimed.to_le_bytes());
    z
}

#[test]
fn compressed_size_past_end_of_buffer_is_rejected() {
    let limits = Limits {
        max_ratio: 10,
        max_total_uncompressed: u64::MAX,
        max_entry_size: u64::MAX,
        ..Limits::default()
    };
    // Honest headers: 4 MiB of zeros is far above 10:1.
    let honest = zip_of(&[("z.bin".to_string(), vec![0u8; 4 * 1024 * 1024])]);
    let w = walk_zip(&honest, "z.zip", &limits, &mut |_, _| {});
    assert!(w.incomplete && w.entries.is_empty());
    // Lying headers: a claimed 1 MiB compressed size, past the end of the buffer.
    let lying = zip_with_claimed_compressed(1024 * 1024);
    assert!((lying.len() as u64) < 1024 * 1024);
    let w = walk_zip(&lying, "z.zip", &limits, &mut |_, _| {});
    assert!(w.incomplete);
    assert!(w.entries.is_empty(), "lying compressed size accepted");
}

#[test]
fn overlapping_compressed_claims_are_rejected() {
    // Ten entries whose claimed compressed sizes each stay inside the buffer
    // but together exceed it.
    let files: Vec<(String, Vec<u8>)> = (0..10)
        .map(|i| (format!("f{i}"), vec![b'a' + i as u8; 1000]))
        .collect();
    let mut z = zip_of(&files);
    let len = z.len();
    let mut at = 0;
    let mut claims = 0;
    while let Some(p) = z[at..].windows(4).position(|w| w == b"PK\x01\x02") {
        let cd = at + p;
        let off = u32::from_le_bytes(z[cd + 42..cd + 46].try_into().unwrap()) as usize;
        // Claim everything from the data start to the end of the buffer.
        let data_start = off + 30 + 2;
        let claim = (len - data_start) as u32;
        z[cd + 20..cd + 24].copy_from_slice(&claim.to_le_bytes());
        z[off + 18..off + 22].copy_from_slice(&claim.to_le_bytes());
        claims += 1;
        at = cd + 4;
    }
    assert_eq!(claims, 10);
    let w = walk_zip(&z, "z.zip", &Limits::default(), &mut |_, _| {});
    assert!(w.incomplete, "overlapping claims not detected");
    let honest = zip_of(&files);
    let w = walk_zip(&honest, "z.zip", &Limits::default(), &mut |_, _| {});
    assert!(!w.incomplete);
    assert_eq!(w.entries.len(), 10);
}

// ---- Fix round 1 (C1, I1, M3): fake end records ---------------------------

/// A ZIP64 end record declaring 2^40 entries, its locator and a classic end
/// record with 0xFFFF counts: 98 bytes that parse as a complete (fake) end
/// chain. The locator points at offset 0.
fn fake_zip64_end_chain() -> Vec<u8> {
    let mut c = Vec::new();
    le32(&mut c, 0x0606_4b50);
    le64(&mut c, 44);
    le16(&mut c, 45);
    le16(&mut c, 45);
    le32(&mut c, 0);
    le32(&mut c, 0);
    le64(&mut c, 1 << 40);
    le64(&mut c, 1 << 40);
    le64(&mut c, 0);
    le64(&mut c, 0);
    le32(&mut c, 0x0706_4b50);
    le32(&mut c, 0);
    le64(&mut c, 0);
    le32(&mut c, 1);
    le32(&mut c, 0x0605_4b50);
    le32(&mut c, 0);
    le16(&mut c, 0xFFFF);
    le16(&mut c, 0xFFFF);
    le32(&mut c, 0xFFFF_FFFF);
    le32(&mut c, 0xFFFF_FFFF);
    le16(&mut c, 0);
    assert_eq!(c.len(), 98);
    c
}

/// C1 regression: an installable APK carrying a fake end chain in a stored
/// resource (the real end record stays last, so Android and zip use it) must
/// be walked in full: manifest parsed, DEX read, entries hashed.
#[test]
fn fake_end_chain_in_stored_resource_does_not_blind_top_level() {
    let d = dex::build_dex(&["Lcom/x/Track;", "Lcom/example/Main;"]);
    let files = vec![
        (
            "AndroidManifest.xml".to_string(),
            axml_writer::build_manifest(true),
        ),
        ("classes.dex".to_string(), d.clone()),
        ("res/raw/pad.bin".to_string(), fake_zip64_end_chain()),
    ];
    let apk = zip_with(&files, CompressionMethod::Stored);
    let w = walk_zip(&apk, "t.apk", &Limits::default(), &mut |_, _| {});
    assert_eq!(w.entries.len(), 3);
    // Plan 5b Task 10 (Task 9 re-review o3): the pad ends with an end record,
    // so it is tried as a ZIP behind other data; its displaced ZIP64 locator
    // refuses it, which makes the walk incomplete. The top level is still
    // walked in full.
    assert_eq!(
        w.issues.iter().copied().collect::<Vec<_>>(),
        vec![korin_core::scan::WalkIssue::Zip64Locator]
    );

    let bad = sha256_reader(&d[..]).unwrap();
    let hashes = HashSet256::build(vec![bad]);
    let trackers = TrackerDb::from_json(
        r#"{"format":1,"license":"Apache-2.0","trackers":[{"id":"x","name":"X","category":"ads","prefixes":["Lcom/x/"]}]}"#,
    )
    .unwrap();
    let ctx = ScanContext {
        hashes: &hashes,
        trackers: &trackers,
        limits: Limits::default(),
    };
    let r = scan_bytes("t.apk", &apk, &ctx);
    assert_eq!(r.verdict, Verdict::Malware);
    assert!(r.incomplete, "the pad is refused as a ZIP (o3)");
    let info = r.apk.expect("apk report");
    assert_eq!(info.package.as_deref(), Some("com.example.app"));
    assert_eq!(info.trackers, vec!["x".to_string()]);
}

/// The same pad inside a nested archive: the real end record is last and
/// definitive (its directory ends where it starts), so the nested archive is
/// walked too.
#[test]
fn fake_end_chain_before_real_record_does_not_skip_nested() {
    let inner = zip_with(
        &[
            ("a.txt".to_string(), b"a".to_vec()),
            ("pad.bin".to_string(), fake_zip64_end_chain()),
        ],
        CompressionMethod::Stored,
    );
    let w = walk_zip(&nested(inner), "t.zip", &Limits::default(), &mut |_, _| {});
    // The pad itself ends with an end record: tried as a ZIP and refused
    // (o3, Plan 5b Task 10); the nested archive is walked all the same.
    assert_eq!(
        w.issues.iter().copied().collect::<Vec<_>>(),
        vec![korin_core::scan::WalkIssue::Zip64Locator]
    );
    assert_eq!(w.entries.len(), 3);
    assert!(w.entries.iter().any(|e| e.path == "t.zip!/in.zip!/a.txt"));
}

/// A fake classic end record after the real one (in the comment) that zip
/// accepts, reads past and then falls back from: it counts, so the nested
/// archive is skipped as incomplete, never worse; the nested entry itself is
/// still recorded and hashed, and the top level is unaffected.
#[test]
fn fake_end_record_after_real_one_skips_only_that_nested_archive() {
    let mut inner = zip_with(
        &[
            ("a.txt".to_string(), b"a".to_vec()),
            ("big.bin".to_string(), vec![0u8; 1024 * 1024]),
        ],
        CompressionMethod::Stored,
    );
    let mut fake = Vec::new();
    le32(&mut fake, 0x0605_4b50);
    le16(&mut fake, 0);
    le16(&mut fake, 0);
    le16(&mut fake, 60_000);
    le16(&mut fake, 60_000);
    le32(&mut fake, 46); // no directory record right before it...
    le32(&mut fake, 0); // ...so zip searches from offset 0 and finds the real one
    le16(&mut fake, 0);
    let comment_len_at = inner.len() - 2;
    inner[comment_len_at..].copy_from_slice(&(fake.len() as u16).to_le_bytes());
    inner.extend_from_slice(&fake);
    // zip would open it through the real record, but only after searching
    // about 1 MiB for the directory the fake record declares: since Plan 5b
    // Task 9 the top level of `korin scan` is bounded too (256 KiB of
    // search), so it is refused before parsing, and the walk says why.
    let w = walk_zip(&inner, "in.zip", &Limits::default(), &mut |_, _| {});
    assert!(w.entries.is_empty());
    assert!(w.incomplete);
    assert_eq!(
        w.issues.iter().copied().collect::<Vec<_>>(),
        [korin_core::scan::WalkIssue::Directory]
    );

    let files = vec![
        ("in.zip".to_string(), inner),
        ("b.txt".to_string(), b"b".to_vec()),
    ];
    let top = zip_with(&files, CompressionMethod::Stored);
    let w = walk_zip(&top, "t.zip", &Limits::default(), &mut |_, _| {});
    assert!(w.incomplete);
    let paths: Vec<&str> = w.entries.iter().map(|e| e.path.as_str()).collect();
    assert_eq!(paths, ["t.zip!/in.zip", "t.zip!/b.txt"]);
}

/// A self-inconsistent fake ZIP64 chain in the comment (2^40 records cannot
/// fit before it) is rejected by zip, which falls back to the real record,
/// but only after searching the whole archive for a ZIP64 record (its
/// locator points at none). Since Plan 5b Task 9 that unbounded search is
/// refused at every level: the nested archive is not walked, and the walk
/// says why; the nested entry itself is still recorded and hashed.
#[test]
fn inconsistent_fake_chain_after_real_record_is_refused() {
    let mut inner = zip_with(
        &[("a.txt".to_string(), b"a".to_vec())],
        CompressionMethod::Stored,
    );
    let chain = fake_zip64_end_chain();
    let comment_len_at = inner.len() - 2;
    inner[comment_len_at..].copy_from_slice(&(chain.len() as u16).to_le_bytes());
    inner.extend_from_slice(&chain);
    let w = walk_zip(&nested(inner), "t.zip", &Limits::default(), &mut |_, _| {});
    assert!(w.incomplete);
    assert_eq!(
        w.issues.into_iter().collect::<Vec<_>>(),
        [korin_core::scan::WalkIssue::Zip64Locator]
    );
    let paths: Vec<&str> = w.entries.iter().map(|e| e.path.as_str()).collect();
    assert_eq!(paths, ["t.zip!/in.zip"]);
}

/// M3: a stray classic end record (comment bytes) declaring many entries
/// whose directory offset leaves room for only a few records is clamped by
/// those bytes and does not push the nested archive over budget.
#[test]
fn stray_end_record_count_is_clamped_by_available_bytes() {
    let mut inner = raw_zip(10, false);
    let real_eocd = inner.len() - 22;
    let mut stray = Vec::new();
    le32(&mut stray, 0x0605_4b50);
    le16(&mut stray, 0);
    le16(&mut stray, 0);
    le16(&mut stray, 60_000);
    le16(&mut stray, 60_000);
    le32(&mut stray, 46);
    // Directory "starts" at the real end record: room for at most 2 records.
    le32(&mut stray, real_eocd as u32);
    le16(&mut stray, 0);
    let comment_len_at = inner.len() - 2;
    inner[comment_len_at..].copy_from_slice(&(stray.len() as u16).to_le_bytes());
    inner.extend_from_slice(&stray);
    let limits = Limits {
        max_entries: 100,
        ..Limits::default()
    };
    let w = walk_zip(&nested(inner), "t.zip", &limits, &mut |_, _| {});
    assert_eq!(w.entries.len(), 11);
    assert!(!w.incomplete);
}

/// I1 regression: a nested buffer dense with ZIP64 signatures and an end
/// window of thousands of (EOCD, locator) pairs used to cost
/// O(buffer x locators): about 1.5 s per MiB in release. Linearity is pinned
/// by a work counter in the `scan::archive` unit test
/// `dense_zip64_signatures_bound_is_linear`; this checks the walk result.
#[test]
fn dense_zip64_signatures_walk_result() {
    let mut inner = b"PK\x03\x04".to_vec();
    while inner.len() < 4 * 1024 * 1024 {
        inner.extend_from_slice(b"PK\x06\x06");
    }
    for _ in 0..(66_000 / 12) {
        inner.extend_from_slice(b"PK\x05\x06PK\x06\x07\x00\x00\xff\xff");
    }
    let top = zip_with(&[("in.zip".to_string(), inner)], CompressionMethod::Stored);
    let w = walk_zip(&top, "t.apk", &Limits::default(), &mut |_, _| {});
    assert!(w.incomplete);
    assert_eq!(w.entries.len(), 1);
}
