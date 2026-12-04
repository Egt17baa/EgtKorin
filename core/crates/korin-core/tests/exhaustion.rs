// SPDX-License-Identifier: Apache-2.0
//! Regression tests for resource-exhaustion scenarios (hostile APKs and ZIPs).

use std::io::{Cursor, Write};
use std::time::{Duration, Instant};

use korin_core::hashset::HashSet256;
use korin_core::scan::{
    Limits, ScanContext, ScanReport, TrackerDb, dex_type_names, parse_axml, scan_bytes, walk_zip,
};
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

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
    assert!(el < Duration::from_secs(1), "took {el:?}");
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
    assert!(el < Duration::from_secs(5), "took {el:?}");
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
    assert!(el < Duration::from_secs(2), "took {el:?}");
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
    assert!(el < Duration::from_secs(2), "took {el:?}");
}

#[test]
fn duplicate_findings_are_deduplicated_in_order() {
    let files = vec![
        ("a.pdf.exe".to_string(), b"MZ".to_vec()),
        ("b.txt".to_string(), b"hi".to_vec()),
    ];
    let r = scan("t.zip", &zip_of(&files));
    let mut sorted = r
        .findings
        .iter()
        .map(|f| format!("{f:?}"))
        .collect::<Vec<_>>();
    let before = sorted.len();
    sorted.sort();
    sorted.dedup();
    assert_eq!(sorted.len(), before);
    assert!(!r.incomplete);
}

// ---- I2: AXML ----------------------------------------------------------

fn p16(v: &mut Vec<u8>, x: u16) {
    v.extend_from_slice(&x.to_le_bytes());
}
fn p32(v: &mut Vec<u8>, x: u32) {
    v.extend_from_slice(&x.to_le_bytes());
}

fn axml_many_long_attr_names(elems: usize) -> Vec<u8> {
    let strs: Vec<Vec<u16>> = vec![
        "uses-permission".encode_utf16().collect(),
        vec![u16::from(b'a'); 4000],
    ];
    let mut data = Vec::new();
    let mut offs = Vec::new();
    for st in &strs {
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
        for _ in 0..n {
            p32(&mut el, 0xFFFF_FFFF);
            p32(&mut el, 1);
            p32(&mut el, 0xFFFF_FFFF);
            p16(&mut el, 8);
            el.push(0);
            el.push(0x10);
            p32(&mut el, 0);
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

#[test]
fn axml_long_attribute_names_are_not_decoded() {
    let f = axml_many_long_attr_names(3);
    let t = Instant::now();
    let r = parse_axml(&f);
    let el = t.elapsed();
    eprintln!("axml long attr names: {} B in {el:?}", f.len());
    assert!(r.is_some_and(|i| i.permissions.is_empty()));
    assert!(el < Duration::from_millis(500), "took {el:?}");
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
