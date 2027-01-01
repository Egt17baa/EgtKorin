// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
//! `scan::file`: bounded analysis of one file from a reader (spec 5b §5.3,
//! §5.11). Every file here is fabricated by the test; nothing is real
//! malware.
use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use std::io::{Cursor, Read, Seek, SeekFrom, Write};

use korin_core::hashset::{HashSet256, Sha256, sha256_reader};
use korin_core::scan::reply::{FINDING_CODES, ISSUE_CODES};
use korin_core::scan::{
    Deadline, FileAnalysis, FileFinding, FileFormat, FileIssue, FileLimits, FindingCode, Limits,
    ScanContext, TopLevel, TrackerDb, Verdict, analyze_file, scan_bytes, walk_zip, walk_zip_reader,
};
use zip::write::{FullFileOptions, SimpleFileOptions};
use zip::{CompressionMethod, ZipWriter};

#[path = "support/axml_writer.rs"]
mod axml_writer;
#[path = "support/dex.rs"]
mod dex;
#[path = "support/zip_lookalikes.rs"]
mod zip_lookalikes;
use axml_writer::{A, app_manifest, build_tree, el, name, permission};

const MIB: usize = 1024 * 1024;
const FAKE: &str = "Lio/github/egt17baa/fake/Sdk;";

// ---------------------------------------------------------------- helpers

/// The test's own clock [S18]: never expires, or expires at its `n`-th
/// check (0: the first); counts every check.
struct Counter {
    left: Cell<Option<u64>>,
    checks: Cell<u64>,
}

impl Counter {
    fn never() -> Counter {
        Counter {
            left: Cell::new(None),
            checks: Cell::new(0),
        }
    }

    fn after(n: u64) -> Counter {
        Counter {
            left: Cell::new(Some(n)),
            checks: Cell::new(0),
        }
    }
}

impl Deadline for Counter {
    fn expired(&self) -> bool {
        self.checks.set(self.checks.get() + 1);
        match self.left.get() {
            Some(0) => true,
            Some(n) => {
                self.left.set(Some(n - 1));
                false
            }
            None => false,
        }
    }
}

fn trackers() -> TrackerDb {
    TrackerDb::from_json(
        r#"{"format":1,"license":"Apache-2.0","trackers":[
            {"id":"fake","name":"Fake","category":"ads","prefixes":["Lio/github/egt17baa/fake/"]}]}"#,
    )
    .unwrap()
}

fn analyze_with(bytes: &[u8], limits: &FileLimits, deadline: &dyn Deadline) -> FileAnalysis {
    analyze_file(
        &mut Cursor::new(bytes),
        bytes.len() as u64,
        &trackers(),
        limits,
        deadline,
    )
}

fn analyze(bytes: &[u8]) -> FileAnalysis {
    analyze_with(bytes, &FileLimits::default(), &Counter::never())
}

fn sha(b: &[u8]) -> Sha256 {
    sha256_reader(b).unwrap()
}

fn zip_with(files: &[(&str, &[u8])], method: CompressionMethod) -> Vec<u8> {
    let mut w = ZipWriter::new(Cursor::new(Vec::new()));
    let opts = SimpleFileOptions::default()
        .compression_method(method)
        .large_file(files.iter().any(|(_, d)| d.len() >= 0xFFFF_FFFF));
    for (name, data) in files {
        w.start_file(*name, opts).unwrap();
        w.write_all(data).unwrap();
    }
    w.finish().unwrap().into_inner()
}

fn stored(files: &[(&str, &[u8])]) -> Vec<u8> {
    zip_with(files, CompressionMethod::Stored)
}

fn deflated(files: &[(&str, &[u8])]) -> Vec<u8> {
    zip_with(files, CompressionMethod::Deflated)
}

fn has(a: &FileAnalysis, code: &str) -> bool {
    a.issues.iter().any(|i| i == code)
}

fn finding(code: FindingCode, path: &str) -> FileFinding {
    FileFinding {
        code,
        path: path.to_string(),
    }
}

fn paths(a: &FileAnalysis) -> Vec<&str> {
    a.entries.iter().map(|(p, _)| p.as_str()).collect()
}

/// Bytes that do not compress.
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

/// Entries `(header name, Unicode Path name or none, data)`.
fn zip_with_unicode_paths(entries: &[(&str, Option<&str>, &[u8])]) -> Vec<u8> {
    let mut w = ZipWriter::new(Cursor::new(Vec::new()));
    for (name, upath, data) in entries {
        let mut opts = FullFileOptions::default().compression_method(CompressionMethod::Stored);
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

/// Offsets of every record with signature `sig` whose name is `name`.
fn records(z: &[u8], sig: &[u8; 4], name: &[u8]) -> Vec<usize> {
    let name_at = if sig == b"PK\x03\x04" { 30 } else { 46 };
    (0..z.len().saturating_sub(4))
        .filter(|&i| {
            &z[i..i + 4] == sig && z.get(i + name_at..i + name_at + name.len()) == Some(name)
        })
        .collect()
}

/// Replaces the name `from` with `to` (same length) in the local header
/// and/or the directory record.
fn rename(z: &mut [u8], from: &[u8], to: &[u8], local: bool, central: bool) {
    assert_eq!(from.len(), to.len());
    let mut at: Vec<usize> = Vec::new();
    if local {
        at.extend(records(z, b"PK\x03\x04", from).iter().map(|i| i + 30));
    }
    if central {
        at.extend(records(z, b"PK\x01\x02", from).iter().map(|i| i + 46));
    }
    assert_eq!(at.len(), usize::from(local) + usize::from(central));
    for i in at {
        z[i..i + from.len()].copy_from_slice(to);
    }
}

fn put32(z: &mut [u8], at: usize, v: u32) {
    z[at..at + 4].copy_from_slice(&v.to_le_bytes());
}

fn known(payloads: &[&[u8]]) -> HashSet256 {
    HashSet256::build(payloads.iter().map(|p| sha(p)).collect::<Vec<_>>())
}

fn scan_ctx<'a>(hashes: &'a HashSet256, trackers: &'a TrackerDb) -> ScanContext<'a> {
    ScanContext {
        hashes,
        trackers,
        limits: Limits::default(),
    }
}

fn apk(manifest: &[u8], extra: &[(&str, &[u8])]) -> Vec<u8> {
    let mut files: Vec<(&str, &[u8])> = vec![("AndroidManifest.xml", manifest)];
    files.extend_from_slice(extra);
    deflated(&files)
}

fn small_manifest() -> Vec<u8> {
    app_manifest(true, vec![])
}

// ------------------------------------------------- the planned limits, one per row

#[test]
fn defaults_are_the_planned_limits() {
    let l = FileLimits::default();
    assert_eq!(l.max_structure_bytes, 256 * MIB as u64);
    assert_eq!(l.walk.max_depth, 3);
    assert_eq!(l.walk.max_entries, 10_000);
    assert_eq!(l.walk.max_total_uncompressed, 512 * MIB as u64);
    assert_eq!(l.walk.max_entry_size, 32 * MIB as u64);
    assert_eq!(l.walk.max_ratio, 100);
    assert_eq!(
        l.top,
        TopLevel {
            max_entry: 64 * MIB as u64,
            max_directory_bytes: 32 * MIB as u64,
            max_searched_directory_bytes: 256 * 1024,
        }
    );
    assert_eq!(l.max_dex_bytes, 64 * MIB as u64);
    assert_eq!(l.max_total_dex_bytes, 512 * MIB as u64);
    assert_eq!(l.max_duration, std::time::Duration::from_secs(60));
}

/// A reader that fails the test if it is touched.
struct Untouchable;

impl Read for Untouchable {
    fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
        panic!("read");
    }
}

impl Seek for Untouchable {
    fn seek(&mut self, _: SeekFrom) -> std::io::Result<u64> {
        panic!("seek");
    }
}

#[test]
fn structure_over_cap_reads_nothing() {
    let limits = FileLimits::default();
    let a = analyze_file(
        &mut Untouchable,
        limits.max_structure_bytes + 1,
        &trackers(),
        &limits,
        &Counter::never(),
    );
    assert_eq!(a.issues, vec!["structure_too_large".to_string()]);
    assert_eq!(a.format, FileFormat::Other);
    assert!(a.findings.is_empty() && a.entries.is_empty() && a.apk.is_none());
    // At the cap the file is read.
    let z = stored(&[("a.txt", b"a")]);
    let small = FileLimits {
        max_structure_bytes: z.len() as u64,
        ..FileLimits::default()
    };
    let a = analyze_with(&z, &small, &Counter::never());
    assert!(a.issues.is_empty(), "{:?}", a.issues);
    assert_eq!(a.entries.len(), 1);
    let small = FileLimits {
        max_structure_bytes: z.len() as u64 - 1,
        ..FileLimits::default()
    };
    let a = analyze_with(&z, &small, &Counter::never());
    assert_eq!(a.issues, vec!["structure_too_large".to_string()]);
}

#[test]
fn depth_over_3_partial() {
    let l3 = deflated(&[("leaf.txt", b"leaf")]);
    let l2 = deflated(&[("l3.zip", &l3)]);
    let l1 = deflated(&[("l2.zip", &l2)]);
    let a = analyze(&l1);
    assert!(a.issues.is_empty(), "three levels fit: {:?}", a.issues);
    assert_eq!(
        paths(&a),
        ["l2.zip", "l2.zip!/l3.zip", "l2.zip!/l3.zip!/leaf.txt"]
    );
    let top = deflated(&[("l1.zip", &l1)]);
    let a = analyze(&top);
    assert_eq!(a.issues, vec!["depth".to_string()]);
    assert_eq!(a.entries.len(), 3);
}

#[test]
fn entries_over_10000_partial() {
    let names: Vec<String> = (0..10_001).map(|i| format!("{i}")).collect();
    let files: Vec<(&str, &[u8])> = names.iter().map(|n| (n.as_str(), &b"x"[..])).collect();
    let a = analyze(&stored(&files));
    assert_eq!(a.issues, vec!["entries".to_string()]);
    assert_eq!(a.entries.len(), 10_000);
    let a = analyze(&stored(&files[..10_000]));
    assert!(a.issues.is_empty(), "{:?}", a.issues);
}

#[test]
fn total_over_512mib_stops() {
    // The mechanism with a 4 MiB budget (the default, 512 MiB, is checked in
    // `defaults_are_the_planned_limits`): the walk stops at the budget.
    let limits = FileLimits {
        walk: Limits {
            max_total_uncompressed: 4 * MIB as u64,
            ..FileLimits::default().walk
        },
        ..FileLimits::default()
    };
    let mib = noise(MIB);
    let files: Vec<(String, &[u8])> = (0..6).map(|i| (format!("{i}.bin"), &mib[..])).collect();
    let files: Vec<(&str, &[u8])> = files.iter().map(|(n, d)| (n.as_str(), *d)).collect();
    let a = analyze_with(&stored(&files), &limits, &Counter::never());
    assert_eq!(a.issues, vec!["total".to_string()]);
    assert_eq!(paths(&a), ["0.bin", "1.bin", "2.bin", "3.bin"]);
    let a = analyze_with(&stored(&files[..4]), &limits, &Counter::never());
    assert!(a.issues.is_empty(), "exactly the budget: {:?}", a.issues);
}

#[test]
fn top_entry_over_64mib_partial() {
    let big = vec![0u8; 64 * MIB + 1];
    let a = analyze(&stored(&[("big.bin", &big), ("small.txt", b"s")]));
    assert_eq!(a.issues, vec!["entry_size".to_string()]);
    assert_eq!(paths(&a), ["small.txt"]);
    let fits = &big[..64 * MIB];
    let a = analyze(&stored(&[("big.bin", fits)]));
    assert!(a.issues.is_empty(), "{:?}", a.issues);
    assert_eq!(a.entries, vec![("big.bin".to_string(), sha(fits))]);
}

#[test]
fn nested_entry_over_32mib_partial() {
    let big = vec![7u8; 32 * MIB + 1];
    let inner = stored(&[("big.bin", &big), ("small.txt", b"s")]);
    let a = analyze(&stored(&[("in.zip", &inner)]));
    assert_eq!(a.issues, vec!["entry_size".to_string()]);
    assert_eq!(paths(&a), ["in.zip", "in.zip!/small.txt"]);
    let inner = stored(&[("big.bin", &big[..32 * MIB])]);
    let a = analyze(&stored(&[("in.zip", &inner)]));
    assert!(a.issues.is_empty(), "{:?}", a.issues);
    assert_eq!(paths(&a), ["in.zip", "in.zip!/big.bin"]);
}

#[test]
fn ratio_over_100_partial() {
    let zeros = vec![0u8; 8 * MIB];
    let a = analyze(&deflated(&[("zeros.bin", &zeros), ("n.bin", &noise(1000))]));
    assert_eq!(a.issues, vec!["ratio".to_string()]);
    assert_eq!(paths(&a), ["n.bin"]);
}

#[test]
fn directory_over_32mib_partial() {
    // 560 records with 60 000-byte names: about 33.6 MB of directory.
    let names: Vec<String> = (0..560)
        .map(|i| format!("{i:05}{}", "n".repeat(59_995)))
        .collect();
    let files: Vec<(&str, &[u8])> = names.iter().map(|n| (n.as_str(), &b""[..])).collect();
    let z = stored(&files);
    let a = analyze(&z);
    assert_eq!(a.issues, vec!["directory".to_string()]);
    assert!(a.entries.is_empty());
    assert_eq!(a.format, FileFormat::Zip);
}

#[test]
fn dex_over_64mib_partial() {
    let mut big = dex::build_dex(&[FAKE]);
    big.resize(64 * MIB + 1, 0);
    let manifest = small_manifest();
    let z = stored(&[("AndroidManifest.xml", &manifest), ("classes.dex", &big)]);
    let a = analyze(&z);
    assert_eq!(a.format, FileFormat::Apk);
    assert!(has(&a, "dex_too_large"), "{:?}", a.issues);
    assert!(!paths(&a).contains(&"classes.dex"));
    let f = a.apk.expect("apk facts");
    assert!(f.trackers.is_empty());
    // A smaller DEX cap binds on its own.
    let small = dex::build_dex(&[FAKE]);
    let limits = FileLimits {
        max_dex_bytes: (small.len() - 1) as u64,
        ..FileLimits::default()
    };
    let z = stored(&[("AndroidManifest.xml", &manifest), ("classes.dex", &small)]);
    let a = analyze_with(&z, &limits, &Counter::never());
    assert_eq!(a.issues, vec!["dex_too_large".to_string()]);
    assert!(
        paths(&a).contains(&"classes.dex"),
        "the entry is still hashed"
    );
}

#[test]
fn deadline_is_time_limit() {
    let z = stored(&[
        ("a.txt", &noise(200_000)),
        ("b.txt", b"b"),
        ("in.zip", &stored(&[("c.txt", b"c")])),
    ]);
    let full = analyze(&z);
    assert!(full.issues.is_empty());
    let checks = {
        let c = Counter::never();
        analyze_with(&z, &FileLimits::default(), &c);
        c.checks.get()
    };
    assert!(checks > 5, "the walk checks the clock: {checks}");
    for n in 0..checks + 2 {
        let a = analyze_with(&z, &FileLimits::default(), &Counter::after(n));
        if n >= checks {
            assert_eq!(a, full, "after {n}");
            continue;
        }
        assert_eq!(a.issues, vec!["time_limit".to_string()], "after {n}");
        assert!(full.entries.starts_with(&a.entries), "after {n}");
    }
    // A PDF read in blocks also checks it.
    let mut pdf = b"%PDF-1.7\n".to_vec();
    pdf.extend(vec![b' '; 4 * MIB]);
    pdf.extend_from_slice(b"/JavaScript");
    let a = analyze_with(&pdf, &FileLimits::default(), &Counter::after(3));
    assert_eq!(a.issues, vec!["time_limit".to_string()]);
    assert!(a.findings.is_empty());
    // The first check refuses everything.
    let a = analyze_with(&z, &FileLimits::default(), &Counter::after(0));
    assert_eq!(a.issues, vec!["time_limit".to_string()]);
    assert!(a.entries.is_empty());
}

// ------------------------------------------------------------- rules

#[test]
fn docx_with_vba_project_is_office_macro() {
    let z = deflated(&[
        ("[Content_Types].xml", b"<Types/>"),
        ("word/document.xml", b"<w:document/>"),
        ("word/vbaProject.bin", b"vba"),
    ]);
    let a = analyze(&z);
    assert_eq!(a.format, FileFormat::OfficeOpenXml);
    assert_eq!(
        a.findings,
        vec![finding(FindingCode::OfficeMacro, "word/vbaProject.bin")]
    );
    assert!(a.issues.is_empty());
    let a = analyze(&deflated(&[
        ("[Content_Types].xml", b"<Types/>"),
        ("word/document.xml", b"<w:document/>"),
    ]));
    assert_eq!(a.format, FileFormat::OfficeOpenXml);
    assert!(a.findings.is_empty());
}

#[test]
fn apk_inside_zip_is_embedded_apk() {
    let inner = apk(&small_manifest(), &[]);
    let z = deflated(&[
        ("x/app.apk", b"not even a zip"),
        ("y.bin", &inner),
        ("z.txt", b"z"),
    ]);
    let a = analyze(&z);
    assert_eq!(a.format, FileFormat::Zip);
    assert!(a.apk.is_none());
    assert_eq!(
        a.findings,
        vec![
            finding(FindingCode::EmbeddedApk, "x/app.apk"),
            finding(FindingCode::EmbeddedApk, "y.bin"),
        ]
    );
    // A top-level APK is not "embedded" in itself, and its nested APKs are
    // not reported either.
    let a = analyze(&apk(&small_manifest(), &[("assets/x.apk", &inner)]));
    assert_eq!(a.format, FileFormat::Apk);
    assert!(a.findings.is_empty(), "{:?}", a.findings);
}

fn elf() -> Vec<u8> {
    let mut b = b"\x7fELF\x02\x01\x01".to_vec();
    b.resize(64, 0);
    b
}

fn pe() -> Vec<u8> {
    let mut b = vec![0u8; 0x80];
    b[..2].copy_from_slice(b"MZ");
    b[0x3C..0x40].copy_from_slice(&0x40u32.to_le_bytes());
    b[0x40..0x44].copy_from_slice(b"PE\0\0");
    b
}

#[test]
fn elf_in_zip_is_embedded_executable() {
    let a = analyze(&deflated(&[
        ("bin/tool", &elf()),
        ("w.exe", &pe()),
        ("mz.txt", b"MZ but not a PE"),
    ]));
    assert_eq!(
        a.findings,
        vec![
            finding(FindingCode::EmbeddedExecutable, "bin/tool"),
            finding(FindingCode::EmbeddedExecutable, "w.exe"),
        ]
    );
    // In a top-level APK: native libraries and PE files are expected.
    let a = analyze(&apk(
        &small_manifest(),
        &[
            ("lib/arm64-v8a/libx.so", &elf()),
            ("assets/mono.dll", &pe()),
            ("assets/run", &elf()),
        ],
    ));
    assert_eq!(
        a.findings,
        vec![finding(FindingCode::EmbeddedExecutable, "assets/run")]
    );
    // A top-level ELF is just its format.
    let a = analyze(&elf());
    assert_eq!(a.format, FileFormat::Elf);
    assert!(a.findings.is_empty() && a.issues.is_empty());
    let a = analyze(&pe());
    assert_eq!(a.format, FileFormat::Pe);
}

#[test]
fn pdf_javascript_across_block_boundary_found() {
    const BLOCK: usize = 64 * 1024;
    for needle in [&b"/JavaScript"[..], b"/JS ", b"/JS(", b"/JS/"] {
        for at in BLOCK - needle.len() - 1..BLOCK + 2 {
            for block in [1usize, 2] {
                let at = at + (block - 1) * BLOCK;
                let mut pdf = b"%PDF-1.4\n".to_vec();
                pdf.resize(at, b'x');
                pdf.extend_from_slice(needle);
                pdf.extend_from_slice(b"\n%%EOF");
                let a = analyze(&pdf);
                assert_eq!(a.format, FileFormat::Pdf);
                assert_eq!(
                    a.findings,
                    vec![finding(FindingCode::PdfJavaScript, "")],
                    "{:?} at {at}",
                    String::from_utf8_lossy(needle)
                );
                assert!(a.issues.is_empty());
            }
        }
    }
    // `/JS` at the very end of the file counts; `/JSON` does not.
    let mut pdf = b"%PDF-1.4\n".to_vec();
    pdf.resize(BLOCK - 2, b'x');
    pdf.extend_from_slice(b"/JS");
    assert_eq!(analyze(&pdf).findings.len(), 1);
    for split in [BLOCK - 3, BLOCK - 2, BLOCK - 1, BLOCK] {
        let mut pdf = b"%PDF-1.4\n".to_vec();
        pdf.resize(split, b'x');
        pdf.extend_from_slice(b"/JSON /JSX /Js");
        assert!(analyze(&pdf).findings.is_empty(), "split {split}");
    }
    // Not a PDF: no rule.
    assert!(analyze(b"hello /JavaScript").findings.is_empty());
}

/// The raw deflate stream of `data` (through the ZIP writer).
fn deflate(data: &[u8]) -> Vec<u8> {
    let z = deflated(&[("d", data)]);
    let csize = u32::from_le_bytes(z[18..22].try_into().unwrap()) as usize;
    let name_len = u16::from_le_bytes(z[26..28].try_into().unwrap()) as usize;
    let extra_len = u16::from_le_bytes(z[28..30].try_into().unwrap()) as usize;
    let start = 30 + name_len + extra_len;
    z[start..start + csize].to_vec()
}

#[test]
fn pdf_javascript_in_compressed_stream_not_found() {
    // The stated limit (spec 5b §2): the rule reads the bytes as they are.
    let body = deflate(b"<< /S /JavaScript /JS (app.alert(1)) >>");
    assert!(!body.windows(3).any(|w| w == b"/JS"));
    let mut pdf = b"%PDF-1.7\n1 0 obj << /Filter /FlateDecode >> stream\n".to_vec();
    pdf.extend_from_slice(&body);
    pdf.extend_from_slice(b"\nendstream endobj\n%%EOF");
    let a = analyze(&pdf);
    assert_eq!(a.format, FileFormat::Pdf);
    assert!(a.findings.is_empty());
    assert!(a.issues.is_empty(), "a stated limit, not an issue");
}

/// The two first bytes of gzip with another method than 8 are not gzip: no
/// reader opens them. With any flag, reserved ones too, common readers do.
#[test]
fn gzip_is_told_by_its_method_whatever_its_flags() {
    for method in (0..=255u8).filter(|m| *m != 8) {
        let bytes = [b"\x1f\x8b", &[method, 0][..], b"rest"].concat();
        let a = analyze(&bytes);
        assert_eq!(a.format, FileFormat::Other, "method {method}");
        assert!(a.issues.is_empty(), "method {method}: {:?}", a.issues);
    }
    for flags in 0..=255u8 {
        let bytes = [b"\x1f\x8b\x08", &[flags][..], b"rest"].concat();
        let a = analyze(&bytes);
        assert_eq!(a.format, FileFormat::Gzip, "flags {flags}");
        assert_eq!(a.issues, ["hash_only_format"], "flags {flags}");
    }
    // Cut before its method: it is not known not to be gzip.
    let a = analyze(b"\x1f\x8b");
    assert_eq!(a.format, FileFormat::Gzip);
    assert_eq!(a.issues, ["hash_only_format"]);
    // What is looked at after gzip still is: a tar whose first name starts so.
    let mut tar = vec![0u8; 1024];
    tar[..3].copy_from_slice(b"\x1f\x8ba");
    tar[257..262].copy_from_slice(b"ustar");
    assert_eq!(analyze(&tar).format, FileFormat::Tar);
}

#[test]
fn rar_7z_gzip_tar_ole2_are_hash_only_format() {
    let mut tar = vec![0u8; 1024];
    tar[..5].copy_from_slice(b"a.txt");
    tar[257..262].copy_from_slice(b"ustar");
    let cases: [(&str, Vec<u8>, FileFormat); 6] = [
        ("rar4", b"Rar!\x1a\x07\x00rest".to_vec(), FileFormat::Rar),
        (
            "rar5",
            b"Rar!\x1a\x07\x01\x00rest".to_vec(),
            FileFormat::Rar,
        ),
        (
            "7z",
            b"7z\xbc\xaf\x27\x1crest".to_vec(),
            FileFormat::SevenZip,
        ),
        ("gzip", b"\x1f\x8b\x08\x00rest".to_vec(), FileFormat::Gzip),
        ("tar", tar, FileFormat::Tar),
        (
            "ole2",
            b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1rest".to_vec(),
            FileFormat::Ole2,
        ),
    ];
    for (case, bytes, format) in cases {
        let a = analyze(&bytes);
        assert_eq!(a.format, format, "{case}");
        assert_eq!(a.issues, vec!["hash_only_format".to_string()], "{case}");
        assert!(a.entries.is_empty() && a.findings.is_empty(), "{case}");
    }
    // Plain text is `Other`, complete.
    let a = analyze(b"just text");
    assert_eq!(a.format, FileFormat::Other);
    assert!(a.issues.is_empty());
    let a = analyze(b"");
    assert_eq!(a.format, FileFormat::Other);
    assert!(a.issues.is_empty());
}

#[test]
fn top_level_apk_gives_manifest_facts_and_trackers() {
    let manifest = axml_writer::build_tree(
        false,
        &el(
            "manifest",
            vec![(A::Plain("package"), "com.example.app")],
            vec![
                el(
                    "uses-permission",
                    vec![name("android.permission.READ_SMS")],
                    vec![],
                ),
                el(
                    "application",
                    vec![],
                    vec![
                        el(
                            "service",
                            vec![
                                name("x.A"),
                                permission("android.permission.BIND_ACCESSIBILITY_SERVICE"),
                            ],
                            vec![],
                        ),
                        el(
                            "receiver",
                            vec![
                                name("x.R"),
                                permission("android.permission.BIND_DEVICE_ADMIN"),
                            ],
                            vec![],
                        ),
                    ],
                ),
            ],
        ),
    );
    let z = apk(
        &manifest,
        &[
            ("classes.dex", &dex::build_dex(&[FAKE, "Lcom/x/A;"])),
            ("classes2.dex", &dex::build_dex(&["Lcom/x/B;"])),
            (
                "assets/in.zip",
                &deflated(&[(
                    "classes.dex",
                    &dex::build_dex(&["Lio/github/egt17baa/fake/X;"]),
                )]),
            ),
        ],
    );
    let a = analyze(&z);
    assert_eq!(a.format, FileFormat::Apk);
    assert!(a.issues.is_empty(), "{:?}", a.issues);
    let f = a.apk.expect("facts");
    assert_eq!(f.package.as_deref(), Some("com.example.app"));
    assert_eq!(f.permissions, vec!["android.permission.READ_SMS"]);
    assert!(f.accessibility_service && f.device_admin);
    assert!(!f.notification_listener);
    assert_eq!(f.launcher, Some(false));
    assert_eq!(f.trackers, vec!["fake"]);
    // A DEX only in a nested archive is not the app's.
    let z = apk(
        &small_manifest(),
        &[(
            "assets/in.zip",
            &deflated(&[("classes.dex", &dex::build_dex(&[FAKE]))]),
        )],
    );
    assert!(analyze(&z).apk.unwrap().trackers.is_empty());
    // An unreadable manifest: facts unknown, `manifest`.
    let a = analyze(&apk(b"not axml", &[]));
    assert_eq!(a.issues, vec!["manifest".to_string()]);
    let facts = a.apk.unwrap();
    assert_eq!(facts.package, None);
    assert_eq!(facts.launcher, None);
    // A duplicated manifest is ambiguous.
    let mut z = apk(
        &small_manifest(),
        &[("AndroidManifest.xmX", &small_manifest())],
    );
    rename(
        &mut z,
        b"AndroidManifest.xmX",
        b"AndroidManifest.xml",
        true,
        true,
    );
    let a = analyze(&z);
    assert_eq!(a.format, FileFormat::Apk);
    assert!(
        has(&a, "manifest") && has(&a, "duplicate_names"),
        "{:?}",
        a.issues
    );
    // An invalid DEX.
    let a = analyze(&apk(
        &small_manifest(),
        &[("classes.dex", b"dex\n035\0junk")],
    ));
    assert_eq!(a.issues, vec!["dex_invalid".to_string()]);
}

// ------------------------------------------------------ reader changes

#[test]
fn reader_truncated_midway_is_unreadable_partial() {
    let payloads: Vec<Vec<u8>> = (0..4).map(|i| noise(10_000 + i)).collect();
    let names = ["a", "b", "c", "d"];
    let files: Vec<(&str, &[u8])> = names
        .iter()
        .zip(&payloads)
        .map(|(n, p)| (*n, &p[..]))
        .collect();
    let z = stored(&files);
    let real: BTreeMap<String, Sha256> = names
        .iter()
        .zip(&payloads)
        .map(|(n, p)| (n.to_string(), sha(p)))
        .collect();
    for cut in [0, 10, z.len() / 2, z.len() - 30, z.len() - 1] {
        let a = analyze_file(
            &mut Cursor::new(&z[..cut]),
            z.len() as u64,
            &trackers(),
            &FileLimits::default(),
            &Counter::never(),
        );
        assert!(has(&a, "unreadable"), "cut {cut}: {:?}", a.issues);
        for (p, h) in &a.entries {
            assert_eq!(real.get(p), Some(h), "cut {cut}: no invented hash");
        }
    }
    // A PDF cut short.
    let mut pdf = b"%PDF-1.4\n".to_vec();
    pdf.resize(300_000, b'x');
    let a = analyze_file(
        &mut Cursor::new(&pdf[..100_000]),
        pdf.len() as u64,
        &trackers(),
        &FileLimits::default(),
        &Counter::never(),
    );
    assert_eq!(a.issues, vec!["unreadable".to_string()]);
}

#[test]
fn reader_growing_midway_bounded_by_initial_size() {
    // After the archive, the reader holds another complete ZIP (with its own
    // end record) and a PDF tail: none of it is past `size`'s view.
    let z = stored(&[("a.txt", b"a"), ("b.txt", b"b")]);
    let mut grown = z.clone();
    grown.extend(stored(&[("appended.apk", b"x")]));
    let a = analyze_file(
        &mut Cursor::new(&grown),
        z.len() as u64,
        &trackers(),
        &FileLimits::default(),
        &Counter::never(),
    );
    assert_eq!(a, analyze(&z));
    assert!(a.issues.is_empty());
    let mut pdf = b"%PDF-1.4\n".to_vec();
    pdf.resize(200_000, b'x');
    let size = pdf.len() as u64;
    pdf.extend_from_slice(b"/JavaScript");
    let a = analyze_file(
        &mut Cursor::new(&pdf),
        size,
        &trackers(),
        &FileLimits::default(),
        &Counter::never(),
    );
    assert!(a.findings.is_empty() && a.issues.is_empty());
}

#[test]
fn entries_never_hold_an_invented_hash() {
    let payload = noise(5000);
    let mut z = stored(&[
        ("ok.txt", &payload[..]),
        ("enc.txt", b"secret"),
        ("odd.txt", b"odd"),
        ("ok2.txt", b"ok2"),
    ]);
    // Mark `enc.txt` encrypted and give `odd.txt` an unknown method, in both
    // headers.
    for (at, field) in [
        (records(&z, b"PK\x03\x04", b"enc.txt")[0], 6),
        (records(&z, b"PK\x01\x02", b"enc.txt")[0], 8),
    ] {
        z[at + field] |= 1;
    }
    for (at, field) in [
        (records(&z, b"PK\x03\x04", b"odd.txt")[0], 8),
        (records(&z, b"PK\x01\x02", b"odd.txt")[0], 10),
    ] {
        z[at + field] = 77;
    }
    let a = analyze(&z);
    assert_eq!(a.issues, vec!["unreadable".to_string()]);
    assert_eq!(
        a.entries,
        vec![
            ("ok.txt".to_string(), sha(&payload)),
            ("ok2.txt".to_string(), sha(b"ok2")),
        ]
    );
    for (_, h) in &a.entries {
        assert_ne!(*h, [0u8; 32]);
    }
}

#[test]
fn unicode_name_rules_apply_to_both_names() {
    let z = zip_with_unicode_paths(&[
        ("factura.pdf.apk", Some("factura.pdf"), b"x"),
        ("a\u{202E}b.txt", Some("ab.txt"), b"y"),
        ("vbaProject.bin", Some("v.bin"), b"z"),
    ]);
    let a = analyze(&z);
    assert!(has(&a, "unicode_path"), "{:?}", a.issues);
    let got: BTreeSet<(FindingCode, String)> = a
        .findings
        .iter()
        .map(|f| (f.code, f.path.clone()))
        .collect();
    for want in [
        (FindingCode::DoubleExtension, "factura.pdf"),
        (FindingCode::EmbeddedApk, "factura.pdf"),
        (FindingCode::MisleadingName, "ab.txt"),
        (FindingCode::OfficeMacro, "v.bin"),
    ] {
        assert!(
            got.contains(&(want.0, want.1.to_string())),
            "{want:?} in {got:?}"
        );
    }
}

#[test]
fn own_file_finding_has_empty_path() {
    let a = analyze(b"%PDF-1.4\n/OpenAction << /S /JavaScript >>");
    assert_eq!(a.findings, vec![finding(FindingCode::PdfJavaScript, "")]);
    // Inside a ZIP, the same PDF carries its internal path.
    let a = analyze(&deflated(&[(
        "d/x.pdf",
        b"%PDF-1.4\n/OpenAction << /S /JavaScript >>",
    )]));
    assert_eq!(
        a.findings,
        vec![finding(FindingCode::PdfJavaScript, "d/x.pdf")]
    );
}

#[test]
fn rlo_entry_name_is_misleading() {
    let inner = stored(&[("x\u{2066}.txt", b"i")]);
    let a = analyze(&stored(&[
        ("factura\u{202E}fdp.apk", b"o"),
        ("in.zip", &inner),
        ("plain.txt", b"p"),
    ]));
    assert!(a.issues.is_empty(), "{:?}", a.issues);
    assert_eq!(
        a.findings,
        vec![
            finding(FindingCode::EmbeddedApk, "factura\u{202E}fdp.apk"),
            finding(FindingCode::MisleadingName, "factura\u{202E}fdp.apk"),
            finding(FindingCode::MisleadingName, "in.zip!/x\u{2066}.txt"),
        ]
    );
}

#[test]
fn duplicate_and_long_names_have_codes() {
    let mut z = stored(&[("a.txt", b"one"), ("a.txX", b"two")]);
    rename(&mut z, b"a.txX", b"a.txt", true, true);
    let a = analyze(&z);
    assert_eq!(a.issues, vec!["duplicate_names".to_string()]);
    let long = "n".repeat(2000);
    let payload = b"long-named payload";
    let a = analyze(&stored(&[(long.as_str(), &payload[..]), ("b", b"b")]));
    assert_eq!(a.issues, vec!["name_too_long".to_string()]);
    // Still hashed, under a shortened path.
    assert!(
        a.entries
            .iter()
            .any(|(p, h)| *h == sha(payload) && p.ends_with('…'))
    );
}

// ------------------------------------------- Task 9 review carries (o1, o3)

/// o3: a ZIP behind prepended data is found by its end record and walked,
/// at the top level and nested, by `analyze_file`, `walk_zip` and
/// `scan_bytes`.
#[test]
fn prepended_zip_is_walked() {
    let payload = b"known bad payload (fabricated)".to_vec();
    let z = stored(&[("p.bin", &payload)]);
    let mut prefixed = noise(100);
    prefixed.extend_from_slice(&z);
    let a = analyze(&prefixed);
    assert_eq!(a.format, FileFormat::Zip);
    assert!(a.entries.contains(&("p.bin".to_string(), sha(&payload))));
    assert!(a.issues.is_empty(), "{:?}", a.issues);
    // Behind an ELF or PE header too (a self-extracting archive).
    let mut sfx = pe();
    sfx.extend_from_slice(&z);
    let a = analyze(&sfx);
    assert_eq!(a.format, FileFormat::Pe);
    assert!(a.entries.contains(&("p.bin".to_string(), sha(&payload))));
    // Nested.
    let outer = stored(&[("sfx.exe", &sfx)]);
    let a = analyze(&outer);
    assert!(
        a.entries
            .contains(&("sfx.exe!/p.bin".to_string(), sha(&payload))),
        "{:?}",
        a.entries
    );
    let w = walk_zip(&outer, "o.zip", &Limits::default(), &mut |_, _| {});
    assert!(w.entries.iter().any(|e| e.sha256 == sha(&payload)));
    // scan_bytes: the payload's known hash is found.
    let hashes = known(&[&payload]);
    let t = trackers();
    for file in [&prefixed, &sfx, &outer] {
        let r = scan_bytes("f.bin", file, &scan_ctx(&hashes, &t));
        assert_eq!(r.verdict, Verdict::Malware, "{:?}", r.findings);
    }
}

/// Task 11 review m1: an APK behind other data (a PE, a PDF) is an APK: its
/// facts come with the `apk` format and only with it, and the encoded reply
/// validates.
#[test]
fn apk_behind_other_data_is_an_apk() {
    use korin_core::scan::{ReplyKind, encode_file_reply, parse_reply};
    let z = apk(&small_manifest(), &[]);
    for head in [pe(), b"%PDF-1.7\n".to_vec()] {
        let mut polyglot = head;
        polyglot.extend_from_slice(&z);
        let a = analyze(&polyglot);
        assert_eq!(a.format, FileFormat::Apk, "{:?}", a.issues);
        assert!(a.apk.is_some());
        assert!(parse_reply(&encode_file_reply(&a), ReplyKind::File).is_ok());
    }
    // And no APK facts without the format.
    let a = analyze(&stored(&[("a.txt", b"x")]));
    assert_eq!((a.format, a.apk.is_none()), (FileFormat::Zip, true));
}

/// o3: bytes that end like a ZIP whose end record points at a directory
/// record are tried, and when they are not a ZIP the analysis is
/// incomplete, never a complete result.
#[test]
fn fake_end_record_is_unreadable_never_complete() {
    let mut fake = b"pla".to_vec();
    // A directory signature where the record says, and nothing valid after.
    fake.extend_from_slice(b"PK\x01\x02 plain data");
    fake.extend_from_slice(b"PK\x05\x06");
    fake.extend_from_slice(&[0, 0, 0, 0, 1, 0, 1, 0, 46, 0, 0, 0, 3, 0, 0, 0, 0, 0]);
    let a = analyze(&fake);
    assert!(has(&a, "unreadable"), "{:?}", a.issues);
    let hashes = known(&[]);
    let t = trackers();
    let r = scan_bytes("f.bin", &fake, &scan_ctx(&hashes, &t));
    assert!(r.incomplete);
    let nested = stored(&[("f.bin", &fake)]);
    let a = analyze(&nested);
    assert!(has(&a, "unreadable"), "{:?}", a.issues);
}

/// o1 case O: the directory says `d/` with sizes 0; the local header says
/// `d/` with a size and data. Not a complete walk that skipped data.
#[test]
fn local_sizes_disagreeing_with_directory_is_incomplete() {
    let payload = b"payload behind a directory record".to_vec();
    let mut z = stored(&[("d/", &payload)]);
    let c = records(&z, b"PK\x01\x02", b"d/")[0];
    put32(&mut z, c + 20, 0);
    put32(&mut z, c + 24, 0);
    let a = analyze(&z);
    assert!(has(&a, "unreadable"), "case O: {:?}", a.issues);
    let w = walk_zip(&z, "t.zip", &Limits::default(), &mut |_, _| {});
    assert!(w.incomplete);
    // A local CRC or size that differs from the directory's.
    for field in [14, 18, 22] {
        let mut z = stored(&[("a.txt", &payload)]);
        let l = records(&z, b"PK\x03\x04", b"a.txt")[0];
        z[l + field] ^= 1;
        let a = analyze(&z);
        assert!(has(&a, "unreadable"), "field {field}: {:?}", a.issues);
    }
    // A local method that differs from the directory's.
    let mut z = deflated(&[("a.txt", &payload)]);
    let l = records(&z, b"PK\x03\x04", b"a.txt")[0];
    z[l + 8] = 0;
    assert!(has(&analyze(&z), "unreadable"));
    // An empty directory is still skipped, and the walk complete.
    let mut w = ZipWriter::new(Cursor::new(Vec::new()));
    w.add_directory("d/", SimpleFileOptions::default()).unwrap();
    w.start_file("f.txt", SimpleFileOptions::default()).unwrap();
    w.write_all(b"f").unwrap();
    let a = analyze(&w.finish().unwrap().into_inner());
    assert!(a.issues.is_empty(), "{:?}", a.issues);
    assert_eq!(paths(&a), ["f.txt"]);
}

/// o1: entries with data descriptors (a streaming writer's) agree with the
/// directory; a descriptor that does not is an incomplete walk.
#[test]
fn data_descriptors_are_checked_against_the_directory() {
    let build = |method| {
        let mut w = ZipWriter::new_stream(Vec::new());
        let opts = SimpleFileOptions::default().compression_method(method);
        w.start_file("a.txt", opts).unwrap();
        w.write_all(&noise(3000)).unwrap();
        w.start_file("b.txt", opts).unwrap();
        w.write_all(b"bbbb").unwrap();
        w.finish().unwrap().into_inner()
    };
    for method in [CompressionMethod::Deflated, CompressionMethod::Stored] {
        let z = build(method);
        let l = records(&z, b"PK\x03\x04", b"a.txt")[0];
        assert_ne!(z[l + 6] & 8, 0, "the writer uses data descriptors");
        let a = analyze(&z);
        assert!(a.issues.is_empty(), "{method:?}: {:?}", a.issues);
        assert_eq!(a.entries.len(), 2);
        // Corrupt the descriptor's CRC (the first one after `a.txt`'s data).
        let mut bad = z.clone();
        let d = (l..bad.len() - 4)
            .find(|&i| &bad[i..i + 4] == b"PK\x07\x08")
            .expect("descriptor signature");
        bad[d + 4] ^= 0xFF;
        let a = analyze(&bad);
        assert!(has(&a, "unreadable"), "{method:?}: {:?}", a.issues);
    }
}

/// r2-m1: the local header of each entry is read near the reader's
/// position, so an archive of empty directories is read about once, not
/// one 8 KiB buffer per entry.
#[test]
fn local_header_reads_do_not_amplify() {
    let mut w = ZipWriter::new(Cursor::new(Vec::new()));
    for i in 0..3000 {
        w.add_directory(format!("d{i:04}/"), SimpleFileOptions::default())
            .unwrap();
    }
    let z = w.finish().unwrap().into_inner();
    struct Counting<'a> {
        inner: Cursor<&'a [u8]>,
        read: u64,
    }
    impl Read for Counting<'_> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let n = self.inner.read(buf)?;
            self.read += n as u64;
            Ok(n)
        }
    }
    impl Seek for Counting<'_> {
        fn seek(&mut self, to: SeekFrom) -> std::io::Result<u64> {
            self.inner.seek(to)
        }
    }
    let mut r = Counting {
        inner: Cursor::new(&z),
        read: 0,
    };
    let w = walk_zip_reader(
        &mut r,
        "t.zip",
        &Limits::default(),
        &TopLevel::default(),
        &Counter::never(),
        &mut |_, _, _| {},
    );
    assert!(!w.incomplete, "{:?}", w.issues);
    assert!(
        r.read < 4 * z.len() as u64,
        "read {} bytes of a {}-byte archive",
        r.read,
        z.len()
    );
}

// ------------------------------------------------------------- codes

/// The rows of the table under `heading` in `docs/formats.md`: (code,
/// origin).
fn table(heading: &str) -> Vec<(String, String)> {
    let doc = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../docs/formats.md"
    ))
    .unwrap();
    let start = doc.find(heading).unwrap_or_else(|| panic!("{heading}"));
    doc[start..]
        .lines()
        .skip_while(|l| !l.starts_with('|'))
        .take_while(|l| l.starts_with('|'))
        .skip(2)
        .map(|l| {
            let cells: Vec<&str> = l.split('|').map(str::trim).collect();
            (cells[1].trim_matches('`').to_string(), cells[2].to_string())
        })
        .collect()
}

#[test]
fn issue_codes_match_formats_table() {
    let rows = table("#### Códigos de `issues`");
    let analyzer: Vec<&str> = rows
        .iter()
        .filter(|(_, origin)| !origin.contains("cola"))
        .filter(|(_, origin)| !origin.contains("nativeHashFd"))
        .map(|(c, _)| c.as_str())
        .collect();
    assert_eq!(analyzer, ISSUE_CODES);
    let all: BTreeSet<&str> = rows.iter().map(|(c, _)| c.as_str()).collect();
    assert_eq!(all.len(), rows.len(), "no code twice");
    for i in FileIssue::ALL {
        assert!(ISSUE_CODES.contains(&i.code()), "{i:?}");
    }
    for c in [
        "result_limit",
        "too_large",
        "analyzer_died",
        "analyzer_timeout",
        "analyzer_unavailable",
        "invalid_reply",
        "no_hash_list",
        "engine_unavailable",
    ] {
        assert!(all.contains(c), "{c}");
    }
    // `apk_high_risk` is the app's (Task 14): never in a reply.
    let findings: Vec<String> = table("#### Códigos de hallazgos")
        .into_iter()
        .filter(|(_, origin)| origin.contains("scan::file"))
        .map(|(c, _)| c)
        .collect();
    assert_eq!(findings, FINDING_CODES);
    let codes: Vec<&str> = FindingCode::ALL.iter().map(|c| c.code()).collect();
    assert_eq!(codes, FINDING_CODES);
}

/// A local header with no data descriptor, as a streaming reader sees it.
fn raw_local(name: &[u8], data: &[u8]) -> Vec<u8> {
    let mut z = b"PK\x03\x04".to_vec();
    z.extend_from_slice(&[20, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    z.extend_from_slice(&crc32(data).to_le_bytes());
    z.extend_from_slice(&(data.len() as u32).to_le_bytes());
    z.extend_from_slice(&(data.len() as u32).to_le_bytes());
    z.extend_from_slice(&(name.len() as u16).to_le_bytes());
    z.extend_from_slice(&0u16.to_le_bytes());
    z.extend_from_slice(name);
    z.extend_from_slice(data);
    z
}

/// The directory record of a [`raw_local`] entry at `offset`.
fn raw_central(name: &[u8], data: &[u8], offset: usize) -> Vec<u8> {
    let mut z = b"PK\x01\x02".to_vec();
    z.extend_from_slice(&[20, 3, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    z.extend_from_slice(&crc32(data).to_le_bytes());
    z.extend_from_slice(&(data.len() as u32).to_le_bytes());
    z.extend_from_slice(&(data.len() as u32).to_le_bytes());
    z.extend_from_slice(&(name.len() as u16).to_le_bytes());
    z.extend_from_slice(&[0; 12]);
    z.extend_from_slice(&(offset as u32).to_le_bytes());
    z.extend_from_slice(name);
    z
}

/// Appends a directory of `records` and its end record to `z`.
fn raw_directory(z: &mut Vec<u8>, records: &[Vec<u8>]) {
    let start = z.len();
    let dir: Vec<u8> = records.concat();
    z.extend_from_slice(&dir);
    z.extend_from_slice(b"PK\x05\x06\0\0\0\0");
    let n = (records.len() as u16).to_le_bytes();
    z.extend_from_slice(&n);
    z.extend_from_slice(&n);
    z.extend_from_slice(&(dir.len() as u32).to_le_bytes());
    z.extend_from_slice(&(start as u32).to_le_bytes());
    z.extend_from_slice(&[0, 0]);
}

/// Review I1: a local entry that no directory record names is extracted by
/// a streaming reader (`ZipInputStream`) and never read by the walk, so
/// the walk is incomplete: before the first entry (S1), in a gap between
/// two (S2), after the last (S3), or a whole ZIP in front of another (S4).
#[test]
fn local_entries_outside_the_directory_are_incomplete() {
    let evil = b"known bad payload (fabricated)".to_vec();
    let ok: &[u8] = b"hello";
    let mut cases: Vec<(&str, Vec<u8>)> = Vec::new();
    // S1
    let mut z = raw_local(b"evil.apk", &evil);
    let a_at = z.len();
    z.extend(raw_local(b"a.txt", ok));
    raw_directory(&mut z, &[raw_central(b"a.txt", ok, a_at)]);
    cases.push(("S1 before the first", z));
    // S2
    let mut z = raw_local(b"a.txt", ok);
    z.extend(raw_local(b"evil.apk", &evil));
    let b_at = z.len();
    z.extend(raw_local(b"b.txt", ok));
    let dir = [
        raw_central(b"a.txt", ok, 0),
        raw_central(b"b.txt", ok, b_at),
    ];
    raw_directory(&mut z, &dir);
    cases.push(("S2 in a gap", z));
    // S3
    let mut z = raw_local(b"a.txt", ok);
    z.extend(raw_local(b"evil.apk", &evil));
    raw_directory(&mut z, &[raw_central(b"a.txt", ok, 0)]);
    cases.push(("S3 after the last", z));
    // S4
    let mut z = stored(&[("evil.apk", &evil)]);
    z.extend(stored(&[("a.txt", ok)]));
    cases.push(("S4 a ZIP in front of another", z));
    // A directory with no record at all, behind a local entry.
    let mut z = raw_local(b"evil.apk", &evil);
    raw_directory(&mut z, &[]);
    cases.push(("empty directory behind a local entry", z));
    let hashes = known(&[&evil]);
    let t = trackers();
    for (label, z) in &cases {
        let a = analyze(z);
        assert!(has(&a, "unreadable"), "{label}: {:?}", a.issues);
        let w = walk_zip(z, "t.zip", &Limits::default(), &mut |_, _| {});
        assert!(w.incomplete, "{label}");
        let r = scan_bytes("f.zip", z, &scan_ctx(&hashes, &t));
        assert!(r.incomplete || r.verdict == Verdict::Malware, "{label}");
        // Nested, too.
        let a = analyze(&stored(&[("in.zip", z)]));
        assert!(has(&a, "unreadable"), "nested {label}: {:?}", a.issues);
    }
}

/// Review I1: what is not a hidden entry stays complete: data before the
/// first entry that is not a local header (a self-extracting stub), an
/// APK signing block between the last entry and the directory, and
/// entries written out of directory order.
#[test]
fn contiguous_layouts_stay_complete() {
    let ok: &[u8] = b"hello";
    let mut sfx = pe();
    sfx.extend(stored(&[("a.txt", ok)]));
    let a = analyze(&sfx);
    assert!(a.issues.is_empty(), "sfx: {:?}", a.issues);
    // A signing-block-like gap before the directory.
    let mut z = raw_local(b"a.txt", ok);
    let mut block = 24u64.to_le_bytes().to_vec();
    block.extend_from_slice(&[0x55; 8]);
    block.extend_from_slice(b"APK Sig Block 42");
    z.extend(&block);
    raw_directory(&mut z, &[raw_central(b"a.txt", ok, 0)]);
    let a = analyze(&z);
    assert!(a.issues.is_empty(), "signing block: {:?}", a.issues);
    assert_eq!(paths(&a), ["a.txt"]);
    // Directory order differs from the local order.
    let mut z = raw_local(b"a.txt", ok);
    let b_at = z.len();
    z.extend(raw_local(b"b.txt", ok));
    raw_directory(
        &mut z,
        &[
            raw_central(b"b.txt", ok, b_at),
            raw_central(b"a.txt", ok, 0),
        ],
    );
    let a = analyze(&z);
    assert!(a.issues.is_empty(), "order: {:?}", a.issues);
    assert_eq!(a.entries.len(), 2);
    // An empty ZIP.
    let mut z = Vec::new();
    raw_directory(&mut z, &[]);
    let a = analyze(&z);
    assert!(a.issues.is_empty(), "empty: {:?}", a.issues);
}

/// Review m4: an end record whose directory is neither where it says nor
/// just before it (by its size) is opened by no ZIP reader, so it hides
/// nothing: the bytes are plain data and the analysis complete. An empty
/// ZIP's record and a Zip64 one are still tried.
#[test]
fn end_record_pointing_nowhere_is_plain_data() {
    let record = |entries: u16, size: u32, offset: u32| {
        let mut r = b"PK\x05\x06\0\0\0\0".to_vec();
        r.extend_from_slice(&entries.to_le_bytes());
        r.extend_from_slice(&entries.to_le_bytes());
        r.extend_from_slice(&size.to_le_bytes());
        r.extend_from_slice(&offset.to_le_bytes());
        r.extend_from_slice(&[0, 0]);
        r
    };
    let mut data = noise(5000);
    data.retain(|&b| b != b'P');
    let mut plain = data.clone();
    plain.extend(record(1, 46, 3));
    let a = analyze(&plain);
    assert_eq!(a.format, FileFormat::Other);
    assert!(a.issues.is_empty(), "{:?}", a.issues);
    let nested = stored(&[("f.bin", &plain)]);
    let a = analyze(&nested);
    assert!(a.issues.is_empty(), "nested: {:?}", a.issues);
    assert_eq!(paths(&a), ["f.bin"]);
    let hashes = known(&[]);
    let t = trackers();
    assert!(!scan_bytes("f.bin", &plain, &scan_ctx(&hashes, &t)).incomplete);
    // The directory just before the record, by its size, counts: the
    // record's offset is relative to a ZIP behind other data.
    let mut behind = data.clone();
    behind.extend_from_slice(b"PK\x01\x02");
    behind.extend_from_slice(&[0; 42]);
    behind.extend(record(1, 46, 0));
    assert!(has(&analyze(&behind), "unreadable"), "behind");
    // An empty ZIP's record, and a record that needs Zip64, are tried.
    let mut empty = data.clone();
    empty.extend(record(0, 0, 0));
    assert_eq!(analyze(&empty).format, FileFormat::Zip);
    let mut zip64 = data.clone();
    zip64.extend_from_slice(b"PK\x06\x07");
    zip64.extend_from_slice(&[0; 16]);
    zip64.extend(record(0xFFFF, u32::MAX, u32::MAX));
    let a = analyze(&zip64);
    assert!(!a.issues.is_empty(), "zip64: {:?}", a.issues);
}

/// Review m2: without the `test-hooks` feature a file that starts with the
/// hook marker, in either case, is plain data.
#[cfg(not(feature = "test-hooks"))]
#[test]
fn file_test_hook_absent_without_feature() {
    for marker in ["egtkorin-test-hook:", "EGTKORIN-TEST-HOOK:"] {
        for action in ["crash", "hang", "probe"] {
            let file = format!("{marker}{action}");
            let a = analyze(file.as_bytes());
            assert_eq!(a.format, FileFormat::Other, "{file}");
            assert!(a.issues.is_empty() && a.findings.is_empty(), "{file}");
            assert_eq!(a.entries, Vec::new());
        }
    }
}

/// Review m2: with the feature, the probe hook (marker in either case)
/// answers exactly the three `probe_*` codes; other files are analysed.
#[cfg(feature = "test-hooks")]
#[test]
fn file_test_hook_probe_answers_three_codes() {
    for marker in ["egtkorin-test-hook:", "EGTKORIN-TEST-HOOK:"] {
        let a = analyze(format!("{marker}probe").as_bytes());
        let probes: Vec<&str> = a
            .issues
            .iter()
            .map(String::as_str)
            .filter(|c| c.starts_with("probe_"))
            .collect();
        assert_eq!(probes.len(), 3, "{marker}: {:?}", a.issues);
        for (code, what) in probes.iter().zip(["files", "quarantine", "net"]) {
            let rest = code.strip_prefix(&format!("probe_{what}_")[..]);
            assert!(matches!(rest, Some("open" | "denied")), "{marker}: {code}");
        }
    }
    let a = analyze(b"egtkorin-test-hook:nothing");
    assert!(a.issues.is_empty(), "{:?}", a.issues);
}

/// Review I3: a ZIP with a Zip64 end record and locator (plain 32-bit
/// fields in its end record) behind prepended data. Its directory is
/// before the Zip64 record, and its offsets are relative, so only the
/// locator 20 bytes before the end record shows it is a ZIP; Java's
/// `ZipFile` opens it. It is walked, never a complete `Other`.
#[test]
fn zip64_end_record_behind_prepended_data_is_walked() {
    let payload = b"known bad payload (fabricated)".to_vec();
    let mut z = vec![b'A'; 100];
    let base = z.len();
    z.extend(raw_local(b"p.apk", &payload));
    let dir_at = z.len();
    let dir = raw_central(b"p.apk", &payload, 0);
    z.extend_from_slice(&dir);
    let rec_at = z.len();
    // Zip64 end record: size of the rest, versions, disks, counts, the
    // directory's size and (relative) offset.
    z.extend_from_slice(b"PK\x06\x06");
    z.extend_from_slice(&44u64.to_le_bytes());
    z.extend_from_slice(&[45, 0, 45, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    z.extend_from_slice(&1u64.to_le_bytes());
    z.extend_from_slice(&1u64.to_le_bytes());
    z.extend_from_slice(&(dir.len() as u64).to_le_bytes());
    z.extend_from_slice(&((dir_at - base) as u64).to_le_bytes());
    // Locator: the record's absolute offset.
    z.extend_from_slice(b"PK\x06\x07\0\0\0\0");
    z.extend_from_slice(&(rec_at as u64).to_le_bytes());
    z.extend_from_slice(&1u32.to_le_bytes());
    // End record with plain 32-bit fields.
    z.extend_from_slice(b"PK\x05\x06\0\0\0\0\x01\0\x01\0");
    z.extend_from_slice(&(dir.len() as u32).to_le_bytes());
    z.extend_from_slice(&((dir_at - base) as u32).to_le_bytes());
    z.extend_from_slice(&[0, 0]);
    let walked_or_incomplete = |a: &FileAnalysis| {
        a.entries.iter().any(|(_, h)| *h == sha(&payload)) || !a.issues.is_empty()
    };
    let a = analyze(&z);
    assert!(walked_or_incomplete(&a), "{:?} {:?}", a.format, a.issues);
    let a = analyze(&stored(&[("in.bin", &z)]));
    assert!(walked_or_incomplete(&a), "nested: {:?}", a.issues);
    let hashes = known(&[&payload]);
    let t = trackers();
    let r = scan_bytes("f.bin", &z, &scan_ctx(&hashes, &t));
    assert!(r.incomplete || r.verdict == Verdict::Malware);
}

/// A zipflinger "virtual entry" (Android Gradle Plugin): a local header
/// with no name, no data, CRC 0 and sizes 0, whose extra field covers a
/// hole of `hole` bytes in total.
fn virtual_entry(hole: usize) -> Vec<u8> {
    let extra = hole - 30;
    let mut z = b"PK\x03\x04".to_vec();
    z.extend_from_slice(&[0; 22]);
    z.extend_from_slice(&0u16.to_le_bytes());
    z.extend_from_slice(&(extra as u16).to_le_bytes());
    z.extend(std::iter::repeat_n(0u8, extra));
    z
}

/// Review I4: holes the AGP writer fills with virtual entries hide nothing
/// (`ZipInputStream` reads them as empty, nameless entries): before the
/// first entry, between two, and after the last, chains of them keep the
/// analysis complete. Any other header in a hole is incomplete.
#[test]
fn zipflinger_virtual_entries_stay_complete() {
    let ok: &[u8] = b"hello";
    let layout = |before: Vec<u8>, between: Vec<u8>, after: Vec<u8>| {
        let mut z = before;
        let a_at = z.len();
        z.extend(raw_local(b"a.txt", ok));
        z.extend(between);
        let b_at = z.len();
        z.extend(raw_local(b"b.txt", ok));
        z.extend(after);
        let dir = [
            raw_central(b"a.txt", ok, a_at),
            raw_central(b"b.txt", ok, b_at),
        ];
        raw_directory(&mut z, &dir);
        z
    };
    let chain = [
        virtual_entry(23_069),
        virtual_entry(4_226),
        virtual_entry(30),
    ]
    .concat();
    let complete = [
        layout(Vec::new(), virtual_entry(23_069), Vec::new()),
        layout(Vec::new(), chain.clone(), Vec::new()),
        layout(virtual_entry(100), Vec::new(), Vec::new()),
        layout(Vec::new(), Vec::new(), virtual_entry(4_226)),
    ];
    for (n, z) in complete.iter().enumerate() {
        let a = analyze(z);
        assert!(a.issues.is_empty(), "case {n}: {:?}", a.issues);
        assert_eq!(paths(&a), ["a.txt", "b.txt"], "case {n}");
    }
    // A chain that stops short of the next entry, or runs past it.
    let mut short = virtual_entry(200);
    short.push(0);
    let mut over = virtual_entry(200);
    over.truncate(150);
    // A header in a hole with a name, or with data.
    let mut named = raw_local(b"x", b"");
    named.extend(virtual_entry(60));
    let mut with_data = virtual_entry(60);
    with_data[18..22].copy_from_slice(&3u32.to_le_bytes());
    with_data[22..26].copy_from_slice(&3u32.to_le_bytes());
    let mut flagged = virtual_entry(60);
    flagged[6] = 8;
    let hidden = [raw_local(b"evil.apk", b"payload"), virtual_entry(60)].concat();
    for (label, hole) in [
        ("short", short),
        ("over", over),
        ("named", named),
        ("with data", with_data),
        ("flagged", flagged),
        (
            "hidden entry after virtual",
            [virtual_entry(60), raw_local(b"evil.apk", b"x")].concat(),
        ),
        ("hidden entry before virtual", hidden),
    ] {
        let a = analyze(&layout(Vec::new(), hole.clone(), Vec::new()));
        assert!(has(&a, "unreadable"), "gap {label}: {:?}", a.issues);
    }
    // After the last entry: a virtual chain then a hidden entry.
    let after = [virtual_entry(60), raw_local(b"evil.apk", b"x")].concat();
    let a = analyze(&layout(Vec::new(), Vec::new(), after));
    assert!(has(&a, "unreadable"), "after: {:?}", a.issues);
    // Before the first: a virtual chain then a hidden entry.
    let before = [virtual_entry(60), raw_local(b"evil.apk", b"x")].concat();
    let a = analyze(&layout(before, Vec::new(), Vec::new()));
    assert!(has(&a, "unreadable"), "before: {:?}", a.issues);
}

/// Review p1: a long chain of virtual entries is walked with the deadline
/// checked; one that expires inside it gives `time_limit`.
#[test]
fn virtual_entry_chain_checks_the_deadline() {
    let ok: &[u8] = b"hello";
    let build = |links: usize| {
        let mut z = raw_local(b"a.txt", ok);
        for _ in 0..links {
            z.extend(virtual_entry(30));
        }
        let b_at = z.len();
        z.extend(raw_local(b"b.txt", ok));
        raw_directory(
            &mut z,
            &[
                raw_central(b"a.txt", ok, 0),
                raw_central(b"b.txt", ok, b_at),
            ],
        );
        z
    };
    let checks = |z: &[u8]| {
        let c = Counter::never();
        let a = analyze_with(z, &FileLimits::default(), &c);
        assert!(a.issues.is_empty(), "{:?}", a.issues);
        c.checks.get()
    };
    let (plain, chain) = (build(0), build(3000));
    let (without, with) = (checks(&plain), checks(&chain));
    assert!(
        with > without,
        "{with} checks with the chain, {without} without"
    );
    let mut timed_out = false;
    for n in 0..with {
        let a = analyze_with(&chain, &FileLimits::default(), &Counter::after(n));
        if a.issues.is_empty() {
            assert_eq!(a.entries.len(), 2, "n {n}");
        } else {
            assert_eq!(a.issues, vec!["time_limit".to_string()], "n {n}");
            timed_out = true;
        }
    }
    assert!(timed_out);
}

/// Review I9 (b): a launcher the engine cannot decide is not a complete
/// "not hidden": the analysis carries `launcher_unknown`.
#[test]
fn unknown_launcher_is_an_issue() {
    const MAIN: &str = "android.intent.action.MAIN";
    const LAUNCHER: &str = "android.intent.category.LAUNCHER";
    let filter = |extra: Vec<axml_writer::El>| {
        let mut c = vec![
            el("action", vec![name(MAIN)], vec![]),
            el("category", vec![name(LAUNCHER)], vec![]),
        ];
        c.extend(extra);
        el("intent-filter", vec![], c)
    };
    let flag = || (A::Android("featureFlag", 0x0101_068c), "x.y");
    let unknown: Vec<(&str, Vec<u8>)> = vec![
        (
            "enabled reference",
            app_manifest(
                false,
                vec![el(
                    "activity",
                    vec![name("x.A"), axml_writer::enabled_ref()],
                    vec![filter(vec![])],
                )],
            ),
        ),
        (
            "mimeGroup",
            app_manifest(
                false,
                vec![el(
                    "activity",
                    vec![name("x.A")],
                    vec![filter(vec![el(
                        "data",
                        vec![(A::Android("mimeGroup", 0x0101_0615), "g")],
                        vec![],
                    )])],
                )],
            ),
        ),
        (
            "flagged activity",
            app_manifest(
                false,
                vec![el(
                    "activity",
                    vec![name("x.A"), flag()],
                    vec![filter(vec![])],
                )],
            ),
        ),
        (
            "application under uses-sdk",
            axml_writer::build_tree(
                false,
                &el(
                    "manifest",
                    vec![(A::Plain("package"), "com.example.app")],
                    vec![el(
                        "uses-sdk",
                        vec![],
                        vec![el(
                            "application",
                            vec![],
                            vec![el("activity", vec![name("x.A")], vec![filter(vec![])])],
                        )],
                    )],
                ),
            ),
        ),
    ];
    for (label, m) in unknown {
        let a = analyze(&apk(&m, &[]));
        assert_eq!(a.issues, vec!["launcher_unknown".to_string()], "{label}");
        let f = a.apk.expect(label);
        assert_eq!(f.launcher, None, "{label}");
        assert_eq!(f.package.as_deref(), Some("com.example.app"), "{label}");
    }
    // A flag of no consequence leaves a hidden app hidden, and complete.
    let m = app_manifest(
        false,
        vec![
            el("meta-data", vec![name("k"), flag()], vec![]),
            el("activity", vec![name("x.A")], vec![]),
        ],
    );
    let a = analyze(&apk(&m, &[]));
    assert!(a.issues.is_empty(), "{:?}", a.issues);
    assert_eq!(a.apk.unwrap().launcher, Some(false));
    // An unknown launcher beside a sure one is no issue.
    let m = app_manifest(
        false,
        vec![
            el(
                "activity",
                vec![name("x.A"), axml_writer::enabled_ref()],
                vec![filter(vec![])],
            ),
            el("activity-alias", vec![name("x.B")], vec![filter(vec![])]),
        ],
    );
    let a = analyze(&apk(&m, &[]));
    assert!(a.issues.is_empty(), "{:?}", a.issues);
    assert_eq!(a.apk.unwrap().launcher, Some(true));
}

// ------------------------------- the reply over 256 KiB (Rust audit I2)

/// What the app does with a file reply (`FileScanEngine`): the reply is
/// validated, and the entries whose hash is in the list are known matches.
/// Returns the matched paths and the reply's issues (empty: complete).
fn app_view(a: &FileAnalysis, list: &HashSet256) -> (Vec<String>, Vec<String>) {
    use korin_core::scan::reply::MAX_REPLY_BYTES;
    use korin_core::scan::{Reply, ReplyKind, encode_file_reply, parse_reply};
    let bytes = encode_file_reply(a);
    assert!(bytes.len() <= MAX_REPLY_BYTES, "{}", bytes.len());
    let Ok(Reply::File(r)) = parse_reply(&bytes, ReplyKind::File) else {
        panic!("the analyzer's own reply validates");
    };
    let matched = r
        .entries
        .iter()
        .filter(|e| {
            let mut h = [0u8; 32];
            hex::decode_to_slice(&e.sha256, &mut h).unwrap();
            list.contains(&h)
        })
        .map(|e| e.path.clone())
        .collect();
    (matched, r.issues)
}

/// I2: hundreds of entries with long names and the known file last. The
/// reply does not fit in 256 KiB with its paths whole: the paths are
/// shortened first, so the known file's hash still reaches the app (and
/// the reply says it is partial).
#[test]
fn reply_over_cap_keeps_known_entry_last_after_long_names() {
    let names: Vec<String> = (0..300)
        .map(|i| format!("{i:03}/{}", "n".repeat(1000)))
        .collect();
    let bodies: Vec<Vec<u8>> = (0..300u32).map(|i| i.to_le_bytes().to_vec()).collect();
    let evil: &[u8] = b"fabricated known sample, plain bytes";
    let mut files: Vec<(&str, &[u8])> = names
        .iter()
        .zip(&bodies)
        .map(|(n, b)| (n.as_str(), b.as_slice()))
        .collect();
    files.push(("zz/last.bin", evil));
    let a = analyze(&deflated(&files));
    assert!(a.issues.is_empty(), "{:?}", a.issues);
    assert_eq!(a.entries.len(), 301);
    let (matched, issues) = app_view(&a, &known(&[evil]));
    assert_eq!(matched, vec!["zz/last.bin"]);
    assert_eq!(issues, vec!["result_limit"]);
}

/// I2: more distinct entries than any reply can hold even with the
/// shortest paths, the known file last. Likely-executable content (here a
/// nested ZIP, as an APK is) is kept before plain entries are dropped.
#[test]
fn reply_over_cap_keeps_likely_executable_entries_first() {
    let names: Vec<String> = (0..4000).map(|i| format!("p/{i:04}.txt")).collect();
    let bodies: Vec<Vec<u8>> = (0..4000u32).map(|i| i.to_le_bytes().to_vec()).collect();
    let evil = stored(&[("classes.dex", b"fabricated, not a real dex")]);
    let mut files: Vec<(&str, &[u8])> = names
        .iter()
        .zip(&bodies)
        .map(|(n, b)| (n.as_str(), b.as_slice()))
        .collect();
    files.push(("zz/update.dat", &evil));
    let a = analyze(&deflated(&files));
    assert!(a.issues.is_empty(), "{:?}", a.issues);
    let (matched, issues) = app_view(&a, &known(&[&evil]));
    // The hash is sent; its path is at its shortest (`…`: entries are being
    // left out, and the app never reads entry paths; review I-1).
    assert_eq!(matched.len(), 1, "{matched:?}");
    assert_eq!(issues, vec!["result_limit"]);
}

/// I2: an entry repeated many times (same bytes, other names) is sent once
/// when the reply does not fit, so padding with copies cannot push the
/// known file out.
#[test]
fn reply_over_cap_sends_repeated_contents_once() {
    let names: Vec<String> = (0..5000).map(|i| format!("bin/{i:04}/tool")).collect();
    let pad = elf();
    let mut evil = elf();
    evil.extend_from_slice(b"fabricated known sample");
    let mut files: Vec<(&str, &[u8])> =
        names.iter().map(|n| (n.as_str(), pad.as_slice())).collect();
    files.push(("bin/zz/tool", &evil));
    let a = analyze(&deflated(&files));
    let (matched, issues) = app_view(&a, &known(&[&evil]));
    assert_eq!(matched, vec!["bin/zz/tool"]);
    assert!(issues.contains(&"result_limit".to_string()), "{issues:?}");
}

/// I2: what cannot fit even then is left out, and the reply is partial
/// («incompleto»), never complete: thousands of distinct DEX-shaped
/// entries, the known one last.
#[test]
fn reply_that_cannot_fit_stays_incomplete_never_clean() {
    let names: Vec<String> = (0..5000).map(|i| format!("d/{i:04}")).collect();
    let dex = |tail: &[u8]| {
        let mut b = b"dex\n035\0".to_vec();
        b.extend_from_slice(tail);
        b
    };
    let bodies: Vec<Vec<u8>> = (0..5000u32).map(|i| dex(&i.to_le_bytes())).collect();
    let evil = dex(b"fabricated known sample");
    let mut files: Vec<(&str, &[u8])> = names
        .iter()
        .zip(&bodies)
        .map(|(n, b)| (n.as_str(), b.as_slice()))
        .collect();
    files.push(("d/zz", &evil));
    let a = analyze(&deflated(&files));
    assert!(a.issues.is_empty(), "{:?}", a.issues);
    assert!(a.findings.is_empty(), "{:?}", a.findings);
    let (matched, issues) = app_view(&a, &known(&[&evil]));
    // Over 2 900 distinct hashes never fit in 256 KiB: this one is left
    // out, and the result says it is partial.
    assert!(matched.is_empty(), "{matched:?}");
    assert_eq!(issues, vec!["result_limit"]);
}

/// Review I-1: when even the shortest paths do not fit, plain entries are
/// left out with their paths at the shortest (nothing reads entry names),
/// so a reply keeps about 2 880 hashes, not 2 130: a known plain file at
/// position 2 500 of 3 500 long-named photos is still sent.
#[test]
fn reply_over_cap_drops_plain_entries_at_shortest_paths() {
    let names: Vec<String> = (0..3500)
        .map(|i| format!("DCIM/Camera/IMG_20261201_{i:06}.jpg"))
        .collect();
    let mut bodies: Vec<Vec<u8>> = (0..3500u32).map(|i| i.to_le_bytes().to_vec()).collect();
    let evil: &[u8] = b"fabricated known sample, a plain file";
    bodies[2500] = evil.to_vec();
    let files: Vec<(&str, &[u8])> = names
        .iter()
        .zip(&bodies)
        .map(|(n, b)| (n.as_str(), b.as_slice()))
        .collect();
    let a = analyze(&deflated(&files));
    assert!(a.issues.is_empty(), "{:?}", a.issues);
    let (matched, issues) = app_view(&a, &known(&[evil]));
    assert_eq!(matched.len(), 1, "{matched:?}");
    assert_eq!(issues, vec!["result_limit"]);
}

/// Audit F1: an APK whose accessibility service declares its attributes
/// with an `attributeSize` under 20 (Android reads them anyway) is never a
/// complete APK analysis without that capability: the manifest is unread,
/// so `issues` has `manifest`; `scan_bytes` says incomplete.
#[test]
fn apk_with_unreadable_component_attributes_is_partial() {
    let manifest = app_manifest(
        false,
        vec![el(
            "service",
            vec![
                name("x.S"),
                permission("android.permission.BIND_ACCESSIBILITY_SERVICE"),
            ],
            vec![],
        )],
    );
    let mut starts = Vec::new();
    let mut pos = 8;
    while pos + 8 <= manifest.len() {
        if u16::from_le_bytes([manifest[pos], manifest[pos + 1]]) == 0x0102 {
            starts.push(pos);
        }
        pos += u32::from_le_bytes(manifest[pos + 4..pos + 8].try_into().unwrap()) as usize;
    }
    // manifest, application, service: the service's attributeSize.
    let at = starts[2] + 16 + 10;
    let whole = analyze(&apk(&manifest, &[]));
    assert!(whole.issues.is_empty(), "{:?}", whole.issues);
    assert!(whole.apk.unwrap().accessibility_service);
    let mut patched = manifest.clone();
    patched[at..at + 2].copy_from_slice(&0u16.to_le_bytes());
    let file = apk(&patched, &[]);
    let a = analyze(&file);
    assert!(has(&a, "manifest"), "{:?}", a.issues);
    assert_eq!(a.apk.unwrap().launcher, None);
    let hashes = known(&[]);
    let t = trackers();
    assert!(scan_bytes("a.apk", &file, &scan_ctx(&hashes, &t)).incomplete);
}

/// Review I1: a service's `android:permission` given as a resource
/// reference (`@string/p`, resolved only on the device) leaves the APK
/// partial with the `manifest` issue.
#[test]
fn apk_with_referenced_component_permission_is_partial() {
    let manifest = app_manifest(
        false,
        vec![el(
            "service",
            vec![
                name("x.S"),
                (A::Ref("permission", 0x0101_0006), "@string/p"),
            ],
            vec![],
        )],
    );
    let a = analyze(&apk(&manifest, &[]));
    assert!(has(&a, "manifest"), "{:?}", a.issues);
    assert_eq!(a.apk.unwrap().launcher, None);
}

/// Review N1: a bare service in an `<application>` whose
/// `android:permission` is BIND_ACCESSIBILITY_SERVICE is an accessibility
/// service on the device, and the APK's facts say so.
#[test]
fn apk_service_inherits_the_application_permission() {
    let manifest = build_tree(
        false,
        &el(
            "manifest",
            vec![(A::Plain("package"), "com.example.app")],
            vec![el(
                "application",
                vec![permission("android.permission.BIND_ACCESSIBILITY_SERVICE")],
                vec![el("service", vec![name("x.S")], vec![])],
            )],
        ),
    );
    let a = analyze(&apk(&manifest, &[]));
    assert!(a.issues.is_empty(), "{:?}", a.issues);
    assert!(a.apk.unwrap().accessibility_service);
}

/// Audit F2 (seam I1): a RAR, 7z, gzip, tar or OLE2 inside a ZIP, an APK or
/// an Office document is only hashed, as at the top level: the analysis is
/// partial with `hash_only_format`, never complete. `scan_bytes` says
/// incomplete for the same files, nested or not.
#[test]
fn nested_hash_only_formats_are_partial() {
    let mut tar = vec![0u8; 1024];
    tar[..5].copy_from_slice(b"a.txt");
    tar[257..262].copy_from_slice(b"ustar");
    let mut sevenz = b"7z\xbc\xaf\x27\x1c".to_vec();
    sevenz.extend_from_slice(&[0; 32]);
    let inner: [(&str, Vec<u8>); 5] = [
        ("a.rar", b"Rar!\x1a\x07\x00rest".to_vec()),
        ("a.7z", sevenz),
        ("a.gz", b"\x1f\x8b\x08\x00rest".to_vec()),
        ("a.tar", tar),
        ("a.doc", b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1rest".to_vec()),
    ];
    let hashes = known(&[]);
    let t = trackers();
    for (name, bytes) in &inner {
        // Top level.
        assert!(
            scan_bytes(name, bytes, &scan_ctx(&hashes, &t)).incomplete,
            "top {name}"
        );
        let containers: [(&str, Vec<u8>); 4] = [
            ("zip", stored(&[(name, bytes)])),
            ("deep", stored(&[("in.zip", &stored(&[(name, bytes)]))])),
            ("apk", apk(&small_manifest(), &[(name, bytes)])),
            (
                "docx",
                stored(&[("[Content_Types].xml", b"<Types/>"), (name, bytes)]),
            ),
        ];
        for (kind, file) in containers {
            let a = analyze(&file);
            assert!(has(&a, "hash_only_format"), "{kind} {name}: {:?}", a.issues);
            assert!(
                scan_bytes("f.zip", &file, &scan_ctx(&hashes, &t)).incomplete,
                "{kind} {name}"
            );
        }
    }
    // A ZIP of plain entries stays complete.
    let a = analyze(&stored(&[("a.txt", b"text")]));
    assert!(a.issues.is_empty(), "{:?}", a.issues);
}

/// A v7 (pre-POSIX) tar header for `name`: no `ustar` magic, only its
/// header checksum tells it.
fn v7_tar(name: &str) -> Vec<u8> {
    let mut h = vec![0u8; 1024];
    h[..name.len()].copy_from_slice(name.as_bytes());
    h[100..107].copy_from_slice(b"0000644");
    h[124..135].copy_from_slice(b"00000000000");
    h[148..156].copy_from_slice(b"        ");
    let sum: u32 = h[..512].iter().map(|&b| u32::from(b)).sum();
    let field = format!("{sum:06o}\0 ");
    h[148..156].copy_from_slice(field.as_bytes());
    h
}

/// An LHA level-0 header for `name` (method `-lh5-`), with its checksum.
fn lzh_level0(name: &str) -> Vec<u8> {
    let mut body = b"-lh5-".to_vec();
    body.extend_from_slice(&[0; 12]); // sizes and time
    body.extend_from_slice(&[0x20, 0, name.len() as u8]); // attribute, level, name length
    body.extend_from_slice(name.as_bytes());
    body.extend_from_slice(&[0, 0]); // CRC-16
    let sum = body.iter().fold(0u8, |a, &b| a.wrapping_add(b));
    let mut h = vec![body.len() as u8, sum];
    h.extend_from_slice(&body);
    h.extend_from_slice(&[0x41; 32]);
    h
}

/// A SquashFS 4.0 superblock (little-endian `hsqs`).
fn squashfs4() -> Vec<u8> {
    let mut h = vec![0u8; 128];
    h[..4].copy_from_slice(b"hsqs");
    h[12..16].copy_from_slice(&131_072u32.to_le_bytes());
    h[20..22].copy_from_slice(&1u16.to_le_bytes());
    h[22..24].copy_from_slice(&17u16.to_le_bytes());
    h[28..30].copy_from_slice(&4u16.to_le_bytes());
    h
}

/// A binary (old) cpio header for `a.apk`, little-endian.
fn cpio_binary() -> Vec<u8> {
    let mut h = vec![0u8; 26];
    h[..2].copy_from_slice(&0o070707u16.to_le_bytes());
    h[6..8].copy_from_slice(&0o100644u16.to_le_bytes());
    h[20..22].copy_from_slice(&6u16.to_le_bytes());
    h.extend_from_slice(b"a.apk\0");
    h.extend_from_slice(&[0x41; 32]);
    h
}

/// Review R2: a binary cpio whose first name ends past the 4 KiB head is
/// still a cpio, for the file analysis and for `korin scan` alike (both
/// decide on the first 4 KiB), at the top level and nested.
#[test]
fn binary_cpio_with_a_long_first_name_is_partial() {
    let mut h = vec![0u8; 26];
    h[..2].copy_from_slice(&0o070707u16.to_le_bytes());
    h[6..8].copy_from_slice(&0o100644u16.to_le_bytes());
    h[20..22].copy_from_slice(&5000u16.to_le_bytes());
    h.extend(std::iter::repeat_n(b'a', 4999));
    h.push(0);
    h.extend_from_slice(&[0x41; 64]);
    let hashes = known(&[]);
    let t = trackers();
    let a = analyze(&h);
    assert!(has(&a, "hash_only_format"), "{:?}", a.issues);
    assert!(scan_bytes("a.cpio", &h, &scan_ctx(&hashes, &t)).incomplete);
    let file = stored(&[("a.cpio", &h)]);
    assert!(has(&analyze(&file), "hash_only_format"));
    assert!(scan_bytes("f.zip", &file, &scan_ctx(&hashes, &t)).incomplete);
}

/// Review N3: short magics are checked with their headers, so ordinary
/// text that starts like one stays complete.
#[test]
fn text_that_starts_like_a_short_magic_stays_complete() {
    let hashes = known(&[]);
    let t = trackers();
    for text in [
        &b"co-lab-oration and more text, a whole line of it\n"[..],
        b"0707012345,Ana,Stockholm\n0707012346,Bo,Lund\n",
        b"0707071234 is a phone number in a list of phone numbers\n",
        b"BZh is how the note starts, nothing compressed here at all\n",
        b"hsqs and sqsh are not words, but this is plain text all the same\n",
        b"sqsh sound, said the boots in the wet grass of the long field\n",
        b"q\xc7 not a cpio header, only text after two odd bytes, long enough\n",
        b"LZIP is just a name in this line of a perfectly plain text file\n",
        b"xar! said the pirate, and the text went on for a while longer\n",
        b"ANDROID is spelled in capitals here, and then comes more text\n",
        b"ZOO keepers wrote this line, and it is only plain text, really\n",
        b"SIT! said the trainer to the dog, which sat down on the grass\n",
        // Review R3: the longer magics need their header fields too.
        b"ANDROID! shouted the robot, and this text kept going for a while\n",
        b"StuffIt (c)1997-2001 Aladdin Systems, Inc., http://www.aladdinsys.com/StuffIt/\r\nis quoted here in a plain text note about old Mac archives.\r\n",
    ] {
        let a = analyze(text);
        assert!(
            a.issues.is_empty(),
            "{:?}: {:?}",
            String::from_utf8_lossy(text),
            a.issues
        );
        assert!(
            !scan_bytes("a.txt", text, &scan_ctx(&hashes, &t)).incomplete,
            "{:?}",
            String::from_utf8_lossy(text)
        );
    }
}

/// Review I2: every archive or compressed format the engine recognises but
/// does not open is only hashed, as RAR or 7z are: `hash_only_format`
/// (partial), at the top level and nested, and `korin scan` incomplete.
/// The format stays `other`.
#[test]
fn unopened_containers_are_partial() {
    let pad = |m: &[u8]| {
        let mut v = m.to_vec();
        v.extend_from_slice(&[0x41; 64]);
        v
    };
    let mut iso = vec![0u8; 0x8800];
    iso[0x8001..0x8006].copy_from_slice(b"CD001");
    let mut udf = vec![0u8; 0x8800];
    udf[0x8001..0x8006].copy_from_slice(b"BEA01");
    // Review N4: formats whose signature is past the start or at the end.
    let mut zoo = b"ZOO 2.10 Archive.\x1a\x00\x00".to_vec();
    zoo.extend_from_slice(&0xFDC4_A7DCu32.to_le_bytes());
    zoo.extend_from_slice(&[0x41; 64]);
    let mut ext4 = vec![0u8; 2048];
    ext4[0x438..0x43a].copy_from_slice(&0xEF53u16.to_le_bytes());
    ext4[0x418..0x41c].copy_from_slice(&2u32.to_le_bytes());
    let mut erofs = vec![0u8; 2048];
    erofs[1024..1028].copy_from_slice(&0xE0F5_E1E2u32.to_le_bytes());
    let mut f2fs = vec![0u8; 2048];
    f2fs[1024..1028].copy_from_slice(&0xF2F5_2010u32.to_le_bytes());
    let trailer = |magic: &[u8], rest: &[u8]| {
        let mut v = vec![0x41u8; 8192];
        let at = v.len() - 512;
        v[at..at + magic.len()].copy_from_slice(magic);
        v[at + magic.len()..at + magic.len() + rest.len()].copy_from_slice(rest);
        v
    };
    let vhd_fixed = trailer(b"conectix", b"\x00\x00\x00\x02\x00\x01\x00\x00");
    let dmg = trailer(b"koly", b"\x00\x00\x00\x04\x00\x00\x02\x00");
    // Review R3: a boot image header (v0 with its page size, v4 with its
    // header size) and a StuffIt 5 signature line with its binary header.
    let mut boot_v0 = b"ANDROID!".to_vec();
    for v in [0x1000u32, 0x8000, 0x800, 0x0100_0000, 0, 0, 0x100, 2048, 0] {
        boot_v0.extend_from_slice(&v.to_le_bytes());
    }
    let mut boot_v4 = b"ANDROID!".to_vec();
    for v in [0x1000u32, 0x800, 0, 1584, 0, 0, 0, 0, 4] {
        boot_v4.extend_from_slice(&v.to_le_bytes());
    }
    // Review N2 (round 4): a pre-v1 Qualcomm boot image keeps `dt_size` at
    // 40, where later versions keep the header version.
    let mut boot_qcom = b"ANDROID!".to_vec();
    for v in [
        0x1000u32,
        0x8000,
        0x800,
        0x0100_0000,
        0,
        0,
        0x100,
        2048,
        0x1a_3800,
    ] {
        boot_qcom.extend_from_slice(&v.to_le_bytes());
    }
    let stuffit5: &[u8] = b"StuffIt (c)1997-2001 Aladdin Systems, Inc., http://www.aladdinsys.com/StuffIt/\r\n\x1a\x00\x05\x10\x00\x00\x10\x00\x00\x00\x00\x64";
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("a.bz2", pad(b"BZh91AY&SY")),
        ("a.xz", pad(b"\xfd7zXZ\x00")),
        ("a.zst", pad(b"\x28\xb5\x2f\xfd")),
        ("a.lz4", pad(b"\x04\x22\x4d\x18")),
        ("a.Z", pad(b"\x1f\x9d\x90")),
        ("a.lz", pad(b"LZIP\x01")),
        ("a.lzma", pad(b"\x5d\x00\x00\x80\x00")),
        ("a.cab", pad(b"MSCF\x00\x00\x00\x00")),
        ("a.deb", pad(b"!<arch>\ndebian-binary   ")),
        (
            "a.cpio",
            pad(format!("070701{}", "0".repeat(104)).as_bytes()),
        ),
        ("c.cpio", cpio_binary()),
        (
            "b.cpio",
            pad(format!("070707{}", "0".repeat(70)).as_bytes()),
        ),
        ("a.xar", pad(b"xar!\x00\x1c\x00\x01")),
        ("a.arj", pad(b"\x60\xea\x22\x00")),
        ("a.lzh", lzh_level0("payload.apk")),
        ("a.rpm", pad(b"\xed\xab\xee\xdb")),
        ("a.sqfs", squashfs4()),
        ("a.wim", pad(b"MSWIM\x00\x00\x00")),
        ("a.ab", pad(b"ANDROID BACKUP\n")),
        ("old.rar", pad(b"RE~^")),
        ("a.tar", v7_tar("payload.apk")),
        ("a.iso", iso),
        ("a.udf", udf),
        ("a.lzo", pad(b"\x89LZO\x00\r\n\x1a\n")),
        ("a.sz", pad(b"\xff\x06\x00\x00sNaPpY")),
        ("a.zpaq", pad(b"zPQ\x01\x01")),
        ("a.zoo", zoo),
        ("a.arc", pad(b"\x1a\x08PAYLOAD.APK\x00\x00")),
        ("a.sit", pad(b"SIT!\x00\x00\x00\x00\x00\x00rLau")),
        ("b.sit", pad(stuffit5)),
        ("a.qcow2", pad(b"QFI\xfb\x00\x00\x00\x03")),
        ("a.vhd", vhd_fixed),
        ("b.vhd", pad(b"conectix\x00\x00\x00\x02\x00\x01\x00\x00")),
        ("a.vhdx", pad(b"vhdxfile")),
        ("a.vmdk", pad(b"KDMV\x01\x00\x00\x00")),
        ("a.ext4", ext4),
        ("a.erofs", erofs),
        ("a.f2fs", f2fs),
        (
            "a.cramfs",
            pad(
                b"\x45\x3d\xcd\x28\x00\x10\x00\x00\x03\x00\x00\x00\x00\x00\x00\x00Compressed ROMFS",
            ),
        ),
        ("a.romfs", pad(b"-rom1fs-")),
        ("a.simg", pad(b"\x3a\xff\x26\xed\x01\x00\x00\x00")),
        ("boot.img", pad(&boot_v0)),
        ("boot_v4.img", pad(&boot_v4)),
        ("boot_qcom.img", pad(&boot_qcom)),
        ("vendor_boot.img", pad(b"VNDRBOOT")),
        ("payload.bin", pad(b"CrAU\x00\x00\x00\x00\x00\x00\x00\x02")),
        ("skip.zst", pad(b"\x5a\x2a\x4d\x18\x04\x00\x00\x00")),
        ("a.dmg", dmg),
    ];
    let hashes = known(&[]);
    let t = trackers();
    for (name, bytes) in &cases {
        let a = analyze(bytes);
        assert!(has(&a, "hash_only_format"), "top {name}: {:?}", a.issues);
        assert!(
            scan_bytes(name, bytes, &scan_ctx(&hashes, &t)).incomplete,
            "top {name}"
        );
        let file = stored(&[(name, bytes)]);
        let a = analyze(&file);
        assert!(has(&a, "hash_only_format"), "nested {name}: {:?}", a.issues);
        assert!(
            scan_bytes("f.zip", &file, &scan_ctx(&hashes, &t)).incomplete,
            "nested {name}"
        );
    }
    // Plain files stay complete: text, an image, a short binary.
    for plain in [
        b"hello world, plain text\n".to_vec(),
        b"\x89PNG\r\n\x1a\n\x00\x00\x00\x0dIHDR".to_vec(),
        vec![0u8; 2048],
    ] {
        let a = analyze(&plain);
        assert!(a.issues.is_empty(), "{:?}", a.issues);
    }
}

/// 4 KiB of zeros with `parts` written over them, each at its offset.
fn sector(parts: &[(usize, &[u8])]) -> Vec<u8> {
    let mut v = vec![0u8; 4096];
    for (at, bytes) in parts {
        v[*at..at + bytes.len()].copy_from_slice(bytes);
    }
    v
}

/// An entry of an MBR table: its status, its type, its start and its size.
fn mbr_entry(status: u8, kind: u8, start: u32, size: u32) -> Vec<u8> {
    let mut e = vec![status, 0x20, 0x21, 0, kind, 0xdf, 0x13, 0x0c];
    e.extend_from_slice(&start.to_le_bytes());
    e.extend_from_slice(&size.to_le_bytes());
    e
}

/// Whether the file, and the same as an entry of a ZIP, is only hashed;
/// `scan_bytes` must agree.
fn is_only_hashed(name: &str, bytes: &[u8]) -> bool {
    let hashes = known(&[]);
    let t = trackers();
    let nested = stored(&[(name, bytes)]);
    let [top, inner] = [(name, bytes), ("f.zip", nested.as_slice())].map(|(name, file)| {
        let a = analyze(file);
        let is_partial = has(&a, "hash_only_format");
        assert_eq!(a.issues.is_empty(), !is_partial, "{name}: {:?}", a.issues);
        let r = scan_bytes(name, file, &scan_ctx(&hashes, &t));
        assert_eq!(r.incomplete, is_partial, "{name}");
        is_partial
    });
    assert_eq!(top, inner, "{name}: nested");
    top
}

const BOOT: (usize, &[u8]) = (510, b"\x55\xaa");

/// Disk images: a partition table (MBR, GPT) or the first sectors of a
/// file system or an encrypted volume. Nothing of them is read.
#[test]
fn disk_images_are_partial() {
    let linux = mbr_entry(0x80, 0x83, 2048, 204_800);
    let fat = mbr_entry(0, 0x0c, 206_848, 4096);
    let protective = mbr_entry(0, 0xee, 1, u32::MAX);
    let cases = [
        (
            "gpt.img",
            sector(&[(446, &protective), BOOT, (512, b"EFI PART\0\0\x01\0\x5c")]),
        ),
        // The table of a disk whose first sector is blank.
        ("gpt_alone.img", sector(&[(512, b"EFI PART\0\0\x01\0\x5c")])),
        ("one.img", sector(&[(446, &linux), BOOT])),
        ("two.img", sector(&[(446, &fat), (462, &linux), BOOT])),
        // No partition is active, and the only one is the last.
        ("last.img", sector(&[(494, &fat), BOOT])),
        (
            "fat12.img",
            sector(&[(0, b"\xeb\x3c\x90mkfs.fat"), (54, b"FAT12   "), BOOT]),
        ),
        (
            "fat16.img",
            sector(&[(0, b"\xeb\x3c\x90mkfs.fat"), (54, b"FAT16   "), BOOT]),
        ),
        (
            "fat.img",
            sector(&[(0, b"\xe9\x3c\x01MSDOS5.0"), (54, b"FAT     "), BOOT]),
        ),
        (
            "fat32.img",
            sector(&[(0, b"\xeb\x58\x90mkfs.fat"), (82, b"FAT32   "), BOOT]),
        ),
        // A reader may open one without the mark at the end of the sector.
        (
            "fat_no_mark.img",
            sector(&[(0, b"\xeb\x58\x90mkfs.fat"), (82, b"FAT32   ")]),
        ),
        ("exfat.img", sector(&[(0, b"\xeb\x76\x90EXFAT   "), BOOT])),
        ("ntfs.img", sector(&[(0, b"\xeb\x52\x90NTFS    "), BOOT])),
        ("luks1.img", sector(&[(0, b"LUKS\xba\xbe\x00\x01aes")])),
        ("luks2.img", sector(&[(0, b"LUKS\xba\xbe\x00\x02")])),
        ("xfs.img", sector(&[(0, b"XFSB\x00\x00\x10\x00")])),
        ("apfs.img", sector(&[(32, b"NXSB\x00\x10\x00\x00")])),
        ("hfsplus.img", sector(&[(1024, b"H+\x00\x04")])),
        ("hfsx.img", sector(&[(1024, b"HX\x00\x05")])),
    ];
    let missed: Vec<&str> = cases
        .iter()
        .filter(|(name, bytes)| !is_only_hashed(name, bytes))
        .map(|(name, _)| *name)
        .collect();
    assert!(missed.is_empty(), "{missed:?}");
}

/// The same marks with what is next to them wrong: an ordinary file.
#[test]
fn what_only_resembles_a_disk_image_stays_complete() {
    let good = mbr_entry(0x80, 0x83, 2048, 204_800);
    let table = |entries: &[&[u8]]| {
        let mut v = sector(&[BOOT]);
        for (i, e) in entries.iter().enumerate() {
            v[446 + 16 * i..462 + 16 * i].copy_from_slice(e);
        }
        v
    };
    let mut leftover = vec![0u8; 16];
    leftover[9] = 1;
    let long_text = |mark: &str, at: usize| {
        let mut v = "Un texto corriente. ".repeat(250).into_bytes();
        v[at..at + mark.len()].copy_from_slice(mark.as_bytes());
        v
    };
    let cases = [
        ("no_entry", table(&[])),
        ("no_mark", sector(&[(446, &good)])),
        ("status", table(&[&mbr_entry(0x81, 0x83, 2048, 1)])),
        ("two_active", table(&[&good, &good])),
        ("no_start", table(&[&mbr_entry(0, 0x83, 0, 1)])),
        ("no_size", table(&[&mbr_entry(0, 0x83, 2048, 0)])),
        ("one_bad", table(&[&good, &mbr_entry(0x20, 0x83, 2048, 1)])),
        ("leftover", table(&[&good, &leftover])),
        ("cut", table(&[&good])[..511].to_vec()),
        ("gpt_moved", sector(&[(513, b"EFI PART")])),
        ("fat_text", long_text("FAT16   ", 54)),
        ("fat32_text", long_text("FAT32   ", 82)),
        ("ntfs_text", long_text("NTFS    ", 3)),
        ("exfat_text", long_text("EXFAT   ", 3)),
        ("luks_text", long_text("LUKS", 0)),
        ("luks_version", sector(&[(0, b"LUKS\xba\xbe\x00\x07")])),
        ("xfs_text", long_text("XFSB", 0)),
        ("xfs_block", sector(&[(0, b"XFSB\x00\x00\x10\x01")])),
        ("apfs_text", long_text("NXSB", 32)),
        ("hfs_text", long_text("H+", 1024)),
        ("hfs_version", sector(&[(1024, b"H+\x00\x05")])),
    ];
    let taken: Vec<&str> = cases
        .iter()
        .filter(|(name, bytes)| is_only_hashed(name, bytes))
        .map(|(name, _)| *name)
        .collect();
    assert!(taken.is_empty(), "{taken:?}");
}

/// CORE-P25: a padded double extension in an entry name is found, as in the
/// file's own name.
#[test]
fn padded_double_extension_in_entry_name() {
    for n in [
        "factura.pdf\u{2003}.apk",
        "factura.pdf .exe",
        "foto.jpg.apk.",
    ] {
        let a = analyze(&stored(&[(n, b"x")]));
        assert!(
            a.findings
                .iter()
                .any(|f| f.code == FindingCode::DoubleExtension),
            "{n:?}: {:?}",
            a.findings
        );
    }
}

/// Audit M2: a DEX type descriptor longer than the reader takes (4096
/// bytes; DEX allows 65 535) is not read: `dex_invalid`, the trackers of
/// the names that were read are kept. `scan_bytes` says incomplete.
#[test]
fn overlong_dex_descriptor_is_partial() {
    let long = format!("Lio/github/egt17baa/fake/{};", "A".repeat(5000));
    let d = dex::build_dex(&[FAKE, &long]);
    let z = apk(&small_manifest(), &[("classes.dex", &d)]);
    let a = analyze(&z);
    assert!(has(&a, "dex_invalid"), "{:?}", a.issues);
    assert_eq!(a.apk.expect("apk").trackers, ["fake"]);
    let hashes = known(&[]);
    let t = trackers();
    let r = scan_bytes("a.apk", &z, &scan_ctx(&hashes, &t));
    assert!(r.incomplete);
    assert_eq!(r.apk.expect("apk").trackers, ["fake"]);
    // Every descriptor read: complete.
    let d = dex::build_dex(&[FAKE]);
    let a = analyze(&apk(&small_manifest(), &[("classes.dex", &d)]));
    assert!(a.issues.is_empty(), "{:?}", a.issues);
}

/// Audit M5: a ZIP behind other data whose end record is not in the last
/// 64 KiB (more data follows it) is not walked: it is never `Other`
/// complete but `unreadable`, top level or nested; `scan_bytes` says
/// incomplete. Data with a stray `PK\3\4` that is no local header stays
/// complete.
#[test]
fn zip_with_long_tail_is_never_complete() {
    let payload = b"payload in a zip nobody walks (fabricated)".to_vec();
    let z = stored(&[("p.bin", &payload)]);
    let mut clean = noise(70 * 1024);
    clean.retain(|&b| b != b'P');
    let mut hidden = clean[..1000].to_vec();
    hidden.extend_from_slice(&z);
    hidden.extend_from_slice(&clean);
    let a = analyze(&hidden);
    assert!(has(&a, "unreadable"), "{:?} {:?}", a.format, a.issues);
    let nested = stored(&[("f.bin", &hidden)]);
    let a = analyze(&nested);
    assert!(has(&a, "unreadable"), "nested: {:?}", a.issues);
    let hashes = known(&[]);
    let t = trackers();
    for file in [&hidden, &nested] {
        assert!(scan_bytes("f.bin", file, &scan_ctx(&hashes, &t)).incomplete);
    }
    // A stray signature that is not a plausible local header.
    let mut stray = clean.clone();
    stray.extend_from_slice(b"PK\x03\x04\xff\xff\xff\xff\xff\xff");
    stray.extend_from_slice(&clean[..100]);
    let a = analyze(&stray);
    assert!(a.issues.is_empty(), "{:?}", a.issues);
    assert!(!scan_bytes("f.bin", &stray, &scan_ctx(&hashes, &t)).incomplete);
    let a = analyze(&clean);
    assert_eq!((a.format, a.issues.is_empty()), (FileFormat::Other, true));
}

/// Audit M1 (CORE-P24): a PDF whose `%PDF-` header is not at byte 0 but
/// within the first 1024 bytes (readers accept it) is a PDF; a name
/// written with `#xx` escapes (`/J#61vaScript`, `/#4AS`) is the name it
/// decodes to. Both in the file itself, in an entry, and in `scan_bytes`.
#[test]
fn pdf_offset_header_and_escaped_names_found() {
    const BLOCK: usize = 64 * 1024;
    let hashes = known(&[]);
    let t = trackers();
    let pdfs: Vec<Vec<u8>> = vec![
        b"\n%PDF-1.7\n<< /S /JavaScript /JS (x) >>".to_vec(),
        [vec![b' '; 1000], b"%PDF-1.7\n/JS (x)".to_vec()].concat(),
        b"%PDF-1.7\n<< /S /J#61vaScript >>".to_vec(),
        b"%PDF-1.7\n<< /#4A#53 (x) >>".to_vec(),
        b"%PDF-1.7\n<< /#4aS(x) >>".to_vec(),
        b"%PDF-1.7\n<< /#4A#61#76#61#53#63#72#69#70#74 >>".to_vec(),
    ];
    for pdf in &pdfs {
        let case = String::from_utf8_lossy(&pdf[..pdf.len().min(40)]).into_owned();
        let a = analyze(pdf);
        assert_eq!(a.format, FileFormat::Pdf, "{case}");
        assert_eq!(
            a.findings,
            vec![finding(FindingCode::PdfJavaScript, "")],
            "{case}"
        );
        let a = analyze(&stored(&[("d.pdf", pdf)]));
        assert_eq!(
            a.findings,
            vec![finding(FindingCode::PdfJavaScript, "d.pdf")],
            "entry {case}"
        );
        let r = scan_bytes("d.bin", pdf, &scan_ctx(&hashes, &t));
        assert_eq!(r.verdict, Verdict::Risk, "scan_bytes {case}");
    }
    // An escaped name split by a block edge is found.
    for at in BLOCK - 40..BLOCK + 2 {
        let mut pdf = b"%PDF-1.4\n".to_vec();
        pdf.resize(at, b'x');
        pdf.extend_from_slice(b" /#4A#61#76#61#53#63#72#69#70#74 ");
        assert_eq!(analyze(&pdf).findings.len(), 1, "at {at}");
    }
    // Not JavaScript: other names, escaped or not; a header past 1024 bytes.
    for pdf in [
        b"%PDF-1.7 /JSON /#4A#53ON /J#53X".to_vec(),
        [vec![b' '; 1020], b"%PDF-1.7 /JS (x)".to_vec()].concat(),
    ] {
        assert!(analyze(&pdf).findings.is_empty());
        assert!(
            scan_bytes("d.bin", &pdf, &scan_ctx(&hashes, &t))
                .findings
                .is_empty()
        );
    }
}

// ------------------------------------------- a ZIP local header must be confirmed

/// Noise with no `P`, so it holds no ZIP signature of its own.
fn noise_without_p(n: usize, seed: u8) -> Vec<u8> {
    let mut v = noise(n + n / 8);
    for b in &mut v {
        *b ^= seed;
    }
    v.retain(|&b| b != b'P');
    v.truncate(n);
    v
}

/// Whether the file is read whole: no issue in `analyze_file`, and
/// `scan_bytes` not incomplete.
fn read_whole(f: &[u8]) -> bool {
    let hashes = known(&[]);
    let t = trackers();
    analyze(f).issues.is_empty() && !scan_bytes("f.so", f, &scan_ctx(&hashes, &t)).incomplete
}

/// Acceptance (1): the four byte patterns of the project's own
/// `libkorin_jni.so` that passed the old test are no ZIP: a library made
/// of them reads complete, at the top level and nested in an APK-like ZIP.
#[test]
fn zip_lookalikes_in_machine_code_stay_complete() {
    for (i, w) in zip_lookalikes::WINDOWS.iter().enumerate() {
        let mut f = noise_without_p(5000, i as u8);
        f.extend_from_slice(w);
        f.extend_from_slice(&noise_without_p(70 * 1024, 0x5a));
        assert!(read_whole(&f), "window {i}: {:?}", analyze(&f).issues);
        let apk = stored(&[("lib/x86_64/libkorin_jni.so", &f)]);
        assert!(analyze(&apk).issues.is_empty(), "nested window {i}");
    }
    let mut all = noise_without_p(1000, 8);
    for w in zip_lookalikes::WINDOWS {
        all.extend_from_slice(w);
        all.extend_from_slice(&noise_without_p(300, 7));
    }
    all.extend_from_slice(&noise_without_p(70 * 1024, 9));
    assert!(read_whole(&all), "{:?}", analyze(&all).issues);
}

/// Acceptance (2) besides the earlier M5 tests: a ZIP written as a stream
/// (data descriptors, sizes 0 in the local headers), stored or deflated,
/// hidden between junk with more than 64 KiB after it, is still found.
#[test]
fn hidden_streamed_zip_is_still_found() {
    for method in [CompressionMethod::Stored, CompressionMethod::Deflated] {
        let mut w = ZipWriter::new_stream(Vec::new());
        let opts = SimpleFileOptions::default().compression_method(method);
        w.start_file("payload.apk", opts).unwrap();
        w.write_all(&noise(5000)).unwrap();
        let z = w.finish().unwrap().into_inner();
        let mut f = noise_without_p(3000, 1);
        f.extend_from_slice(&z);
        f.extend_from_slice(&noise_without_p(70 * 1024, 2));
        assert!(has(&analyze(&f), "unreadable"), "{method:?}");
        assert!(!read_whole(&f));
        // Only the first entry's header, its data and its signed
        // descriptor, then junk: the descriptor whose size matches says ZIP.
        let first = &z[..z.windows(4).position(|w| w == b"PK\x01\x02").unwrap()];
        let mut f = noise_without_p(3000, 3);
        f.extend_from_slice(first);
        f.extend_from_slice(&noise_without_p(70 * 1024, 4));
        assert!(has(&analyze(&f), "unreadable"), "first entry {method:?}");
    }
}

/// Acceptance (5): many headers that look like a streamed entry, none with
/// a descriptor, cost a bounded search: on the clock it ends as
/// `time_limit`, and without one it is never complete.
#[test]
fn many_descriptor_searches_end_bounded_never_clean() {
    let mut f = noise_without_p(1000, 4);
    let mut header = b"PK\x03\x04\x14\x00\x08\x00\x08\x00".to_vec();
    header.extend_from_slice(&[0; 16]);
    header.extend_from_slice(&5u16.to_le_bytes());
    header.extend_from_slice(&0u16.to_le_bytes());
    header.extend_from_slice(b"a.txt");
    for _ in 0..3000 {
        f.extend_from_slice(&header);
        f.extend_from_slice(&noise_without_p(64, 5));
    }
    f.extend_from_slice(&noise_without_p(70 * 1024, 6));
    let a = analyze(&f);
    assert!(!a.issues.is_empty(), "no clock: {:?}", a.issues);
    let a = analyze_with(&f, &FileLimits::default(), &Counter::after(2));
    assert!(has(&a, "time_limit"), "{:?}", a.issues);
    let hashes = known(&[]);
    let t = trackers();
    assert!(scan_bytes("f.bin", &f, &scan_ctx(&hashes, &t)).incomplete);
}

proptest::proptest! {
    #![proptest_config(proptest::prelude::ProptestConfig::with_cases(48))]
    /// Acceptance (3): junk, then a ZIP written by the `zip` crate, then
    /// more than 66 KiB of junk (so its end record is not found) is never
    /// read whole.
    #[test]
    fn zip_between_junk_is_always_flagged(
        head in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..2000),
        tail_extra in 1usize..4096,
        seed in proptest::prelude::any::<u8>(),
        files in proptest::collection::vec(
            ("[a-z]{1,12}(/[a-z]{1,8})?\\.[a-z]{1,4}", proptest::collection::vec(proptest::prelude::any::<u8>(), 0..3000)),
            1..4,
        ),
        deflate in proptest::prelude::any::<bool>(),
        stream in proptest::prelude::any::<bool>(),
    ) {
        let method = if deflate { CompressionMethod::Deflated } else { CompressionMethod::Stored };
        let opts = SimpleFileOptions::default().compression_method(method);
        let z = if stream {
            let mut w = ZipWriter::new_stream(Vec::new());
            for (i, (n, d)) in files.iter().enumerate() {
                w.start_file(format!("{i}{n}"), opts).unwrap();
                w.write_all(d).unwrap();
            }
            w.finish().unwrap().into_inner()
        } else {
            let mut w = ZipWriter::new(Cursor::new(Vec::new()));
            for (i, (n, d)) in files.iter().enumerate() {
                w.start_file(format!("{i}{n}"), opts).unwrap();
                w.write_all(d).unwrap();
            }
            w.finish().unwrap().into_inner()
        };
        let mut f = head;
        f.extend_from_slice(&z);
        // Past the 66 KiB the end record is looked for in: with less, the ZIP
        // is found by its end record and walked.
        let mut tail = noise(66 * 1024 + tail_extra);
        for b in &mut tail {
            *b ^= seed;
        }
        f.extend_from_slice(&tail);
        let hashes = known(&[]);
        let t = trackers();
        let a = analyze(&f);
        proptest::prop_assert!(!a.issues.is_empty(), "{:?} {} {:02x?}", a.format, f.len(), &f[..16]);
        proptest::prop_assert!(scan_bytes("f.bin", &f, &scan_ctx(&hashes, &t)).incomplete);
    }
}

// ------------------------------------------------ fix round 7

/// A plausible local header whose name is `name_len` bytes long (stored,
/// sizes `size`, no extra unless given), as a crafted file writes it.
fn lfh(flags: u16, size: u32, name_len: u16, extra_len: u16) -> Vec<u8> {
    let mut h = b"PK\x03\x04\x14\x00".to_vec();
    h.extend_from_slice(&flags.to_le_bytes());
    h.extend_from_slice(&[0; 2]); // stored
    h.extend_from_slice(&[0; 8]); // time, date, CRC
    h.extend_from_slice(&size.to_le_bytes());
    h.extend_from_slice(&size.to_le_bytes());
    h.extend_from_slice(&name_len.to_le_bytes());
    h.extend_from_slice(&extra_len.to_le_bytes());
    h
}

/// Review 6 I1: the reviewer's amplifier. A plausible header every 31
/// bytes, each declaring a 4096-byte name (which runs over the next
/// headers and so holds control bytes): each costs a 4096-byte read for 31
/// bytes of input. The reads are charged to the search budget, which runs
/// out, so the bytes are flagged (never complete), on both paths, top level
/// and nested.
#[test]
fn name_reads_are_charged_to_the_budget() {
    let mut f = noise_without_p(1000, 11);
    let mut one = lfh(0, 0, 4096, 0);
    one.push(b'a');
    while f.len() < 2 * MIB {
        f.extend_from_slice(&one);
    }
    f.extend_from_slice(&noise_without_p(70 * 1024, 12));
    let a = analyze(&f);
    assert!(has(&a, "unreadable"), "reader path: {:?}", a.issues);
    let hashes = known(&[]);
    let t = trackers();
    assert!(scan_bytes("f.bin", &f, &scan_ctx(&hashes, &t)).incomplete);
    let nested = stored(&[("f.bin", &f)]);
    assert!(has(&analyze(&nested), "unreadable"), "in-memory path");
}

/// Review 6 m1: a ZIP64 size that puts the entry's end just below
/// `u64::MAX`, with the data-descriptor flag: the offsets after it would
/// overflow. Not confirmed by that branch, and no panic, on both paths.
fn zip64_size_near_the_end_of_u64() -> Vec<u8> {
    let mut f = noise_without_p(1000, 13);
    let at = f.len() as u64;
    f.extend_from_slice(&lfh(8, u32::MAX, 5, 20));
    f.extend_from_slice(b"a.txt");
    let data = at + 30 + 5 + 20;
    f.extend_from_slice(&1u16.to_le_bytes());
    f.extend_from_slice(&16u16.to_le_bytes());
    f.extend_from_slice(&0u64.to_le_bytes());
    f.extend_from_slice(&(u64::MAX - data - 3).to_le_bytes());
    f.extend_from_slice(&noise_without_p(70 * 1024, 14));
    f
}

#[test]
fn zip64_size_near_the_end_of_u64_does_not_overflow() {
    let f = zip64_size_near_the_end_of_u64();
    assert!(analyze(&f).issues.is_empty());
    let hashes = known(&[]);
    let t = trackers();
    assert!(!scan_bytes("f.bin", &f, &scan_ctx(&hashes, &t)).incomplete);
    assert!(analyze(&stored(&[("f.bin", &f)])).issues.is_empty());
}

/// The committed fuzz seeds `core/fuzz/seeds/{zip_walk,file_analyze}/zip64_size_near_u64_max`
/// (passed to `cargo fuzz run` as a second corpus directory by `core.yml`) hold the input of
/// [`zip64_size_near_the_end_of_u64`] with constant filler (`x` before, `y` after) instead of its
/// noise: the same length and, byte for byte, the same header and ZIP64 extra field, and no `P`
/// in the filler. So they cannot drift from the input the test above pins.
#[test]
fn zip64_fuzz_seeds_are_the_pinned_input() {
    let pinned = zip64_size_near_the_end_of_u64();
    let record = 1000..1000 + 30 + 5 + 20;
    for target in ["zip_walk", "file_analyze"] {
        let path = format!(
            "{}/../../fuzz/seeds/{target}/zip64_size_near_u64_max",
            env!("CARGO_MANIFEST_DIR")
        );
        let seed = std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
        assert_eq!(seed.len(), pinned.len(), "{path}");
        assert_eq!(seed[record.clone()], pinned[record.clone()], "{path}");
        assert!(seed[..record.start].iter().all(|&b| b == b'x'), "{path}");
        assert!(seed[record.end..].iter().all(|&b| b == b'y'), "{path}");
    }
}

/// `head` (a plausible header and what follows it) between junk with no
/// `P`, then more than 66 KiB of junk, or nothing after when `tail` is
/// false.
fn among_junk(head: &[u8], tail: bool) -> Vec<u8> {
    let mut f = noise_without_p(1000, 15);
    f.extend_from_slice(head);
    if tail {
        f.extend_from_slice(&noise_without_p(70 * 1024, 16));
    }
    f
}

/// Whether the M5 search flags `f`: on the reader path, the in-memory
/// path of `scan_bytes`, and nested (in-memory, per entry).
fn m5_flags(f: &[u8]) -> [bool; 3] {
    let hashes = known(&[]);
    let t = trackers();
    [
        has(&analyze(f), "unreadable"),
        scan_bytes("f.bin", f, &scan_ctx(&hashes, &t)).incomplete,
        has(&analyze(&stored(&[("f.bin", f)])), "unreadable"),
    ]
}

/// Review 6 m2: one probe per branch of the confirmation that no other
/// test pins (the reviewer's M2, M3, M5, M7; M8 below).
#[test]
fn each_confirmation_branch_is_pinned() {
    let entry = |flags: u16, name: &[u8], data: &[u8], after: &[u8]| {
        let mut h = lfh(flags, data.len() as u32, name.len() as u16, 0);
        h.extend_from_slice(name);
        h.extend_from_slice(data);
        h.extend_from_slice(after);
        h
    };
    // M2: a name with a control byte is no name, even with a record after
    // the data; the same entry with a plain name is a ZIP.
    let f = among_junk(&entry(0, b"a\x01b", b"data", b"PK\x01\x02"), true);
    assert_eq!(m5_flags(&f), [false; 3], "control byte in the name");
    let f = among_junk(&entry(0, b"a.b", b"data", b"PK\x01\x02"), true);
    assert_eq!(m5_flags(&f), [true; 3], "plain name");
    // M3: a ZIP64 size with no ZIP64 extra field: its end is not known
    // here, so it counts as a ZIP.
    let mut h = lfh(0, u32::MAX, 5, 0);
    h.extend_from_slice(b"a.txt");
    assert_eq!(m5_flags(&among_junk(&h, true)), [true; 3], "no ZIP64 extra");
    // M5: the data ends where the bytes end.
    let f = among_junk(&entry(0, b"a.txt", &[b'd'; 100], b""), false);
    assert_eq!(m5_flags(&f), [true; 3], "data up to the end");
    // M7: known sizes, the descriptor flag, and an unsigned descriptor of
    // 12 or 20 bytes before the next record.
    let d12 = [
        &[1, 2, 3, 4][..],
        &16u32.to_le_bytes(),
        &16u32.to_le_bytes(),
    ]
    .concat();
    let d20 = [
        &[1, 2, 3, 4][..],
        &16u64.to_le_bytes(),
        &16u64.to_le_bytes(),
    ]
    .concat();
    for d in [d12, d20] {
        let after = [&d[..], b"PK\x01\x02"].concat();
        let f = among_junk(&entry(8, b"a.txt", &[b'd'; 16], &after), true);
        assert_eq!(
            m5_flags(&f),
            [true; 3],
            "unsigned descriptor of {}",
            d.len()
        );
        // Without the flag the same bytes are no entry end.
        let f = among_junk(&entry(0, b"a.txt", &[b'd'; 16], &after), true);
        assert_eq!(m5_flags(&f), [false; 3], "no flag, {}", d.len());
    }
}

/// A reader that fails a read that starts at `fail_at`.
struct FailAt {
    inner: Cursor<Vec<u8>>,
    fail_at: u64,
}

impl Read for FailAt {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.inner.position() == self.fail_at {
            return Err(std::io::Error::other("injected"));
        }
        self.inner.read(buf)
    }
}

impl Seek for FailAt {
    fn seek(&mut self, pos: SeekFrom) -> std::io::Result<u64> {
        self.inner.seek(pos)
    }
}

/// Review 6 m2 (M8): a read error while confirming a candidate on the
/// reader path is `unreadable`, never "no ZIP". The candidate would not be
/// confirmed if its name could be read; a failure anywhere else nobody
/// reads at leaves the file complete.
#[test]
fn read_error_while_confirming_is_unreadable() {
    let mut f = noise_without_p(100_007, 17);
    let at = f.len() as u64;
    f.extend_from_slice(&lfh(0, 4, 3, 0));
    f.extend_from_slice(b"abcdata");
    f.extend_from_slice(&noise_without_p(70 * 1024, 18));
    let run = |fail_at: u64| {
        let len = f.len() as u64;
        let mut r = FailAt {
            inner: Cursor::new(f.clone()),
            fail_at,
        };
        analyze_file(
            &mut r,
            len,
            &trackers(),
            &FileLimits::default(),
            &Counter::never(),
        )
    };
    assert!(run(at + 29).issues.is_empty(), "{:?}", run(at + 29).issues);
    let a = run(at + 30);
    assert!(has(&a, "unreadable"), "{:?}", a.issues);
}
