// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
use std::io::{Cursor, Write};

use korin_core::hashset::{HashSet256, Sha256, sha256_reader};
use korin_core::scan::{Finding, Limits, ScanContext, TrackerDb, Verdict, scan_bytes, scan_path};
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

#[path = "support/axml_writer.rs"]
mod axml_writer;
#[path = "support/dex.rs"]
mod dex;

/// The standard antivirus test string, assembled at runtime so that no
/// scanner flags this source file.
fn eicar() -> Vec<u8> {
    let a = r"X5O!P%@AP[4\PZX54(P^)7CC)7}$";
    let b = "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
    format!("{a}{b}").into_bytes()
}

fn sha(bytes: &[u8]) -> Sha256 {
    sha256_reader(bytes).unwrap()
}

fn zip_of(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut w = ZipWriter::new(Cursor::new(Vec::new()));
    let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
    for (name, data) in files {
        w.start_file(*name, opts).unwrap();
        w.write_all(data).unwrap();
    }
    w.finish().unwrap().into_inner()
}

fn empty_trackers() -> TrackerDb {
    TrackerDb::from_json(r#"{"format":1,"license":"Apache-2.0","trackers":[]}"#).unwrap()
}

fn run(name: &str, bytes: &[u8], bad: &[Sha256]) -> korin_core::scan::ScanReport {
    let hashes = HashSet256::build(bad.iter().copied());
    let trackers = empty_trackers();
    let ctx = ScanContext {
        hashes: &hashes,
        trackers: &trackers,
        limits: Limits::default(),
    };
    scan_bytes(name, bytes, &ctx)
}

#[test]
fn eicar_file_is_malware() {
    let e = eicar();
    let r = run("eicar.com", &e, &[sha(&e)]);
    assert_eq!(r.verdict, Verdict::Malware);
    assert_eq!(r.sha256, hex::encode(sha(&e)));
    assert!(r.findings.contains(&Finding::KnownMalware {
        path: "eicar.com".into(),
        sha256: hex::encode(sha(&e)),
    }));
}

#[test]
fn eicar_inside_zip_is_malware_with_entry_path() {
    let e = eicar();
    let z = zip_of(&[("eicar.com", &e)]);
    let r = run("t.zip", &z, &[sha(&e)]);
    assert_eq!(r.verdict, Verdict::Malware);
    assert!(r.findings.contains(&Finding::KnownMalware {
        path: "t.zip!/eicar.com".into(),
        sha256: hex::encode(sha(&e)),
    }));
}

#[test]
fn double_extension_is_risk() {
    let r = run("factura.pdf.apk", b"hello", &[]);
    assert_eq!(r.verdict, Verdict::Risk);
    assert_eq!(
        r.findings,
        vec![Finding::DoubleExtension {
            path: "factura.pdf.apk".into()
        }]
    );
    assert_eq!(run("FOTO.JPG.EXE", b"x", &[]).verdict, Verdict::Risk);
    assert_eq!(run("a.apk.pdf", b"x", &[]).verdict, Verdict::Clean);
    assert_eq!(run("a.pdf", b"x", &[]).verdict, Verdict::Clean);
    assert_eq!(run("a.mp5.exe", b"x", &[]).verdict, Verdict::Clean);
}

#[test]
fn double_extension_inside_zip_entry() {
    let z = zip_of(&[("docs/foto.png.scr", b"x")]);
    let r = run("t.zip", &z, &[]);
    assert!(r.findings.contains(&Finding::DoubleExtension {
        path: "t.zip!/docs/foto.png.scr".into()
    }));
}

#[test]
fn office_macro() {
    let z = zip_of(&[("word/vbaProject.bin", b"x"), ("word/document.xml", b"y")]);
    let r = run("d.docm", &z, &[]);
    assert_eq!(r.verdict, Verdict::Risk);
    assert_eq!(
        r.findings,
        vec![Finding::OfficeMacro {
            path: "d.docm!/word/vbaProject.bin".into()
        }]
    );
}

#[test]
fn pdf_javascript() {
    let r = run(
        "a.pdf",
        b"%PDF-1.7\n1 0 obj << /S /JavaScript /JS (x) >>",
        &[],
    );
    assert_eq!(r.verdict, Verdict::Risk);
    assert_eq!(
        r.findings,
        vec![Finding::PdfJavaScript {
            path: "a.pdf".into()
        }]
    );
    assert_eq!(run("a.pdf", b"%PDF-1.7 /JS (x)", &[]).findings.len(), 1);
    assert_eq!(run("a.pdf", b"%PDF-1.7 /JS", &[]).findings.len(), 1);
}

#[test]
fn pdf_near_miss_not_flagged() {
    assert_eq!(
        run("a.pdf", b"%PDF-1.7 /JSON /JSFoo /Java", &[]).verdict,
        Verdict::Clean
    );
    assert_eq!(
        run("a.txt", b"not a pdf /JavaScript", &[]).verdict,
        Verdict::Clean
    );
}

#[test]
fn pdf_inside_zip() {
    let z = zip_of(&[("x.pdf", b"%PDF-1.4 /JavaScript")]);
    let r = run("t.zip", &z, &[]);
    assert_eq!(
        r.findings,
        vec![Finding::PdfJavaScript {
            path: "t.zip!/x.pdf".into()
        }]
    );
}

#[test]
fn embedded_apk_by_extension() {
    let z = zip_of(&[("x.apk", b"whatever")]);
    let r = run("t.zip", &z, &[]);
    assert_eq!(r.verdict, Verdict::Risk);
    assert_eq!(
        r.findings,
        vec![Finding::EmbeddedApk {
            path: "t.zip!/x.apk".into()
        }]
    );
}

#[test]
fn embedded_apk_by_nested_manifest_reported_once() {
    let inner = zip_of(&[("AndroidManifest.xml", b"m")]);
    let z = zip_of(&[("payload.apk", &inner), ("other.bin", &inner)]);
    let r = run("t.zip", &z, &[]);
    let apks: Vec<_> = r
        .findings
        .iter()
        .filter(|f| matches!(f, Finding::EmbeddedApk { .. }))
        .collect();
    assert_eq!(apks.len(), 2);
    assert!(r.findings.contains(&Finding::EmbeddedApk {
        path: "t.zip!/payload.apk".into()
    }));
    assert!(r.findings.contains(&Finding::EmbeddedApk {
        path: "t.zip!/other.bin".into()
    }));
}

#[test]
fn elf_in_plain_zip_is_embedded_executable() {
    let z = zip_of(&[("bin/tool", b"\x7fELF\x02\x01\x01")]);
    let r = run("t.zip", &z, &[]);
    assert_eq!(r.verdict, Verdict::Risk);
    assert_eq!(
        r.findings,
        vec![Finding::EmbeddedExecutable {
            path: "t.zip!/bin/tool".into()
        }]
    );
    let pe = minimal_pe();
    let z = zip_of(&[("setup.dat", &pe)]);
    assert_eq!(
        run("t.zip", &z, &[]).findings,
        vec![Finding::EmbeddedExecutable {
            path: "t.zip!/setup.dat".into()
        }]
    );
}

/// The smallest header shape the PE check accepts: a DOS header whose
/// `e_lfanew` (offset 0x3C) points at the `PE\0\0` signature, followed by a
/// (zeroed) COFF header.
fn minimal_pe() -> Vec<u8> {
    let mut pe = vec![0u8; 0x40];
    pe[..2].copy_from_slice(b"MZ");
    pe[0x3C..0x40].copy_from_slice(&0x40u32.to_le_bytes());
    pe.extend_from_slice(b"PE\0\0");
    pe.extend_from_slice(&[0u8; 20]);
    pe
}

#[test]
fn mz_prefix_alone_is_not_an_executable() {
    // Text and data that merely start with "MZ" are not PE files.
    let text: &[u8] = b"MZ notes: buy milk, call the bank, renew the passport.\n";
    // A DOS header whose e_lfanew points past the end of the entry.
    let mut out_of_bounds = minimal_pe();
    out_of_bounds[0x3C..0x40].copy_from_slice(&0xFFFF_FFF0u32.to_le_bytes());
    // A DOS header whose e_lfanew points at something other than PE\0\0.
    let mut wrong_sig = minimal_pe();
    wrong_sig[0x40..0x44].copy_from_slice(b"NE\0\0");
    // Too short to hold e_lfanew at all.
    let short: &[u8] = b"MZ\x90\x00";
    let z = zip_of(&[
        ("readme.txt", text),
        ("a.bin", &out_of_bounds),
        ("b.bin", &wrong_sig),
        ("c.bin", short),
    ]);
    let r = run("t.zip", &z, &[]);
    assert_eq!(r.verdict, Verdict::Clean, "{:?}", r.findings);
    assert!(r.findings.is_empty());
}

#[test]
fn pe_assemblies_in_an_apk_are_not_flagged() {
    // Unity (Mono backend) and Xamarin ship .NET assemblies, which are PE
    // files that Android never executes.
    let m = axml_writer::build_manifest(true);
    let pe = minimal_pe();
    let z = zip_of(&apk_files(
        &m,
        &[
            ("assets/bin/Data/Managed/Assembly-CSharp.dll", &pe),
            ("assemblies/Mono.Android.dll", &pe),
            ("assets/tool.exe", &pe),
        ],
    ));
    let r = run("game.apk", &z, &[]);
    assert_eq!(r.verdict, Verdict::Clean, "{:?}", r.findings);
    assert!(!r.incomplete);
    // ELF outside lib/ in an APK is still reported.
    let elf: &[u8] = b"\x7fELF\x02\x01\x01";
    let z = zip_of(&apk_files(
        &m,
        &[("assets/bin/Data/Managed/x.dll", &pe), ("assets/x", elf)],
    ));
    assert_eq!(
        run("game.apk", &z, &[]).findings,
        vec![Finding::EmbeddedExecutable {
            path: "game.apk!/assets/x".into()
        }]
    );
}

fn apk_files<'a>(manifest: &'a [u8], extra: &'a [(&'a str, &'a [u8])]) -> Vec<(&'a str, &'a [u8])> {
    let mut v: Vec<(&str, &[u8])> = vec![("AndroidManifest.xml", manifest)];
    v.extend_from_slice(extra);
    v
}

#[test]
fn apk_native_lib_exempt_but_assets_so_flagged() {
    let m = axml_writer::build_manifest(true);
    let elf: &[u8] = b"\x7fELF\x02\x01\x01";
    let ok = zip_of(&apk_files(&m, &[("lib/arm64-v8a/libx.so", elf)]));
    let r = run("a.apk", &ok, &[]);
    assert_eq!(r.verdict, Verdict::Clean, "{:?}", r.findings);
    let bad = zip_of(&apk_files(&m, &[("assets/x.so", elf)]));
    let r = run("a.apk", &bad, &[]);
    assert_eq!(
        r.findings,
        vec![Finding::EmbeddedExecutable {
            path: "a.apk!/assets/x.so".into()
        }]
    );
    let deep = zip_of(&apk_files(&m, &[("lib/arm64-v8a/sub/libx.so", elf)]));
    assert_eq!(run("a.apk", &deep, &[]).findings.len(), 1);
}

#[test]
fn fabricated_apk_is_clean_with_report() {
    let m = axml_writer::build_manifest(true);
    let d = dex::build_dex(&["Lcom/appsflyer/AppsFlyerLib;", "Lcom/example/Main;"]);
    let z = zip_of(&apk_files(&m, &[("classes.dex", &d), ("classes2.dex", &d)]));
    let hashes = HashSet256::build([]);
    let trackers = TrackerDb::from_json(include_str!("../../../../data/trackers.json")).unwrap();
    let ctx = ScanContext {
        hashes: &hashes,
        trackers: &trackers,
        limits: Limits::default(),
    };
    let r = scan_bytes("app.apk", &z, &ctx);
    assert_eq!(r.verdict, Verdict::Clean, "{:?}", r.findings);
    let apk = r.apk.expect("apk report");
    assert_eq!(apk.package.as_deref(), Some("com.example.app"));
    assert!(
        apk.permissions
            .contains(&"android.permission.READ_SMS".to_string())
    );
    assert_eq!(apk.trackers, vec!["appsflyer".to_string()]);
}

#[test]
fn apk_with_unparseable_manifest_is_incomplete() {
    // A chunk header the strict AXML parser rejects.
    let z = zip_of(&apk_files(b"\x03\x00\x08\x00", &[]));
    let r = run("bad.apk", &z, &[]);
    let apk = r.apk.as_ref().expect("still reported as an APK");
    assert_eq!(apk.package, None);
    assert!(apk.permissions.is_empty());
    assert!(r.incomplete, "an unread manifest must not look complete");
}

#[test]
fn apk_manifest_without_package_is_incomplete() {
    let m = axml_writer::build(&axml_writer::Spec {
        package: "",
        ..axml_writer::Spec::standard(true)
    });
    let z = zip_of(&apk_files(&m, &[]));
    let r = run("nopkg.apk", &z, &[]);
    assert!(r.apk.is_some());
    assert!(r.incomplete, "empty package: {:?}", r.apk);

    // Rename the attribute "package" so that the manifest parses (with its
    // permissions) but declares no package at all.
    let mut m = axml_writer::build_manifest(true);
    let at = m
        .windows(7)
        .position(|w| w == b"package")
        .expect("attribute name in the string pool");
    m[at + 6] = b'f';
    let z = zip_of(&apk_files(&m, &[]));
    let r = run("nopkg.apk", &z, &[]);
    let apk = r.apk.as_ref().expect("apk report");
    assert_eq!(apk.package, None);
    assert!(!apk.permissions.is_empty(), "the rest still parses");
    assert!(r.incomplete, "missing package: {:?}", r.apk);
}

#[test]
fn plain_text_is_clean_and_not_incomplete() {
    let r = run("notes.txt", b"hello world", &[]);
    assert_eq!(r.verdict, Verdict::Clean);
    assert!(r.findings.is_empty());
    assert!(r.apk.is_none());
    assert!(!r.incomplete);
    assert_eq!(r.sha256, hex::encode(sha(b"hello world")));
}

#[test]
fn scan_path_above_limit_hashes_only() {
    let dir = std::env::temp_dir().join(format!("korin-scan-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let f = dir.join("big.pdf.exe");
    let e = eicar();
    std::fs::write(&f, &e).unwrap();
    let hashes = HashSet256::build([sha(&e)]);
    let trackers = empty_trackers();
    let ctx = ScanContext {
        hashes: &hashes,
        trackers: &trackers,
        limits: Limits::default(),
    };
    let r = scan_path(&f, &ctx, 4).unwrap();
    assert!(r.incomplete);
    assert_eq!(r.verdict, Verdict::Malware);
    assert!(r.findings.contains(&Finding::DoubleExtension {
        path: "big.pdf.exe".into()
    }));
    let r = scan_path(&f, &ctx, 1 << 20).unwrap();
    assert!(!r.incomplete);
    assert_eq!(r.verdict, Verdict::Malware);
    assert!(scan_path(&dir.join("nope"), &ctx, 4).is_err());
    let _ = std::fs::remove_dir_all(&dir);
}

/// T12: a file whose metadata length is within `max_full_scan` but that
/// yields more bytes while it is read (here a FIFO, whose length is 0) is
/// only hashed, over everything it produced, and marked incomplete.
#[cfg(unix)]
#[test]
fn scan_path_file_growing_while_read_hashes_all_of_it() {
    let dir = std::env::temp_dir().join(format!("korin-scan-grow-{}", std::process::id()));
    // A leftover FIFO from an interrupted run (same pid) would make mkfifo fail.
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let fifo = dir.join("grow.pdf.exe");
    let made = std::process::Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .unwrap();
    assert!(made.success());
    let e = eicar();
    let hashes = HashSet256::build([sha(&e)]);
    let trackers = empty_trackers();
    let ctx = ScanContext {
        hashes: &hashes,
        trackers: &trackers,
        limits: Limits::default(),
    };
    let scan_fed = |max_full_scan: u64| {
        let (path, data) = (fifo.clone(), e.clone());
        let writer = std::thread::spawn(move || {
            // Blocks until scan_path opens the FIFO for reading.
            let mut w = std::fs::OpenOptions::new().write(true).open(path).unwrap();
            w.write_all(&data).unwrap();
        });
        let r = scan_path(&fifo, &ctx, max_full_scan).unwrap();
        writer.join().unwrap();
        r
    };
    assert_eq!(std::fs::metadata(&fifo).unwrap().len(), 0);
    // Grew past the limit: hash of the whole stream, not just the first
    // `max_full_scan + 1` bytes.
    let r = scan_fed(10);
    assert!(r.incomplete);
    assert!(r.apk.is_none());
    assert_eq!(r.sha256, hex::encode(sha(&e)));
    assert_eq!(r.verdict, Verdict::Malware);
    assert!(r.findings.contains(&Finding::DoubleExtension {
        path: "grow.pdf.exe".into()
    }));
    // Exactly at the limit: fully scanned.
    let r = scan_fed(e.len() as u64);
    assert!(!r.incomplete);
    assert_eq!(r.sha256, hex::encode(sha(&e)));
    assert_eq!(r.verdict, Verdict::Malware);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn apk_containing_apk_asset_is_clean() {
    let m = axml_writer::build_manifest(true);
    let z = zip_of(&apk_files(&m, &[("assets/x.apk", b"whatever")]));
    let r = run("a.apk", &z, &[]);
    assert_eq!(r.verdict, Verdict::Clean, "{:?}", r.findings);
    assert!(r.findings.is_empty());
}

#[test]
fn zero_byte_file_is_never_known_malware() {
    let empty = sha(b"");
    // build() drops the empty hash, so even a poisoned input stays clean.
    let r = run("empty.bin", b"", &[empty]);
    assert_eq!(r.verdict, Verdict::Clean);
    assert!(r.findings.is_empty());

    let dir = std::env::temp_dir().join(format!("korin-scan-empty-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let f = dir.join("empty.bin");
    std::fs::write(&f, b"").unwrap();
    let hashes = HashSet256::build([empty]);
    let trackers = empty_trackers();
    let ctx = ScanContext {
        hashes: &hashes,
        trackers: &trackers,
        limits: Limits::default(),
    };
    assert_eq!(
        scan_path(&f, &ctx, 1 << 20).unwrap().verdict,
        Verdict::Clean
    );
    assert_eq!(scan_path(&f, &ctx, 0).unwrap().verdict, Verdict::Clean);
    let _ = std::fs::remove_dir_all(&dir);
}

// ---- N4: the caller's name is a display name ------------------------------

#[test]
fn long_caller_path_is_clamped_to_its_basename() {
    let m = axml_writer::build_manifest(true);
    let long = "x".repeat(300);
    let entry = format!("assets/{long}/x.so");
    let elf: &[u8] = b"\x7fELF\x02\x01\x01";
    let z = zip_of(&apk_files(&m, &[(entry.as_str(), elf)]));
    // A SAF-style path far longer than MAX_PATH.
    let name = format!("/storage/emulated/0/{}a.apk", "dir/".repeat(1100));
    let r = run(&name, &z, &[]);
    assert!(!r.incomplete, "entries must not become unrecorded");
    assert_eq!(
        r.apk.expect("apk").package.as_deref(),
        Some("com.example.app")
    );
    assert_eq!(
        r.findings,
        vec![Finding::EmbeddedExecutable {
            path: format!("a.apk!/{entry}")
        }]
    );
}

#[test]
fn long_basename_keeps_its_last_255_bytes_on_a_char_boundary() {
    // 'é' is two bytes: 408 bytes in all, so the cut lands inside a char at
    // byte 153 and moves forward to 154. The extensions survive.
    let base = format!("{}.pdf.exe", "é".repeat(200));
    let r = run(&format!("/sdcard/{base}"), b"MZ", &[]);
    let [Finding::DoubleExtension { path }] = r.findings.as_slice() else {
        panic!("{:?}", r.findings);
    };
    assert_eq!(path.len(), 254);
    assert!(base.ends_with(path.as_str()));
}

#[test]
fn display_name_keeps_short_basenames() {
    let r = run("/sdcard/Download/invoice.pdf.exe", b"MZ", &[]);
    assert_eq!(
        r.findings,
        vec![Finding::DoubleExtension {
            path: "invoice.pdf.exe".into()
        }]
    );
}
