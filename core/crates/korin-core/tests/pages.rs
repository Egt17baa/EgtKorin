// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
//! `scan::pages`: a file read in pages says the same as read at once
//! (`scan::file`), and never a better result. Every file here is fabricated
//! by the test.
use std::cell::Cell;
use std::collections::BTreeSet;
use std::io::{Cursor, Read, Seek, SeekFrom, Write};
use std::time::{Duration, Instant};

use korin_core::hashset::sha256_reader;
use korin_core::scan::pages::{CHANGED, MAX_CURSOR_BYTES};
use korin_core::scan::reply::{ANALYZER_VERSION, MAX_REPLY_BYTES};
use korin_core::scan::{
    Deadline, FileLimits, Limits, PageCursor, PageLimits, PageReply, ReplyError, TopLevel,
    TrackerDb, analyze_file, analyze_page, parse_page,
};
use zip::write::{FullFileOptions, SimpleFileOptions};
use zip::{CompressionMethod, ZipWriter};

#[path = "support/axml_writer.rs"]
mod axml_writer;
#[path = "support/dex.rs"]
mod dex;
#[path = "support/zip_lookalikes.rs"]
mod zip_lookalikes;
use axml_writer::app_manifest;

/// Expires at its `n`-th check, or never.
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

fn never() -> Countdown {
    Countdown(Cell::new(None))
}

fn trackers() -> TrackerDb {
    TrackerDb::from_json(
        r#"{"format":1,"license":"Apache-2.0","trackers":[
            {"id":"fake","name":"Fake","category":"ads","prefixes":["Lio/github/egt17baa/fake/"]}]}"#,
    )
    .unwrap()
}

/// The limits of `file`, without streams nor the formats told by signature:
/// what one reading has to say too.
fn same_as(file: FileLimits, entries: usize, page_time: Duration) -> PageLimits {
    PageLimits {
        file,
        max_streamed: 0,
        max_facts: u64::MAX,
        max_media: u64::MAX,
        page_time,
        page_entries: entries,
    }
}

fn page<R: Read + Seek>(r: &mut R, size: u64, limits: &PageLimits, at: Option<&str>) -> PageReply {
    let cursor = at.map(|c| PageCursor::parse(c).expect("a cursor the engine wrote"));
    let p = analyze_page(r, size, &trackers(), limits, cursor.as_ref(), &never());
    let json = p.to_json();
    assert!(json.len() <= MAX_REPLY_BYTES, "{} bytes", json.len());
    let parsed = parse_page(json.as_bytes(), at);
    assert_eq!(parsed.as_ref(), Ok(&p), "{json:.300}");
    assert!(p.next.as_ref().is_none_or(|c| c.len() <= MAX_CURSOR_BYTES));
    p
}

/// What all the pages say together.
#[derive(Debug, PartialEq, Eq, Default)]
struct Said {
    format: String,
    apk: String,
    entries: Vec<(String, String)>,
    findings: Vec<(String, String)>,
    issues: BTreeSet<String>,
}

fn short(path: &str, max: usize) -> String {
    if path.len() <= max {
        return path.to_string();
    }
    let mut from = path.len() + 3 - max;
    while !path.is_char_boundary(from) {
        from += 1;
    }
    format!("…{}", &path[from..])
}

/// Every page of the file, and how many there were.
fn all_pages<R: Read + Seek>(r: &mut R, size: u64, limits: &PageLimits) -> (Said, usize) {
    let mut said = Said::default();
    let mut at: Option<String> = None;
    for n in 1.. {
        assert!(n < 50_000, "the pages do not end");
        let p = page(r, size, limits, at.as_deref());
        if at.is_none() {
            said.format = p.file.format.clone();
            said.apk = format!("{:?}", p.file.apk);
        }
        let entries = p.file.entries.into_iter();
        said.entries.extend(entries.map(|e| (e.sha256, e.path)));
        let findings = p.file.findings.into_iter();
        said.findings.extend(findings.map(|f| (f.code, f.path)));
        said.issues.extend(p.file.issues);
        at = p.next;
        if at.is_none() {
            said.entries.sort();
            said.findings.sort();
            return (said, n);
        }
    }
    unreachable!()
}

fn at_once(bytes: &[u8], limits: &FileLimits) -> Said {
    let a = analyze_file(
        &mut Cursor::new(bytes),
        bytes.len() as u64,
        &trackers(),
        limits,
        &never(),
    );
    let mut said = Said {
        format: a.format.code().to_string(),
        apk: String::new(),
        entries: a
            .entries
            .iter()
            .map(|(p, s)| (hex::encode(s), short(p, 64)))
            .collect(),
        findings: a
            .findings
            .iter()
            .map(|f| (f.code.code().to_string(), short(&f.path, 1024)))
            .collect(),
        issues: a.issues.iter().cloned().collect(),
    };
    said.entries.sort();
    said.findings.sort();
    // The facts as the reply of the file has them.
    let reply = korin_core::scan::encode_file_reply(&a);
    let reply = korin_core::scan::parse_reply(&reply, korin_core::scan::ReplyKind::File);
    let Ok(korin_core::scan::Reply::File(reply)) = reply else {
        panic!("{reply:?}");
    };
    said.apk = format!("{:?}", reply.apk);
    said
}

fn zip_of(files: &[(&str, &[u8])], method: CompressionMethod) -> Vec<u8> {
    let mut w = ZipWriter::new(Cursor::new(Vec::new()));
    let opts = SimpleFileOptions::default().compression_method(method);
    for (name, data) in files {
        if name.ends_with('/') {
            w.add_directory(*name, opts).unwrap();
        } else {
            w.start_file(*name, opts).unwrap();
            w.write_all(data).unwrap();
        }
    }
    w.finish().unwrap().into_inner()
}

fn stored(files: &[(&str, &[u8])]) -> Vec<u8> {
    zip_of(files, CompressionMethod::Stored)
}

fn deflated(files: &[(&str, &[u8])]) -> Vec<u8> {
    zip_of(files, CompressionMethod::Deflated)
}

/// Entries `(name, Unicode Path name, data)`, stored.
fn zip_of_two_names(files: &[(&str, &str, &[u8])]) -> Vec<u8> {
    let mut w = ZipWriter::new(Cursor::new(Vec::new()));
    for (name, field, data) in files {
        let mut opts = FullFileOptions::default().compression_method(CompressionMethod::Stored);
        let mut extra = vec![1u8];
        extra.extend_from_slice(&crc32(name.as_bytes()).to_le_bytes());
        extra.extend_from_slice(field.as_bytes());
        opts.add_extra_field(0x7075, extra, false).unwrap();
        w.start_file(*name, opts).unwrap();
        w.write_all(data).unwrap();
    }
    w.finish().unwrap().into_inner()
}

/// A PE file whose header is at `at`.
fn pe(at: u32) -> Vec<u8> {
    let mut b = vec![0u8; at as usize + 64];
    b[..2].copy_from_slice(b"MZ");
    b[0x3c..0x40].copy_from_slice(&at.to_le_bytes());
    b[at as usize..at as usize + 4].copy_from_slice(b"PE\0\0");
    b
}

/// Files of every kind the analysis tells.
fn corpus() -> Vec<(&'static str, Vec<u8>)> {
    let elf = b"\x7fELF made up".as_slice();
    let pdf = b"%PDF-1.7\n1 0 obj << /S /JavaScript >>".as_slice();
    let manifest = app_manifest(true, vec![]);
    let inner = deflated(&[
        ("in/a.txt", b"one"),
        ("in/b.exe", &pe(0x80)),
        ("c.pdf", pdf),
    ]);
    let small_apk = deflated(&[("AndroidManifest.xml", &manifest), ("x", elf)]);
    let dex = dex::build_dex(&["Lio/github/egt17baa/fake/Sdk;"]);
    let deep = stored(&[(
        "1.zip",
        &stored(&[("2.zip", &stored(&[("3.zip", &inner)]))]),
    )]);
    let many: Vec<(String, Vec<u8>)> = (0..300)
        .map(|n| (format!("dir/{n}.txt"), format!("text {n}").into_bytes()))
        .collect();
    let many: Vec<(&str, &[u8])> = many.iter().map(|(n, d)| (n.as_str(), &d[..])).collect();
    let long = "l".repeat(2000);
    let long_path = format!("{}.pdf.exe", "é".repeat(400));
    let mut out = vec![
        ("nothing", Vec::new()),
        ("a text", b"just text".to_vec()),
        ("a PDF", pdf.to_vec()),
        (
            "a plain PDF",
            [b"%PDF-1.7 ".as_slice(), &[b'a'; 300_000]].concat(),
        ),
        ("an ELF", elf.to_vec()),
        ("a RAR", b"Rar!\x1a\x07\x00rest".to_vec()),
        ("no entries", stored(&[])),
        ("one", stored(&[("a.txt", b"text")])),
        (
            "directories",
            stored(&[
                ("d/", b""),
                ("d/a", b"1"),
                ("e/", b""),
                ("e/b", b"2"),
                ("f/", b""),
            ]),
        ),
        (
            "nested",
            stored(&[("a", b"1"), ("i.zip", &inner), ("z", b"2")]),
        ),
        ("too deep", deep),
        ("many", deflated(&many)),
        (
            "many, nested",
            stored(&[("b", b"0"), ("m.zip", &deflated(&many)), ("c", b"9")]),
        ),
        (
            "an APK inside",
            stored(&[("t", b"x"), ("app.bin", &small_apk), ("o.apk", b"no")]),
        ),
        (
            "an APK",
            deflated(&[
                ("a.exe", &pe(0x80)),
                ("lib/arm64-v8a/x.so", elf),
                ("assets/y", elf),
                ("classes.dex", &dex),
                ("AndroidManifest.xml", &manifest),
                ("z/in.zip", &inner),
            ]),
        ),
        (
            "a bad manifest",
            stored(&[("a", b"1"), ("AndroidManifest.xml", b"no")]),
        ),
        (
            "Office",
            deflated(&[
                ("word/vbaProject.bin", b"m"),
                ("[Content_Types].xml", b"<x/>"),
            ]),
        ),
        (
            "names",
            stored(&[
                (long.as_str(), b"long"),
                (long_path.as_str(), elf),
                ("a\u{202e}b", b"x"),
                ("f.pdf.exe", b"y"),
            ]),
        ),
        (
            "a gzip inside",
            stored(&[("a.gz", b"\x1f\x8b\x08\x00rest"), ("b", b"1")]),
        ),
        (
            "a bomb inside",
            deflated(&[("a", b"1"), ("z", &vec![0; 5 << 20]), ("b", b"2")]),
        ),
    ];
    let of = |name: &str| out.iter().find(|(n, _)| *n == name).unwrap().1.clone();
    let (apk, nested, one) = (of("an APK"), of("nested"), of("one"));
    let mut more = vec![
        ("an APK after a PDF", [pdf, &apk].concat()),
        (
            "a ZIP after a PDF",
            [&[pdf, b" "].concat()[..], &nested].concat(),
        ),
        (
            "a ZIP after a text",
            [b"#!/bin/sh\n".as_slice(), &nested].concat(),
        ),
        (
            "a ZIP after a RAR",
            [b"Rar!\x1a\x07\x00".as_slice(), &nested].concat(),
        ),
        ("two ZIPs", [&one[..], &nested].concat()),
        ("a ZIP with no end", nested[..nested.len() - 60].to_vec()),
        (
            "a ZIP in the middle",
            [&[b'a'; 200_000][..], &one, &[b'b'; 90_000]].concat(),
        ),
    ];
    out.append(&mut more);
    // Code that looks like the header of an entry, in several pages, and then a
    // header that is one, where a block ends.
    let mut code = vec![b'a'; 600_000];
    for (n, window) in zip_lookalikes::WINDOWS.iter().cycle().take(8).enumerate() {
        let at = 70_000 * (n + 1);
        code[at..at + window.len()].copy_from_slice(window);
    }
    for at in [0, 3 * 65_536 - 10, 4 * 65_536 - 29] {
        let mut file = code.clone();
        if at > 0 {
            file[at..at + one.len()].copy_from_slice(&one);
        }
        out.push(("code", file));
    }
    // Two records of the same bytes: more than the file has.
    let mut z = stored(&[("a", &[7; 1000]), ("b", b"2")]);
    for at in 0..z.len() - 47 {
        if &z[at..at + 4] == b"PK\x01\x02" && z[at + 46] == b'b' {
            z.copy_within(at - 47 + 10..at - 47 + 46, at + 10);
        }
    }
    out.push(("two records of the same bytes", z));
    // Records that do not agree: a name, a size, a repeated name.
    let mut z = nested.clone();
    let at = z.windows(4).rposition(|w| w == b"PK\x01\x02").unwrap();
    z[at + 46] = b'y';
    out.push(("another name in the directory", z));
    let mut z = nested;
    z[14] ^= 1;
    out.push(("another CRC in the header", z));
    let mut z = stored(&[("a", b"1"), ("b", b"2"), ("c", b"3")]);
    for at in 0..z.len() - 47 {
        if &z[at..at + 4] == b"PK\x01\x02" && z[at + 46] == b'b' {
            z[at + 46] = b'a';
        }
    }
    out.push(("a name twice", z));
    // Only the hash of an entry with too long a name is told, after the others.
    let inner = stored(&[("a", b"1"), (&"n".repeat(5_000), b"2"), ("c", b"3")]);
    out.push((
        "a long name inside",
        stored(&[("in.zip", &inner), ("b", b"4")]),
    ));
    let z = zip_of_two_names(&[
        ("a", "b", b"a"),
        ("x", "AndroidManifest.xml", b"x"),
        ("c", "c.pdf.exe", b"c"),
    ]);
    out.push(("names of two forms", z));
    out
}

fn crc32(b: &[u8]) -> u32 {
    !b.iter().fold(!0u32, |mut crc, &byte| {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = if crc & 1 == 1 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
        crc
    })
}

#[test]
fn the_pages_say_the_same_as_one_reading() {
    let long = Duration::from_secs(600);
    for (name, bytes) in corpus() {
        let limits = FileLimits::default();
        let want = at_once(&bytes, &limits);
        let size = bytes.len() as u64;
        for (entries, time) in [
            (1, long),
            (1, Duration::ZERO),
            (7, long),
            (10_000, long),
            (10_000, Duration::ZERO),
        ] {
            let limits = same_as(limits.clone(), entries, time);
            let (got, pages) = all_pages(&mut Cursor::new(&bytes), size, &limits);
            assert_eq!(got, want, "{name}, {entries} a page, {time:?}");
            if entries == 1 {
                assert!(pages >= want.entries.len().max(1), "{name}: {pages} pages");
            }
        }
    }
}

/// The limits are of the whole file, whatever the page they are reached in.
#[test]
fn the_limits_are_of_the_whole_file() {
    let inner = deflated(&[
        ("x", &[b'x'; 150]),
        ("y", &[b'y'; 150]),
        ("z", &[b'z'; 150]),
    ]);
    let files: Vec<(String, Vec<u8>)> = (0..12)
        .map(|n| match n % 4 {
            0 => (format!("{n}.zip"), inner.clone()),
            _ => (format!("{n}.txt"), vec![b'a' + n; 100]),
        })
        .collect();
    let files: Vec<(&str, &[u8])> = files.iter().map(|(n, d)| (n.as_str(), &d[..])).collect();
    let bytes = stored(&files);
    let base = FileLimits::default();
    for n in 0..30u32 {
        for (what, walk) in [
            (
                "entries",
                Limits {
                    max_entries: n,
                    ..base.walk.clone()
                },
            ),
            (
                "total",
                Limits {
                    max_total_uncompressed: u64::from(n) * 120,
                    ..base.walk.clone()
                },
            ),
        ] {
            let limits = FileLimits {
                walk,
                ..base.clone()
            };
            let want = at_once(&bytes, &limits);
            if n == 0 || n == 29 {
                assert_eq!(want.issues.contains(what), n == 0, "{what}");
            }
            for entries in [1, 2, 5, 10_000] {
                let limits = same_as(limits.clone(), entries, Duration::from_secs(600));
                let (got, _) = all_pages(&mut Cursor::new(&bytes), bytes.len() as u64, &limits);
                assert_eq!(got, want, "{what} {n}, {entries} a page");
            }
        }
    }
}

/// A page whose time runs out is the last one, and it is not complete.
#[test]
fn time_that_runs_out_is_never_a_complete_result() {
    let limits = same_as(FileLimits::default(), 2, Duration::from_secs(600));
    for (name, bytes) in corpus() {
        let size = bytes.len() as u64;
        let mut at: Option<String> = None;
        loop {
            for n in 0..40 {
                let cursor = at.as_deref().map(|c| PageCursor::parse(c).unwrap());
                let p = analyze_page(
                    &mut Cursor::new(&bytes),
                    size,
                    &trackers(),
                    &limits,
                    cursor.as_ref(),
                    &Countdown(Cell::new(Some(n))),
                );
                assert_eq!(
                    parse_page(p.to_json().as_bytes(), at.as_deref()).as_ref(),
                    Ok(&p)
                );
                if p.file.issues.iter().any(|i| i == "time_limit") {
                    assert_eq!(p.next, None, "{name} {n}");
                } else {
                    // It had time: the same as without a limit.
                    assert_eq!(
                        p,
                        page(&mut Cursor::new(&bytes), size, &limits, at.as_deref())
                    );
                }
            }
            at = page(&mut Cursor::new(&bytes), size, &limits, at.as_deref()).next;
            if at.is_none() {
                break;
            }
        }
    }
}

/// Another file, or another index, is not gone on with.
#[test]
fn a_file_that_changed_says_only_that() {
    let limits = same_as(FileLimits::default(), 1, Duration::ZERO);
    let files = [("a", b"1".as_slice()), ("b", b"2"), ("c", b"3")];
    let zip = stored(&files);
    let raw = vec![b'a'; 400_000];
    let pdf = [b"%PDF-1.7 ".as_slice(), &raw].concat();
    for (bytes, other) in [
        (&zip, stored(&[("a", b"1"), ("b", b"2"), ("c", b"4")])),
        (&zip, [&zip[..], b"x"].concat()),
        (&raw, [&raw[..399_999], b"b"].concat()),
        (&raw, [b"b", &raw[1..]].concat()),
        (&pdf, [&pdf[..400_000], b"bbbbbbbbb"].concat()),
    ] {
        let first = page(&mut Cursor::new(bytes), bytes.len() as u64, &limits, None);
        let next = first.next.expect("more than one page");
        let p = page(
            &mut Cursor::new(&other),
            other.len() as u64,
            &limits,
            Some(&next),
        );
        assert_eq!(p.file.issues, [CHANGED]);
        assert!(p.file.entries.is_empty() && p.file.findings.is_empty() && p.next.is_none());
    }
    // Larger, with the same ends.
    let next = page(&mut Cursor::new(&raw), 400_000, &limits, None).next;
    let p = page(
        &mut Cursor::new(&vec![b'a'; 400_001]),
        400_001,
        &limits,
        next.as_deref(),
    );
    assert_eq!(p.file.issues, [CHANGED]);
    // A source shorter than its size cannot be read.
    let first = page(&mut Cursor::new(&zip), zip.len() as u64, &limits, None);
    let next = first.next.unwrap();
    for cut in 0..zip.len() {
        let p = page(
            &mut Cursor::new(&zip[..cut]),
            zip.len() as u64,
            &limits,
            Some(&next),
        );
        assert_eq!(p.next, None);
        assert!(!p.file.issues.is_empty(), "{cut}");
    }
}

/// Of a file of 10 000 entries there are all, in replies of 256 KiB; of one
/// more, not complete.
#[test]
fn ten_thousand_entries_fit_and_one_more_is_partial() {
    for n in [3_000usize, 5_000, 9_000, 10_000, 10_001] {
        let files: Vec<String> = (0..n)
            .map(|i| format!("some/long/directory/of/the/archive/with/a/name/file-{i:05}.jpeg"))
            .collect();
        let files: Vec<(&str, &[u8])> = files.iter().map(|f| (f.as_str(), f.as_bytes())).collect();
        let bytes = stored(&files);
        let limits = PageLimits {
            page_time: Duration::from_secs(600),
            ..PageLimits::default()
        };
        let (said, pages) = all_pages(&mut Cursor::new(&bytes), bytes.len() as u64, &limits);
        assert_eq!(said.entries.len(), n.min(10_000));
        assert_eq!(
            said.issues.is_empty(),
            n <= 10_000,
            "{n}: {:?}",
            said.issues
        );
        assert!(pages <= 8, "{n}: {pages} pages");
        let of_last = hex::encode(sha256_reader(files[n.min(10_000) - 1].1).unwrap());
        assert!(said.entries.iter().any(|(sha, _)| *sha == of_last));
    }
}

/// The entries of an archive inside go on in the next page too.
#[test]
fn an_archive_inside_may_need_several_pages() {
    let files: Vec<String> = (0..6000).map(|n| format!("dir/{n}.txt")).collect();
    let files: Vec<(&str, &[u8])> = files.iter().map(|f| (f.as_str(), f.as_bytes())).collect();
    let bytes = stored(&[("a", b"1"), ("i.zip", &stored(&files)), ("b", b"2")]);
    let limits = same_as(FileLimits::default(), 10_000, Duration::from_secs(600));
    let (got, pages) = all_pages(&mut Cursor::new(&bytes), bytes.len() as u64, &limits);
    assert_eq!(got.entries.len(), 6003);
    assert!(got.issues.is_empty() && pages > 2, "{pages} pages");
}

/// An entry read as a stream says the same as one that is held; if it may be
/// a ZIP it is not opened, and it is not complete.
#[test]
fn a_streamed_entry_says_the_same_as_a_held_one() {
    let base = FileLimits::default();
    let small = FileLimits {
        top: TopLevel {
            max_entry: 10,
            ..base.top.clone()
        },
        ..base.clone()
    };
    let text = vec![b'a'; 200_000];
    let inner = stored(&[("i.txt", b"text of it")]);
    let with = |start: &[u8], at: usize, more: &[u8]| {
        let mut b = text.clone();
        b[..start.len()].copy_from_slice(start);
        b[at..at + more.len()].copy_from_slice(more);
        b
    };
    let cases: Vec<(&str, Vec<u8>, &str)> = vec![
        ("a text", text.clone(), ""),
        ("an ELF", with(b"\x7fELF", 9, b"x"), ""),
        ("a PE", pe(0x80), ""),
        ("a PE with its header far away", pe(150_000), ""),
        ("a PE at the edge of a block", pe(65_534), ""),
        ("MZ with no PE", with(b"MZ", 0x3c, &[0, 0, 1, 0]), ""),
        ("a PDF", with(b"%PDF-1.7", 70_000, b"/JavaScript "), ""),
        (
            "a PDF, at the edge",
            with(b"%PDF-1.7", 65_531, b"/J#61vaScript "),
            "",
        ),
        ("a PDF, at the end", with(b"%PDF-1.7", 199_997, b"/JS"), ""),
        ("a plain PDF", with(b"%PDF-1.7", 9, b"/JX"), ""),
        ("a gzip", with(b"\x1f\x8b\x08", 9, b"x"), ""),
        ("an ISO", with(b"x", 0x8001, b"CD001"), ""),
        (
            "a VHD",
            with(b"x", 199_488, b"conectix\0\0\0\0\0\x01\0\0"),
            "",
        ),
        (
            "a VHD mark at 64 KiB",
            with(b"x", 65_024, b"conectix\0\0\0\0\0\x01\0\0"),
            "",
        ),
        ("a ZIP", inner.clone(), "entry_size"),
        (
            "a ZIP at the end",
            [&text[..], &inner].concat(),
            "entry_size",
        ),
        (
            "a ZIP in the middle",
            [&text[..65_530], &inner, &text].concat(),
            "unreadable",
        ),
    ];
    for (name, bytes, issue) in cases {
        for method in [CompressionMethod::Stored, CompressionMethod::Deflated] {
            let file = zip_of(&[("e.bin", &bytes), ("z.exe", b"end")], method);
            let limits = PageLimits {
                max_streamed: 1 << 20,
                ..same_as(small.clone(), 10_000, Duration::from_secs(600))
            };
            let (got, _) = all_pages(&mut Cursor::new(&file), file.len() as u64, &limits);
            let mut want = at_once(&file, &base);
            if !issue.is_empty() {
                want.entries.retain(|(_, path)| !path.contains("!/"));
                want.issues = [issue.to_string()].into();
            }
            assert_eq!(got, want, "{name}");
            // And it is never read over its limit.
            let limits = PageLimits {
                max_streamed: bytes.len() as u64 - 1,
                ..limits
            };
            let (got, _) = all_pages(&mut Cursor::new(&file), file.len() as u64, &limits);
            assert_eq!(got.entries.len(), 1, "{name}");
            assert!(got.issues.contains("entry_size"), "{name}");
        }
    }
    // A manifest is held or not read: its facts would be missing.
    let limits = PageLimits {
        max_streamed: 1 << 20,
        ..same_as(small, 10_000, Duration::from_secs(600))
    };
    let file = stored(&[
        ("AndroidManifest.xml", &app_manifest(true, vec![])),
        ("a", b"1"),
    ]);
    let (got, _) = all_pages(&mut Cursor::new(&file), file.len() as u64, &limits);
    assert_eq!(got.entries.len(), 1);
    assert!(got.issues.contains("entry_size"));
}

/// A picture, a video, a sound or a font is not read from the size given on;
/// under it, and if it ends as a ZIP, it is as any other file.
#[test]
fn a_large_media_file_is_only_told() {
    let mut video = b"\0\0\0\x18ftypisom".to_vec();
    video.resize(5000, 1);
    let zip = stored(&[("a.txt", b"text")]);
    let limits = PageLimits {
        max_media: 4999,
        ..PageLimits::default()
    };
    let says = |bytes: &[u8], limits: &PageLimits| {
        let (said, pages) = all_pages(&mut Cursor::new(bytes), bytes.len() as u64, limits);
        assert_eq!(pages, 1);
        (
            said.format,
            said.issues.into_iter().collect::<Vec<_>>(),
            said.entries.len(),
        )
    };
    let hash_only = vec!["hash_only_format".to_string()];
    assert_eq!(
        says(&video, &limits),
        ("video".into(), hash_only.clone(), 0)
    );
    let under = PageLimits {
        max_media: 5000,
        ..limits.clone()
    };
    assert_eq!(says(&video, &under), ("other".into(), vec![], 0));
    let both = [&video[..], &zip].concat();
    assert_eq!(says(&both, &limits), ("zip".into(), vec![], 1));
    // A PDF header that readers take is a PDF.
    let mut both = video.clone();
    both[100..109].copy_from_slice(b"%PDF-1.7 ");
    assert_eq!(says(&both, &limits), ("pdf".into(), vec![], 0));
    // Over the largest file the video is told, and the others are not read.
    let over = PageLimits {
        file: FileLimits {
            max_structure_bytes: 4999,
            ..FileLimits::default()
        },
        ..limits
    };
    assert_eq!(says(&video, &over), ("video".into(), hash_only, 0));
    let too_large = vec!["structure_too_large".to_string()];
    let both = [&video[..], &zip].concat();
    assert_eq!(says(&both, &over), ("other".into(), too_large.clone(), 0));
    assert_eq!(says(&[b'a'; 5000], &over), ("other".into(), too_large, 0));
}

/// The findings are at most 1000 in all the pages.
#[test]
fn the_findings_have_a_limit_for_all_the_pages() {
    let files: Vec<String> = (0..600).map(|n| format!("{n}\u{202e}.pdf.exe")).collect();
    let files: Vec<(&str, &[u8])> = files
        .iter()
        .map(|f| (f.as_str(), b"x".as_slice()))
        .collect();
    let bytes = stored(&files);
    let want = at_once(&bytes, &FileLimits::default());
    assert!(want.issues.contains("findings_cap"));
    for entries in [1, 77, 10_000] {
        let limits = same_as(FileLimits::default(), entries, Duration::from_secs(600));
        let (got, _) = all_pages(&mut Cursor::new(&bytes), bytes.len() as u64, &limits);
        assert_eq!(got, want);
    }
}

/// The first page does not read all that a ZIP calls a manifest: two are
/// enough to know that it says nothing certain, and what it may read has a
/// limit of its own, which leaves the result incomplete.
#[test]
fn a_first_page_reads_few_manifests() {
    struct Counted<'a>(Cursor<&'a [u8]>, u64);
    impl Read for Counted<'_> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let n = self.0.read(buf)?;
            self.1 += n as u64;
            Ok(n)
        }
    }
    impl Seek for Counted<'_> {
        fn seek(&mut self, to: SeekFrom) -> std::io::Result<u64> {
            self.0.seek(to)
        }
    }
    const SIZE: usize = 2 << 20;
    let data = vec![b'a'; SIZE];
    // Each has a name of its own for some readers, and for others the one of
    // the manifest: with one name for all, they would be a single entry.
    let manifest = b"AndroidManifest.xml";
    let names: Vec<(String, String)> = (0..9)
        .map(|n| (format!("AndroidManifest.{n}ml"), format!("{n}")))
        .collect();
    let files = names
        .iter()
        .map(|(n, f)| (n.as_str(), f.as_str(), &data[..]));
    let mut bytes = zip_of_two_names(&files.collect::<Vec<_>>());
    for (name, _) in &names {
        let (from, to) = (
            crc32(name.as_bytes()).to_le_bytes(),
            crc32(manifest).to_le_bytes(),
        );
        for at in 0..bytes.len() - 19 {
            if bytes[at..].starts_with(name.as_bytes()) {
                bytes[at..at + 19].copy_from_slice(manifest);
            } else if bytes[at..].starts_with(&from) {
                bytes[at..at + 4].copy_from_slice(&to);
            }
        }
    }
    let limits = same_as(FileLimits::default(), 1, Duration::ZERO);
    let mut r = Counted(Cursor::new(&bytes), 0);
    let p = page(&mut r, bytes.len() as u64, &limits, None);
    assert_eq!(p.file.format, "apk");
    assert!(p.file.issues.iter().any(|i| i == "manifest"));
    assert!(r.1 < 5 * SIZE as u64, "{} bytes", r.1);
    // One that is not read: nothing of the file is taken for granted.
    let little = PageLimits {
        max_facts: 1000,
        ..limits
    };
    let p = page(&mut Cursor::new(&bytes), bytes.len() as u64, &little, None);
    assert!(
        p.file.issues.iter().any(|i| i == "total"),
        "{:?}",
        p.file.issues
    );
}

/// Too many permissions for a reply: those of the platform stay, and it says
/// that there were more.
#[test]
fn a_first_page_always_fits() {
    let named = |n: usize| -> &'static str { format!("aa.example.{}{n}", "\"".repeat(230)).leak() };
    let mut list: Vec<_> = (0..1000)
        .map(|n| axml_writer::permission(named(n)))
        .collect();
    list.push(axml_writer::permission("android.permission.READ_SMS"));
    let manifest = axml_writer::build_tree(
        true,
        &axml_writer::el(
            "manifest",
            vec![(axml_writer::A::Plain("package"), "com.example.app")],
            list.into_iter()
                .map(|p| {
                    axml_writer::el(
                        "uses-permission",
                        vec![(axml_writer::name("").0, p.1)],
                        vec![],
                    )
                })
                .collect(),
        ),
    );
    let bytes = deflated(&[("AndroidManifest.xml", &manifest), ("a", b"1")]);
    let p = page(
        &mut Cursor::new(&bytes),
        bytes.len() as u64,
        &PageLimits::default(),
        None,
    );
    let apk = p.file.apk.expect("an APK");
    assert!(
        p.file.issues.iter().any(|i| i == "result_limit"),
        "{:?}",
        p.file.issues
    );
    assert!(apk.permissions.len() > 500);
    assert!(
        apk.permissions
            .iter()
            .any(|p| p == "android.permission.READ_SMS")
    );
    let (said, _) = all_pages(
        &mut Cursor::new(&bytes),
        bytes.len() as u64,
        &PageLimits::default(),
    );
    assert_eq!(said.entries.len(), 2);
}

// ------------------------------------------------ the cursor and the reply

#[test]
fn only_a_cursor_as_written_is_one() {
    let limits = same_as(FileLimits::default(), 1, Duration::ZERO);
    let zip = stored(&[("a", b"1"), ("b", b"2")]);
    let text = page(&mut Cursor::new(&zip), zip.len() as u64, &limits, None)
        .next
        .expect("a next page");
    assert_eq!(PageCursor::parse(&text).unwrap().to_string(), text);
    let fields: Vec<&str> = text.split('.').collect();
    assert_eq!(fields.len(), 12, "{text}");
    let bad = [
        (0, "2"),
        (1, "0"),
        (2, "nope"),
        (2, "video"),
        (3, "tar"),
        (3, "raw"),
        (3, "pdf"),
        (4, "-1"),
        (4, "+9"),
        (4, "09"),
        (4, "18446744073709551616"),
        (5, "00"),
        (6, ""),
        (7, "10001"),
        (8, "10001"),
        (11, "1001"),
    ];
    for (at, with) in bad {
        let mut f = fields.clone();
        f[at] = with;
        assert_eq!(
            PageCursor::parse(&f.join(".")),
            Err(ReplyError::Cursor),
            "{f:?}"
        );
    }
    let upper = fields[5].to_uppercase();
    for bad in [
        String::new(),
        format!("{text}.0"),
        format!("{text} "),
        fields[..11].join("."),
        text.replace(fields[5], &upper),
        "1.".repeat(300),
    ] {
        assert_eq!(PageCursor::parse(&bad), Err(ReplyError::Cursor), "{bad}");
    }
}

/// What the app refuses of a page, whoever writes it.
#[test]
fn a_page_that_does_not_agree_is_refused() {
    let limits = same_as(FileLimits::default(), 1, Duration::ZERO);
    let zip = stored(&[("a", b"1"), ("b", b"2"), ("c", b"3")]);
    let size = zip.len() as u64;
    let first = page(&mut Cursor::new(&zip), size, &limits, None);
    let at = first.next.clone().unwrap();
    let second = page(&mut Cursor::new(&zip), size, &limits, Some(&at));
    let json = second.to_json();
    let parse = |json: &str, at: Option<&str>| parse_page(json.as_bytes(), at).map(|_| ());
    assert_eq!(parse(&json, Some(&at)), Ok(()));
    let next = second.next.clone().unwrap();
    // A page that does not go on: of itself, or of a later one.
    for with in [&at, &at.replace("zip.zip", "apk.zip")] {
        let same = json.replace(&next, with);
        assert_eq!(parse(&same, Some(&at)), Err(ReplyError::Cursor));
    }
    assert_eq!(parse(&json, Some(&next)), Err(ReplyError::Cursor));
    let swap = |from: &str, to: &str| {
        let out = json.replace(from, to);
        assert_ne!(out, json, "{from}");
        out
    };
    let inconsistent = Err(ReplyError::Inconsistent);
    let apk = r#""apk":{"package":null,"permissions":[],"accessibility_service":false,"notification_listener":false,"device_admin":false,"launcher":true,"trackers":[]}"#;
    for (bad, want) in [
        (
            swap(r#""format":"zip""#, r#""format":"other""#),
            inconsistent.clone(),
        ),
        (swap(r#""apk":null"#, apk), inconsistent.clone()),
        (
            swap(r#""issues":[]"#, r#""issues":["changed"]"#),
            inconsistent.clone(),
        ),
        (
            swap(r#""issues":[]"#, r#""issues":["nope"]"#),
            Err(ReplyError::UnknownIssue),
        ),
        (
            swap(r#""issues":[]"#, r#""issues":["depth","depth"]"#),
            Err(ReplyError::DuplicateIssue),
        ),
        (
            swap(r#""format":"zip""#, r#""format":"nope""#),
            Err(ReplyError::UnknownFormat),
        ),
        (
            swap(r#""kind":"page""#, r#""kind":"file""#),
            Err(ReplyError::WrongKind),
        ),
        (swap(r#"{"v":1"#, r#"{"v":2"#), Err(ReplyError::Protocol)),
        (
            swap(
                &format!(r#""analyzer":{ANALYZER_VERSION}"#),
                r#""analyzer":1"#,
            ),
            Err(ReplyError::Analyzer),
        ),
        (swap(&next, "x"), Err(ReplyError::Cursor)),
    ] {
        assert_eq!(parse(&bad, Some(&at)), want, "{bad}");
    }
    for bad in [
        swap(r#""apk":null,"#, ""),
        swap(r#"{"v":1"#, r#"{"v":1,"v":1"#),
        swap(r#"{"v":1"#, r#"{"w":1,"v":1"#),
        swap(&format!(r#","next":"{next}""#), ""),
        format!("[{json}]"),
        format!("{json}x"),
    ] {
        assert!(
            matches!(parse(&bad, Some(&at)), Err(ReplyError::Json(_))),
            "{bad}"
        );
    }
    // The first page: as the reply of a file.
    let json = first.to_json();
    for bad in [
        json.replace(r#""issues":[]"#, r#""issues":["changed"]"#),
        json.replace(r#""format":"zip""#, r#""format":"apk""#),
        json.replace(r#""format":"zip""#, r#""format":"video""#),
    ] {
        assert_eq!(parse(&bad, None), inconsistent);
    }
    let other = json.replace(r#""format":"zip""#, r#""format":"officeopenxml""#);
    assert_eq!(parse(&other, None), Err(ReplyError::Cursor));
    assert_eq!(parse(&json, Some("x")), Err(ReplyError::Cursor));
    let long = " ".repeat(MAX_REPLY_BYTES + 1);
    assert_eq!(parse(&long, None), Err(ReplyError::TooLarge));
}

/// A page brings as many entries and findings as its cursor and the next one
/// count, and those of all the pages are never more than the limits of a
/// file, whoever writes them.
#[test]
fn a_page_brings_what_its_cursors_count() {
    let limits = same_as(FileLimits::default(), 2, Duration::from_secs(60));
    let zip = stored(&[
        ("a.pdf.exe", b"1"),
        ("b.pdf.exe", b"2"),
        ("c.pdf.exe", b"3"),
        ("d.pdf.exe", b"4"),
        ("e", b"5"),
    ]);
    let size = zip.len() as u64;
    let first = page(&mut Cursor::new(&zip), size, &limits, None);
    let at = first.next.clone().unwrap();
    let second = page(&mut Cursor::new(&zip), size, &limits, Some(&at));
    let next = second.next.clone().unwrap();
    assert_eq!(
        (first.file.entries.len(), first.file.findings.len()),
        (2, 2)
    );
    assert_eq!(
        (second.file.entries.len(), second.file.findings.len()),
        (2, 2)
    );
    let parse = |p: &PageReply, at: Option<&str>| parse_page(p.to_json().as_bytes(), at);
    let inconsistent = Err(ReplyError::Inconsistent);
    for (honest, at) in [(&first, None), (&second, Some(&at[..]))] {
        assert_eq!(parse(honest, at).as_ref(), Ok(honest));
        for (entries, findings) in [(1, 2), (3, 2), (900, 2), (0, 0), (2, 1), (2, 3), (2, 0)] {
            let mut p = honest.clone();
            p.file.entries = vec![p.file.entries[0].clone(); entries];
            p.file.findings = vec![p.file.findings[0].clone(); findings];
            assert_eq!(parse(&p, at), inconsistent, "{entries} {findings}");
        }
    }
    // A chain that only moves one place on, with entries in each page.
    let with = |text: &str, changes: &[(usize, &str)]| {
        let mut f: Vec<&str> = text.split('.').collect();
        for (at, with) in changes {
            f[*at] = with;
        }
        f.join(".")
    };
    let mut p = second.clone();
    p.file.entries = vec![p.file.entries[0].clone(); 2_500];
    p.next = Some(with(&at, &[(6, "3")]));
    p.file.findings.clear();
    assert_eq!(parse(&p, Some(&at)), inconsistent);
    // The last page has no next one: what is left of the limits.
    let (recorded, findings) = (with(&next, &[(8, "9999")]), with(&next, &[(11, "999")]));
    for (at, entries, found, agrees) in [
        (&recorded, 1, 0, true),
        (&recorded, 2, 0, false),
        (&findings, 1, 1, true),
        (&findings, 1, 2, false),
    ] {
        let mut p = second.clone();
        p.next = None;
        p.file.entries = vec![p.file.entries[0].clone(); entries];
        p.file.findings = vec![p.file.findings[0].clone(); found];
        let want = if agrees {
            Ok(p.clone())
        } else {
            inconsistent.clone()
        };
        assert_eq!(parse(&p, Some(at)), want, "{at} {entries} {found}");
    }
    // Nor does a cursor count more than a file may have.
    for (skip, agrees) in [("1", true), ("2", false)] {
        let text = with(&next, &[(7, skip), (8, "9999")]);
        assert_eq!(PageCursor::parse(&text).is_ok(), agrees, "{text}");
    }
    // The pages that search what is not a ZIP bring no entries.
    let mut long = b"%PDF-1.4 ".to_vec();
    long.resize(3 << 20, b' ');
    let limits = same_as(FileLimits::default(), 1, Duration::ZERO);
    let mut p = page(&mut Cursor::new(&long), long.len() as u64, &limits, None);
    assert!(p.next.is_some());
    p.file.entries = first.file.entries;
    assert_eq!(parse(&p, None), inconsistent);
}

/// A cursor after the last entry of a ZIP, or after the last record of an
/// entry, is not of this file: there is nothing to say of it.
#[test]
fn a_cursor_after_the_last_entry_is_changed() {
    let limits = same_as(FileLimits::default(), 1, Duration::ZERO);
    let inner = stored(&[("in/a", b"4"), ("in/b", b"5")]);
    let zip = stored(&[("a", b"1"), ("b", b"2"), ("c.zip", &inner)]);
    let size = zip.len() as u64;
    let first = page(&mut Cursor::new(&zip), size, &limits, None);
    let at = first.next.expect("a next page");
    let told = |next: &str, skip: &str| {
        let mut f: Vec<&str> = at.split('.').collect();
        (f[6], f[7]) = (next, skip);
        let p = page(&mut Cursor::new(&zip), size, &limits, Some(&f.join(".")));
        (p.file.issues, p.file.entries.len())
    };
    let changed = || (vec![CHANGED.to_string()], 0);
    for (next, skip) in [
        ("4", "0"),
        ("1000", "0"),
        ("18446744073709551615", "0"),
        ("3", "1"),
        ("1", "1"),
        ("2", "3"),
        ("2", "9000"),
    ] {
        assert_eq!(told(next, skip), changed(), "{next} {skip}");
    }
    // The ones that a page gives: the next record, the end.
    assert_eq!(told("1", "0"), (vec![], 1));
    assert_eq!(told("2", "2"), (vec![], 1));
    assert_eq!(told("3", "0"), (vec![], 0));
}

// ------------------------------------------------ very large files

/// A file that is not on a disk: bytes, and runs of zeros.
struct Parts {
    /// Where each part starts.
    parts: Vec<(u64, Result<Vec<u8>, u64>)>,
    len: u64,
    at: u64,
}

impl Parts {
    fn new() -> Parts {
        Parts {
            parts: Vec::new(),
            len: 0,
            at: 0,
        }
    }

    fn push(&mut self, part: Result<Vec<u8>, u64>) {
        let len = match &part {
            Ok(b) => b.len() as u64,
            Err(n) => *n,
        };
        self.parts.push((self.len, part));
        self.len += len;
    }

    /// A ZIP of stored entries of bytes or of so many zeros.
    fn zip(entries: Vec<(String, Result<Vec<u8>, u64>)>) -> Parts {
        let mut out = Parts::new();
        let mut directory = Vec::new();
        let count = entries.len() as u16;
        let mut zeros = std::collections::BTreeMap::new();
        for (name, data) in entries {
            let (crc, size) = match &data {
                Ok(b) => (crc32(b), b.len() as u64),
                Err(n) => (*zeros.entry(*n).or_insert_with(|| crc_of_zeros(*n)), *n),
            };
            let size = u32::try_from(size).unwrap().to_le_bytes();
            let fixed = [
                &[10, 0, 0, 0, 0, 0, 0, 0, 0, 0][..],
                &crc.to_le_bytes(),
                &size,
                &size,
            ]
            .concat();
            let name_len = (name.len() as u16).to_le_bytes();
            let offset = u32::try_from(out.len).unwrap().to_le_bytes();
            out.push(Ok([
                b"PK\x03\x04",
                &fixed[..],
                &name_len,
                &[0, 0],
                name.as_bytes(),
            ]
            .concat()));
            directory.extend(
                [
                    b"PK\x01\x02\x14\0",
                    &fixed[..],
                    &name_len,
                    &[0; 12],
                    &offset,
                    name.as_bytes(),
                ]
                .concat(),
            );
            out.push(data);
        }
        let start = u32::try_from(out.len).unwrap().to_le_bytes();
        let size = (directory.len() as u32).to_le_bytes();
        let count = count.to_le_bytes();
        directory.extend(
            [
                b"PK\x05\x06\0\0\0\0",
                &count[..],
                &count,
                &size,
                &start,
                &[0, 0],
            ]
            .concat(),
        );
        out.push(Ok(directory));
        out
    }
}

fn crc_of_zeros(n: u64) -> u32 {
    let mut table = [0u32; 256];
    for (i, slot) in table.iter_mut().enumerate() {
        *slot = (0..8).fold(i as u32, |c, _| {
            if c & 1 == 1 {
                (c >> 1) ^ 0xEDB8_8320
            } else {
                c >> 1
            }
        });
    }
    !(0..n).fold(!0u32, |c, _| table[(c & 0xff) as usize] ^ (c >> 8))
}

impl Read for Parts {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let i = self.parts.partition_point(|(start, _)| *start <= self.at);
        let Some((start, part)) = i.checked_sub(1).and_then(|i| self.parts.get(i)) else {
            return Ok(0);
        };
        let from = (self.at - start) as usize;
        let n = match part {
            Ok(b) => {
                let b = b.get(from..).unwrap_or_default();
                let n = b.len().min(buf.len());
                buf[..n].copy_from_slice(&b[..n]);
                n
            }
            Err(len) => {
                let n = (*len as usize).saturating_sub(from).min(buf.len());
                buf[..n].fill(0);
                n
            }
        };
        self.at += n as u64;
        Ok(n)
    }
}

impl Seek for Parts {
    fn seek(&mut self, to: SeekFrom) -> std::io::Result<u64> {
        let at = match to {
            SeekFrom::Start(n) => Some(n),
            SeekFrom::End(n) => self.len.checked_add_signed(n),
            SeekFrom::Current(n) => self.at.checked_add_signed(n),
        };
        self.at = at.ok_or(std::io::ErrorKind::InvalidInput)?;
        Ok(self.at)
    }
}

/// How long the first page of an APK takes when it has as many DEX as are
/// read (8 of 64 MiB): they are all read before the page can end. It says the
/// time; what it checks is that the pages end and nothing is left out.
#[test]
#[ignore = "large: run in release"]
fn the_first_page_of_an_apk_with_the_most_dex() {
    const DEX: usize = 64 << 20;
    // As many types as a DEX can have, with names as long as are read in all.
    let names: Vec<String> = (0..65_535)
        .map(|n| format!("Lcom/made/{n:x}/{}/up;", "x".repeat(220)))
        .collect();
    let mut dex = dex::build_dex(&names.iter().map(String::as_str).collect::<Vec<_>>());
    let named = dex.len();
    assert!(named < DEX, "{named}");
    dex.resize(DEX, 0);
    dex[0x20..0x24].copy_from_slice(&(DEX as u32).to_le_bytes()); // file_size
    // What is after the names compresses badly.
    let mut x = 0x9E37_79B9_7F4A_7C15u64;
    for b in dex[named..].as_chunks_mut::<8>().0 {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        *b = (x & 0x7F3F_7F3F_7F3F_7F3F).to_le_bytes();
    }
    let method = SimpleFileOptions::default();
    for (case, method) in [
        (
            "stored",
            method.compression_method(CompressionMethod::Stored),
        ),
        ("deflated", method),
    ] {
        let mut one = ZipWriter::new(Cursor::new(Vec::new()));
        one.start_file("0", method).unwrap();
        one.write_all(&dex).unwrap();
        let mut one = one.finish_into_readable().unwrap();
        let mut all = ZipWriter::new(Cursor::new(Vec::new()));
        all.start_file("AndroidManifest.xml", SimpleFileOptions::default())
            .unwrap();
        all.write_all(&app_manifest(true, vec![])).unwrap();
        for n in 1..=8 {
            let name = match n {
                1 => "classes.dex".to_string(),
                n => format!("classes{n}.dex"),
            };
            let entry = one.by_index_raw(0).unwrap();
            all.raw_copy_file_rename(entry, name).unwrap();
        }
        let bytes = all.finish().unwrap().into_inner();
        let size = bytes.len() as u64;
        let mut file = Cursor::new(&bytes);
        let mut limits = PageLimits::default();
        let began = Instant::now();
        page(&mut file, size, &limits, None);
        println!("8 DEX of 64 MiB, {case}: first page {:?}", began.elapsed());
        // The shortest page: what the DEX alone take.
        limits.page_time = Duration::ZERO;
        let began = Instant::now();
        let first = page(&mut file, size, &limits, None);
        println!("{case}, the shortest: {:?}", began.elapsed());
        assert!(first.file.apk.is_some());
        let (said, pages) = all_pages(&mut file, size, &limits);
        println!("{case}: {pages} pages, {:?}", began.elapsed());
        assert_eq!(said.issues, BTreeSet::new(), "{case}");
        assert_eq!(said.entries.len(), 9, "{case}");
    }
}

/// The last entry of a ZIP of 4 GiB is told, and the result is complete.
#[test]
#[ignore = "large: run in release"]
fn a_zip_of_4_gib_is_read_whole() {
    const MIB: u64 = 1 << 20;
    let bad = b"made up, and looked for".to_vec();
    let want = hex::encode(sha256_reader(&bad[..]).unwrap());
    // 9 999 entries, eight of almost 512 MiB, and the one looked for.
    let mut entries: Vec<(String, Result<Vec<u8>, u64>)> = (0..9_998)
        .map(|n| match n % 1250 {
            7 => (format!("big/{n}.bin"), Err(511 * MIB)),
            _ => (format!("dir/{n}.txt"), Ok(format!("text {n}").into_bytes())),
        })
        .collect();
    entries.push(("dir/last.txt".to_string(), Ok(bad)));
    let mut file = Parts::zip(entries);
    let size = file.len;
    assert!(size > 3900 * MIB && size <= 4096 * MIB, "{size}");
    let limits = PageLimits::default();
    let mut at: Option<String> = None;
    let (mut pages, mut entries, mut found, mut longest) = (0, 0, false, Duration::ZERO);
    let start = Instant::now();
    loop {
        let began = Instant::now();
        let p = page(&mut file, size, &limits, at.as_deref());
        longest = longest.max(began.elapsed());
        assert!(p.file.issues.is_empty(), "{:?}", p.file.issues);
        pages += 1;
        entries += p.file.entries.len();
        found |= p.file.entries.iter().any(|e| e.sha256 == want);
        at = p.next;
        if at.is_none() {
            break;
        }
    }
    println!(
        "4 GiB: {pages} pages, {:?}, the longest {longest:?}",
        start.elapsed()
    );
    assert!(found);
    assert_eq!(entries, 9_999);
}

/// More than 8 GiB inside a file of some MiB: the pages stop there, and the
/// result is not complete.
#[test]
#[ignore = "large: run in release"]
fn the_pages_stop_at_8_gib_uncompressed() {
    // Each MiB has 1/50 that does not compress: under the limit of ratio.
    let mut block = vec![0u8; 1 << 20];
    let mut x = 0x9E37_79B9_7F4A_7C15u64;
    for b in block.iter_mut().take((1 << 20) / 50) {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        *b = x as u8;
    }
    let mut one = ZipWriter::new(Cursor::new(Vec::new()));
    one.start_file("0", SimpleFileOptions::default()).unwrap();
    for _ in 0..1000 {
        one.write_all(&block).unwrap();
    }
    let mut one = one.finish_into_readable().unwrap();
    let mut all = ZipWriter::new(Cursor::new(Vec::new()));
    for n in 0..10 {
        let entry = one.by_index_raw(0).unwrap();
        all.raw_copy_file_rename(entry, n.to_string()).unwrap();
    }
    let bytes = all.finish().unwrap().into_inner();
    let size = bytes.len() as u64;
    let (said, pages) = all_pages(&mut Cursor::new(&bytes), size, &PageLimits::default());
    println!("8 GiB from {size} bytes: {pages} pages");
    assert_eq!(said.issues, ["total".to_string()].into());
    assert_eq!(said.entries.len(), 8);
}
