// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
//! `scan::media`: the closed list of pictures, video, sound and fonts, by
//! signature. Every file here is fabricated by the test.
use std::io::{Cursor, Write};

use korin_core::scan::{FileFormat, media_format, media_without_zip};
use zip::ZipWriter;
use zip::write::SimpleFileOptions;

/// `len` bytes that start with `start`, and have `more` at its offsets.
fn head(start: &[u8], more: &[(usize, &[u8])]) -> Vec<u8> {
    let mut b = vec![0x11; 4096];
    b[..start.len()].copy_from_slice(start);
    for (at, v) in more {
        b[*at..at + v.len()].copy_from_slice(v);
    }
    b
}

fn iso(brand: &[u8; 4]) -> Vec<u8> {
    head(b"\0\0\0\x18ftyp", &[(8, brand)])
}

/// A file of each signature.
fn known() -> Vec<(&'static str, Vec<u8>, FileFormat)> {
    use FileFormat::{Font, Image, Sound, Video};
    let packets = |from: usize, step: usize| {
        let mut b = vec![0x10u8; 4096];
        (0..21).for_each(|i| b[from + i * step] = 0x47);
        b
    };
    let wave = |m: &[u8]| head(m, &[(4, b"\x24\0\0\0WAVEfmt ")]);
    vec![
        ("jpeg", head(b"\xff\xd8\xff\xe1", &[]), Image),
        ("png", head(b"\x89PNG\r\n\x1a\n\0\0\0\x0dIHDR", &[]), Image),
        ("gif", head(b"GIF89a", &[]), Image),
        ("webp", head(b"RIFF\x24\0\0\0WEBPVP8 ", &[]), Image),
        ("tiff", head(b"II*\0\x08\0\0\0", &[]), Image),
        ("tiff, other order", head(b"MM\0*\0\0\0\x08", &[]), Image),
        ("big tiff", head(b"II+\0\x08\0\0\0", &[]), Image),
        ("heic", iso(b"heic"), Image),
        ("avif", iso(b"avif"), Image),
        ("mp4", iso(b"isom"), Video),
        ("mov", iso(b"qt  "), Video),
        ("3gp", iso(b"3gp4"), Video),
        (
            "webm",
            head(b"\x1a\x45\xdf\xa3\x9f\x42\x82\x84webm\x42\x87", &[]),
            Video,
        ),
        (
            "mkv",
            head(b"\x1a\x45\xdf\xa3\xa3\x42\x82\x88matroska", &[]),
            Video,
        ),
        ("avi", head(b"RIFF\x24\0\0\0AVI LIST", &[]), Video),
        ("ts", packets(0, 188), Video),
        ("m2ts", packets(4, 192), Video),
        ("mpg", head(b"\0\0\x01\xba\x44", &[]), Video),
        (
            "wmv",
            head(
                b"\x30\x26\xb2\x75\x8e\x66\xcf\x11\xa6\xd9\x00\xaa\x00\x62\xce\x6c",
                &[],
            ),
            Video,
        ),
        ("flv", head(b"FLV\x01\x05\0\0\0\x09", &[]), Video),
        ("mp3", head(b"ID3\x04\0\0\0\0\x02\x01", &[]), Sound),
        ("wav", wave(b"RIFF"), Sound),
        ("rf64", wave(b"RF64"), Sound),
        ("aiff", head(b"FORM\0\0\0\x24AIFF", &[]), Sound),
        ("flac", head(b"fLaC\0\0\0\x22", &[]), Sound),
        ("ogg", head(b"OggS\0\x02", &[]), Sound),
        ("amr", head(b"#!AMR\n", &[]), Sound),
        ("caf", head(b"caff\0\x01\0\0", &[]), Sound),
        ("m4a", iso(b"M4A "), Sound),
        ("ttf", head(b"\0\x01\0\0\0\x0c\0\x80", &[]), Font),
        ("otf", head(b"OTTO\0\x0c\0\x80", &[]), Font),
        ("ttc", head(b"ttcf\0\x01\0\0\0\0\0\x02", &[]), Font),
        ("woff", head(b"wOFF\0\x01\0\0", &[]), Font),
        ("woff2", head(b"wOF2OTTO", &[]), Font),
    ]
}

#[test]
fn each_signature_is_its_format() {
    for (name, bytes, want) in known() {
        assert_eq!(media_format(&bytes), Some(want), "{name}");
        let size = bytes.len() as u64;
        let got = media_without_zip(&mut Cursor::new(&bytes), size).unwrap();
        assert_eq!(got, Some(want), "{name}");
    }
}

/// The other marks of the same formats.
#[test]
fn each_other_mark_is_its_format() {
    use FileFormat::{Font, Image, Sound, Video};
    let brands = |list: &[&[u8; 4]], want: FileFormat| {
        for b in list {
            let name = String::from_utf8_lossy(*b).into_owned();
            assert_eq!(media_format(&iso(b)), Some(want), "{name}");
        }
    };
    let image: [&[u8; 4]; 10] = [
        b"heic", b"heix", b"heim", b"heis", b"hevc", b"hevx", b"mif1", b"msf1", b"avif", b"avis",
    ];
    let video: [&[u8; 4]; 26] = [
        b"isom", b"iso2", b"iso3", b"iso4", b"iso5", b"iso6", b"iso7", b"iso8", b"iso9", b"mp41",
        b"mp42", b"avc1", b"hvc1", b"qt  ", b"M4V ", b"M4VH", b"M4VP", b"f4v ", b"F4V ", b"dash",
        b"MSNV", b"XAVC", b"3gp4", b"3gp5", b"3gp6", b"3g2a",
    ];
    let sound: [&[u8; 4]; 4] = [b"M4A ", b"M4B ", b"M4P ", b"F4A "];
    brands(&image, Image);
    brands(&video, Video);
    brands(&sound, Sound);
    for (name, bytes, want) in [
        ("gif 87", head(b"GIF87a", &[]), Image),
        (
            "big tiff, other order",
            head(b"MM\0+\0\x08\0\0", &[]),
            Image,
        ),
        ("mpg 1", head(b"\0\0\x01\xba\x21", &[]), Video),
        ("bw64", head(b"BW64\x24\0\0\0WAVE", &[]), Sound),
        ("aifc", head(b"FORM\0\0\0\x24AIFC", &[]), Sound),
        ("amr wide", head(b"#!AMR-WB\n", &[]), Sound),
        ("flac, one block", head(b"fLaC\x80\0\0\x22", &[]), Sound),
        ("ttf, other mark", head(b"true\0\x0c\0\x80", &[]), Font),
        ("woff2 of many", head(b"wOF2ttcf", &[]), Font),
    ] {
        assert_eq!(media_format(&bytes), Some(want), "{name}");
    }
}

/// With the first byte of its mark changed none of them is on the list, whatever the
/// rest says.
#[test]
fn a_signature_with_another_first_byte_is_none() {
    for (name, mut bytes, _) in known() {
        // Four bytes of time come before each packet of an m2ts.
        bytes[if name == "m2ts" { 4 } else { 0 }] ^= 0x80;
        assert_eq!(media_format(&bytes), None, "{name}");
    }
}

/// A file cut inside what its signature needs is not one: nothing of it is
/// taken for granted, and nothing panics.
#[test]
fn a_signature_cut_short_is_none() {
    for (name, bytes, _) in known() {
        for n in 0..4 {
            assert_eq!(media_format(&bytes[..n]), None, "{name} {n}");
        }
        for n in 0..bytes.len().min(2000) {
            let _ = media_format(&bytes[..n]);
        }
    }
}

#[test]
fn what_only_starts_alike_is_none() {
    for (name, bytes) in [
        ("text", head(b"GIF8 is not enough", &[])),
        ("text of ID3", head(b"ID3 tags are", &[])),
        ("another brand", iso(b"abcd")),
        ("a ftyp of no size", head(b"\0\0\0\0ftypisom", &[])),
        ("a wave of nothing", head(b"RIFF\x24\0\0\0nope", &[])),
        ("bytes of a font", head(b"\0\x01\0\0\0\x0c\0\x81", &[])),
        ("a font of no tables", head(b"\0\x01\0\0\0\0\0\x10", &[])),
        ("a web font of what", head(b"wOFFMZ\0\0", &[])),
        ("EBML of something", head(b"\x1a\x45\xdf\xa3", &[])),
        ("one packet", head(b"\x47\x40\x11\x10", &[])),
        ("a picture of no marker", head(b"\xff\xd8\xff\0", &[])),
        ("a box of another name", head(b"\0\0\0\x18moovisom", &[])),
        ("another form", head(b"FORM\0\0\0\x24ILBM", &[])),
        ("fLaC in a text", head(b"fLaC\0abc", &[])),
        (
            "FLV with another header",
            head(b"FLV\x01\x05\0\0\0\x0a", &[]),
        ),
        ("an archive", head(b"PK\x03\x04", &[])),
        ("a program", head(b"\x7fELF", &[])),
        ("a document", head(b"%PDF-1.7", &[])),
        ("nothing", Vec::new()),
    ] {
        assert_eq!(media_format(&bytes), None, "{name}");
    }
}

/// A video that ends as a ZIP is what is inside: not one of the list.
#[test]
fn one_that_ends_as_a_zip_is_none() {
    let mut w = ZipWriter::new(Cursor::new(Vec::new()));
    w.start_file("a.txt", SimpleFileOptions::default()).unwrap();
    w.write_all(b"made up").unwrap();
    let zip = w.finish().unwrap().into_inner();
    for (name, bytes, _) in known() {
        let mut both = bytes.clone();
        both.extend_from_slice(&zip);
        let size = both.len() as u64;
        let got = media_without_zip(&mut Cursor::new(&both), size).unwrap();
        assert_eq!(got, None, "{name}");
    }
}

/// A source that ends before its size is not known to be one.
#[test]
fn one_that_cannot_be_read_is_an_error() {
    let bytes = iso(b"isom");
    assert!(media_without_zip(&mut Cursor::new(&bytes), 1 << 30).is_err());
}
