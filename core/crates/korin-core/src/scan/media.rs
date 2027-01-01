// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
//! The closed list of pictures, video, sound and fonts told by signature:
//! the large files whose insides are not read, only their hash (the pages of
//! `scan::pages`). A signature proves nothing about the rest of the file, so
//! such a file is never a complete result: it carries `hash_only_format`.
//!
//! Each signature is checked with the field next to it. Whatever is not here,
//! or does not match whole, is an unknown format, which is read.

use std::io::{self, Read, Seek, SeekFrom};

use super::archive::reader_has_end_record;
use super::file::{FileFormat, HEAD_LEN};

/// The brands (`ftyp`) of ISO media files, by what they hold.
const IMAGE_BRANDS: [&[u8; 4]; 10] = [
    b"heic", b"heix", b"heim", b"heis", b"hevc", b"hevx", b"mif1", b"msf1", b"avif", b"avis",
];
const SOUND_BRANDS: [&[u8; 4]; 4] = [b"M4A ", b"M4B ", b"M4P ", b"F4A "];
const VIDEO_BRANDS: [&[u8; 4]; 26] = [
    b"isom", b"iso2", b"iso3", b"iso4", b"iso5", b"iso6", b"iso7", b"iso8", b"iso9", b"mp41",
    b"mp42", b"avc1", b"hvc1", b"qt  ", b"M4V ", b"M4VH", b"M4VP", b"f4v ", b"F4V ", b"dash",
    b"MSNV", b"XAVC", b"3gp4", b"3gp5", b"3gp6", b"3g2a",
];
/// The identifier of an ASF file (WMV and WMA).
const ASF: &[u8] = b"\x30\x26\xb2\x75\x8e\x66\xcf\x11\xa6\xd9\x00\xaa\x00\x62\xce\x6c";

/// The picture, video, sound or font that `head` (the first bytes of a file)
/// starts like; `None`: none of this list.
pub fn media_format(head: &[u8]) -> Option<FileFormat> {
    if is_image(head) {
        Some(FileFormat::Image)
    } else if is_video(head) {
        Some(FileFormat::Video)
    } else if is_sound(head) {
        Some(FileFormat::Sound)
    } else if is_font(head) {
        Some(FileFormat::Font)
    } else {
        None
    }
}

/// [`media_format`] of the first `size` bytes of `r`, unless a ZIP reader may
/// open them from their end: then they are read as what is inside.
///
/// # Errors
///
/// What `r` gives: not known to be one.
pub fn media_without_zip<R: Read + Seek + ?Sized>(
    r: &mut R,
    size: u64,
) -> io::Result<Option<FileFormat>> {
    let mut head = Vec::new();
    r.seek(SeekFrom::Start(0))?;
    (&mut *r).take(HEAD_LEN.min(size)).read_to_end(&mut head)?;
    let Some(format) = media_format(&head) else {
        return Ok(None);
    };
    Ok((!reader_has_end_record(r, size)?).then_some(format))
}

fn has(h: &[u8], at: usize, want: &[u8]) -> bool {
    h.get(at..).is_some_and(|b| b.starts_with(want))
}

fn be32(h: &[u8], at: usize) -> Option<u32> {
    let b = h.get(at..at.checked_add(4)?)?;
    Some(u32::from_be_bytes(b.try_into().ok()?))
}

/// The brand of an ISO media file: its first box is a `ftyp` of a size it can
/// have.
fn brand(h: &[u8]) -> Option<&[u8]> {
    let size = be32(h, 0)?;
    (has(h, 4, b"ftyp") && (16..=4096).contains(&size) && size % 4 == 0)
        .then(|| h.get(8..12))
        .flatten()
}

fn is_brand(h: &[u8], of: &[&[u8; 4]]) -> bool {
    brand(h).is_some_and(|b| of.iter().any(|w| b == *w))
}

fn is_riff(h: &[u8], kind: &[u8]) -> bool {
    has(h, 0, b"RIFF") && has(h, 8, kind)
}

fn is_image(h: &[u8]) -> bool {
    let jpeg = has(h, 0, b"\xff\xd8\xff")
        && matches!(
            h.get(3),
            Some(0xc0 | 0xc2 | 0xc4 | 0xdb | 0xe0..=0xef | 0xfe)
        );
    let tiff = (has(h, 0, b"II*\0") && h.get(4..8).is_some_and(|o| o != [0; 4]))
        || (has(h, 0, b"MM\0*") && be32(h, 4).is_some_and(|o| o >= 8))
        || has(h, 0, b"II+\0\x08\0\0\0")
        || has(h, 0, b"MM\0+\0\x08\0\0");
    jpeg || tiff
        || has(h, 0, b"\x89PNG\r\n\x1a\n\0\0\0\x0dIHDR")
        || has(h, 0, b"GIF87a")
        || has(h, 0, b"GIF89a")
        || is_riff(h, b"WEBPVP8")
        || is_brand(h, &IMAGE_BRANDS)
}

fn is_video(h: &[u8]) -> bool {
    // EBML (Matroska and WebM), with its kind in its header.
    let ebml = has(h, 0, b"\x1a\x45\xdf\xa3")
        && h[..h.len().min(64)]
            .windows(11)
            .any(|w| w.starts_with(b"\x42\x82\x84webm") || w == b"\x42\x82\x88matroska");
    // A transport stream: its mark in each of its first packets, with or
    // without the four bytes of time before them.
    let stream = |from: usize, step: usize| {
        (0..8).all(|i| h.get(from + i * step) == Some(&0x47))
            && h.get(from + 3).is_some_and(|b| b & 0x30 != 0)
    };
    let program = has(h, 0, b"\0\0\x01\xba")
        && h.get(4)
            .is_some_and(|b| b & 0xc4 == 0x44 || b & 0xf1 == 0x21);
    let flash =
        has(h, 0, b"FLV\x01") && matches!(h.get(4), Some(1 | 4 | 5)) && be32(h, 5) == Some(9);
    ebml || stream(0, 188)
        || stream(4, 192)
        || program
        || flash
        || has(h, 0, ASF)
        || is_riff(h, b"AVI LIST")
        || is_brand(h, &VIDEO_BRANDS)
}

fn is_sound(h: &[u8]) -> bool {
    // ID3: versions 2 to 4, and a size of four bytes of seven bits.
    let id3 = has(h, 0, b"ID3")
        && matches!(h.get(3), Some(2..=4))
        && h.get(4) != Some(&0xff)
        && h.get(6..10).is_some_and(|s| s.iter().all(|b| *b < 0x80));
    let wave = [&b"RIFF"[..], b"RF64", b"BW64"]
        .iter()
        .any(|m| has(h, 0, m))
        && has(h, 8, b"WAVE");
    let aiff = has(h, 0, b"FORM") && (has(h, 8, b"AIFF") || has(h, 8, b"AIFC"));
    let flac = has(h, 0, b"fLaC") && matches!(h.get(4), Some(0 | 0x80)) && has(h, 5, b"\0\0\x22");
    id3 || wave
        || aiff
        || flac
        || has(h, 0, b"OggS\0\x02")
        || has(h, 0, b"#!AMR\n")
        || has(h, 0, b"#!AMR-WB\n")
        || has(h, 0, b"caff\0\x01\0\0")
        || is_brand(h, &SOUND_BRANDS)
}

fn is_font(h: &[u8]) -> bool {
    let kind = |at: usize| {
        [&b"\0\x01\0\0"[..], b"OTTO", b"true"]
            .iter()
            .any(|m| has(h, at, m))
    };
    // The table count, and the search field that follows from it.
    let plain = || {
        let count = h.get(4..6).map(|b| u16::from_be_bytes([b[0], b[1]]));
        let range = h.get(6..8).map(|b| u16::from_be_bytes([b[0], b[1]]));
        count.is_some_and(|n| (1..=128).contains(&n) && range == Some(16 << n.ilog2()))
    };
    let many = has(h, 0, b"ttcf\0")
        && matches!(h.get(5), Some(1 | 2))
        && be32(h, 8).is_some_and(|n| (1..=1024).contains(&n));
    let web = (has(h, 0, b"wOFF") || has(h, 0, b"wOF2")) && (kind(4) || has(h, 4, b"ttcf"));
    (kind(0) && plain()) || many || web
}
