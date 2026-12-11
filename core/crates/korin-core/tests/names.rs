// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
//! `scan::names`: the rule on a file's own name (spec 5b §5.3, N20).
use korin_core::scan::{NameFindings, name_findings};

const NONE: NameFindings = NameFindings {
    double_extension: false,
    direction_controls: false,
};

#[test]
fn rlo_name_is_misleading() {
    // «factura\u{202E}fdp.apk» shows as «factura.apk.pdf».
    let f = name_findings("factura\u{202E}fdp.apk");
    assert!(f.direction_controls);
    assert!(!f.double_extension);
    for c in '\u{202A}'..='\u{202E}' {
        assert!(
            name_findings(&format!("a{c}b.txt")).direction_controls,
            "{c:?}"
        );
    }
}

#[test]
fn isolate_controls_are_misleading() {
    for c in '\u{2066}'..='\u{2069}' {
        assert!(
            name_findings(&format!("a{c}b.txt")).direction_controls,
            "{c:?}"
        );
    }
    // Neighbours of the two ranges are not direction controls.
    for c in ['\u{2029}', '\u{202F}', '\u{2065}', '\u{206A}', '\u{200F}'] {
        assert!(
            !name_findings(&format!("a{c}b.txt")).direction_controls,
            "{c:?}"
        );
    }
}

#[test]
fn double_extension_still_detected() {
    let f = name_findings("factura.pdf.apk");
    assert!(f.double_extension);
    assert!(!f.direction_controls);
    assert!(name_findings("FOTO.JPG.EXE").double_extension);
    let both = name_findings("x\u{2067}.pdf.apk");
    assert!(both.double_extension && both.direction_controls);
}

#[test]
fn plain_names_have_no_findings() {
    for n in [
        "",
        "factura.pdf",
        "app.apk",
        "archive.tar.gz",
        "notes.txt.bak",
        "árbol ñ 日本.docx",
        "a\u{200E}b.txt",
    ] {
        assert_eq!(name_findings(n), NONE, "{n:?}");
    }
}

#[test]
fn only_first_255_bytes_checked() {
    // A control after the first 255 bytes is not seen.
    let late = format!("{}\u{202E}gpj.exe", "a".repeat(255));
    assert_eq!(name_findings(&late), NONE);
    // One starting at byte 254 straddles the cut: the cut falls back to the
    // char boundary before it, so it is not seen either.
    let straddle = format!("{}\u{202E}", "a".repeat(254));
    assert_eq!(name_findings(&straddle), NONE);
    // Ending exactly at byte 255 it is seen.
    let edge = format!("{}\u{202E}", "a".repeat(252));
    assert_eq!(edge.len(), 255);
    assert!(name_findings(&edge).direction_controls);
    // The double extension of a name longer than 255 bytes is past the cut.
    let long = format!("{}.pdf.apk", "a".repeat(300));
    assert_eq!(name_findings(&long), NONE);
    let fits = format!("{}.pdf.apk", "a".repeat(255 - 8));
    assert_eq!(fits.len(), 255);
    assert!(name_findings(&fits).double_extension);
    // Multi-byte chars at the cut never panic.
    for pad in 250..258 {
        let s = format!("{}{}", "a".repeat(pad), "日本語\u{202E}");
        let _ = name_findings(&s);
    }
}
