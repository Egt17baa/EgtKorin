// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
//! `scan::names`: the rule on a file's own name (spec 5b §5.3, N20).
use korin_core::scan::{MAX_NAME_BYTES, NameFindings, name_findings};

const NONE: NameFindings = NameFindings {
    double_extension: false,
    direction_controls: false,
    unread: false,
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

/// Audit F3 / CORE-P25, review I3: the whole name is read (up to 12 288
/// bytes, what the 4096 UTF-16 units the app sends take at most): what
/// decides the rules, the end of the name, is never cut off.
#[test]
fn whole_name_is_checked() {
    let late = format!("{}\u{202E}gpj.exe", "a".repeat(300));
    assert!(name_findings(&late).direction_controls);
    let long = format!("{}factura.pdf.apk", "a".repeat(250));
    assert!(name_findings(&long).double_extension);
    let long = format!("{}.pdf.apk", "a".repeat(3000));
    let f = name_findings(&long);
    assert!(f.double_extension && !f.unread);
    // 4096 UTF-16 units of the widest chars still fit.
    let wide = format!("{}.pdf.apk", "\u{FFFD}".repeat(4088));
    assert_eq!(wide.encode_utf16().count(), 4096);
    assert!(wide.len() <= MAX_NAME_BYTES);
    let f = name_findings(&wide);
    assert!(f.double_extension && !f.unread);
    // Multi-byte chars at any cut never panic.
    for pad in MAX_NAME_BYTES - 11..MAX_NAME_BYTES + 4 {
        let s = format!("{}{}", "a".repeat(pad), "日本語\u{202E}");
        let _ = name_findings(&s);
    }
}

/// Past [`MAX_NAME_BYTES`] the head and the last 255 bytes are still checked, and
/// the part in between, not read, is reported (`unread`): never a complete
/// "no finding".
#[test]
fn unread_middle_is_reported() {
    assert_eq!(MAX_NAME_BYTES, 3 * 4096);
    let long = format!("{}.pdf.apk", "a".repeat(MAX_NAME_BYTES + 900));
    let f = name_findings(&long);
    assert!(f.double_extension && f.unread, "{f:?}");
    let half = MAX_NAME_BYTES / 2 + 400;
    let mid = format!("{}\u{202E}{}", "a".repeat(half), "b".repeat(half));
    let f = name_findings(&mid);
    assert!(f.unread && !f.double_extension);
    assert!(!name_findings(&"a".repeat(MAX_NAME_BYTES)).unread);
    assert!(name_findings(&"a".repeat(MAX_NAME_BYTES + 1)).unread);
}

/// CORE-P25: white space (any Unicode space, and the invisible U+200B,
/// U+FEFF, U+2060) and dots padding either extension do not hide a double
/// extension.
#[test]
fn padded_double_extension_detected() {
    for n in [
        "factura.pdf .apk",
        "factura.pdf      .apk",
        "factura.pdf\u{2003}\u{2003}.apk",
        "factura.pdf\u{00A0}.apk",
        "factura.pdf\u{3000}.apk",
        "factura.pdf\u{200B}.apk",
        "factura.pdf\u{FEFF}.apk",
        "factura.pdf\u{2060}.apk",
        "factura.pdf..apk",
        "factura.pdf. .apk",
        "factura.pdf.apk.",
        "factura.pdf.apk ",
        "factura.pdf.apk\u{2003}.",
        "factura. pdf.apk",
    ] {
        assert!(name_findings(n).double_extension, "{n:?}");
    }
    for n in [
        "factura .apk",
        "factura.apk.",
        "a.b .apk",
        ". .apk",
        "..apk",
    ] {
        assert!(!name_findings(n).double_extension, "{n:?}");
    }
}

/// The characters that no text view draws, and the letters that show as blank, are padding too, at
/// either side of either extension.
#[test]
fn undrawn_characters_do_not_hide_a_double_extension() {
    let undrawn = [
        '\u{00AD}',
        '\u{034F}',
        '\u{061C}',
        '\u{115F}',
        '\u{1160}',
        '\u{17B4}',
        '\u{180E}',
        '\u{200C}',
        '\u{200D}',
        '\u{200E}',
        '\u{2061}',
        '\u{2064}',
        '\u{206F}',
        '\u{3164}',
        '\u{FE0F}',
        '\u{FFA0}',
        '\u{1D173}',
        '\u{E0020}',
        '\u{E0100}',
    ];
    for c in undrawn {
        for n in [
            format!("factura.pdf{c}.apk"),
            format!("factura.{c}pdf.apk"),
            format!("factura.pdf.{c}apk"),
            format!("factura.pdf.apk{c}"),
            format!("factura.pdf {c}{c} .apk{c}."),
        ] {
            assert!(name_findings(&n).double_extension, "{n:?}");
        }
        for n in [
            format!("factura{c}.apk"),
            format!("factura.pdf{c}"),
            format!("{c}.apk"),
            format!("pdf{c}.apk"),
            format!("informe.final{c}.apk"),
        ] {
            assert!(!name_findings(&n).double_extension, "{n:?}");
        }
    }
}

/// The document extension is read as it shows: with letters of another script or width, or with a
/// character that is not drawn inside. The executable one is what the system reads, so it is not.
#[test]
fn a_document_extension_is_read_as_it_shows() {
    for n in [
        "factura.\u{0440}df.apk",
        "factura.\u{0420}DF.apk",
        "factura.\u{FF50}\u{FF44}\u{FF46}.apk",
        "factura.d\u{043E}\u{0441}.exe",
        "foto.j\u{0440}g\u{3164}.apk",
        "cancion.m\u{0440}3.apk",
        "factura.p\u{200D}df.apk",
    ] {
        assert!(name_findings(n).double_extension, "{n:?}");
    }
    for n in [
        "factura.\u{0440}df",
        "\u{0440}df.apk",
        "informe.\u{0444}\u{0438}\u{043D}.apk",
        "informe.versión.apk",
        "日本.語.apk",
        "factura.pdf.\u{0430}pk",
        "factura.pdf.ap\u{200D}k",
    ] {
        assert!(!name_findings(n).double_extension, "{n:?}");
    }
}
