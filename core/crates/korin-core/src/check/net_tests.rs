// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
//! No text with a listed name in view is ever a good complete result.

use super::*;
use crate::check::gate::tests::{is_good, lists, pasted, qr};
use crate::check::{IssueCode, Level};
use crate::filter::MatchKind;

/// The net of one text, whose only listed name is `listed`.
fn hits(listed: &str, text: &str, code: bool) -> bool {
    Net::of(&[text], code, &|name| name == listed, &mut Clock::endless()).hit
}

// --- Texts that were a good result with the name in them ----------------------------------------

/// Pasted and as a QR code, with an exact entry.
#[test]
fn a_listed_name_in_view_is_never_a_good_result() {
    let listed = lists(
        &["phish.test", "juan.test", "seur-envio.test"],
        MatchKind::Exact,
    );
    let mut good = Vec::new();
    for text in [
        // A hyphen inside a stretch with another dot.
        "Entra en phish.test-Oferta.Corre",
        "phish.test-Oferta.pdf",
        "Compara phish.test-tienda.test hoy",
        "tienda.test-phish.test",
        "https://phish.test-hoy.Gracias",
        "soporte@phish.test-Banco.Gracias",
        "seur-envio.test-x.y",
        "x-seur-envio.test",
        // Another label beside it.
        "Hola.phish.test",
        "Gracias.Phish.test hoy",
        "mail.phish.test",
        // Before the at sign.
        "phish.test_@tienda.test",
        "_phish.test_ana@b.test",
        "phish.test-ana@b.test",
        "_phish.test_@1.2.3.4",
        "phish.test@1.2.3.4",
        "phish.test@tienda.test",
        "phish.test@x",
        "Web:phish.test_@tienda.test",
        "juan.test@correo.test",
        // Line breaks, and other white space.
        "Entra en\nphish\n.test_\nhoy",
        "_phish\n.test_\nGracias",
        "_phish\r\n.test_\r\nGracias",
        "Hola\n_phish\n.test_",
        "p\nh\ni\ns\nh\n.\nt\ne\ns\nt",
        "phish\u{B}.test",
        "_phish\u{2028}.test_",
        "phish\u{A0}.\u{3000}test",
        // In a path.
        "p.ej/phish.test_5G",
        "p.ej/Oferta_phish.test",
        "p.ej/_phish%2Etest_",
        "p.ej/_ph%69sh.test_",
        "https://tienda.test/_phish.test_",
        "https://tienda.test/a.b/phish.test",
        "https://tienda.test/a?u=x_phish.test#b",
        "https://tienda.test/ph%2\n9ish.test/%7\n0hish.test",
        // Read as the Standard maps it.
        "p.ej/_PHISH\u{3002}Test_",
        "p.ej/_ph\u{AD}ish.te\u{200B}st_",
        "p.ej/\u{2460}phish\u{FF0E}test",
        "p.ej/hola\u{200B}\u{FF50}hish.test",
        "p.ej/_phish\u{2024}test_",
    ] {
        for (how, report) in [("pasted", pasted(&listed, text)), ("QR", qr(&listed, text))] {
            if is_good(&report) {
                good.push((how, text));
            }
        }
    }
    assert!(good.is_empty(), "{} good results: {good:#?}", good.len());
}

#[test]
fn a_listed_name_in_any_part_of_a_code_is_never_a_good_result() {
    let listed = lists(&["phish.test"], MatchKind::Exact);
    let card = |line: &str| format!("BEGIN:VCARD\nVERSION:3.0\nFN:Ana\n{line}\nEND:VCARD");
    let mut good = Vec::new();
    for code in [
        "WIFI:S:phish.test_5G;T:WPA;P:clave;;".to_string(),
        "WIFI:S:Casa_phish.test;T:WPA;P:clave;;".to_string(),
        "WIFI:S:_phish%2Etest_;T:WPA;P:clave;;".to_string(),
        "WIFI:S:_phish\u{2024}test_;T:WPA;P:clave;;".to_string(),
        "WIFI:S:casa;T:WPA;P:phish.test_x;;".to_string(),
        "WIFI:S:casa;T:WPA;P:a_ph\\ish.test-x.1;;".to_string(),
        "MECARD:N:Ana;NOTE:WIFI:S:x;P:x_phish.test_;;".to_string(),
        "geo:1,2?q=1,2(Bar_phish.test_1)".to_string(),
        "geo:1,2?q=Bar%5Fphish%252Etest".to_string(),
        "SMSTO:600111222:mail.phish.test".to_string(),
        "sms:600111222?body=mail.phish.test".to_string(),
        card("phish.test.URL:https://tienda.test"),
        card("NOTE:Hola\\nmail.phish.test"),
        card("NOTE:mail.phi\n sh.test"),
        card("NOTE;ENCODING=QUOTED-PRINTABLE:mail=2Ephi=\nsh=2Etest"),
        card("PHOTO;ENCODING=b:AAAA/phi\n sh.test"),
    ] {
        if is_good(&qr(&listed, &code)) {
            good.push(code);
        }
    }
    assert!(good.is_empty(), "{} good results: {good:#?}", good.len());
}

/// The doubt is one of the whole report. Neither the name nor the password is said.
#[test]
fn the_net_only_adds_a_doubt() {
    let listed = lists(&["phish.test"], MatchKind::Exact);
    let report = pasted(&listed, "Entra en phish.test-Oferta.Corre");
    assert_eq!(
        (report.level, report.complete(), report.issues.as_slice()),
        (Level::Unchecked, false, [IssueCode::Unparsable].as_slice())
    );
    assert!(report.items.is_empty(), "{report:#?}");
    let report = qr(&listed, "WIFI:S:casa;T:WPA;P:x-phish.test-5.G;;");
    assert_eq!(report.issues, [IssueCode::WifiPasswordHoldsAddress]);
    for shown in [report.to_json(), format!("{report:?}")] {
        assert!(!shown.contains("phish"), "{shown}");
    }
    // A name that a card already says is dangerous is no doubt.
    let suffix = lists(&["phish.test"], MatchKind::Suffix);
    for text in ["https://phish.test/a", "https://mi-tienda.phish.test/a"] {
        let report = pasted(&suffix, text);
        assert_eq!(
            (report.level, report.complete()),
            (Level::Danger, true),
            "{text}"
        );
    }
    let report = pasted(&suffix, "https://phish.test/otro.test");
    assert!(report.complete());
}

// --- What is in view -----------------------------------------------------------------------------

#[test]
fn what_is_in_view() {
    for (listed, text) in [
        ("phish.test", "phish.test"),
        ("phish.test", "\u{F1}phish.test\u{4E2D}"),
        ("phish.test", "a\nphish.test\nb"),
        ("phish.test", "a\u{AD}phish.test\u{200B}b"),
        ("phish.test", "\u{AA}\u{FF50}hish.test\u{2122}"),
        ("a-b.c_d.test", "x-A-b.c_D.Test-x"),
        ("a1.b2.test", "0.a1.b2.test.0"),
        ("phish.test", "a%2Dphish.test%2Da"),
        ("\u{F1}andu.test", "XN--andu-FQA.test"),
        // In its Unicode form, composed or not.
        ("\u{F1}andu.test", "x_\u{F1}andu.test_x"),
        ("\u{F1}andu.test", "1\u{D1}ANDU\u{3002}test1"),
        ("\u{F1}andu.test", "Mira:n\u{303}andu.test"),
        ("\u{F1}andu.test", "\u{24B6}\u{F1}andu.test\u{1F449}"),
        ("\u{2764}.test", "-\u{2764}.test\u{2764}"),
        ("\u{5D0}\u{5D1}.test", "/\u{5D0}\u{5D1}.test/"),
        (
            "\u{646}\u{627}\u{645}\u{647}\u{200C}\u{627}\u{6CC}.test",
            "/\u{646}\u{627}\u{645}\u{647}\u{200C}\u{627}\u{6CC}.test/",
        ),
    ] {
        let listed = parse_host(listed).expect("a host").ascii;
        assert!(hits(&listed, text, false), "{listed} in {text:?}");
        assert!(hits(&listed, text, true), "{listed} in {text:?}");
    }
    for text in [
        "Hola\\nphish.test",
        "-\\phish\\.te\\st",
        "=20phish=2Ete=\r\nst=20",
        "a.phi\r\n sh.test",
        "a.phi\n\tsh=2Etest",
    ] {
        assert!(hits("phish.test", text, true), "{text:?}");
        assert!(!hits("phish.test", text, false), "{text:?}");
    }
}

#[test]
fn what_is_not_in_view() {
    for text in [
        "xphish.test",
        "phish.testx",
        "1phish.test",
        "phish.test1",
        "phish .test",
        "phish. test",
        "phish. \ntest",
        "tset.hsihp",
        "ph\u{456}sh.test",
        "phish..test",
        "phish-.test",
        "phishtest",
        "test.phish",
        "phish%252Etest",
    ] {
        assert!(!hits("phish.test", text, true), "{text:?}");
    }
    // A letter beside a name that is not ASCII.
    let listed = parse_host("\u{F1}andu.test").expect("a host").ascii;
    assert!(!hits(&listed, "\u{4E2D}\u{F1}andu.test", true));
    assert!(!hits(&listed, "a\u{F1}andu.test", true));
}

// --- Bounds ---------------------------------------------------------------------------------------

#[test]
fn too_much_to_ask_is_not_complete() {
    let clean = lists(&[], MatchKind::Exact);
    let long = "a.".repeat(30_000);
    assert!(Net::of(&[&long], false, &|_| false, &mut Clock::endless()).over);
    let report = pasted(&clean, &long);
    assert!(!report.complete() && report.issues.contains(&IssueCode::TooManyItems));
    let mut late = Clock::until(std::time::Instant::now());
    assert!(Net::of(&[&long], false, &|_| false, &mut late).late);
    // A long ordinary message is well inside.
    let message =
        "Pedido 12.345 de 1.250,50\u{20AC} en www.mi-tienda.test/a.b, llega el 22.12.2026.\n";
    let message = message.repeat(65_536 / message.len());
    let net = Net::of(&[&message], false, &|_| false, &mut Clock::endless());
    assert!(
        !net.over && net.left > BUDGET_BYTES / 3,
        "{} left",
        net.left
    );
}
