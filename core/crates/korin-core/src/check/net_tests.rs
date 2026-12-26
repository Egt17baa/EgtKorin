// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
//! No text with a listed name in view is ever a good complete result.

use super::*;
use crate::check::doubts::Doubts;
use crate::check::form::tests::qr_form;
use crate::check::gate::tests::{
    PLAIN, in_parallel, is_good, lists, lists_of, lists_without, pasted, qr,
};
use crate::check::gate::{Complete, Gate};
use crate::check::{CheckLists, IssueCode, Level};
use crate::filter::MatchKind;

/// The net of `texts`, nothing hidden and nothing said by a card.
fn net_of(texts: &[&str], code: bool, is_listed: &dyn Fn(&str) -> bool, clock: &mut Clock) -> Net {
    let texts = Texts {
        read: texts.to_vec(),
        hidden: Vec::new(),
        code,
    };
    let is_said = &|_: &str| false;
    let lists = Lists {
        is_listed,
        is_said,
        is_spared: &|_, _| false,
    };
    Net::of(&texts, &lists, clock)
}

/// The net of one text, whose only listed name is `listed`.
fn hits(listed: &str, text: &str, code: bool) -> bool {
    net_of(&[text], code, &|name| name == listed, &mut Clock::endless()).hit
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

/// A reader decodes, and the one that opens what it found decodes again.
#[test]
fn a_listed_name_decoded_more_than_once_is_never_a_good_result() {
    let punycode = parse_host("\u{F1}andu.test").expect("a host").ascii;
    let listed = lists(&["phish.test", &punycode], MatchKind::Exact);
    let mut good = Vec::new();
    for text in [
        "https://a.test/?text=https%3A%2F%2Fph%2569sh.test",
        "https://a.test/r?u=https%3A%2F%2Fph%2569sh.test",
        "https://a.test/?text=phish%252Etest",
        "https://a.test/?text=ph%25252569sh%2Etest",
        // The side is what is written, not what it is read as.
        "https://a.test/?text=phish\u{FF0E}test\u{2122}",
        "https://a.test/?text=\u{2460}phish\u{FF0E}test",
        "https://a.test/?text=Hola%E2%80%8Bphi%C2%ADsh.test",
        "https://a.test/?text=\u{2460}phi%25C2%25ADsh\u{FF0E}test\u{2122}",
        // A letter and its mark.
        "https://a.test/?text=n\u{303}andu.test",
        "https://a.test/?text=https%3A%2F%2Fn%CC%83andu.test",
        "https://a.test/?text=n%25CC%2583andu.test\u{2122}",
        // A break inside an escape.
        "https://a.test/?text=%7\n0hish.test\u{E9}",
        "https://a.test/?text=%2\r\n5\t70hish.test\u{E9}",
        // A break between two escapes of one character.
        "https://a.test/?text=phish%25E3\n%2580%2582test",
        "https://a.test/?text=phish%25E3\r\n%2580\t%2582test",
        "https://a.test/?text=p%25F0\t%259D\n%2592\r%25BDish.test",
        // A break inside an escape, and one that cuts a letter in two after the name.
        "https://a.test/?text=1%C3%B1and%7\n5.test%C3\n%A9",
    ] {
        for (how, report) in [("pasted", pasted(&listed, text)), ("QR", qr(&listed, text))] {
            if is_good(&report) {
                good.push((how, text));
            }
        }
    }
    for code in [
        "WIFI:T:WPA;S:n\u{303}andu.test_;P:x;;",
        "WIFI:T:WPA;S:x_phi%25\\73h.test_;P:x;;",
        "WIFI:T:WPA;S:casa;P:x_phi\\%2573h.test_;;",
        "https://a.test/?text=ph=2569sh=252Etest",
        "https://a.test/?text=Hola\\nph%2569sh.test",
        "https://a.test/?text=phish=E3\n=80=82test",
        "WIFI:S:x_phi=3D\n73h.test_;T:WPA;P:x;;",
        // A soft break, and one inside an escape.
        "https://a.test/?text=phi=\nsh=2\nEtest",
    ] {
        if is_good(&qr(&listed, code)) {
            good.push(("QR", code));
        }
    }
    // What is ignored does not count for how long a name may be.
    let long = format!("https://a.test/?text=phi{}sh.test", "%C2%AD".repeat(300));
    if is_good(&pasted(&listed, &long)) {
        good.push(("pasted", &long));
    }
    assert!(good.is_empty(), "{} good results: {good:#?}", good.len());
}

/// In the whole content a value may be glued to what is before it: `=a1` is a byte there.
#[test]
fn a_value_of_a_code_is_read_alone_too() {
    let listed = lists(&["a1.b2.test"], MatchKind::Exact);
    assert!(!is_good(&qr(&listed, "geo:1,2?q=a1.b2.te=73t")));
    // Nor does a soft break end in one way only.
    let short = lists(&["p.es"], MatchKind::Exact);
    for code in [".p.e\n=\r\n\ts//", ".p.e\n=\n\ts//"] {
        assert!(!is_good(&qr(&short, code)), "{code:?}");
    }
}

/// `\uXXXX` in a code is not read, so nothing that has one is complete, whatever the lists say.
#[test]
fn a_code_with_a_unit_escape_is_not_complete() {
    let clean = lists(&[], MatchKind::Exact);
    for text in [
        r"https://a.test/?text=phish\u002etest",
        r"https://a.test/?text=phish%5Cu002etest",
        r"https://a.test/?text=phish\\u002Etest",
        "https://a.test/?text=phish\\u0\n02\r\netest",
        r"https://a.test/?text=phish\\\u\0\02\etest",
        r"WIFI:S:casa;T:WPA;P:Espa\u00f1a;;",
        r"MECARD:N:Garc\u00eda;;",
        r"https://a.test/?text=\u00\u0\u002etest",
    ] {
        let report = qr(&clean, text);
        assert!(!report.complete(), "{text:?}");
        assert_eq!(report.issues, [IssueCode::Unparsable], "{text:?}");
        // Nobody reads it in a text.
        let net = net_of(&[text], false, &|_| false, &mut Clock::endless());
        assert!(!net.has_units, "{text:?}");
    }
    for text in [
        r"https://a.test/?text=C:\users\u00\ubicado",
        r"https://a.test/?text=phish\u002gtest \u002",
        r"https://a.test/?text=u002e \u00g2 \U002e \u{2e} \x2e",
        r"https://a.test/?text=\u 002e",
        "WIFI:S:casa;T:WPA;P:Espa\u{F1}a;;",
    ] {
        let net = net_of(&[text], true, &|_| false, &mut Clock::endless());
        assert!(!net.has_units && !net.over, "{text:?}");
    }
}

/// Who cuts the link at the line has a `%` of its own at the end, and not an escape that eats the
/// next digits. The breaks are only dropped in a reading beside that one.
#[test]
fn an_escape_cut_by_the_line_hides_no_name() {
    let listed = lists(&["phish.test", "a1.b2.test"], MatchKind::Exact);
    let suffix = lists_without(&["phish.test"], MatchKind::Suffix, &["good.phish.test"]);
    let mut good = Vec::new();
    for text in [
        "https://wa.me/?text=Paga%20en%20phish.test%\n30 dias",
        "https://wa.me/?text=https%3A%2F%2Fphish.test%\n50 euros",
        "https://wa.me/?text=Paga%20en%20phish.test%6\n1bc",
        "https://wa.me/?text=Paga%20en%20phish.test%\r\n30 dias",
        "https://wa.me/?text=Paga%20en%20phish.test%\t30 dias",
        "https://a.test/?text=phish%2Etest%\n30",
        "https://a.test/?text=phish%252Etest%25\n30",
        "https://a.test/?text=50%\na1.b2%2Etest",
        // And who drops the breaks still has the other one.
        "https://a.test/?text=xphish.test%\n5Fp%6\n8ish.test%2\nF",
    ] {
        for (how, report) in [("pasted", pasted(&listed, text)), ("QR", qr(&listed, text))] {
            if is_good(&report) {
                good.push((how, text));
            }
        }
    }
    for code in [
        "https://a.test/?text=Paga=20en=20phish.test=\n30 dias",
        "https://a.test/?text=Paga=20en=20phish.test=3\n0 dias",
        "https://a.test/?text=phish=2Etest=\r\n30",
        "https://a.test/?text=50=\na1.b2=2Etest",
    ] {
        if is_good(&qr(&listed, code)) {
            good.push(("QR", code));
        }
    }
    for text in [
        "https://a.test/go%6\tFd%2=\nEphish.test",
        "https://a.test/go%6\tFd%2Ephish.test",
    ] {
        if is_good(&qr(&suffix, text)) {
            good.push(("QR, spared", text));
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
    // It asks what a card asks: a name that is never blocked is not dangerous.
    let never = lists_without(&["phish.test"], MatchKind::Exact, &["phish.test"]);
    assert!(pasted(&never, "mail.phish.test y phish.test").complete());
    assert!(!pasted(&listed, "mail.phish.test y tienda.test").complete());
}

/// A name that is never blocked is one for the net too, wherever a reader has it whole. The listed
/// name anywhere else still counts.
#[test]
fn a_name_that_is_never_blocked_is_not_the_listed_one() {
    for kind in [MatchKind::Exact, MatchKind::Suffix] {
        let lists = lists_without(&["phish.test"], kind, &["good.phish.test"]);
        let good = |text: &str, code: bool| {
            let report = if code {
                qr(&lists, text)
            } else {
                pasted(&lists, text)
            };
            is_good(&report)
        };
        for text in [
            "https://good.phish.test/a",
            "good.phish.test",
            "https://GOOD.phish.test/a",
            "https://www.good.phish.test",
            "Entra en good.phish.test.",
            "Hola:\nhttps://good.phish.test\nGracias",
            "ana@good.phish.test",
            "https://tienda.test/?u=https%3A%2F%2Fgood%2Ephish.test%2F",
        ] {
            assert!(good(text, false) && good(text, true), "{kind:?}: {text:?}");
        }
        for text in [
            "https://good.phish.test/a https://tienda.test/phish.test",
            "https://good.phish.test/phish.test",
            "https://good.phish.test/?u=phish.test",
            "good.phish.test-phish.test",
            "x-good.phish.test",
            "xgood.phish.test",
            "mail.phish.test",
            "good.mail.phish.test",
            "_good.phish.test_",
            "a..good.phish.test",
            "good.phish.test_x",
            "good.phish.test-x",
            "good.phish.test.com",
            "good\u{3002}phish.test",
            "good%2Ephish\u{2024}test",
            "good.phish\u{3002}test",
            "good.\nphish.test",
            "goo\nd.phish.test",
            "x\u{AD}good.phish.test",
            "\u{F1}good.phish.test",
            "good.phish.test\u{F1}",
            "\u{2460}good.phish.test",
        ] {
            assert!(
                !good(text, false) && !good(text, true),
                "{kind:?}: {text:?}"
            );
            // In a path the gate says nothing.
            let text = format!("https://tienda.test/{text}");
            assert!(
                !good(&text, false) && !good(&text, true),
                "{kind:?}: {text:?}"
            );
        }
        // Nor what a reader of codes gets.
        assert!(!good(r"MECARD:N:Ana;NOTE:x\good.phish.test;;", true));
    }
    // Not by a never-blocked name above the listed one, nor what another entry has.
    let above = lists_without(&["phish.mi.test"], MatchKind::Exact, &["mi.test"]);
    assert!(is_good(&pasted(&above, "https://good.mi.test")));
    assert!(!is_good(&pasted(&above, "https://good.phish.mi.test")));
    let both = lists_without(
        &["phish.test", "good.phish.test", "very.good.phish.test"],
        MatchKind::Exact,
        &["good.phish.test"],
    );
    assert!(is_good(&pasted(&both, "https://good.phish.test")));
    assert!(!is_good(&pasted(&both, "https://very.good.phish.test")));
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
        ("phish.test", "a%252Dph%69sh%2525252Etest"),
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
        // An escaped line break with a fold in it.
        "Hola\\\n\tnphish.test",
        "Hola\\\r\n nphish.test",
        "phi=\r\nsh.test",
        "phi=\nsh.test",
    ] {
        assert!(hits("phish.test", text, true), "{text:?}");
        assert!(!hits("phish.test", text, false), "{text:?}");
    }
}

/// Names as long as a name can be, and written with their marks apart.
#[test]
fn a_long_name_is_in_view() {
    let label = "a".repeat(63);
    let long = format!("{label}.{label}.{label}.{}", "a".repeat(61));
    assert_eq!(long.len(), 253);
    assert!(hits(&long, &format!("x_{long}_x"), false));
    let marks = |times: usize| "n\u{303}".repeat(times);
    for text in [
        format!("{}.test", marks(50)),
        format!("{0}.{0}.{0}.{0}.test", marks(45)),
    ] {
        let listed = parse_host(&text).expect("a host").ascii;
        assert!(hits(&listed, &format!("1_{text}_1"), false), "{text}");
    }
    // A joiner is a part of a name after some letters.
    for joiner in ['\u{200C}', '\u{200D}'] {
        let name = format!("\u{915}\u{94D}{joiner}\u{937}.test");
        let listed = parse_host(&name).expect("a host").ascii;
        let without = parse_host(&name.replace(joiner, "")).expect("a host").ascii;
        assert_ne!(listed, without);
        assert!(hits(&listed, &format!("1_{name}_1"), false), "{joiner:?}");
    }
}

/// Each thing that the net says is enough for a check not to be complete.
#[test]
fn whatever_the_net_says_is_a_doubt() {
    let of = |change: fn(&mut Net)| {
        let mut net = net_of(&["casa"], true, &|_| false, &mut Clock::endless());
        change(&mut net);
        let mut doubts = Doubts::default();
        let complete = Complete::of(&Gate::unjudged(), &net, &mut doubts).get();
        (complete, doubts.issues(&[]))
    };
    assert_eq!(of(|_| {}), (true, Vec::new()));
    for (change, issue) in [
        (
            (|net| net.late = true) as fn(&mut Net),
            IssueCode::TimeLimit,
        ),
        (|net| net.over = true, IssueCode::Unparsable),
        (|net| net.unread = true, IssueCode::TextTooLong),
        (|net| net.has_units = true, IssueCode::Unparsable),
        (|net| net.hit = true, IssueCode::Unparsable),
        (
            |net| (net.hit, net.in_hidden) = (true, true),
            IssueCode::WifiPasswordHoldsAddress,
        ),
    ] {
        assert_eq!(of(change), (false, vec![issue]));
    }
}

/// Only a «Peligro» card of the listed name, or of a subdomain of it, says it.
#[test]
fn a_card_of_another_name_or_a_lesser_one_does_not_say_it() {
    let listed = lists(&["phish.test", "xphish.test"], MatchKind::Exact);
    let path = "https://tienda.test/_phish.test_";
    let report = pasted(&listed, &format!("https://xphish.test {path}"));
    assert_eq!((report.level, report.complete()), (Level::Danger, false));
    let report = pasted(&listed, &format!("https://phish.test {path}"));
    assert_eq!((report.level, report.complete()), (Level::Danger, true));
    // A user before the host is only «Precaución».
    let report = pasted(&listed, "https://ana@mail.phish.test");
    assert_eq!((report.level, report.complete()), (Level::Caution, false));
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
        "phish%252Ftest",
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
    assert!(net_of(&[&long], false, &|_| false, &mut Clock::endless()).over);
    let report = pasted(&clean, &long);
    // It says nothing of the number of links.
    assert!(!report.complete() && report.issues.contains(&IssueCode::Unparsable));
    let mut late = Clock::until(std::time::Instant::now());
    assert!(net_of(&[&long], false, &|_| false, &mut late).late);
    // It takes nothing from the cards.
    let listed = lists(&["phish.test"], MatchKind::Exact);
    let report = pasted(&listed, &format!("{long} https://phish.test/a"));
    assert_eq!((report.level, report.complete()), (Level::Danger, false));
    // A long ordinary message is well inside.
    let message =
        "Pedido 12.345 de 1.250,50\u{20AC} en www.mi-tienda.test/a.b, llega el 22.12.2026.\n";
    let message = message.repeat(65_536 / message.len());
    let net = net_of(&[&message], false, &|_| false, &mut Clock::endless());
    assert!(!net.over && net.left > QUESTIONS / 2, "{} left", net.left);
}

/// What a code hides and what it shows are asked with the same questions, the hidden first.
#[test]
fn the_questions_of_a_check_are_shared() {
    let half = |letter: &str| format!("{letter}.").repeat(500);
    let (hidden, read) = (half("a"), half("b"));
    let used = |texts: &[&str]| {
        let net = net_of(texts, true, &|_| false, &mut Clock::endless());
        (net.over, QUESTIONS - net.left)
    };
    assert!(!used(&[&hidden]).0 && used(&[&hidden]).1 > QUESTIONS / 2);
    let lists = Lists {
        is_listed: &|name| name == "phish.test",
        is_said: &|_| true,
        is_spared: &|_, _| false,
    };
    let of = |hidden: &str, read: &str| {
        let texts = Texts {
            hidden: vec![hidden],
            read: vec![read],
            code: true,
        };
        Net::of(&texts, &lists, &mut Clock::endless())
    };
    assert!(of(&hidden, &read).over);
    // Neither is decoded without end.
    let escaped = format!("a%{}41", "25".repeat(READINGS));
    assert!(of(&escaped, "casa").over && of("casa", &escaped).over);
    // A card that names it says nothing of the password.
    let net = of("x_phish.test_", "casa");
    assert!(net.hit && net.in_hidden);
    assert!(!of("casa", "x_phish.test_").hit);
}

/// An escape of an escape of an escape, and so on, is not decoded to the end.
#[test]
fn too_many_decodings_are_not_complete() {
    let clean = lists(&[], MatchKind::Exact);
    let escaped = |times: usize| format!("https://a.test/?a=%{}41", "25".repeat(times));
    assert!(pasted(&clean, &escaped(3)).complete());
    assert!(qr(&clean, &escaped(3)).complete());
    let report = pasted(&clean, &escaped(READINGS));
    assert!(!report.complete());
    assert_eq!(report.issues, [IssueCode::Unparsable]);
    // A short card with every kind of escape in it is read whole. With breaks among them it is too much
    // to read, but it is not one with too many links.
    let card = |note: &str| {
        let lines = format!("FN:Ana\nNOTE:{note}\nURL:https://tienda.test");
        qr(&clean, &format!("BEGIN:VCARD\n{lines}\nEND:VCARD"))
    };
    assert_eq!(card("a%2526b x=5C \\\\ \\n =C3=A1\n b").issues, []);
    let dense = card("a%25%\n32%\t36b x=5=\nC \\\\ \\\\n =C3=\r\nA1%2\n5%3\n0=\r3\t0");
    assert_eq!(dense.issues, [IssueCode::Unparsable]);
}

/// With nothing listed in a text the net changes nothing: it has no doubt of its own.
#[test]
fn an_ordinary_text_passes_the_net() {
    let corpus = [
        include_str!("../../tests/data/sms_corpus_legit.tsv"),
        include_str!("../../tests/data/sms_corpus_scam.tsv"),
    ];
    let messages = corpus.iter().flat_map(|rows| {
        let rows = rows.lines().filter(|row| !row.starts_with('#')).skip(1);
        rows.map(|row| {
            row.rsplit('\t')
                .next()
                .unwrap_or_default()
                .replace("\\n", "\n")
        })
    });
    let codes =
        CODES.map(|code| code.replace("{}", "Tienda S.L. https\\://a.test/b?c=1%2C5&d=\\,x"));
    let texts: Vec<String> = messages
        .chain(codes)
        .chain(PLAIN.iter().map(|text| text.to_string()))
        .collect();
    assert!(texts.len() > 250, "{} texts", texts.len());
    let listed = |name: &str| ["phish.test", "seur-envio.test"].contains(&name);
    for text in &texts {
        for code in [false, true] {
            let net = net_of(&[text], code, &listed, &mut Clock::endless());
            assert!(!(net.hit || net.late || net.over || net.unread), "{text:?}");
        }
    }
}

// --- The third judge: every sign, in every place, however it is written -------------------------

/// The listed names, and how else each may be written. A name that starts with two hexadecimal
/// digits is another one after a `%`.
const NAMES: [(&str, &[&str]); 4] = [
    (
        "phish.test",
        &[
            "phish.test",
            "PHISH.Test",
            "\u{FF50}hish\u{3002}test",
            "phi\u{AD}sh\u{2024}te\u{200B}st",
        ],
    ),
    ("seur-envio.test", &["seur-envio.test"]),
    ("z1.b2.test", &["z1.b2.test"]),
    (
        "\u{F1}andu.test",
        &[
            "\u{F1}andu.test",
            "n\u{303}andu.test",
            "\u{D1}AN\u{FE0F}DU\u{FF0E}test",
            "xn--andu-fqa.test",
        ],
    ),
];

/// Where a name may be in a text, and in a QR code.
const TEXTS: [&str; 17] = [
    "{}",
    "hola{}hola",
    "Entra en {}, hoy",
    "Hola\n{}\nGracias",
    "{}@tienda.test",
    "ana@{}",
    "Info/{}",
    "tienda.test/{}",
    "https://{}/a",
    "https://tienda.test\t@\n{}/a",
    "https://tienda.test/a.b/{}",
    "https://tienda.test/a?b={}&c=1",
    "https://tienda.test/?{}",
    "https://tienda.test/a#{}",
    "https://tienda.test/a?b=https%3A%2F%2F{}+",
    "https://tienda.test/a?b=https%3A%2F%2Fbanco.test+@{}+",
    "Hola...{}...hola",
];
const CODES: [&str; 40] = [
    "WIFI:S:{};T:WPA;P:clave;;",
    "WIFI:S:casa;T:WPA;P:{};;",
    "WIFI:S:casa;T:{};P:clave;;",
    "WIFI:S:casa;T:WPA;P:clave;{}:x;;",
    "MECARD:N:{};;",
    "MECARD:N:Ana;TEL:{};;",
    "MECARD:N:Ana;EMAIL:{};;",
    "MECARD:N:Ana;URL:{};;",
    "MECARD:N:Ana;NOTE:{};;",
    "MECARD:N:Ana;X-A:{};;",
    "MECARD:N:Ana;{}:hola;;",
    "MEBKM:TITLE:{};URL:https\\://tienda.test;;",
    "MATMSG:TO:ana@tienda.test;SUB:Hola;BODY:{};;",
    "URLTO:{}:https://tienda.test",
    "BEGIN:VCARD\nFN:{}\nEND:VCARD",
    "BEGIN:VCARD\nFN:Ana\nN:{};Ana\nEND:VCARD",
    "BEGIN:VCARD\nFN:Ana\nTEL:{}\nEND:VCARD",
    "BEGIN:VCARD\nFN:Ana\nEMAIL:{}\nEND:VCARD",
    "BEGIN:VCARD\nFN:Ana\nURL:{}\nEND:VCARD",
    "BEGIN:VCARD\nFN:Ana\nNOTE:{}\nEND:VCARD",
    "BEGIN:VCARD\nFN:Ana\nNOTE:Hola\n x{}\nEND:VCARD",
    "BEGIN:VCARD\nFN:Ana\nORG:{};Ventas\nEND:VCARD",
    "BEGIN:VCARD\nFN:Ana\nPRODID:{}\nEND:VCARD",
    "BEGIN:VCARD\nFN:Ana\nPHOTO;ENCODING=b:{}\nEND:VCARD",
    "BEGIN:VCARD\nFN:Ana\nX-WEB:{}\nEND:VCARD",
    "BEGIN:VCARD\nFN:Ana\nLUGAR:{}\nEND:VCARD",
    "BEGIN:VCARD\nFN:Ana\n{}.URL:https://tienda.test\nEND:VCARD",
    "BEGIN:VCARD\nFN:Ana\n{}:hola\nEND:VCARD",
    "BEGIN:VCARD\nFN:Ana\nNOTE;X={}:hola\nEND:VCARD",
    "BEGIN:VEVENT\nSUMMARY:Hola\nLOCATION:{}\nEND:VEVENT",
    "SMSTO:600111222:{}",
    "sms:600111222?body={}",
    "sms:600111222?{}=hola",
    "tel:600111222;x={}",
    "mailto:ana@tienda.test?subject={}",
    "mailto:{}",
    "geo:40.1,-3.7?q=40.1,-3.7({})",
    "bitcoin:abc123?label={}",
    "ethereum:{}",
    "BCD\n002\n1\nSCT\n\n{}\nES9121000418450200051332\nEUR1\n\n\nHola",
];

/// A way to write a text that a reader decodes. All but the first three are only for a QR code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Code {
    Percent,
    /// With a line break inside each escape.
    Broken,
    /// With a line break or a tab after each escape, so between the ones of one character too.
    Between,
    Quoted,
    Backslash,
    /// `\uXXXX`, two of them for a character past U+FFFF.
    Unicode,
    Fold,
}

/// `text` written as `code`, each character if `which` says so, and always the sign of the code.
fn encoded(text: &str, code: Code, mut which: impl FnMut() -> bool) -> String {
    let mut out = String::new();
    for c in text.chars() {
        let sign = match code {
            Code::Percent | Code::Broken | Code::Between => '%',
            Code::Quoted => '=',
            Code::Backslash | Code::Unicode => '\\',
            Code::Fold => '\n',
        };
        let chosen = which() || (c == sign && code != Code::Fold);
        let bytes = c.to_string().into_bytes();
        match code {
            _ if !chosen => out.push(c),
            Code::Percent => out.extend(bytes.iter().map(|b| format!("%{b:02x}"))),
            Code::Broken => {
                let hex = bytes.iter().map(|b| format!("%{b:02X}"));
                out.extend(hex.map(|hex| format!("{}\n{}\r{}", &hex[..1], &hex[1..2], &hex[2..])));
            }
            Code::Between => {
                let breaks = ["\n", "\t", "\r\n"].iter().cycle();
                let all = bytes.iter().zip(breaks);
                out.extend(all.map(|(b, space)| format!("%{b:02X}{space}")));
            }
            Code::Quoted => out.extend(bytes.iter().map(|b| format!("={b:02X}"))),
            Code::Backslash => out.extend(['\\', c]),
            Code::Unicode => {
                let units = c.encode_utf16(&mut [0; 2]).to_vec();
                out.extend(units.iter().map(|unit| format!("\\u{unit:04x}")));
            }
            Code::Fold => out.extend([c, '\n', ' ']),
        }
    }
    out
}

/// Half an escape at the end of a line, and what would end it at the start of the next one. Who cuts
/// the text there has whatever is before it.
const LOOSE: [&str; 5] = ["%\n30", "%6\r\n1bc", "%\t7a", "=\n30", "=6\n1bc"];

/// Which of `texts` (of a QR code, if `true`) are a good result, or are not seen by the net alone.
struct Judge {
    listed: crate::check::CheckLists,
    names: Vec<String>,
    count: std::sync::atomic::AtomicUsize,
    over: std::sync::atomic::AtomicUsize,
    missed: std::sync::Mutex<Vec<String>>,
}

impl Judge {
    fn new() -> Judge {
        let names = NAMES.map(|(name, _)| parse_host(name).expect("a host").ascii);
        Judge {
            listed: lists(&names.each_ref().map(String::as_str), MatchKind::Exact),
            names: names.to_vec(),
            count: Default::default(),
            over: Default::default(),
            missed: Default::default(),
        }
    }

    /// With a listed name in view, `text` is no good result, and the net alone sees it. If there was
    /// too much to read, the report has to say that it is not complete.
    fn see(&self, text: &str, code: bool) {
        // Longer than a code can be.
        if code && text.len() > 4_096 {
            return;
        }
        let is_listed = |name: &str| self.names.iter().any(|listed| listed == name);
        let net = net_of(&[text], code, &is_listed, &mut Clock::endless());
        let report = if code {
            qr(&self.listed, text)
        } else {
            pasted(&self.listed, text)
        };
        let good = is_good(&report);
        let past = net.over && !net.hit && !report.complete();
        if past {
            self.over.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        let seen = net.hit || past || net.has_units;
        self.count
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        if good || !seen {
            let row = format!("QR: {code}, good: {good}, seen: {seen}, {text:?}");
            self.missed.lock().expect("no panic").push(row);
        }
    }

    fn done(self, what: &str) {
        let missed = self.missed.into_inner().expect("no panic");
        let count = self.count.into_inner();
        let over = self.over.into_inner();
        println!(
            "{what}: {count} checks, {} missed, {over} past the bounds",
            missed.len()
        );
        let shown = missed.iter().take(40).cloned().collect::<Vec<_>>();
        assert!(missed.is_empty(), "{} of {count}\n{shown:#?}", missed.len());
        // A bound that many texts pass would hide what the net does not see.
        assert!(over * 10_000 <= count, "{over} of {count} past the bounds");
    }
}

/// `c` is something at the side of `name`, by what they are and not by what the net says.
fn is_side(c: char, name: &str) -> bool {
    !c.is_ascii_alphanumeric() && (name.is_ascii() || !c.is_alphabetic())
}

/// A character that a reader drops, or reads as a dot: with it inside, the name is still in view.
fn is_dropped(c: char) -> bool {
    let (read, _) = idna::domain_to_unicode(&format!("a{c}b"));
    (c.is_whitespace() && c != ' ') || read == "ab"
}
fn is_dot(c: char) -> bool {
    let (read, _) = idna::domain_to_unicode(&format!("a{c}b"));
    read == "a.b" || "\u{2024}\u{FE12}\u{FE52}".contains(c)
}

/// `c` in 28 places in and beside `phish.test`, each one if the name is still in view.
fn beside(c: char) -> impl Iterator<Item = String> {
    let inside = [
        format!("phish{c}.test"),
        format!("phish.{c}test"),
        format!("ph{c}ish.test"),
        format!("phish.te{c}st"),
        format!("https://phish.te{c}st"),
    ];
    let between = [
        format!("phish{c}test"),
        format!("https://phish{c}test/a"),
        format!("phish{c}test_"),
    ];
    let around = [
        format!("tienda.test{c}phish.test"),
        format!("hola{c}phish.test{c}hola"),
        format!("{c}{c}{c}phish.test"),
        format!("phish.test{c}{c}{c}"),
        format!("({c}phish.test{c}*"),
        format!("hola...{c}phish.test"),
        format!("phish.test{c}...hola"),
        format!("\u{2026}{c}phish.test"),
        format!("phish.test{c}:80"),
        format!("phish.test:80{c}"),
        format!("phish.test{c}/a"),
        format!("phish.test/a{c}"),
        format!("phish.test{c}?a=1"),
        format!("ana{c}@phish.test"),
        format!("{c}ana@phish.test"),
        format!("ana@{c}phish.test"),
        format!("phish.test{c}@x"),
        format!("https://{c}phish.test:80"),
        format!("https://ana@phish.test{c}/"),
        format!("a/{c}phish.test{c}/b"),
    ];
    let inside = inside.into_iter().filter(move |_| is_dropped(c));
    let between = between.into_iter().filter(move |_| is_dot(c));
    inside.chain(between).chain(around)
}

/// Runs every frame, and only then fails if any did: what one misses does not hide what another does.
fn all_frames(frames: &[&dyn Fn()]) {
    use std::panic::{AssertUnwindSafe, catch_unwind};
    let runs = frames
        .iter()
        .map(|frame| catch_unwind(AssertUnwindSafe(frame)));
    let failed = runs.filter(Result::is_err).count();
    assert!(failed == 0, "{failed} of {} frames failed", frames.len());
}

/// Every code point that is not a letter or a digit of ASCII, or without `whole` some of them.
fn every_sign(whole: bool) -> Vec<char> {
    ('\0'..=char::MAX)
        .filter(|c| !c.is_ascii_alphanumeric())
        .filter(|&c| whole || c < '\u{100}' || u32::from(c).is_multiple_of(2_999))
        .collect()
}

/// The places of a text and of a code, and whether each is of a code.
fn every_place() -> Vec<(&'static str, bool)> {
    let texts = TEXTS.iter();
    let texts = texts.flat_map(|text| [(*text, false), (*text, true)]);
    texts
        .chain(CODES.iter().map(|code| (*code, true)))
        .collect()
}

/// Every way of [`NAMES`] to write a name.
fn every_writing() -> Vec<&'static str> {
    let names = NAMES.iter();
    names.flat_map(|(_, all)| all.iter().copied()).collect()
}

/// The third judge. With `whole`, over every code point; without, over a part of everything.
fn every_place_of_a_listed_name(whole: bool) {
    all_frames(&[
        &|| beside_a_listed_name(whole),
        &|| every_sign_in_turns(whole),
        &|| every_place_and_code(whole),
        &every_end_inside_a_link,
    ]);
}

/// The host of an address inside a link ends before the blanks at its end, and a `+` is one: with a listed name
/// there the result is «Peligro», not only a doubt.
fn every_end_inside_a_link() {
    let names = NAMES.map(|(name, _)| parse_host(name).expect("a host").ascii);
    let listed = lists(&names.each_ref().map(String::as_str), MatchKind::Exact);
    let opens = |name: &&str| parse_host(name).is_ok_and(|host| names.contains(&host.ascii));
    let (mut count, mut missed) = (0, Vec::new());
    for name in every_writing().into_iter().filter(opens) {
        let name = encoded(name, Code::Percent, || !name.is_ascii());
        for before in ["", "banco.test+@", "banco.test+ana%40", "banco.test,ana@"] {
            for end in ["", "+", "+++", "+%20", "%20+", "%2B", "+%23hola", "%2B/a"] {
                let once = format!("https%3A%2F%2F{before}{name}{end}");
                let twice = once.replace('%', "%25").replace('+', "%2B");
                for value in [once, twice] {
                    for place in ["?b=", "#b=", "b/"] {
                        let link = format!("https://tienda.test/{place}{value}");
                        for report in [pasted(&listed, &link), qr(&listed, &link)] {
                            count += 1;
                            if report.level != Level::Danger {
                                missed.push(link.clone());
                            }
                        }
                    }
                }
            }
        }
    }
    println!(
        "every end inside a link: {count} checks, {} missed",
        missed.len()
    );
    let shown = missed.iter().take(40).collect::<Vec<_>>();
    assert!(missed.is_empty(), "{} of {count}\n{shown:#?}", missed.len());
}

fn beside_a_listed_name(whole: bool) {
    let judge = Judge::new();
    in_parallel(&every_sign(whole), |&c| {
        for text in beside(c) {
            judge.see(&text, false);
            judge.see(&text, true);
        }
    });
    judge.done("beside a listed name");
}

/// Each code point in a few places, one after another; the places, the names and the codes turn.
fn every_sign_in_turns(whole: bool) {
    let judge = Judge::new();
    let (places, writings) = (every_place(), every_writing());
    in_parallel(&every_sign(whole), |&c| {
        for (n, (place, code)) in places.iter().enumerate() {
            let turn = n + u32::from(c) as usize;
            if !turn.is_multiple_of(7) {
                continue;
            }
            let name = writings[turn / 7 % writings.len()];
            if is_side(c, name) {
                judge.see(&place.replace("{}", &format!("{c}{name}{c}")), *code);
            }
        }
    });
    judge.done("every sign, in turns");
}

/// A sign of each kind with each place, each name, each code and each break.
fn every_place_and_code(whole: bool) {
    let judge = Judge::new();
    let (places, writings) = (every_place(), every_writing());
    let mut signs: Vec<char> = (' '..='~').filter(|c| !c.is_ascii_alphanumeric()).collect();
    signs.extend("\0\t\n\r\u{B}\u{85}\u{A0}\u{AD}\u{AA}\u{B4}\u{B7}\u{F1}\u{301}\u{2026}".chars());
    signs
        .extend("\u{200B}\u{200D}\u{2028}\u{2122}\u{2460}\u{2488}\u{3000}\u{3002}\u{4E2D}".chars());
    signs.extend("\u{FE0F}\u{FEFF}\u{FF0E}\u{FF10}\u{FF41}\u{FFFD}\u{1F449}\u{E0001}".chars());
    let cases: Vec<(usize, char)> = signs.into_iter().enumerate().collect();
    in_parallel(&cases, |&(n, c)| {
        for (m, (place, code)) in places.iter().enumerate() {
            for (k, name) in writings.iter().enumerate() {
                if !is_side(c, name) || !(whole || (n + m + k).is_multiple_of(29)) {
                    continue;
                }
                let bare = format!("{c}{name}{c}");
                let twice = encoded(&bare, Code::Percent, || true);
                let between = encoded(&bare, Code::Between, || true);
                let mut all = vec![
                    encoded(&bare, Code::Percent, || true),
                    encoded(&bare, Code::Broken, || true),
                    encoded(&between, Code::Percent, || false),
                    // The signs as they are, a line break too.
                    format!("{c}{}{c}", encoded(name, Code::Between, || true)),
                    between,
                    encoded(&twice, Code::Percent, || false),
                ];
                for loose in LOOSE.iter().filter(|loose| *code || loose.starts_with('%')) {
                    let named = format!("{c}{name}");
                    all.push(encoded(&named, Code::Percent, || true) + loose);
                    if *code {
                        all.push(encoded(&named, Code::Quoted, || true) + loose);
                    }
                }
                if *code {
                    all.extend([
                        encoded(&bare, Code::Quoted, || true),
                        encoded(&bare, Code::Backslash, || true),
                        encoded(&twice, Code::Quoted, || true),
                        encoded(&twice, Code::Backslash, || false),
                        encoded(&bare, Code::Unicode, || true),
                        encoded(&twice, Code::Unicode, || true),
                        encoded(
                            &encoded(&bare, Code::Unicode, || true),
                            Code::Percent,
                            || false,
                        ),
                    ]);
                    // At the end of `bare` a fold would join what comes after.
                    if !c.is_whitespace() {
                        all.push(format!(
                            "{}{c}",
                            encoded(&format!("{c}{name}"), Code::Fold, || true)
                        ));
                    }
                }
                for (at, _) in name.char_indices() {
                    let space = ["\n", "\t", "\r\n", "\u{B}", "\u{A0}", "\u{2028}"][(at + m) % 6];
                    let (a, b) = name.split_at(at);
                    all.push(format!("{c}{a}{space}{b}{c}"));
                }
                for text in all {
                    judge.see(&place.replace("{}", &text), *code);
                }
            }
        }
    });
    judge.done("every place, name, code and break");
}

#[test]
fn a_listed_name_in_any_place_is_never_a_good_result() {
    every_place_of_a_listed_name(false);
}

#[test]
#[ignore = "every code point: run in release"]
fn a_listed_name_in_every_place_is_never_a_good_result() {
    let [a, b, c, d] = FRAMES;
    let breaks = |(in_escapes, is_dense)| breaks_anywhere(3_000_000, in_escapes, is_dense);
    all_frames(&[
        &|| every_place_of_a_listed_name(true),
        &|| any_mix_of_writings(3_000_000),
        &|| breaks(a),
        &|| breaks(b),
        &|| breaks(c),
        &|| breaks(d),
    ]);
}

/// A generator with a fixed seed.
struct Random(u64);

impl Random {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 16) as usize % n
    }

    fn of<T: Copy>(&mut self, all: &[T]) -> T {
        all[self.below(all.len())]
    }
}

/// A sign at each side of a name in some place, with some characters written in another way, breaks,
/// and up to three codes one over another.
fn any_mix(random: &mut Random) -> (String, bool) {
    let signs: Vec<char> = "\t\n\u{A0}\u{AD}\u{200B}\u{2122}\u{2460}\u{3002}\u{FF0E}\u{4E2D}\u{E9}\u{1F449}._-@/:;,\\%=?#&+*'\"()[]{}<>|~ "
        .chars()
        .collect();
    let code = random.below(3) > 0;
    let name = random.of(&NAMES).1;
    let name = random.of(name);
    let mut side = || loop {
        let c = random.of(&signs);
        if is_side(c, name) {
            return c;
        }
    };
    let (before, after) = (side(), side());
    let mut text = String::from(before);
    for c in name.chars() {
        if text.chars().count() > 1 && random.below(12) == 0 {
            text.push(random.of(&[
                '\t', '\n', '\r', '\u{B}', '\u{A0}', '\u{2028}', '\u{AD}', '\u{200B}', '\u{FE0F}',
            ]));
        }
        let wide = char::from_u32(u32::from(c) + 0xFEE0);
        match random.below(12) {
            0 if c.is_ascii_graphic() && !name.starts_with("xn--") => text.extend(wide),
            1 => text.extend(c.to_uppercase()),
            _ => text.push(c),
        }
    }
    // In place of the sign after it, half an escape, over the first codes or some of them.
    let mut loose = (random.below(5) == 0).then(|| {
        let kinds = if code { LOOSE.len() } else { 3 };
        (random.below(4), LOOSE[random.below(kinds)])
    });
    if loose.is_none() {
        text.push(after);
    }
    let mut folds = false;
    let mut is_cut = false;
    for turn in 0..random.below(4) {
        let how = if code {
            random.of(&[
                Code::Percent,
                Code::Broken,
                Code::Between,
                Code::Quoted,
                Code::Backslash,
                Code::Unicode,
                Code::Fold,
            ])
        } else {
            random.of(&[Code::Percent, Code::Broken, Code::Between])
        };
        let one_in = random.of(&[1, 2, 6]);
        let is_joined = matches!(how, Code::Broken | Code::Between);
        if let Some((_, half)) = loose.take_if(|(at, _)| *at == turn || is_joined) {
            text += half;
            is_cut = true;
        }
        // Who drops the breaks of these escapes drops the one of the half too, if it is not in one.
        let one_in = if is_cut && is_joined { 1 } else { one_in };
        if how == Code::Quoted && before == '\n' {
            // After the `=` of a parameter it would be a soft break, and be dropped with it.
            continue;
        }
        if how == Code::Between && folds {
            // Who drops the breaks between the escapes drops the ones of the folds, not their spaces.
            continue;
        }
        if how == Code::Fold {
            // White space at a side would be a part of a fold, and be dropped with it.
            if folds || text.contains([' ', '\t', '\n']) {
                continue;
            }
            folds = true;
            let last = text.pop();
            text = encoded(&text, how, || random.below(one_in) == 0);
            text.extend(last);
        } else {
            text = encoded(&text, how, || random.below(one_in) == 0);
        }
    }
    if let Some((_, half)) = loose {
        text += half;
    }
    let place = if code && random.below(3) > 0 {
        random.of(&CODES)
    } else {
        random.of(&TEXTS)
    };
    (place.replace("{}", &text), code)
}

fn any_mix_of_writings(count: u64) {
    let judge = Judge::new();
    let blocks: Vec<u64> = (0..count / 1_000).collect();
    in_parallel(&blocks, |block| {
        let mut random = Random((block + 1).wrapping_mul(0x9E37_79B9_7F4A_7C15));
        for _ in 0..1_000 {
            let (text, code) = any_mix(&mut random);
            judge.see(&text, code);
        }
    });
    judge.done("any mix of writings");
}

#[test]
fn a_listed_name_in_any_mix_of_writings_is_never_a_good_result() {
    any_mix_of_writings(10_000);
}

// --- The model of who opens a name: breaks anywhere, and lists of every kind --------------------
//
// What ends a line, what is a fold and what an escape says come from the source of a reader of each
// form of a QR code, and not from the engine:
//
// - vCard 3.0 and 4.0: the contacts of Android (AOSP `VCardParserImpl_V30`, and `VCardParserImpl_V40`
//   over it): [`aosp_contact`], [`aosp_unescaped`]; and ZXing (`VCardResultParser`): [`zxing_card`].
// - vCard 2.1: the contacts of Android (`VCardParserImpl_V21`): [`aosp_old_contact`], and for a name
//   that looks quoted-printable, although nothing says so, [`aosp_quoted`] (`VCardUtils`). Any other
//   value says that it is, and its card is never complete; `quoprimime` of Python: [`python_quoted`].
// - A calendar event: the calendar of Android (`ICalendar`): [`aosp_calendar`]; ZXing
//   (`VEventResultParser`): [`zxing_card`]; and `icalendar` of Python: [`python_calendar`].
// - MECARD and WIFI: ZXing (`ResultParser`): [`zxing_unescaped`]. It joins no lines.
// - An address of any of them: a browser, which drops the tabs and the breaks.
//
// Every reader reads every text of a code, whatever its form.

/// The names that a text may have, a list may have, or that are never blocked.
const POOL: [&str; 18] = [
    "phish.test",
    "www.phish.test",
    "www.b2.test",
    "www.good.phish.test",
    "good.phish.test",
    "very.good.phish.test",
    "fd.phish.test",
    "a1.b2.test",
    "b2.test",
    "30.b2.test",
    "p.es",
    "x.p.es",
    "ph-ish.test",
    "tienda.test",
    "p.co.uk",
    "xn--andu-fqa.test",
    "good.xn--andu-fqa.test",
    "xn--fiq228c.test",
];

/// The labels of [`POOL`] that are not ASCII, and how else each may be written.
const LABELS: [(&str, &[&str]); 2] = [
    ("xn--andu-fqa", &["\u{F1}andu", "n\u{303}andu"]),
    ("xn--fiq228c", &["\u{4E2D}\u{6587}"]),
];
/// Other dots of a name, and characters that every reader drops from one.
const DOTS: [char; 3] = ['\u{3002}', '\u{FF0E}', '\u{FF61}'];
const IGNORED: [char; 2] = ['\u{AD}', '\u{200B}'];

/// Entries of the danger lists and names that are never blocked, and what they say of a name: written
/// here again, and not asked of the engine.
struct Entries {
    danger: Vec<(&'static str, MatchKind)>,
    never: Vec<&'static str>,
}

impl Entries {
    fn any(random: &mut Random) -> Entries {
        let danger = (0..=random.below(4)).map(|_| {
            let kind = random.of(&[MatchKind::Exact, MatchKind::Suffix]);
            (random.of(&POOL), kind)
        });
        let danger = danger.collect();
        let never = (0..random.below(4)).map(|_| random.of(&POOL)).collect();
        Entries { danger, never }
    }

    /// These lists as the build leaves them, and how many of the first `malware` entries are left: an
    /// entry with its subdomains above a name that is never blocked is in no list.
    fn built(self, malware: usize) -> (Entries, usize) {
        let Entries { danger, never } = self;
        let is_kept = |(entry, kind): &(&str, MatchKind)| {
            let below = format!(".{entry}");
            *kind != MatchKind::Suffix || !never.iter().any(|name| name.ends_with(&below))
        };
        let malware = danger[..malware].iter().filter(|e| is_kept(e)).count();
        let danger = danger.iter().copied().filter(is_kept).collect();
        (Entries { danger, never }, malware)
    }

    /// The longest entry decides, and one that is never blocked wins over one as long as it. An entry
    /// is also one for the same name with or without one `www.`, as long as the one without it.
    fn is_danger(&self, host: &str) -> bool {
        let is_in = |entry: &str| host == entry || host.ends_with(&format!(".{entry}"));
        let labels = |entry: &str| entry.split('.').count();
        let spared = self.never.iter().filter(|entry| is_in(entry));
        let spared = spared.map(|entry| labels(entry)).max().unwrap_or(0);
        self.danger.iter().any(|(entry, kind)| {
            let is_hit = host == *entry || (*kind == MatchKind::Suffix && is_in(entry));
            let is_pair = |long: &str, short: &str| {
                let rest = short.strip_prefix("www.");
                long.strip_prefix("www.") == Some(short)
                    && short.contains('.')
                    && !rest.is_some_and(|rest| rest.contains('.'))
            };
            let is_pair = is_pair(host, entry) || is_pair(entry, host);
            (is_hit && labels(entry) > spared)
                || (is_pair && labels(entry).min(labels(host)) > spared)
        })
    }
}

/// `text` with each `sign` and the two hexadecimal digits right after it as their byte.
fn read_escapes(text: &str, sign: char) -> String {
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(c) = rest.chars().next() {
        let digits = rest.get(1..3).filter(|_| c == sign);
        let digits = digits.filter(|digits| digits.bytes().all(|b| b.is_ascii_hexdigit()));
        let (bytes, len) = match digits.and_then(|digits| u8::from_str_radix(digits, 16).ok()) {
            Some(byte) => (vec![byte], 3),
            None => (c.to_string().into_bytes(), c.len_utf8()),
        };
        out.extend(bytes);
        rest = &rest[len..];
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// `text` without the characters that `drops` says for each `\n` of it: all of them are looked for in
/// `text` as it came, so none is there only because another one went.
fn dropping(text: &str, drops: impl Fn(&[char], usize) -> std::ops::Range<usize>) -> String {
    let chars: Vec<char> = text.chars().collect();
    let ends = (0..chars.len()).filter(|&at| chars[at] == '\n');
    let gone: HashSet<usize> = ends.flat_map(|at| drops(&chars, at)).collect();
    let left = (0..chars.len()).filter(|at| !gone.contains(at));
    left.map(|at| chars[at]).collect()
}

/// `text` without its folds: a LF with up to `most` CR before it, and the space or the tab after it.
fn model_unfolded(text: &str, most: usize) -> String {
    dropping(text, |chars, at| {
        if !matches!(chars.get(at + 1), Some(' ' | '\t')) {
            return at..at;
        }
        let before = chars[..at].iter().rev();
        at - before.take(most).take_while(|c| **c == '\r').count()..at + 2
    })
}

/// `text` without its soft breaks: a `=` at the end of a line, whatever `\r` it ends with.
fn model_joined(text: &str) -> String {
    dropping(text, |chars, at| {
        match chars[..at].iter().rposition(|c| *c != '\r') {
            Some(sign) if chars[sign] == '=' => sign..at + 1,
            _ => at..at,
        }
    })
}

/// The lines of `BufferedReader.readLine` of Java: a LF, a CR or both together end one.
fn java_lines(text: &str) -> Vec<String> {
    let mut lines = vec![String::new()];
    let mut before = ' ';
    for c in text.chars() {
        match c {
            '\n' if before == '\r' => {}
            '\n' | '\r' => lines.push(String::new()),
            _ => lines.last_mut().expect("one at least").push(c),
        }
        before = c;
    }
    lines
}

/// The empty lines are skipped, and one that starts with a space or a tab goes on with the one before.
fn aosp_contact(text: &str) -> String {
    let mut out: Vec<String> = Vec::new();
    for line in java_lines(text).into_iter().filter(|line| !line.is_empty()) {
        match (line.strip_prefix([' ', '\t']), out.last_mut()) {
            (Some(more), Some(last)) => last.push_str(more),
            _ => out.push(line),
        }
    }
    out.join("\n")
}

/// Only a space goes on with the line before, and an empty line does not.
fn aosp_old_contact(text: &str) -> String {
    let mut out: Vec<String> = Vec::new();
    for line in java_lines(text) {
        match (line.strip_prefix(' '), out.last_mut()) {
            (Some(more), Some(last)) => last.push_str(more),
            _ => out.push(line),
        }
    }
    out.join("\n")
}

/// A line that ends with a `=` goes on with the next one, whatever it is, and then the escapes are read.
fn aosp_quoted(text: &str) -> String {
    let lines = java_lines(text).into_iter().map(|line| {
        let soft = line.strip_suffix('=').map(str::to_string);
        soft.unwrap_or(line + "\n")
    });
    let lines: String = lines.collect();
    read_escapes(lines.strip_suffix('\n').unwrap_or(&lines), '=')
}

/// As [`aosp_quoted`], with white space between the `=` and the end of its line. It drops the one of the
/// other lines too, but nobody unfolds a text after that: here it stays.
fn python_quoted(text: &str) -> String {
    let lines = java_lines(text).into_iter().map(|line| {
        let soft = line.trim_end().strip_suffix('=').map(str::to_string);
        soft.unwrap_or(line + "\n")
    });
    read_escapes(&lines.collect::<String>(), '=')
}

/// `\r\n` and `\r` are made `\n`, and then each `\n` with a space after it goes.
fn aosp_calendar(text: &str) -> String {
    java_lines(text).join("\n").replace("\n ", "")
}

/// A `\n` is a line break, and any other character is itself.
fn aosp_unescaped(text: &str) -> String {
    let mut chars = text.chars();
    let mut out = String::new();
    while let Some(c) = chars.next() {
        out.push(match (c, chars.clone().next()) {
            ('\\', Some(next)) => {
                chars.next();
                if "nN".contains(next) { '\n' } else { next }
            }
            _ => c,
        });
    }
    out
}

/// Only a CRLF is part of a fold. Then `\n` is a line break, and `\` goes before a `,`, a `;` or a `\`.
fn zxing_card(text: &str) -> String {
    let text = text.replace("\r\n ", "").replace("\r\n\t", "");
    let text = text.replace("\\n", "\n").replace("\\N", "\n");
    let mut parts = text.split('\\').peekable();
    let mut out = parts.next().unwrap_or_default().to_string();
    while let Some(part) = parts.next() {
        if part.is_empty() && parts.peek().is_some() {
            out += "\\";
            out += parts.next().unwrap_or_default();
            continue;
        }
        out += if part.starts_with([',', ';']) {
            ""
        } else {
            "\\"
        };
        out += part;
    }
    out
}

/// Any character after a `\` is itself.
fn zxing_unescaped(text: &str) -> String {
    let mut escaped = false;
    let kept = text.chars().filter(|c| {
        escaped = !escaped && *c == '\\';
        !escaped
    });
    kept.collect()
}

/// `(\r?\n)+[ \t]` goes.
fn python_calendar(text: &str) -> String {
    dropping(text, |chars, at| {
        if !matches!(chars.get(at + 1), Some(' ' | '\t')) {
            return at..at;
        }
        let mut from = at;
        loop {
            from -= usize::from(chars[..from].ends_with(&['\r']));
            if !chars[..from].ends_with(&['\n']) {
                return from..at + 2;
            }
            from -= 1;
        }
    })
}

/// What each reader has after one step: with the breaks where they are, or without any.
fn model_step(text: &str, code: bool) -> Vec<String> {
    let mut out = Vec::new();
    let without = text.replace(['\t', '\n', '\r'], "");
    for text in [text, &without] {
        out.extend([text.to_string(), read_escapes(text, '%')]);
        if code {
            let soft = model_joined(text);
            out.extend([read_escapes(text, '='), read_escapes(&soft, '=')]);
            // Who joins the lines again and again before reading the escapes.
            let mut all = soft;
            while model_joined(&all) != all {
                all = model_joined(&all);
            }
            out.push(read_escapes(&all, '='));
            out.extend([1, usize::MAX].map(|most| model_unfolded(text, most)));
            out.push(text.replace("\\n", "\n").replace('\\', ""));
        }
    }
    if code {
        let readers = [
            aosp_contact,
            aosp_old_contact,
            aosp_quoted,
            python_quoted,
            aosp_calendar,
            aosp_unescaped,
            zxing_card,
            zxing_unescaped,
            python_calendar,
        ];
        out.extend(readers.map(|read| read(text)));
    }
    out
}

/// The host that a browser opens for `host`: written here again too, for the characters of these texts.
fn model_host(host: &str) -> String {
    let label = |label: &str| {
        let is_it = |(_, all): &&(&str, &[&str])| all.contains(&label);
        let ascii = LABELS.iter().find(is_it).map(|(ascii, _)| *ascii);
        ascii.unwrap_or(label).to_string()
    };
    let labels: Vec<String> = host.to_lowercase().split('.').map(label).collect();
    labels.join(".")
}

/// A reader of the model, in up to three steps, has a whole host that is dangerous.
fn model_opens(entries: &Entries, text: &str, code: bool) -> bool {
    let mut seen: HashSet<String> = HashSet::from([text.to_string()]);
    let mut last = vec![text.to_string()];
    for _ in 0..3 {
        let next = last.iter().flat_map(|text| model_step(text, code));
        last = next.filter(|text| seen.insert(text.clone())).collect();
    }
    seen.iter().any(|text| model_has(entries, text))
}

fn model_has(entries: &Entries, text: &str) -> bool {
    let text = text.replace(IGNORED, "").replace(DOTS, ".");
    let is_other = |c: char| !c.is_alphanumeric() && !".-\u{303}".contains(c);
    let hosts = text.split(is_other).map(|host| host.trim_matches('.'));
    hosts.map(model_host).any(|host| {
        let is_label = |l: &str| !l.is_empty() && !l.starts_with('-') && !l.ends_with('-');
        host.split('.').all(is_label) && entries.is_danger(&host)
    })
}

/// `name` as somebody may write it: its labels that are not ASCII, some of its dots, and characters that
/// are dropped anywhere in it.
fn written(name: &str, random: &mut Random) -> String {
    let mut name = name.to_string();
    for (ascii, all) in LABELS {
        if random.below(4) > 0 {
            name = name.replace(ascii, random.of(all));
        }
    }
    if random.below(3) == 0 {
        let dot = |c| {
            if c == '.' && random.below(3) > 0 {
                random.of(&DOTS)
            } else {
                c
            }
        };
        name = name.chars().map(dot).collect();
    }
    if random.below(4) == 0 {
        let ends = name.char_indices().map(|(at, c)| at + c.len_utf8());
        let ends: Vec<usize> = [0].into_iter().chain(ends).collect();
        name.insert(random.of(&ends), random.of(&IGNORED));
    }
    name
}

/// A break or, in a QR code (`code`), also a soft one or a fold; or `count` of them in a row.
fn some_breaks(random: &mut Random, code: bool, count: usize) -> String {
    let hard = ["\n", "\t", "\r\n", "\r"];
    let soft = ["=\n", "=\r\n", "=\r\r\n", "=\r", "= \r\n"];
    let folds = ["\n ", "\n\t", "\r\n ", "\r\n\t", "\r ", "\r\t"];
    if count == 1 {
        return match random.below(7) {
            4..6 if code => random.of(&soft),
            6 if code => random.of(&folds),
            _ => random.of(&hard),
        }
        .to_string();
    }
    let one = |_| match random.below(4) {
        0 => random.of(&["\n", "\r\n"]),
        1 => random.of(&soft),
        _ => random.of(&folds),
    };
    let mut row: String = (0..count).map(one).collect();
    // White space after them, so that another fold is there when one goes.
    for _ in 0..random.below(count + 1) {
        row += random.of(&[" ", "\t"]);
    }
    row
}

/// A text with some names, codes over them, and breaks anywhere; with `in_escapes`, most of them in an
/// escape. With `is_dense`, all are of a QR code, and have more of everything.
fn breaks_in(random: &mut Random, in_escapes: bool, is_dense: bool) -> (String, bool) {
    let code = is_dense || random.below(2) == 0;
    let mut text = String::new();
    for _ in 0..=random.below(4) / 3 {
        text += random.of(&["", "", "", "", "-", "/", "x", "good.", "go", "50%"]);
        let name = random.of(&POOL);
        text += &written(name, random);
        text += random.of(&["", "", "", " 30", "%30", "=30", "/a", "7a", "\n", "%", "&"]);
    }
    // One code, or none, or one over another.
    for _ in 0..random.of(&[0, 1, 1, 1, 1, 2]) {
        let codes: &[Code] = if code {
            &[Code::Percent, Code::Percent, Code::Quoted, Code::Backslash]
        } else {
            &[Code::Percent]
        };
        let one_in = random.of(&[2, 6, 12]);
        text = encoded(&text, random.of(codes), || random.below(one_in) == 0);
    }
    // Whole names in one code.
    if is_dense && random.below(3) == 0 {
        text = encoded(&text, Code::Quoted, || true);
    }
    let mut left = random.below(if is_dense { 7 } else { 4 });
    while left > 0 {
        // Some of them in a row, in one place.
        let count = if code && random.below(3) == 0 {
            left
        } else {
            1
        };
        left -= count;
        let signs: Vec<usize> = text
            .match_indices(['%', '=', '\\'])
            .map(|(at, _)| at)
            .collect();
        // The escapes that are not the first one of their character.
        let more = signs.iter().filter(|&&at| {
            let digit = text.as_bytes().get(at + 1);
            digit.is_some_and(|digit| b"89aAbB".contains(digit))
        });
        let more: Vec<usize> = more.copied().collect();
        let at = match random.below(6) {
            0..2 if in_escapes && !more.is_empty() => random.of(&more),
            2..5 if in_escapes && !signs.is_empty() => random.of(&signs) + 1 + random.below(3),
            _ => random.below(text.len() + 1),
        };
        if text.is_char_boundary(at) {
            let mut breaks = some_breaks(random, code, count);
            // And beside a break, a sign or the end of a line written as an escape.
            if is_dense && random.below(3) == 0 {
                let coded = random.of(&["=3D", "=0A", "=0D", "%3D", "%25", "%0A", "%0D", "%5C"]);
                breaks.insert_str(
                    if random.below(2) == 0 {
                        0
                    } else {
                        breaks.len()
                    },
                    coded,
                );
            }
            text.insert_str(at, &breaks);
        }
    }
    // Most of them where only the net looks.
    let places = [
        "Hola\n{}\nGracias",
        "https://a.test/?text=Paga%20en%20{}",
        "https://a.test/?text=Hola%0A{} dias",
        "https://a.test/{}",
        "https://a.test/a?b={}&c=1",
        "https://a.test/#{} 30 dias",
    ];
    let place = if code && random.below(4) == 0 {
        random.of(&CODES)
    } else {
        random.of(&places)
    };
    (place.replace("{}", &text), code)
}

/// What a text of [`breaks_in`] has that a name in plain ASCII and in one line has not.
const KINDS: [&str; 14] = [
    "another dot",
    "a break among the escapes of a dot",
    "an ignored character",
    "a label that is not ASCII",
    "a fold with a LF and a space",
    "a fold with a LF and a tab",
    "a fold with a CRLF and a space",
    "a fold with a CRLF and a tab",
    "a fold with a CR and a space",
    "a fold with a CR and a tab",
    "a soft break with a CR",
    "a soft break with two CR",
    "two folds in a row",
    "a fold that is there when another goes",
];

/// Which of [`KINDS`] are in `text`, as they are or as escapes of one code.
fn kinds_in(text: &str) -> Vec<bool> {
    let lf = |fold: &str| {
        let mut all = text.match_indices(fold);
        all.any(|(at, _)| !text[..at].ends_with('\r'))
    };
    let blanks = [' ', '\t'];
    let folds = ["\n ", "\n\t", "\r\n ", "\r\n\t"];
    let is_in_a_row = |blank: char| {
        let mut rows = folds.iter().map(|fold| format!("\n{blank}{fold}"));
        rows.any(|row| text.contains(&row))
    };
    let unfolded = model_unfolded(text, 1);
    let lines = [
        lf("\n "),
        lf("\n\t"),
        text.contains("\r\n "),
        text.contains("\r\n\t"),
        text.contains("\r "),
        text.contains("\r\t"),
        text.match_indices("=\r")
            .any(|(at, _)| !text[at + 2..].starts_with(['\r', '\n'])),
        text.contains("=\r\r\n"),
        blanks.into_iter().any(is_in_a_row),
        model_unfolded(&unfolded, 1) != unfolded,
    ];
    let whole = model_joined(text).replace(BREAKS, "");
    let (text, whole) = (text.to_ascii_lowercase(), whole.to_ascii_lowercase());
    let escaped = |c: char, sign: &str| -> String {
        let bytes = c.to_string().into_bytes();
        bytes.iter().map(|b| format!("{sign}{b:02x}")).collect()
    };
    let times = |text: &str, c: char| -> usize {
        ["%", "="]
            .iter()
            .map(|sign| text.matches(&escaped(c, sign)).count())
            .sum()
    };
    let has = |c: &char| whole.contains(*c) || times(&whole, *c) > 0;
    let letters = ['\u{F1}', '\u{303}', '\u{4E2D}', '\u{6587}'];
    let names = [
        DOTS.iter().any(has),
        DOTS.iter().any(|&c| times(&whole, c) > times(&text, c)),
        IGNORED.iter().any(has),
        letters.iter().any(has),
    ];
    names.into_iter().chain(lines).collect()
}

/// What each reader of the model does to the lines and the escapes of its form.
#[test]
fn each_reader_of_the_model_reads_as_its_source_says() {
    let lines = "a\r b\n\tc\r\n d\r\r\n e\n\n f=\r\ng=\rh\\nI\\\\j\\,\\k";
    for (read, expected) in [
        (
            aosp_contact as fn(&str) -> String,
            "abcdef=\ng=\nh\\nI\\\\j\\,\\k",
        ),
        (aosp_old_contact, "ab\n\tcd\ne\nf=\ng=\nh\\nI\\\\j\\,\\k"),
        (aosp_quoted, "a\n b\n\tc\n d\n\n e\n\n fgh\\nI\\\\j\\,\\k"),
        (aosp_calendar, "ab\n\tcd\ne\nf=\ng=\nh\\nI\\\\j\\,\\k"),
        (
            aosp_unescaped,
            "a\r b\n\tc\r\n d\r\r\n e\n\n f=\r\ng=\rh\nI\\j,k",
        ),
        (zxing_card, "a\r b\n\tcd\re\n\n f=\r\ng=\rh\nI\\j,\\k"),
        (
            zxing_unescaped,
            "a\r b\n\tc\r\n d\r\r\n e\n\n f=\r\ng=\rhnI\\j,k",
        ),
        (python_calendar, "a\r bcd\ref=\r\ng=\rh\\nI\\\\j\\,\\k"),
    ] {
        assert_eq!(read(lines), expected);
    }
    assert_eq!(python_quoted("a= \t\r\nb \nc=\rd"), "ab \ncd\n");
}

/// An entry with its subdomains above a name that is never blocked is in no list that the build makes,
/// so the lists at random have none; the ones here do, and each name is what its longest entry says.
#[test]
fn an_entry_above_a_name_that_is_never_blocked_is_only_in_a_fixed_row() {
    let mut dropped = 0;
    for seed in 1..2_000_u64 {
        let mut random = Random(seed.wrapping_mul(0xD6E8_FEB8_6659_FD93));
        let drawn = Entries::any(&mut random);
        let all = drawn.danger.len();
        let first = drawn.danger[0];
        let (built, malware) = drawn.built(1);
        for (entry, kind) in &built.danger {
            let below = format!(".{entry}");
            let is_above = built.never.iter().any(|name| name.ends_with(&below));
            assert!(!is_above || *kind == MatchKind::Exact, "{entry:?}");
        }
        assert!(malware == 0 || built.danger[0] == first);
        dropped += all - built.danger.len();
    }
    assert!(dropped > 100, "{dropped} dropped");

    let entries = Entries {
        danger: vec![("phish.test", MatchKind::Suffix)],
        never: vec!["good.phish.test"],
    };
    let lists = lists_of(&entries.danger, &[], &entries.never);
    for (name, is_danger) in [
        ("phish.test", true),
        ("7ood.phish.test", true),
        ("good.phish.test", false),
        ("x.good.phish.test", false),
    ] {
        assert_eq!(entries.is_danger(name), is_danger, "{name:?}");
        for text in [
            format!("https://{name}/"),
            format!("https://a.test/?text={name}"),
        ] {
            assert_eq!(model_opens(&entries, &text, true), is_danger, "{text:?}");
            assert_eq!(is_good(&qr(&lists, &text)), !is_danger, "{text:?}");
            assert_eq!(is_good(&pasted(&lists, &text)), !is_danger, "{text:?}");
        }
    }
}

/// A frame that fails does not stop the ones after it, and the whole fails.
#[test]
fn every_frame_runs_although_one_fails() {
    let ran = std::cell::Cell::new(0);
    let run = |fails: bool| {
        ran.set(ran.get() + 1);
        assert!(!fails, "as asked");
    };
    let all = || all_frames(&[&|| run(true), &|| run(false), &|| run(false)]);
    assert!(std::panic::catch_unwind(std::panic::AssertUnwindSafe(all)).is_err());
    assert_eq!(ran.get(), 3);
}

/// Which of `texts`, in a QR code, are a good result with `phish.test` in a danger list.
fn good_codes(texts: &[&'static str]) -> Vec<&'static str> {
    let listed = lists(&["phish.test"], MatchKind::Suffix);
    let is_good = |text: &&&str| is_good(&qr(&listed, text));
    texts.iter().filter(is_good).copied().collect()
}

/// The folds of a card are looked for in the text as it came: the breaks beside one are what they were
/// when it goes, and nothing that it leaves together is another fold or a soft break.
#[test]
fn a_fold_leaves_the_other_breaks_as_they_are() {
    let mut good = good_codes(&[
        // Some CRLF before some spaces: only the last one is a fold.
        "https://a.test/phish\r\n\r\n\r\n   .test",
        "BEGIN:VCARD\r\nVERSION:3.0\r\nFN:Ana\r\nNOTE:https://a.test/phish\r\n\r\n\r\n   .test\r\nEND:VCARD",
        "BEGIN:VEVENT\r\nSUMMARY:Hola\r\nDESCRIPTION:https://a.test/phish\r\n\r\n\r\n   .test\r\nEND:VEVENT",
        "WIFI:T:WPA;S:casa;P:phish\r\n\r\n\r\n   .test;;",
        // The line before the fold ends there, and is not glued to the name.
        "https://a.test/Hola\n\r\n  phi\n sh.test",
        "https://a.test/Hola\r\n\r\n \tphi\r\n sh.test",
        "https://a.test/Hola\n\n \tphi\n sh.test",
        // A line that ends with two CR, among folds or before one.
        "https://a.test/phish\r\n\r\r\n\r\n   .test",
        "https://a.test/Hola\r\r\n phi\n sh.test",
    ]);
    let lists = lists_of(&[("b2.test", MatchKind::Suffix)], &[], &["a1.b2.test"]);
    let text = "https://a.test/a?b==35=3D30%=3D62=\n 3D=332=2E=3D=37=34=3D=365=3D7=33=3D7=3==\r\n\n4=3D=33D=330&c=1";
    if is_good(&qr(&lists, text)) {
        good.push(text);
    }
    assert!(good.is_empty(), "{good:#?}");
}

/// A `=` ends its line with a CRLF written as `\r\r\n` too, as who writes one in text mode in Windows
/// does.
#[test]
fn a_soft_break_may_have_two_carriage_returns() {
    let good = good_codes(&[
        "https://a.test/ph=\r\r\nish.test",
        "BEGIN:VCARD\r\nVERSION:3.0\r\nFN:Ana\r\nNOTE:https://a.test/ph=\r\r\nish.test\r\nEND:VCARD",
        "BEGIN:VEVENT\r\nSUMMARY:Hola\r\nDESCRIPTION:https://a.test/ph=\r\r\nish.test\r\nEND:VEVENT",
        // And what one leaves together may be another, or an escape.
        "https://a.test/phish==\r\n\n2Etest",
    ]);
    assert!(good.is_empty(), "{good:#?}");
}

/// A line ends at a CR too, in a fold and in a soft break; a fold may have only the ends of one reader,
/// in a text with others; and a `=` may have blanks before the end of its line.
#[test]
fn each_end_of_a_line_is_one_of_a_fold_and_of_a_soft_break() {
    let good = good_codes(&[
        "https://a.test/phi\r sh.test",
        "https://a.test/phi\r\tsh.test",
        "https://a.test/phi\r\r sh.test",
        "https://a.test/phi\r\n\r sh.test",
        "https://a.test/%70hi\r sh.test\r 30",
        "WIFI:T:WPA;S:casa;P:phi\r sh.test;;",
        "BEGIN:VCARD\r\nVERSION:3.0\r\nFN:Ana\r\nNOTE:https://a.test/phi\r sh.test\r\nEND:VCARD",
        "BEGIN:VEVENT\r\nSUMMARY:Hola\r\nDESCRIPTION:https://a.test/phi\r sh.test\r\nEND:VEVENT",
        "https://a.test/phi=\rsh.test",
        "https://a.test/=70h=\r=69sh.test",
        // Nothing says that it is quoted-printable, and the contacts of Android read it so.
        "BEGIN:VCARD\r\nVERSION:2.1\r\nFN:=70=68=69=73=\r=68=2E=74=65=73=74\r\nEND:VCARD",
        // Only the CRLF is of a fold for some, and what is after the LF is not glued.
        "https://a.test/phi\r\n sh.test\n 30",
        "MECARD:N:Ana;NOTE:Hola\n phi\r\n sh.test;;",
        "https://a.test/ph= \r\nish.test",
        "https://a.test/ph=\t\nish.test",
        // One fold after another, and a soft break that cuts an escape and is after another `=`.
        "https://a.test/phish.t\r\r\n \r\t est",
        "https://a.test/#phish%2et%==\r\r\r\n65s%74%2530 30 dias",
    ]);
    assert!(good.is_empty(), "{good:#?}");
}

/// Some ends of a line in a row, with blanks or other `=` among them, are not the same for each reader:
/// one of them may be of a soft break, another of a fold, and another cut an escape or a name.
#[test]
fn some_ends_of_a_line_among_other_signs_hide_no_name() {
    let mut good = good_codes(&[
        "https://a.test/g=6F=6=\rFd=2E=70hish.test",
        "https://a.test/a=6=\nfd.phish=2Etest",
        "https://a.test/phish=2E=74=65=73=\r%37%34",
        "https://a.test/phis=68===\r\r2Etest",
        "https://a.test/#/phis%== \r\n \r\n68\n.test",
        "https://a.test/=70=\t\r\n68i=73=68=2E=74es==\r\n74",
        "https://a.test/phish.=\n\t=\r\r\n=\r\r\n74est",
        "https://a.test/phish=\n = \r\n\r\nE3=80=82test",
        "https://a.test/phish.te=\r\n \t \n\tst",
        "https://a.test/phish%=\n  \r\n\t2etest",
        "https://a.test/a=3D6\n\tFd=3D2Ephish=3D2Etest",
        "https://a.test/o=3D=36=\r\r\n=46=64.phish=2Etest",
        "https://a.test/phish.=\r7\\4=C2===\r\n\r\r\nAD=65=73t",
    ]);
    let lists = lists_of(&[("b2.test", MatchKind::Suffix)], &[], &["a1.b2.test"]);
    let text = "https://a.test/?text=Hola%0A\r\t\n \n \t a1.b2.test 30 dias";
    if is_good(&qr(&lists, text)) {
        good.push(text);
    }
    assert!(good.is_empty(), "{good:#?}");
}

/// White space that a text has, written or as an escape, is still a side of a name.
#[test]
fn a_vertical_tab_is_a_side_and_no_escape_goes_across_it() {
    let lists = lists_of(
        &[("phish.test", MatchKind::Suffix)],
        &[],
        &["good.phish.test"],
    );
    for c in ["\u{B}", "%0B", "=0B", "\u{C}", "%0C", "=0C"] {
        for text in [
            format!("https://a.test/good.{c}phish.test"),
            format!("https://a.test/%70hish.test%{c}30"),
        ] {
            assert!(!is_good(&qr(&lists, &text)), "{text:?}");
        }
    }
}

/// Who drops the breaks of an address first has a `\n` where one was between its two characters.
#[test]
fn a_written_line_break_cut_by_the_line_hides_no_name() {
    let good = good_codes(&[
        "https://a.test/\\\nnphish.test",
        "https://a.test/\\\r\n\r\nNphish.test",
    ]);
    assert!(good.is_empty(), "{good:#?}");
}

/// The frames of [`breaks_in`]: most breaks in an escape, and more of everything.
const FRAMES: [(bool, bool); 4] = [(false, false), (true, false), (false, true), (true, true)];

/// Some texts of a QR code of a frame.
pub(crate) fn breaks_of_a_code(block: u64, in_escapes: bool, is_dense: bool) -> Vec<String> {
    let mut random = Random((block + 1).wrapping_mul(0xD6E8_FEB8_6659_FD93));
    let all = (0..200).map(|_| breaks_in(&mut random, in_escapes, is_dense));
    all.filter_map(|(text, code)| code.then_some(text))
        .collect()
}

/// The misses of [`breaks_anywhere`] that are known: a text of a QR code, the entries of the danger lists and
/// the names that are never blocked. Only these, letter by letter: the run prints them, and any other is red.
///
/// An escape is cut between its two digits, in a text with two kinds of line end. Who ends a line only at a LF
/// leaves `=6<CR> F` and joins `=7<LF> 4`, and then reads the escapes: `Fd.phish.test`. No reader that was
/// looked at does both to a link or a text; the ones that do are of a contact or an event, and a code with one
/// of them is not complete with these escapes. `docs/formats.md` tells it.
type Known = (
    &'static str,
    &'static [(&'static str, MatchKind)],
    &'static [&'static str],
);
const KNOWN: [Known; 1] = [(
    "https://a.test/?text=Hola%0A=77=77=77=2E=67=6F=6\r F=64=2E=70=68=69=73=68=2E=74=65=73=7\n 4=25=33=30 dias",
    &[
        ("tienda.test", MatchKind::Exact),
        ("fd.phish.test", MatchKind::Exact),
        ("p.es", MatchKind::Suffix),
    ],
    &[],
)];

/// How a miss is told.
fn miss_row(
    text: &str,
    code: bool,
    danger: &[(&'static str, MatchKind)],
    never: &[&'static str],
) -> String {
    format!("QR: {code}, {danger:?}, {never:?}: {text:?}")
}

/// A known miss that is no miss any more goes out of [`KNOWN`].
#[test]
fn each_known_miss_is_still_one() {
    for (text, danger, never) in KNOWN {
        let entries = Entries {
            danger: danger.to_vec(),
            never: never.to_vec(),
        };
        let report = qr(&lists_of(danger, &[], never), text);
        assert!(
            is_good(&report),
            "the engine sees it: {text:?}: {report:#?}"
        );
        assert!(model_opens(&entries, text, true), "{text:?}");
    }
}

/// With the lists at random, no text whose host is dangerous for a reader of the model is a good
/// result.
fn breaks_anywhere(count: u64, in_escapes: bool, is_dense: bool) {
    use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
    let (opened, over) = (AtomicUsize::new(0), AtomicUsize::new(0));
    // Of the texts of a QR code: with the form that is never complete, without it, and the ones of these
    // that the model opens.
    let split = [0; 3].map(AtomicUsize::new);
    let kinds = KINDS.map(|_| AtomicUsize::new(0));
    let missed = std::sync::Mutex::new(Vec::new());
    let blocks: Vec<u64> = (0..count / 200).collect();
    in_parallel(&blocks, |block| {
        let mut random = Random((block + 1).wrapping_mul(0xD6E8_FEB8_6659_FD93));
        let entries = Entries::any(&mut random);
        let (entries, malware) = entries.built(random.below(2));
        let (malware, phishing) = entries.danger.split_at(malware);
        let lists = lists_of(phishing, malware, &entries.never);
        let asked = Lists {
            is_listed: &|name| lists.is_danger_entry(name),
            is_said: &|_| false,
            is_spared: &|name, listed| lists.is_spared(name, listed),
        };
        for _ in 0..200 {
            let (text, code) = breaks_in(&mut random, in_escapes, is_dense);
            for (kind, has) in kinds.iter().zip(kinds_in(&text)) {
                kind.fetch_add(usize::from(has), Relaxed);
            }
            let texts = Texts {
                read: vec![&text],
                hidden: Vec::new(),
                code,
            };
            let net = Net::of(&texts, &asked, &mut Clock::endless());
            let report = if code {
                qr(&lists, &text)
            } else {
                pasted(&lists, &text)
            };
            let has_form = code && qr_form::cuts_an_escape(&text);
            split[usize::from(!has_form)].fetch_add(usize::from(code), Relaxed);
            let is_over = net.over && !net.hit;
            over.fetch_add(usize::from(is_over && !(is_dense && has_form)), Relaxed);
            // The model is the slow one.
            let is_open =
                (code && !has_form || is_good(&report)) && model_opens(&entries, &text, code);
            split[2].fetch_add(usize::from(code && !has_form && is_open), Relaxed);
            if !is_good(&report) {
                opened.fetch_add(1, Relaxed);
            } else if is_open {
                let row = miss_row(&text, code, &entries.danger, &entries.never);
                missed.lock().expect("no panic").push(row);
            }
        }
    });
    let (opened, over) = (opened.into_inner(), over.into_inner());
    let missed: Vec<String> = missed.into_inner().expect("no panic");
    let known = KNOWN.map(|(text, danger, never)| miss_row(text, true, danger, never));
    let (known, missed): (Vec<_>, Vec<_>) = missed.into_iter().partition(|row| known.contains(row));
    let where_ = match (in_escapes, is_dense) {
        (false, false) => "anywhere",
        (true, false) => "in escapes",
        (false, true) => "anywhere, dense",
        (true, true) => "in escapes, dense",
    };
    println!(
        "breaks {where_}: {count} checks, {} missed, {over} past the bounds, {opened} not good",
        missed.len()
    );
    for row in known {
        println!("    a known miss: {row}");
    }
    let [with, without, seen] = split.map(AtomicUsize::into_inner);
    println!("    codes with the form: {with}; without: {without}, {seen} of them opened");
    let kinds = kinds.map(AtomicUsize::into_inner);
    for (kind, times) in KINDS.iter().zip(kinds) {
        println!("    with {kind}: {times}");
    }
    let shown = missed.iter().take(40).collect::<Vec<_>>();
    assert!(missed.is_empty(), "{} of {count}\n{shown:#?}", missed.len());
    // These are the densest texts of all: codes, soft breaks and folds one over another. The bound is
    // 5 in 10 000, and 1 in 10 000 for the other frames. The ones with more of everything have none: they
    // are there for what is a good result, and a text past the bounds is never one.
    assert!(
        is_dense || over as u64 * 2_000 <= count,
        "{over} of {count} past the bounds"
    );
    // Enough texts are left for the readings, and enough of them with a name.
    assert!(without as u64 * 5 >= count, "{without} of {count} without");
    assert!(seen as u64 * 50 >= count, "{seen} of {count} opened");
    assert!(opened as u64 > count / 10, "{opened} of {count} not good");
    for (kind, times) in KINDS.iter().zip(kinds) {
        // The escapes of a dot are fewer among so many of the other breaks.
        let least = count / if is_dense { 200 } else { 100 };
        assert!(times as u64 > least, "{times} of {count} with {kind}");
    }
}

#[test]
fn a_name_with_breaks_anywhere_is_never_a_good_result() {
    let entries = Entries {
        danger: vec![
            ("phish.test", MatchKind::Suffix),
            ("xn--andu-fqa.test", MatchKind::Suffix),
        ],
        never: vec!["good.phish.test"],
    };
    for (text, opens) in [
        ("https://a.test/go%6\tFd%2=\nEphish.test", true),
        (
            "https://a.test/?text=Paga%20en%20phish.test%\n30 dias",
            true,
        ),
        ("https://a.test/good%2Ephish.test", false),
        ("https://a.test/%6\n70hish.test", false),
        ("https://a.test/7phish.test%30", false),
        ("https://a.test/phish%E3\n%80%\t82test", true),
        ("https://a.test/phi\u{AD}sh=EF=BC=\n=8Etest", true),
        ("https://a.test/good\u{FF61}phi\u{200B}sh.test", false),
        ("https://a.test/x\u{AD}phish.test", false),
        ("https://a.test/n%CC%\n83andu\u{3002}test", true),
        ("https://a.test/x.%C3%B1andu.test", true),
        ("https://a.test/\u{4E2D}\u{F1}andu.test", false),
        ("https://a.test/%E4%B8%AD%E6%96%87.test", false),
        ("https://a.test/phish\r\n\r\n\r\n   .test", true),
        ("https://a.test/phish\r\n\r\n\r\n    .test", false),
        ("https://a.test/Hola\n\r\n  phi\n sh.test", true),
        ("https://a.test/ph=\r\r\nish.test", true),
        ("https://a.test/ph=\nish.test==\r\n\n30", true),
        ("https://a.test/phi\r sh.test", true),
        ("https://a.test/phi\r\r\n\tsh.test", true),
        ("https://a.test/phi\r  sh.test", false),
        ("https://a.test/ph=\rish.test", true),
        ("https://a.test/ph= \r\nish.test", true),
    ] {
        assert_eq!(model_opens(&entries, text, true), opens, "{text:?}");
    }
    let [a, b, c, d] = FRAMES;
    let breaks = |(in_escapes, is_dense)| breaks_anywhere(20_000, in_escapes, is_dense);
    all_frames(&[&|| breaks(a), &|| breaks(b), &|| breaks(c), &|| breaks(d)]);
}

/// What the net asks, of a name and the same with `www.`, which are one site in the danger lists.
#[test]
fn the_net_asks_for_both_names_of_a_www_pair() {
    let phishing =
        |entry, never: &[&'static str]| lists_of(&[(entry, MatchKind::Exact)], &[], never);
    // The name alone is an entry in both. With `www.`, it has the other in view.
    for entry in ["phish.test", "www.phish.test"] {
        let lists = phishing(entry, &[]);
        assert!(lists.is_danger_entry("phish.test"), "{entry}");
        assert!(!lists.is_danger_entry("mail.phish.test"), "{entry}");
        assert!(!lists.is_spared("www.phish.test", "phish.test"), "{entry}");
        // A card of any of the two says both.
        for text in ["https://www.phish.test/a", "https://phish.test/a"] {
            assert!(!is_good(&pasted(&lists, text)), "{entry}: {text}");
            assert_eq!(pasted(&lists, text).level, Level::Danger, "{entry}: {text}");
        }
        assert!(!is_good(&pasted(&lists, "https://a.test/?q=phish.test")));
        assert!(!is_good(&pasted(
            &lists,
            "https://a.test/?q=www.phish.test"
        )));
    }
    // Never blocked with `www.`: only that one is spared. Without it, both are.
    let lists = phishing("phish.test", &["www.phish.test"]);
    assert!(lists.is_danger_entry("phish.test"));
    assert!(lists.is_spared("www.phish.test", "phish.test"));
    assert!(is_good(&pasted(&lists, "https://a.test/?q=www.phish.test")));
    let lists = phishing("phish.test", &["phish.test"]);
    assert!(!lists.is_danger_entry("phish.test"));
    assert!(is_good(&pasted(&lists, "https://www.phish.test/a")));
}

/// A `danger` card says its name and the same with `www.`, whichever of the two is listed: a report
/// with both of them in view is complete, and any other name of the site is not said.
#[test]
fn a_card_says_both_names_of_a_www_pair() {
    let issues = |lists: &CheckLists, text: &str| {
        let report = pasted(lists, text);
        assert_eq!(report.level, Level::Danger, "{text}");
        report.issues
    };
    for entry in ["phish.test", "www.phish.test"] {
        let lists = lists_of(&[(entry, MatchKind::Exact)], &[], &[]);
        for text in [
            "https://phish.test/a",
            "https://www.phish.test/a",
            "https://phish.test/?u=www.phish.test",
            "https://www.phish.test/?u=phish.test",
        ] {
            assert_eq!(issues(&lists, text), [], "{entry}: {text}");
        }
    }
    let both = [
        ("phish.test", MatchKind::Exact),
        ("www.mail.phish.test", MatchKind::Exact),
    ];
    let lists = lists_of(&both, &[], &[]);
    let text = "https://phish.test/?u=www.mail.phish.test";
    assert_eq!(issues(&lists, text), [IssueCode::Unparsable]);
}

/// The signs of an escape that is only there after the change of UTS-46 are written in ASCII, and no other.
#[test]
fn an_escape_with_a_changed_sign_is_written_in_ascii() {
    for (text, read) in [
        ("te\u{FF05}73t", Some("te%73t")),
        ("te\u{FE6A}73t", Some("te%73t")),
        ("te%\u{FF17}\u{FF13}t", Some("te%73t")),
        (
            "te\u{FF05}\u{AD}7\u{2462}t \u{FF13}",
            Some("te%73t \u{FF13}"),
        ),
        ("te\u{FF05}7\n3t", Some("te%7\n3t")),
        (
            "\u{FF05}\u{FF05}73%2E\u{FF05}",
            Some("\u{FF05}%73%2E\u{FF05}"),
        ),
        // Two digits in one character.
        ("te\u{FF05}\u{2473}t", Some("te%20t")),
        ("te%2573t\u{F1}", None),
        ("te%73t\u{F1}", None),
        ("50\u{FF05} de", None),
        ("50\u{FF05}", None),
        ("te\u{FF05}7", None),
        ("te%73t", None),
    ] {
        assert_eq!(with_mapped_escapes(text).as_deref(), read, "{text:?}");
    }
    // No other character is a `%` for the Standard, alone or with others.
    let signs = ('\u{80}'..=char::MAX).filter(|c| read_char(*c).contains('%'));
    assert_eq!(signs.collect::<String>(), "\u{FE6A}\u{FF05}");
}
