// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
//! No text with a listed name in view is ever a good complete result.

use super::*;
use crate::check::doubts::Doubts;
use crate::check::gate::tests::{PLAIN, in_parallel, is_good, lists, lists_without, pasted, qr};
use crate::check::gate::{Complete, Gate};
use crate::check::{IssueCode, Level};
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
    // Nor is a short card with every kind of escape in it one with too many links.
    let card = "BEGIN:VCARD\nFN:Ana\nNOTE:a%2526b x=5C \\\\ \\n =C3=A1\n b\nURL:https://tienda.test\nEND:VCARD";
    let report = qr(&clean, card);
    assert_eq!(report.issues, [IssueCode::Unparsable]);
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
const TEXTS: [&str; 14] = [
    "{}",
    "hola{}hola",
    "Entra en {}, hoy",
    "Hola\n{}\nGracias",
    "{}@tienda.test",
    "ana@{}",
    "Info/{}",
    "tienda.test/{}",
    "https://{}/a",
    "https://tienda.test/a.b/{}",
    "https://tienda.test/a?b={}&c=1",
    "https://tienda.test/?{}",
    "https://tienda.test/a#{}",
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
    Fold,
}

/// `text` written as `code`, each character if `which` says so, and always the sign of the code.
fn encoded(text: &str, code: Code, mut which: impl FnMut() -> bool) -> String {
    let mut out = String::new();
    for c in text.chars() {
        let sign = match code {
            Code::Percent | Code::Broken | Code::Between => '%',
            Code::Quoted => '=',
            Code::Backslash => '\\',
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
            Code::Fold => out.extend([c, '\n', ' ']),
        }
    }
    out
}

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
        let seen = net.hit || past;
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

/// The third judge. With `whole`, over every code point; without, over a part of everything.
fn every_place_of_a_listed_name(whole: bool) {
    let every: Vec<char> = ('\0'..=char::MAX)
        .filter(|c| !c.is_ascii_alphanumeric())
        .filter(|&c| whole || c < '\u{100}' || u32::from(c).is_multiple_of(2_999))
        .collect();
    let judge = Judge::new();
    in_parallel(&every, |&c| {
        for text in beside(c) {
            judge.see(&text, false);
            judge.see(&text, true);
        }
    });
    judge.done("beside a listed name");

    // Each code point in a few places, one after another; the places, the names and the codes turn.
    let judge = Judge::new();
    let places: Vec<(&str, bool)> = TEXTS
        .iter()
        .flat_map(|text| [(*text, false), (*text, true)])
        .chain(CODES.iter().map(|code| (*code, true)))
        .collect();
    let writings: Vec<(&str, &str)> = NAMES
        .iter()
        .flat_map(|(_, all)| all.iter().map(|written| (*written, *written)))
        .collect();
    in_parallel(&every, |&c| {
        for (n, (place, code)) in places.iter().enumerate() {
            let turn = n + u32::from(c) as usize;
            if !turn.is_multiple_of(7) {
                continue;
            }
            let (_, name) = writings[turn / 7 % writings.len()];
            if is_side(c, name) {
                judge.see(&place.replace("{}", &format!("{c}{name}{c}")), *code);
            }
        }
    });
    judge.done("every sign, in turns");

    // A sign of each kind with each place, each name, each code and each break.
    let judge = Judge::new();
    let mut signs: Vec<char> = (' '..='~').filter(|c| !c.is_ascii_alphanumeric()).collect();
    signs.extend("\0\t\n\r\u{B}\u{85}\u{A0}\u{AD}\u{AA}\u{B4}\u{B7}\u{F1}\u{301}\u{2026}".chars());
    signs
        .extend("\u{200B}\u{200D}\u{2028}\u{2122}\u{2460}\u{2488}\u{3000}\u{3002}\u{4E2D}".chars());
    signs.extend("\u{FE0F}\u{FEFF}\u{FF0E}\u{FF10}\u{FF41}\u{FFFD}\u{1F449}\u{E0001}".chars());
    let cases: Vec<(usize, char)> = signs.into_iter().enumerate().collect();
    in_parallel(&cases, |&(n, c)| {
        for (m, (place, code)) in places.iter().enumerate() {
            for (k, (_, name)) in writings.iter().enumerate() {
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
                if *code {
                    all.extend([
                        encoded(&bare, Code::Quoted, || true),
                        encoded(&bare, Code::Backslash, || true),
                        encoded(&twice, Code::Quoted, || true),
                        encoded(&twice, Code::Backslash, || false),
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
    every_place_of_a_listed_name(true);
    any_mix_of_writings(3_000_000);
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
    text.push(after);
    let mut folds = false;
    for _ in 0..random.below(4) {
        let how = if code {
            random.of(&[
                Code::Percent,
                Code::Broken,
                Code::Between,
                Code::Quoted,
                Code::Backslash,
                Code::Fold,
            ])
        } else {
            random.of(&[Code::Percent, Code::Broken, Code::Between])
        };
        let one_in = random.of(&[1, 2, 6]);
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
