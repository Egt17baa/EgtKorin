// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
//! The QR texts that the readers of contacts, of events and of QR codes take apart in another way than
//! the engine: how they are built, the forms that no check may call complete, and a card of each class
//! with what its reader has of it. The questions of `qr_form` are the model of the ones of the engine.

#[path = "support/qr_cards.rs"]
mod qr_cards;
#[path = "support/qr_form.rs"]
mod qr_form;

use std::collections::HashSet;
use std::fmt::Write as _;
use std::time::{Duration, Instant};

use korin_core::check::{
    CheckLimits, CheckLists, CheckListsInput, CheckReport, Level, ListInput, check_qr, check_text,
};
use korin_core::filter::{DomainSet, MatchKind};
use qr_cards::{Family, PROBES, axes, card, combinations};
use qr_form::{
    cuts_an_escape, declared_addresses, declares_a_charset, declares_base64,
    has_a_card_that_does_not_start_it, has_a_strange_head, has_an_escaped_name,
    is_a_place_in_lines, is_card, names_quoted_printable,
};

const FAMILIES: [Family; 3] = [Family::Contact, Family::Event, Family::Other];

/// Every list, with `phish.test` and what is under it in the one of phishing.
fn lists() -> CheckLists {
    let set = |names: &[&str]| {
        let names = names.iter().map(|n| (n.to_string(), MatchKind::Suffix));
        DomainSet::build_with_key([7; 16], names)
            .to_bytes()
            .expect("a small list")
    };
    let (phishing, empty) = (set(&["phish.test"]), set(&[]));
    CheckLists::load(CheckListsInput {
        phishing: ListInput::Bytes(&phishing),
        malware: ListInput::Bytes(&empty),
        shorteners: ListInput::Bytes(&empty),
        hosting: ListInput::Bytes(&empty),
        psl: ListInput::Bytes(b"KPS1\ntest\n"),
        brands: ListInput::Bytes(
            br#"{"version":1,"brands":[{"id":"marca","tokens":["marca"],"domains":["marca.test"]}]}"#,
        ),
        params: ListInput::Bytes(b"utm_*\n"),
        allow: Vec::new(),
        never_block: Vec::new(),
    })
}

fn qr(lists: &CheckLists, text: &str) -> CheckReport {
    let deadline = Instant::now() + Duration::from_secs(60);
    check_qr(lists, text, deadline, &CheckLimits::default()).expect("a short text")
}

/// Every pair of values gives its text, and the plain one shows the host of its probe.
#[test]
fn the_texts_are_built_from_every_pair_of_values() {
    let lists = lists();
    for family in FAMILIES {
        let axes = axes(family);
        let sizes: Vec<usize> = axes.iter().map(|axis| axis.values.len()).collect();
        for probe in &PROBES {
            let plain = card(family, &axes, &vec![0; sizes.len()], probe);
            let report = qr(&lists, &plain);
            let mut shown = report.items.iter().filter_map(|item| item.host.as_deref());
            assert!(shown.any(|h| probe.hosts.contains(&h)), "{plain:?}");
        }
        let (mut texts, mut count) = (HashSet::new(), 0);
        combinations(&sizes, 2, &mut |at| {
            count += 1;
            texts.insert(card(family, &axes, at, &PROBES[0]));
        });
        // Some values do nothing without others.
        assert!(texts.len() * 10 > count * 8, "{} of {count}", texts.len());
    }
}

/// Writes the texts for the readers, which are not in the repository: a line for each one, with its
/// family, its probe and its values, and the text with its escapes.
#[test]
#[ignore = "writes the file that QR_CARDS names: run in release"]
fn write_the_texts_for_the_readers() {
    use std::io::Write as _;
    let path = std::env::var("QR_CARDS").expect("QR_CARDS names a file");
    let file = std::fs::File::create(path).expect("the file is made");
    let mut out = std::io::BufWriter::new(file);
    for family in FAMILIES {
        let axes = axes(family);
        let sizes: Vec<usize> = axes.iter().map(|axis| axis.values.len()).collect();
        combinations(&sizes, 3, &mut |at| {
            for probe in &PROBES {
                let mut text = String::new();
                for unit in card(family, &axes, at, probe).encode_utf16() {
                    match u8::try_from(unit) {
                        Ok(b'\\') => text.push_str("\\\\"),
                        Ok(b @ b' '..=b'~') => text.push(char::from(b)),
                        _ => write!(text, "\\u{unit:04x}").expect("in memory"),
                    }
                }
                let at: Vec<String> = at.iter().map(usize::to_string).collect();
                let line = format!("{family:?}.{}.{}\t{text}", probe.code, at.join(","));
                writeln!(out, "{line}").expect("the file is written");
            }
        });
    }
}

fn contact(line: &str) -> String {
    format!("BEGIN:VCARD\nVERSION:3.0\nN:Ana\n{line}\nEND:VCARD")
}

#[test]
fn a_declared_quoted_printable_is_in_view() {
    for text in [
        "URL;ENCODING=QUOTED-PRINTABLE:=61",
        "URL;X-A=\"a:b\";ENCODING=quoted-printable:=61",
        "URL;QUOTED-PRINTABLE:=61",
        "URL;ENCODING=\u{1}QUOTED-PRINTABLE:=61",
        "URL;ENCODING=QUOTED-\r\n PRINTABLE:=61",
        "URL;ENCOD\u{131}NG=QUOTED-PR\u{131}NTABLE:=61",
        "URL;ENCOD\u{130}NG=QUOTED-PR\u{130}NTABLE:=61",
    ] {
        assert!(names_quoted_printable(&contact(text)), "{text:?}");
        assert!(names_quoted_printable(text), "{text:?}");
    }
    for text in ["NOTE:quoted printable", "NOTE:QUOTED_PRINTABLE", "URL:=61"] {
        assert!(!names_quoted_printable(&contact(text)), "{text:?}");
    }
}

#[test]
fn a_strange_head_is_not_plain() {
    for line in [
        "URL;X-A=\"a:b\":https://a.test",
        "URL;X-A=\"a\r\n :b\":https://a.test",
        "URL;X-A=\":https://a.test",
        "URL;\u{1}TYPE=a:https://a.test",
        "\u{1}URL:https://a.test",
        "URL;X-A=a\\:b:https://a.test",
        "URL;X-A=a^nb:https://a.test",
    ] {
        assert!(has_a_strange_head(&contact(line)), "{line:?}");
        assert!(!has_a_strange_head(line), "no card: {line:?}");
    }
    for line in [
        "TEL;TYPE=\"voice,cell\":600111222",
        "item1.URL;TYPE=Casa:https://a.test",
        "NOTE:Hola \"Ana\r\n  y \"Eva\": a\\, b ^ c",
        "URL;X-A=\"a;b\":https://a.test",
    ] {
        assert!(!has_a_strange_head(&contact(line)), "{line:?}");
    }
}

#[test]
fn a_name_that_starts_with_an_escape() {
    for line in ["FN:=61=62", "fn: =61", "item1.FN;TYPE=a:=61", "FN:\r\n =61"] {
        assert!(has_an_escaped_name(&contact(line)), "{line:?}");
    }
    for line in ["FN:Ana = Eva", "NOTE:=61", "FN:"] {
        assert!(!has_an_escaped_name(&contact(line)), "{line:?}");
    }
}

#[test]
fn a_card_with_another_character_set() {
    for line in [
        // EBCDIC whose bytes are UTF-8 too: a reader has `HtTps://OtRo.Es/`.
        "URL;CHARSET=IBM037:\u{223}\u{35E2}zaa\u{5A3}\u{656}K\u{162}a",
        "URL;charset=UTF-16BE:a",
        "URL;CHARSET=UTF-8;CHARSET=UTF-16BE:a",
        "URL;CHAR\u{17F}ET=UTF-16BE:a",
        "URL;CHARSET=:a",
        "URL;CHARSET=UTF-81:a",
    ] {
        assert!(declares_a_charset(&contact(line)), "{line:?}");
    }
    for line in ["N;CHARSET=UTF-8:Ana", "N;charset=us-ascii;X-A=b:Ana"] {
        assert!(!declares_a_charset(&contact(line)), "{line:?}");
    }
    assert!(!declares_a_charset("https://a.test/?charset=ISO-8859-1"));
    assert!(is_card("Hola\nbegin : vcard\n") && !is_card("MECARD:N:Ana;;"));
}

#[test]
fn an_escape_that_the_end_of_a_line_cuts() {
    for text in [
        // A contacts app has `phish.test` in each `FN`.
        "FN:=70=68=69=73=68=2E=74=65=\n\n \n 7=\n3=74",
        "FN:=70=68=69=73=68=2E=74=65=\r\n\r\n \r\n 7=\r\n3=74",
        "FN:=70=68=69=73=68=2E=74=65=\n \n\n 7=\n3=74",
        // For who decodes twice, or joins lines in another order.
        "phish=\r=0A2Etest",
        "https://a.test/phish=\r=0A2Etest",
        "=\r=0A70hish=2E=74est",
        "p=68=69=\n \n\n\n\t 7=\r3h=2E=74est",
        "https://a.test/phi=C2==\nad=\n\n \n\t73h.test",
        "https://a.test/phi=3D\n\tsh.test",
        "https://a.test/phish=\n=0A2Etest",
        // A soft break and nothing else, between two escapes too.
        "=70=\n=68",
        "=7=\r\n0",
        "=\n70",
        "=\\\n70",
        "= \t\r70",
        "%3D\r\n 70",
        "=253D\n70",
        "NOTE:a=\n ADR",
        // The end of a line written as an escape is one too.
        "tes=\r\n \n =0At",
        "te=\r\n7\t=\n%0A3t",
        "ph=\r\n=\r\r\n=0A0A\rish",
        // A fold, whatever comes after it.
        "phi=3D\n\t\\sh",
        "te%3D\r\n\t\\st",
        "Total =\n82 euros",
    ] {
        assert!(cuts_an_escape(text), "{text:?}");
    }
    for text in [
        "https://wa.me/34600111222?text=Hola%0A%0A20%20a%3D%0A30",
        "mailto:ana@a.test?body=1%20%3D%0D%0A2",
        "https://a.test/?a=b==&c=%3D%3D",
        "https://a.test/?a=%2520%5Cb%255C",
        "SMSTO:600111222:a = b\nc",
        "Total = 82\n=SUMA(A1:A3)\nfin",
        // A picture with a property after it.
        "PHOTO;ENCODING=b:aGk=\r\nBDAY:1980-05-06\r\nEND:VCARD",
        "PHOTO;ENCODING=b:aGk==\r\nadr;type=home:;;Mayor 3",
        "=70 =68\n=69",
        "a=0A=0Ab",
        "https://a.test/?d=ab%3D%3D\nGracias",
        "a ==0Ab",
        "",
        "=",
    ] {
        assert!(!cuts_an_escape(text), "{text:?}");
    }
}

/// These have a name in a fold and no escape: the readings have it, and the form says nothing of them.
#[test]
fn a_name_in_a_fold_is_no_cut_escape() {
    for text in [
        "https://phi\r sh.test/a",
        "https://phi\r\n sh.test/a",
        "ph=\rxx\nish.test",
    ] {
        assert!(!cuts_an_escape(text), "{text:?}");
    }
}

#[test]
fn a_card_that_something_is_before() {
    let card = contact("URL:https://a.test");
    for text in [
        format!("Hola\n{card}"),
        format!("https://a.test\r\n{card}"),
        format!("WIFI:S:casa;;\n{card}"),
        format!("\u{1}{card}"),
        card.replacen("VCARD\n", "VCARD\n \n", 1),
        card.replacen("VCARD\n", "VCARD \n", 1),
        card.replacen("BEGIN:", "BEGIN\n :", 1),
        "a BEGIN:VEVENT".to_string(),
        "MECARD:N:BEGIN:VCARD;;".to_string(),
    ] {
        assert!(has_a_card_that_does_not_start_it(&text), "{text:?}");
    }
    for text in [
        card.clone(),
        format!("\u{FEFF}\r\n {card}"),
        card.replace('\n', "\r").replace("BEGIN:V", "begin:v"),
        "BEGIN:VCARD".to_string(),
        "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nEND:VEVENT".to_string(),
        "Hola, BEGIN".to_string(),
    ] {
        assert!(!has_a_card_that_does_not_start_it(&text), "{text:?}");
    }
}

#[test]
fn a_place_with_lines() {
    for text in [
        "geo:1,2\nhola",
        "GEO:1,2?q=a\r\nMEMORY:b",
        "\u{FEFF}geo:1,2\rb\n",
    ] {
        assert!(is_a_place_in_lines(text), "{text:?}");
    }
    for text in ["geo:1,2?q=a%0Ab", "\ngeo:1,2\r\n", "GEO 1\n2", "a\ngeo:1,2"] {
        assert!(!is_a_place_in_lines(text), "{text:?}");
    }
}

#[test]
fn a_declared_base64_that_is_no_picture() {
    for line in [
        "URL;ENCODING=B:aHR0cHM6Ly9hLnRlc3Q=",
        "NOTE;ENCODING=base64:aGk=",
        "URL;BASE64:aGk=",
        "item1.URL;TYPE=a;encoding=\"b\":aGk=",
        "X-FOO;ENCODING=\r\n B:aGk=",
        "PHOTO;ENCODING=B:https://a.test",
        "PHOTO;\u{1}ENCODING=B:aGk=\u{1}",
    ] {
        assert!(declares_base64(&contact(line)), "{line:?}");
    }
    for line in [
        "PHOTO;ENCODING=B;TYPE=JPEG:aGk=",
        "photo;JPEG;ENCODING=BASE64:aGk\r\n =\r\n",
        "LOGO;ENCODING=b:aGk=",
        "SOUND;ENCODING=b:aGk=",
        "item1.KEY;ENCODING=b:aGk=",
        "PHOTO:data:image/png;base64,aGk=",
        "NOTE:ENCODING=B",
        "URL;TYPE=B:https://a.test",
    ] {
        assert!(!declares_base64(&contact(line)), "{line:?}");
    }
    assert!(!declares_base64("NOTE;ENCODING=B:aGk="));
}

#[test]
fn an_address_is_read_without_the_ends_of_its_lines() {
    for (text, read) in [
        (
            "URL:https://a.test\nx@b.test/",
            vec!["https://a.testx@b.test/"],
        ),
        (
            "uri:a.test\t@\t3232235777/",
            vec!["http://a.test@3232235777/"],
        ),
        (
            "URLTO::https://a.test\nx@b.test/",
            vec!["https://a.testx@b.test/"],
        ),
        (
            "MEBKM:TITLE:a;URL:https\\://a.t\nest;;",
            vec!["https://a.test"],
        ),
        (
            "MECARD:N:Ana;URL:a.t\test;EMAIL:a@b.test;;",
            vec!["http://a.test"],
        ),
        ("MECARD:N:Ana;\nURL:a.test;\nEMAIL:a@b.test;;", vec![]),
        ("URL:https://a.test\n", vec![]),
        ("https://a.test\nana@a.test", vec![]),
    ] {
        assert_eq!(declared_addresses(text), read, "{text:?}");
    }
    let read = declared_addresses(&contact("URL:https://a.te\n st/\nEMAIL:a@b.test"));
    assert_eq!(read, ["https://a.te st/", "https://a.test/"]);
    assert!(declared_addresses(&contact("URL:https://a.test\nEMAIL:a@b.test")).is_empty());
}

/// The texts of `rows` whose result is a good one: complete, with no danger.
fn good<'a>(rows: &[&'a str]) -> Vec<&'a str> {
    let lists = lists();
    let is_good = |text: &&str| {
        let report = qr(&lists, text);
        report.complete() && !matches!(report.level, Level::Caution | Level::Danger)
    };
    rows.iter().copied().filter(is_good).collect()
}

/// What each reader has of a text, run from its source: the vCard parsers of Android (2.1, 3.0 and 4.0)
/// and its calendar as they were on 2026-12-23, and the parsers of ZXing 3.5.4.
#[test]
fn a_text_that_a_reader_takes_apart_in_another_way_is_never_good() {
    let good = good(&[
        // ZXing opens both: the user before the `@` and the name after it are of one address.
        "URI:https://tienda.test\nx@otro.test/x",
        "URI:HTTPS://BANCO.T\n EST@3232235777/",
        // `URL` is https://otro.test/x: Android 2.1, 3.0 and 4.0.
        "BEGIN:VCARD\nN:Ana\nURL;ENCODING=QUOTED-PRINTABLE\u{1}:https=3A//otro=2Etest/x\nEND:VCARD",
        // `TITLE`: Android 2.1. `N`: Android 3.0.
        "BEGIN:VCARD\nVERSION:2.1\nN:Ana\nTITLE;\u{1}ENCODING=QUOTED-PRINTABLE:https=3A//otro=2Etest/x\nEND:VCARD",
        "BEGIN:VCARD\nVERSION:3.0\nN;ENCODING=QUOTED-PRINTABLE\u{1}:https=3A//otro=2Etest/x;;;;\nEND:VCARD",
        // `URL` and `N`: ZXing.
        "BEGIN:VCARD\nN:Ana\nURL;ENCODING=QUOTED-PR\u{131}NTABLE:https=3A//otro=2Etest/x\nEND:VCARD",
        "BEGIN:VCARD\nVERSION:3.0\nN;ENCODING=QUOTED-PR\u{131}NTABLE:https=3A//otro=2Etest/x;;;;\nEND:VCARD",
        // `FN`, that declares nothing: Android 2.1, 3.0 and 4.0.
        "BEGIN:VCARD\nN:Ana\nFN:=68=74=74=70=73=3A=2F=2F=6F=74=72=6F=2E=74=65=73=74=2F=78\nEND:VCARD",
        "BEGIN:VCARD\rVERSION:3.0\rN:Ana\rFN:=68=74=74=70=73=3A=2F=2F=6F=74=72=6F=2E=74=65=73=74=2F=78\rEND:VCARD\r",
        // `phish.test` in EBCDIC: Android 3.0. In UTF-16: Android 2.1.
        "BEGIN:VCARD\nVERSION:3.0\nN:Ana\nFN;CHARSET=IBM037:=97=88=89=A2=88=4B=A3=85=A2=A3\nEND:VCARD",
        "BEGIN:VCARD\nVERSION:2.1\nN:Ana\nFN;TYPE=\"a\"\"b:c\";CHARSET=UTF-16:=00=70=00=68=00=69=00=73=00=68=\n=00=2E=00=74=00=65=00=73=00=74\nEND:VCARD",
        // `https://otro.test/x` in a card that something is before: Android 2.1, 3.0 and 4.0, its
        // calendar, and ZXing.
        "BEGIN : VCARD \nN:Ana\nURL:https://o\n tro.test/x\nEND:VCARD",
        "Hola\nBEGIN:VCARD\nN:Ana\ntitle:https://o\n tro.test/x\nEND:VCARD",
        "BCD\rBEGIN:VCARD\rN:https://o\n tro.test/x;;;;\rEND:VCARD\r",
        "BCD\nBEGIN:VEVENT\nDTSTART:20261224T100000Z\nURL:https://o\n tro.test/x\nEND:VEVENT",
        "BCD\nBEGIN:VEVENT\nDTSTART:20261224T100000Z\nSUMMARY:https://o\r\n tro.test/x\nEND:VEVENT",
        // The note of a contact with an address: ZXing.
        "geo:1,2?q=a\r\nMEMORY:HTTPS://O\\TRO.TEST/X\r\n",
        // Bytes that are `phish.test`: Android 2.1.
        "BEGIN:VCARD\nN:Ana\n URL;ENCODING=B:cGhpc2gudGVzdA==\nEND:VCARD",
    ]);
    assert!(good.is_empty(), "{good:#?}");
}

/// The three readers of Android have `Hola` in each one.
#[test]
fn a_declared_quoted_printable_is_never_good() {
    let mut texts = Vec::new();
    for version in ["2.1", "3.0", "4.0"] {
        for name in ["NOTE", "FN", "URL"] {
            for head in [
                ";X-A=\"a:b\";ENCODING=",
                ";TYPE=\"a:b\";ENCODING=",
                ";ENCODING=\u{1}",
                ";\u{1}ENCODING=",
                ";ENCOD\u{131}NG=",
                ";ENCODING=",
            ] {
                texts.push(format!(
                    "BEGIN:VCARD\r\nVERSION:{version}\r\nN:Ana\r\n{name}{head}QUOTED-PRINTABLE:=48=6F=6C=61\r\nEND:VCARD"
                ));
            }
        }
    }
    let good = good(&texts.iter().map(String::as_str).collect::<Vec<_>>());
    assert!(good.is_empty(), "{} good: {good:#?}", good.len());
}

#[test]
fn an_escape_that_the_end_of_a_line_cuts_is_never_good() {
    let good = good(&[
        // The contacts of Android have `phish.test` in each `FN`.
        "BEGIN:VCARD\nVERSION:3.0\nFN:=70=68=69=73=68=2E=74=65=\n\n \n 7=\n3=74\nEND:VCARD",
        "BEGIN:VCARD\r\nVERSION:3.0\r\nFN:=70=68=69=73=68=2E=74=65=\r\n\r\n \r\n 7=\r\n3=74\r\nEND:VCARD",
        "BEGIN:VCARD\nVERSION:3.0\nFN:=70=68=69=73=68=2E=74=65=\n \n\n 7=\n3=74\nEND:VCARD",
        // Only who decodes twice or in another order has it.
        "phish=\r=0A2Etest",
        "https://a.test/phish=\r=0A2Etest",
        "=\r=0A70hish=2E=74est",
        "p=68=69=\n \n\n\n\t 7=\r3h=2E=74est",
        "https://a.test/phi=C2==\nad=\n\n \n\t73h.test",
        "https://a.test/phi=3D\n\tsh.test",
        "https://a.test/phish=\n=0A2Etest",
        "https://a.test/?u=phish.tes=\r\n\n \n =0At",
        "https://a.test/?u=phish.te=\r\n7\t=\n%0A3t",
        "https://a.test/#\\p\\h\\i=3D\n\t\\sh\\.\r\n\\tes\\t\\% 30 dias",
    ]);
    assert!(good.is_empty(), "{good:#?}");
}

/// ZXing gives each one as one address, and a browser opens what is after the `@`.
#[test]
fn an_address_with_a_user_across_a_line_is_never_good() {
    let good = good(&[
        "URL:https://ejemplo.test\nx@otro.test/",
        "URLTO::https://ejemplo.test\nx@otro.test/",
        "MEBKM:TITLE:a;URL:https\\://ejemplo.test\nx@otro.test/;;",
        "URL:banco.test\t@\t3232235777/",
        "URI:banco.test\t@\t3232235777/",
        "URLTO::banco.test\t@\t3232235777/",
        "URL:banco.test\t@\nple/",
        "MECARD:N:Ana;URL:banco.test\t@\t3232235777/;;",
        "BEGIN:VCARD\nVERSION:3.0\nN:Ana\nURL:banco.test\t@\t3232235777/\nEND:VCARD",
    ]);
    assert!(good.is_empty(), "{good:#?}");
}

/// What `docs/formats.md` says that is good and that some reader, none of a phone, would open; and the
/// bytes of a picture, a sound or a key, which a reader gives to who shows it.
#[test]
fn the_known_limits_of_a_code() {
    let rows = [
        "Hola ph=\rxx\nish.test",
        "https://ejemplo.test\nx@otro.test/",
        "banco.test\t@\nple/",
        "banco.test\t@\t3232235777/",
        "BEGIN:VCARD\nN:Ana\nPHOTO;ENCODING=B:cGhpc2gudGVzdA==\nEND:VCARD",
        "BEGIN:VCARD\nN:Ana\nLOGO;ENCODING=B:cGhpc2gudGVzdA==\nEND:VCARD",
        "BEGIN:VCARD\nN:Ana\nSOUND;ENCODING=B:cGhpc2gudGVzdA==\nEND:VCARD",
        "BEGIN:VCARD\nN:Ana\nKEY;ENCODING=B:cGhpc2gudGVzdA==\nEND:VCARD",
    ];
    assert_eq!(good(&rows), rows);
}

/// Ordinary texts that look like one of the forms.
#[test]
fn an_ordinary_text_is_good() {
    let rows = [
        "https://tienda.test\ninfo@tienda.test",
        "https://a.test/?text=Hola%0A%0A20%20a%3D%0A30",
        "MECARD:N:Ana;TEL:600111222;URL:https://tienda.test;EMAIL:ana@tienda.test;;",
        "BEGIN:VCARD\r\nVERSION:3.0\r\nN:Ana\r\nURL:https://tienda.test\r\nEMAIL:ana@tienda.test\r\nEND:VCARD",
        "BEGIN:VCARD\r\nVERSION:3.0\r\nN:Ana\r\nPHOTO;ENCODING=b;TYPE=JPEG:aGk=\r\nBDAY:1980-05-06\r\nEND:VCARD",
        "BEGIN:VCARD\r\nVERSION:3.0\r\nN;CHARSET=UTF-8:Jos\u{E9}\r\nEND:VCARD",
        "geo:43.26,-2.93?q=Bilbao",
        "C:\\Users\\ana\nhttps://tienda.test",
        "=SUMA(A1:A3)\nhttps://tienda.test",
    ];
    assert_eq!(good(&rows), rows);
    let lists = lists();
    for text in [
        "C:\\Users\\ana\nhttps://tienda.test",
        "=SUMA(A1:A3)\nwww.tienda.test",
    ] {
        assert!(qr(&lists, text).complete(), "{text:?}");
        let deadline = Instant::now() + Duration::from_secs(60);
        let report = check_text(&lists, text, deadline, &CheckLimits::default());
        assert!(report.complete(), "{text:?}");
    }
}
