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
    is_a_place_in_lines, is_card, linked_addresses, names_quoted_printable,
};

const FAMILIES: [Family; 3] = [Family::Contact, Family::Event, Family::Other];

/// Every list, with `phish.test` and what is under it in the one of phishing.
fn lists() -> CheckLists {
    lists_with("phish.test")
}

fn lists_with(listed: &str) -> CheckLists {
    let set = |names: &[&str]| {
        let names = names.iter().map(|n| (n.to_string(), MatchKind::Suffix));
        DomainSet::build_with_key([7; 16], names)
            .to_bytes()
            .expect("a small list")
    };
    let (phishing, empty) = (set(&[listed]), set(&[]));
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
        // A tab between the digits is taken out of an address.
        "=96=\r\n8\t7=2E",
        "te=\n%5C\n73t",
        "te=\n=5c73t",
        "te=%5c\n73t",
        "te=\n%0D0Dt",
        "te=\n%=0D\n0D73t",
        "=4=\r%0\tA=AD",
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
        "Total =\n8 euros",
        "Total =\n8 % de 82",
        "a=%0A%41",
        "https://a.test/?a=%5C82&b=%5c",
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

/// Each address that `text` declares, for its readers.
fn declared(text: &str) -> Vec<String> {
    let all = declared_addresses(text).into_iter();
    all.map(|declared| declared.address).collect()
}

#[test]
fn a_declared_address_is_the_one_that_its_reader_gives() {
    for (text, read) in [
        // A browser goes past the ends of lines and the tabs.
        (
            "URL:https://a.test\nx@b.test/",
            &["https://a.testx@b.test/"][..],
        ),
        ("uri:a.test\t@\t3232235777/", &["http://a.test@3232235777/"]),
        (
            "URLTO::https://a.test\nx@b.test/",
            &["https://a.testx@b.test/"],
        ),
        ("URL:https://a.test\n", &["https://a.test"]),
        // `http://` goes before one with no scheme, or with a port for one.
        ("URL: a.test @b.test/", &["http://a.test @b.test/"]),
        ("URL:a.test:8080/x", &["http://a.test:8080/x"]),
        ("URL:mailto:ana@a.test", &["mailto:ana@a.test"]),
        // No `\` goes here.
        (
            "URL:https://a.test\nx\\@b.test",
            &["https://a.testx\\@b.test"],
        ),
        // In these it goes, and only `URL:` is one.
        (
            "MEBKM:TITLE:a;URL:https\\://a.t\nest;;",
            &["https://a.test"],
        ),
        (
            "MECARD:N:Ana;URL:a.t\test;EMAIL:a@b.test;;",
            &["http://a.test"],
        ),
        (
            "MECARD:NOTE:url:a.test/URL:b.test;URL:c.test;;",
            &["http://b.test", "http://c.test"],
        ),
        ("https://a.test/x", &["https://a.test/x"]),
        ("https://a.test\nana@a.test", &[]),
        ("Hola", &[]),
    ] {
        assert_eq!(declared(text), read, "{text:?}");
    }
    for (line, read) in [
        (
            "URL:https://a.te\n st/\nEMAIL:a@b.test",
            &["https://a.te st/", "https://a.test/"][..],
        ),
        // `\n` is the end of a line for some, and for others `\` is one, or nothing.
        (
            "item1.URL:https://a.test\\nx@b.test/",
            &["https://a.test\\nx@b.test/", "https://a.testx@b.test/"],
        ),
        // ZXing ends the head in the next line.
        ("URL;X=a\nNOTE:b.test", &["http://b.test"]),
        // And opens what is after the scheme.
        (
            "URL;VALUE=uri:https://a.test/",
            &["http:////a.test/", "https://a.test/"],
        ),
    ] {
        assert_eq!(declared(&contact(line)), read, "{line:?}");
    }
}

/// Only in a contact is a mail one, and a word is a web in what is a contact or an event.
#[test]
fn what_a_person_writes_as_a_web() {
    let is = |text: &str| {
        let all = declared_addresses(text);
        let one = all.first().expect("an address");
        (one.in_card, one.is_mail)
    };
    assert_eq!(is(&contact("URL:ana.ruiz@a.test")), (true, true));
    assert_eq!(is("MECARD:N:Ana;URL:ana@a.test;;"), (true, true));
    assert_eq!(
        is("BEGIN:VEVENT\nURL:ana@a.test\nEND:VEVENT"),
        (true, false)
    );
    assert_eq!(is("URL:ana@a.test"), (false, false));
    for value in [
        "http://ana@a.test",
        "ana@a.test/",
        "ana@a.test:80",
        "a b@a.test",
        "@a.test",
    ] {
        assert_eq!(
            is(&contact(&format!("URL:{value}"))),
            (true, false),
            "{value}"
        );
    }
}

#[test]
fn a_link_of_a_text_ends_with_its_host() {
    for (text, read) in [
        (
            "Hola http://ana@a.test/x, https:\\//b.test.",
            &["http://ana@a.test", "https://b.test"][..],
        ),
        ("https:https://ana@a.test/", &["https://ana@a.test"]),
        (
            "https://a.test, https://b.test\u{bb} xhttps://c.test",
            &["https://a.test", "https://b.test"],
        ),
        ("https://a\\.test", &["https://a"]),
        (
            "BIZCARD:N:a;X:Hola;http://ana@a\\.test;;",
            &["http://ana@a.test"],
        ),
        // A contact of another phone, after it.
        (
            "BIZCARD:N:a;;\r\nMEMORY:http://a;b@c.test\r\n",
            &["http://a", "http://a;b@c.test"],
        ),
    ] {
        assert_eq!(linked_addresses(text), read, "{text:?}");
    }
    let note = contact("NOTE:ho\n\n la http://ana@a.test/");
    assert_eq!(linked_addresses(&note), ["http://ana@a.test"]);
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
        // The digits after a written end of a line are the ones of the escape that goes on.
        "https://a.test/#phish.tes=\r\n\t\n\r\n=\r\n  %0D0D\r\r\n\nt 30 dias",
        // The written end of a line may be cut too.
        "https://a.test/#phish.te=\n%=0D\n0D73t& 30 dias",
        // A `\` that is written as an escape.
        "https://a.test/?text=Hola%0Aphish.t=\n= \r\n\r %5C\t%0A\n65st=3D30 dias",
    ]);
    assert!(good.is_empty(), "{good:#?}");
}

/// A name that is not ASCII, cut twice: once inside a letter, and once by a tab between two digits.
#[test]
fn a_tab_between_the_digits_of_an_escape_is_never_good() {
    let text =
        "https://a.test/?text=Hola%0A=E4=B8=\r%0\tA=AD=E6=96=\r\n8\t7=2E=74=65=73=74=26 dias";
    let report = qr(&lists_with("xn--fiq228c.test"), text);
    assert!(!report.complete(), "{report:#?}");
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

/// Each reader gives an address that a browser opens somewhere no card says, or with a user that nothing
/// says.
#[test]
fn an_address_that_a_code_declares_is_never_good_without_its_card() {
    let card = |line: &str| contact(line);
    let texts = [
        // The end of a line that is written: Android 3.0 and 4.0, and ZXing.
        card("URL:https://ejemplo.test\\nx@otro.test/"),
        card("URL:ejemplo.test\\nx@otro.test/"),
        card("URL:banco.test\\n@\\n3232235777/"),
        // A scheme with the end of a line before its `:` is none.
        "URL:x\n:a\n ana@otro.test/".into(),
        "URL:x\r\n:mailto\n \n ana@[::1]/".into(),
        "URI:x\n:a\r\nana@323223577,7".into(),
        // A blank before the `@`.
        "URL:ejemplo.test @3232235777/".into(),
        "URL:https://ejemplo.test @3232235777/".into(),
        "URL:ejemplo.test\u{3000}@3232235777/".into(),
        "URL:https://ejemplo.test x@otro.test/".into(),
        "MECARD:N:Ana;URL:ejemplo.test @3232235777/;;".into(),
        "MECARD:N:Ana;URL:https://ejemplo.test x@otro.test/;;".into(),
        card("URL:ejemplo.test @3232235777/"),
        // An IP, however it is written.
        "URL:3232235777/a".into(),
        "URL:192.168.1.1".into(),
        "URL:0x7f.1/a".into(),
        "URL:127.1/a".into(),
        "URL:[::1]/".into(),
        "MECARD:N:Ana;URL:3232235777/a;;".into(),
        card("URL:3232235777/a"),
        card("URL:600123123"),
        "URL:ana@3232235777/".into(),
        card("URL:ana@3232235777"),
        // A name with no dot, where the reader opens it.
        "URL:router/a".into(),
        "URLTO:a:router/".into(),
        "MEBKM:TITLE:a;URL:router;;".into(),
        // A user.
        "URL:banco.test@otro.test/".into(),
        "URL:ana@otro.test".into(),
        card("URL:banco.test@otro.test"),
        card("URL:ana@otro.test/a"),
        card("URL:www.banco.test@router"),
        // A head that ends in the next line: ZXing.
        card("URL;X=a\nNOTE:banco.test\t@\t3232235777/"),
        card("URL;TYPE=WORK\nNOTE:3232235777/"),
        card("URL;TYPE=WORK\nNOTE:ejemplo.test @3232235777/"),
        card("URL;X=a\nNOTE:https://ejemplo.test\\nx@otro.test/"),
        card("item1.tel;X=a\nNOTE:600"),
        // After a name, a line with no `:` or an empty one, and a `URL` that is folded: Android 3.0.
        card("Casa\n URL:\n 192.168.1.1"),
        card("Casa\n\tURL:\r\n\r\n\t192.168.1.1"),
        card("Casa\n URL:banco.test\\\n n@3232235777"),
        card("ADR:a\nFOO\n\n U\n\n RL:banco.test\t@\t3232235777/"),
        card("FOO\n\n U\n\n RL:banco.test@otro.test/"),
        // Another `URL:` in a field: ZXing.
        "MECARD:N:Ana;NOTE:url:banco.test/URL:banco.test\t@\t3232235777/;;".into(),
        "MECARD:N:Ana;NOTE:url:ejemplo.test/URL:ot\nro.test/;;".into(),
        // No `\` goes from this one: ZXing.
        "URL:https://banco.test\nx\\@ ejemplo.test".into(),
        // A link of a text that its reader shows whole.
        "BIZCARD:N:a;;\r\nMEMORY:Hola; http://192.168.1.1/\r\n".into(),
        "BIZCARD:N:a;;\r\nMEMORY:;https://ejemplo.test@otro.test/\r\n".into(),
        // One of these without the field that ZXing asks of it is a text.
        "MECARD:URL:https://otro.test\\.banco.test/;;".into(),
        "MECARD:N: ;URL:https://otro.test\\.banco.test/;;".into(),
        "mecard:N:Ana;URL:https://otro.test\\.banco.test/;;".into(),
        " MECARD:N:Ana;URL:https://otro.test\\.banco.test/;;".into(),
        "MEBKM:NOTE:https://otro.test\\.banco.test/;;".into(),
        "WIFI:T:WPA;S:https://otro.test\\.banco.test/".into(),
        card("NOTE:ho\n\n la http://ana@otro.test/a"),
        card("GEO:https://ejemplo.test;@3232235777"),
        card("NOTE:https:https://ana@otro.test/a"),
        // So does ZXing, after an end of a line that is written.
        card("NOTE:Hola\\nhttps://3232235777\\.banco.test/"),
        card("NOTE:Hola\\Nhttps://otro.test\\.banco.test/"),
        "BEGIN:VEVENT\nDTSTART:20261224\nDESCRIPTION:a\\nhttp://otro.test\\.a.test/\nEND:VEVENT"
            .into(),
        // The calendar of Android leaves the `\`, and a browser ends the host there.
        "BEGIN:VEVENT\nSUMMARY:a\nDESCRIPTION:https://otro.test\\.banco.test/\nEND:VEVENT".into(),
    ];
    let good = good(&texts.iter().map(String::as_str).collect::<Vec<_>>());
    assert!(good.is_empty(), "{good:#?}");
}

/// What a person writes as the web of a contact is no address, and opens nothing that no card says.
#[test]
fn a_contact_with_no_web_is_good() {
    let mut texts: Vec<String> = Vec::new();
    for value in [
        "ana@correo.test",
        "ana.ruiz@correo.test",
        "@tallerruiz",
        "facebook/tallerruiz",
        "n/a",
        "N/A",
        "-",
        "ninguna",
        "No tiene web",
        "",
        "router/a",
        "https://www.taller.test/@ana?u=ana@correo.test",
        "https\\://www.taller.test",
        "mailto:ana@correo.test",
    ] {
        texts.push(contact(&format!("URL:{value}")));
        texts.push(format!("MECARD:N:Ana;URL:{value};TEL:600123123;;"));
    }
    // The ends of its lines are the ones of who wrote it.
    texts.push(contact("ADR:;;Calle Mayor 3\nBajo;Bilbao;;48001;"));
    texts.push("BEGIN:VEVENT\nSUMMARY:Cita\nURL:n/a\nEND:VEVENT".into());
    texts.push("URL:https://www.taller.test/@ana?u=ana@correo.test".into());
    texts.push("MECARD:N:Ana;URL:https\\://taller.test;EMAIL:ana@correo.test;;".into());
    texts.push(contact(
        "NOTE:Web \u{ab}https://taller.test\u{bb}, o https://taller.test; hola",
    ));
    let rows: Vec<&str> = texts.iter().map(String::as_str).collect();
    let good = good(&rows);
    let bad: Vec<_> = rows.iter().filter(|row| !good.contains(row)).collect();
    assert!(bad.is_empty(), "{bad:#?}");
}

/// The whole report of a text of some parts of the form, and of one beside it: the engine and its model may
/// be wrong together.
#[test]
fn the_report_of_a_part_of_the_form() {
    let lists = lists();
    let json = |start: &str, kind: &str, fields: &str| {
        format!(
            "{{\"version\":1,{start},\"more\":0,\"qr\":{{\"kind\":\"{kind}\",\"fields\":{{{fields}}},\"signals\":[],\"redacted\":false}},\"items\":[],\"notes\":[]}}"
        )
    };
    let bad = "\"level\":\"unchecked\",\"complete\":false,\"issues\":[\"unparsable\"]";
    let good = "\"level\":\"empty\",\"complete\":true,\"issues\":[]";
    for (text, beside) in [
        // Another character set.
        (
            contact("NOTE;CHARSET=ISO-8859-1:hola"),
            contact("NOTE;CHARSET=UTF-8:hola"),
        ),
        (
            contact("NOTE;CHARSET=US-ASCII:a\u{f1}o"),
            contact("NOTE;CHARSET=US-ASCII:hola"),
        ),
        // A head that goes on in the next line.
        (contact("TITLE;X=a\nNOTE:hola"), contact("TITLE\nNOTE:hola")),
        // A sign in a head.
        (contact("NOTE;X=^a:hola"), contact("NOTE;X=a:hola")),
        // A `"` with no pair.
        (contact("NOTE;X=\"a:hola"), contact("NOTE;X=\"a\":hola")),
        // A picture with something that is no base64.
        (
            contact("PHOTO;ENCODING=B:data:image/png;base64,aGk="),
            contact("PHOTO;ENCODING=B:aGk="),
        ),
        // `=0A` is the end of a line in an escape, and after one that is not written.
        ("Hola =\n3=0A hola".into(), "Hola =3 hola".into()),
        ("Hola =\n=0A hola".into(), "Hola = hola".into()),
        // What starts with two digits and is no property.
        (
            contact("NOTE:hola=\nBAILE:1"),
            contact("NOTE:hola=\nBDAY:1"),
        ),
    ] {
        let (kind, fields) = if is_card(&text) {
            ("contact", "\"name\":[\"Ana\"]")
        } else {
            ("text", "")
        };
        assert_eq!(
            qr(&lists, &text).to_json(),
            json(bad, kind, fields),
            "{text:?}"
        );
        assert_eq!(
            qr(&lists, &beside).to_json(),
            json(good, kind, fields),
            "{beside:?}"
        );
    }
}

/// The whole report of an address that a code declares or links, one for each part that decides it alone.
#[test]
fn the_report_of_a_part_of_an_address() {
    let lists = lists();
    let bad = "\"level\":\"unchecked\",\"complete\":false,\"issues\":[\"unparsable\"]";
    let contact_of = |fields: &str| {
        format!(
            "\"kind\":\"contact\",\"fields\":{{\"name\":[\"Ana\"]{fields}}},\"signals\":[],\"redacted\":false"
        )
    };
    let text_of = "\"kind\":\"text\",\"fields\":{},\"signals\":[],\"redacted\":false";
    let item = |text: &str, source: &str, host: &str, signal: &str, clean: &str| {
        let (level, signals) = if signal.is_empty() {
            ("nomatch", String::new())
        } else {
            let signal =
                format!("{{\"code\":\"{signal}\",\"severity\":\"caution\",\"part\":\"{signal}\"}}");
            ("caution", signal)
        };
        format!(
            "{{\"text\":\"{text}\",\"source\":\"{source}\",\"level\":\"{level}\",\"host\":\"{host}\",\"host_unicode\":\"{host}\",\"registrable\":\"{host}\",\"signals\":[{signals}],\"issues\":[],\"allowed_by_user\":false,\"clean\":{{\"status\":\"{clean}\",\"url\":null,\"removed\":[]}}}}"
        )
    };
    let banco = item("banco.test", "domain", "banco.test", "", "not_applicable");
    let caution = "\"level\":\"caution\",\"complete\":false,\"issues\":[\"unparsable\"]";
    let wifi = |name: &str| {
        let code = format!(
            "\"kind\":\"wifi\",\"fields\":{{\"ssid\":[\"{name}\"]}},\"signals\":[{{\"code\":\"qr_wifi_open\",\"severity\":\"caution\",\"part\":\"{name}\"}}],\"redacted\":true"
        );
        let item = item(name, "link", "https", "http", "unchanged");
        (format!("WIFI:S:{name};;"), caution, code, item)
    };
    let rows = [
        // An IP of the sixth version is no word of a contact.
        (
            contact("URL:[::1]/"),
            bad,
            contact_of(",\"url\":[\"[::1]/\"]"),
            String::new(),
        ),
        // Nor is a word with a user.
        (
            "MECARD:N:Ana;URL:banco.test\t@router;;".into(),
            bad,
            contact_of(",\"url\":[\"banco.test\\t@router\"]"),
            banco.clone(),
        ),
        // What is after the first `:` is a port, and what is before it no scheme.
        (
            "URL:router:8080/".into(),
            bad,
            text_of.into(),
            String::new(),
        ),
        // The second `URL:`.
        (
            "MECARD:N:Ana;URL:banco.test;URL:3232235777/;;".into(),
            bad,
            contact_of(",\"url\":[\"banco.test\",\"3232235777/\"]"),
            banco,
        ),
        // A card with another warning says nothing of the user.
        (
            "MECARD:N:Ana;URL:http://otro.test/;URL:ana@otro.test/a;;".into(),
            caution,
            contact_of(",\"url\":[\"http://otro.test/\",\"ana@otro.test/a\"]"),
            format!(
                "{},{}",
                item(
                    "http://otro.test/",
                    "link",
                    "otro.test",
                    "http",
                    "unchanged"
                ),
                item("otro.test", "email", "otro.test", "", "not_applicable")
            ),
        ),
        // The `]` that ends a link is of its host, and a port after it is not.
        wifi("http:https://[::1]/"),
        wifi("http:https://[::1]:80/"),
        // A browser sends no user for a `:` alone.
        (
            "URL:https::\t@router/".into(),
            "\"level\":\"nomatch\",\"complete\":true,\"issues\":[]",
            text_of.into(),
            item("https://router/", "link", "router", "", "unchanged"),
        ),
    ];
    for (text, start, code, items) in rows {
        assert_eq!(
            qr(&lists, &text).to_json(),
            format!(
                "{{\"version\":1,{start},\"more\":0,\"qr\":{{{code}}},\"items\":[{items}],\"notes\":[]}}"
            ),
            "{text:?}"
        );
    }
}

/// A bracket in the user of a link is not one of its host, and a name with only a `\\` is no name.
#[test]
fn a_bracket_in_the_user_or_an_empty_name_is_never_complete() {
    let rows = [
        "geo:1,2?q=https\\://a]@[::1]/",
        "geo:1,2?q=http:https://banco.test]@[::1]/",
        "WIFI:S:http:https://banco.test]@[::1]/;;",
        "geo:1,2?q=https\\://ejemplo.test[@otro.test/",
        "MECARD:N:\\ ;URL:https://otro.test\\.banco.test/;;",
    ];
    for text in rows {
        let report = qr(&lists(), text).to_json();
        assert!(report.contains("\"complete\":false"), "{text:?}: {report}");
    }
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
