// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
//! The QR texts that the readers of contacts, of events and of QR codes take apart in another way than
//! the engine: how they are built, and the forms that no check may call complete. The engine does not ask
//! about those forms yet: here they are only a model.

#[path = "support/qr_cards.rs"]
mod qr_cards;
#[path = "support/qr_form.rs"]
mod qr_form;

use std::collections::HashSet;
use std::fmt::Write as _;
use std::time::{Duration, Instant};

use korin_core::check::{CheckLimits, CheckLists, CheckListsInput, ListInput, check_qr};
use qr_cards::{Family, PROBES, axes, card, combinations};
use qr_form::{
    cuts_an_escape, declared_addresses, declares_a_charset, declares_base64,
    has_a_card_that_does_not_start_it, has_a_strange_head, has_an_escaped_name,
    is_a_place_in_lines, is_card, names_quoted_printable,
};

const FAMILIES: [Family; 3] = [Family::Contact, Family::Event, Family::Other];

/// Every pair of values gives its text, and the plain one shows the host of its probe.
#[test]
fn the_texts_are_built_from_every_pair_of_values() {
    let none = || ListInput::NotGiven;
    let lists = CheckLists::load(CheckListsInput {
        phishing: none(),
        malware: none(),
        shorteners: none(),
        hosting: none(),
        psl: ListInput::Bytes(b"KPS1\ntest\n"),
        brands: none(),
        params: none(),
        allow: Vec::new(),
        never_block: Vec::new(),
    });
    for family in FAMILIES {
        let axes = axes(family);
        let sizes: Vec<usize> = axes.iter().map(|axis| axis.values.len()).collect();
        for probe in &PROBES {
            let plain = card(family, &axes, &vec![0; sizes.len()], probe);
            let deadline = Instant::now() + Duration::from_secs(60);
            let report = check_qr(&lists, &plain, deadline, &CheckLimits::default());
            let report = report.expect("a short text");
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
