// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
//! Nothing that could not be checked reads as a clean result: every issue on every path to it, and
//! the texts and QR codes whose disguised or cut names once gave one.

use std::fmt::Write as _;
use std::time::{Duration, Instant};

use korin_core::check::{
    CheckLimits, CheckLists, CheckListsInput, CheckReport, IssueCode, Level, ListInput, ListSlot,
    MissingWhy, check_qr, check_text,
};
use korin_core::filter::{DomainSet, MatchKind};

use Level::{Caution, Danger, Empty, NoMatch, Unchecked};

#[path = "support/check_growth.rs"]
mod check_growth;
use check_growth::assert_grows_as_the_text;

const KPS1: &[u8] = b"KPS1\nco\nco.uk\ncom\nes\nexample\ntest\nuk\n";
const BRANDS: &[u8] =
    br#"{"version":1,"brands":[{"id":"ejemplo","tokens":["ejemplo"],"domains":["ejemplo.test"]}]}"#;

fn lists_without(listed: &[&str], absent: Option<(ListSlot, MissingWhy)>) -> CheckLists {
    load(listed, &[], absent)
}

fn lists_with_shortener(name: &str) -> CheckLists {
    load(&[], &[name], None)
}

fn load(
    listed: &[&str],
    shorteners: &[&str],
    absent: Option<(ListSlot, MissingWhy)>,
) -> CheckLists {
    load_sparing(listed, shorteners, absent, &[])
}

/// [`load`] with the names that must never be blocked.
fn load_sparing(
    listed: &[&str],
    shorteners: &[&str],
    absent: Option<(ListSlot, MissingWhy)>,
    spared: &[&str],
) -> CheckLists {
    let kfl = |names: &[&str]| {
        DomainSet::build_with_key(
            [7; 16],
            names.iter().map(|n| (n.to_string(), MatchKind::Suffix)),
        )
        .to_bytes()
        .expect("serialises")
    };
    let (phishing, shorteners, empty) = (kfl(listed), kfl(shorteners), kfl(&[]));
    let input = |slot, bytes| match absent {
        Some((absent, MissingWhy::NotGiven)) if absent == slot => ListInput::NotGiven,
        Some((absent, _)) if absent == slot => ListInput::Unreadable,
        _ => ListInput::Bytes(bytes),
    };
    CheckLists::load(CheckListsInput {
        phishing: input(ListSlot::Phishing, phishing.as_slice()),
        malware: input(ListSlot::Malware, empty.as_slice()),
        shorteners: input(ListSlot::Shorteners, shorteners.as_slice()),
        hosting: input(ListSlot::Hosting, empty.as_slice()),
        psl: input(ListSlot::Psl, KPS1),
        brands: input(ListSlot::Brands, BRANDS),
        params: input(ListSlot::Params, b"utm_*\n"),
        allow: Vec::new(),
        never_block: spared.iter().map(|name| name.to_string()).collect(),
    })
}

fn lists(listed: &[&str]) -> CheckLists {
    let lists = lists_without(listed, None);
    assert!(lists.missing().is_empty(), "every list loads");
    lists
}

fn later() -> Instant {
    Instant::now() + Duration::from_secs(600)
}

fn text(lists: &CheckLists, t: &str) -> CheckReport {
    check_text(lists, t, later(), &CheckLimits::default())
}

fn qr(lists: &CheckLists, payload: &str) -> CheckReport {
    check_qr(lists, payload, later(), &CheckLimits::default()).expect("within the limit")
}

fn mecard_escaped(t: &str) -> String {
    t.chars()
        .flat_map(|c| r"\;:".contains(c).then_some('\\').into_iter().chain([c]))
        .collect()
}

/// `t` pasted, as a whole QR code and as the note of a contact.
fn everywhere(
    lists: &CheckLists,
    t: &str,
    deadline: Instant,
    limits: &CheckLimits,
) -> Vec<CheckReport> {
    let note = format!("MECARD:N:Ana;NOTE:{};;", mecard_escaped(t));
    let qr = |payload: &str| check_qr(lists, payload, deadline, limits).expect("within the limit");
    vec![check_text(lists, t, deadline, limits), qr(t), qr(&note)]
}

/// The reports that must say `code`, one for each way to it. A new code does not compile until it
/// is here.
fn reports_with(code: IssueCode) -> Vec<CheckReport> {
    let all = lists(&[]);
    let default = CheckLimits::default();
    let small = CheckLimits {
        link_bytes: 60,
        ..CheckLimits::default()
    };
    let on_every_path = |texts: &[&str], limits: &CheckLimits| -> Vec<CheckReport> {
        texts
            .iter()
            .flat_map(|t| everywhere(&all, t, later(), limits))
            .collect()
    };
    let long = "a".repeat(70);
    match code {
        // It only stops the cleaning of links.
        IssueCode::ListMissing(ListSlot::Params) | IssueCode::ListUnreadable(ListSlot::Params) => {
            Vec::new()
        }
        IssueCode::ListMissing(slot) | IssueCode::ListUnreadable(slot) => {
            let why = match code {
                IssueCode::ListMissing(_) => MissingWhy::NotGiven,
                _ => MissingWhy::Unreadable,
            };
            let some = lists_without(&[], Some((slot, why)));
            let mut out = everywhere(&some, "https://tienda.test/a", later(), &default);
            if matches!(slot, ListSlot::Phishing | ListSlot::Malware) {
                // The name is only looked up: no card says which list is missing.
                out.push(text(&some, "Mira phish.\ntest hoy"));
            }
            out
        }
        IssueCode::TooManyItems => {
            let names = |n: usize| (0..n).fold(String::new(), |t, i| t + &format!("a{i}.test "));
            let mut out = on_every_path(&[&names(21)], &default);
            out.push(qr(
                &all,
                &(0..21).fold("MECARD:N:Ana;".to_string(), |t, i| {
                    t + &format!("URL:a{i}.test;")
                }),
            ));
            // More readings than are looked up, and more bytes of them.
            let names: String = (0..900).map(|n| format!("a{n}\nb.test ")).collect();
            out.push(text(&all, &names));
            out.push(text(&all, &format!("{} fin", "%61.\nb".repeat(9_000))));
            out
        }
        IssueCode::LinkTooLong => on_every_path(
            &[
                &format!("https://tienda.test/{long}"),
                &format!("Oferta/https://tienda.test/{long} otra.test"),
                &format!("banco.test/r?u=https://tienda.test/{long}"),
            ],
            &small,
        ),
        IssueCode::BadHost => on_every_path(&["https://a!b.test/ tienda.test"], &default),
        IssueCode::Unparsable => on_every_path(
            &[
                "https://[::1/ tienda.test",
                "Oferta/ph%zish.test tienda.test",
                "Mira https://phi\nsh.test/a y tienda.test",
                "Mira https://ph\n%zish.test/a y tienda.test",
            ],
            &default,
        ),
        IssueCode::TimeLimit => {
            let past = Instant::now();
            // Items, readings that are no item, and nothing at all.
            ["https://tienda.test", "Mira phish.\ntest hoy", "Hola"]
                .into_iter()
                .flat_map(|t| everywhere(&all, t, past, &default))
                .collect()
        }
        IssueCode::BareDomainsNotSearched => {
            let some = lists_without(&[], Some((ListSlot::Psl, MissingWhy::NotGiven)));
            everywhere(&some, "tienda.test", later(), &default)
        }
        IssueCode::WifiPasswordHoldsAddress => vec![
            qr(&all, "WIFI:T:WPA;S:Casa;P:tienda.test;;"),
            qr(&all, "WIFI:T:WPA;S:Casa;P:phi\nsh.test;;"),
        ],
        IssueCode::TextTooLong => vec![text(&all, &"a ".repeat(default.text_bytes))],
        IssueCode::ReportTooLarge => {
            // Only the written report is cut.
            let link = |i| format!("https://a{i}.test/{} ", "\u{1}".repeat(4_000));
            let report = text(&all, &(0..15).map(link).collect::<String>());
            assert!(report.complete(), "the cut is made when it is written");
            let json: serde_json::Value = serde_json::from_str(&report.to_json()).expect("JSON");
            assert_eq!(json["issues"][0], code.code());
            assert_eq!(json["complete"], false);
            assert_eq!(json["level"], "unchecked");
            Vec::new()
        }
    }
}

/// Every issue, on every path to it, leaves the check not complete, and the report says which one.
#[test]
fn every_issue_on_every_path_is_never_complete() {
    for code in IssueCode::all() {
        for (path, r) in reports_with(code).into_iter().enumerate() {
            let said = r.issues.contains(&code) || r.items.iter().any(|i| i.issues.contains(&code));
            assert!(
                said && !r.complete() && r.level == Unchecked,
                "{code:?}, path {path}: {r:#?}"
            );
        }
    }
}

/// A check with nothing to show that is not complete says so: never «nothing to check».
#[test]
fn nothing_found_and_not_complete_is_unchecked() {
    let lists = lists(&[]);
    let past = Instant::now();
    for r in everywhere(&lists, "Hola", past, &CheckLimits::default()) {
        assert!(r.items.is_empty());
        assert_eq!((r.level, r.complete()), (Unchecked, false));
        assert_eq!(r.issues, [IssueCode::TimeLimit]);
    }
    let r = text(&lists, "Hola");
    assert_eq!((r.level, r.complete()), (Empty, true));
}

type Row<'a> = (&'a str, &'a str, Level, bool);

fn assert_rows(rows: &[Row<'_>], check: fn(&CheckLists, &str) -> CheckReport) {
    for (listed, t, level, complete) in rows {
        let listed: Vec<&str> = Some(*listed)
            .filter(|l| !l.is_empty())
            .into_iter()
            .collect();
        let r = check(&lists(&listed), t);
        assert_eq!(
            (r.level, r.complete()),
            (*level, *complete),
            "{listed:?} {:?}: {:#?}",
            t.chars().take(200).collect::<String>(),
            r.items
                .iter()
                .map(|i| (i.text.chars().take(80).collect::<String>(), i.level))
                .collect::<Vec<_>>()
        );
    }
}

/// A word before a slash is no address: what follows is not its path. And a link too long to read
/// is never left out, wherever it is.
#[test]
fn what_follows_a_word_and_a_slash_is_not_a_path() {
    let long = "a".repeat(4_100);
    let rows = [
        ("Oferta/https://phish.test/?t=", " Consultas: tienda.test"),
        ("Oferta/https://phish.test/?t=", ""),
        ("Oferta|https://phish.test/?t=", " tienda.test"),
        ("\u{61F}/https://phish.test/?t=", " tienda.test"),
        ("banco.test/r?u=https://phish.test/", ""),
        ("tienda.test/https://phish.test/", " tienda.test"),
    ];
    for (before, after) in rows {
        let t = format!("{before}{long}{after}");
        for listed in ["phish.test", ""] {
            let r = text(
                &lists(&[listed].map(|l| if l.is_empty() { "otra.test" } else { l })),
                &t,
            );
            assert!(
                !r.complete() && r.level != NoMatch,
                "{before}: {:?}",
                r.level
            );
        }
    }
    assert_rows(
        &[
            (
                "",
                "Oferta/https://banco.test@exa%20mple.test/a tienda.test",
                Unchecked,
                false,
            ),
            (
                "",
                "Oferta/https://ph%zish.test tienda.test",
                Unchecked,
                false,
            ),
            ("", "Oferta/ph%zish.test tienda.test", Unchecked, false),
            ("", "y/ph%zish.test tienda.test", Unchecked, false),
            ("", "tienda.test,oferta/ph%zish.test", Unchecked, false),
            ("ph-ish.test", "Oferta/ph\u{FF0D}ish.test", Danger, false),
            ("", "Oferta/ph\u{FF0D}ish.test", Unchecked, false),
            // The path of an address that was read.
            ("", "tienda.test/ph%zish.test", NoMatch, true),
            ("", "tienda.test:8080/ph%zish.test", NoMatch, true),
            ("", "https://tienda.test/ph%zish.test", NoMatch, true),
            // Ordinary words with a slash.
            ("", "Y/o llama; m\u{E1}s en tienda.test", NoMatch, true),
            ("", "Info/https://tienda.test, gracias", Unchecked, false),
        ],
        text,
    );
    let r = text(&lists(&[]), "Oferta/ph\u{FF0D}ish.test");
    assert_eq!(r.items[0].host.as_deref(), Some("ph-ish.test"));
}

/// A listed name is found whatever its suffix: after a scheme or `www.` in any disguise, and plain
/// without one. Not listed, a cut one is never clean.
#[test]
fn a_name_needs_no_known_suffix() {
    let rows = [
        ("phish.invalid", "phish.invalid", Danger, true),
        ("phish.invalid", "Mira phish.invalid/a hoy", Danger, true),
        ("phish.invalid", "ana@phish.invalid", Danger, true),
        ("phish.invalid", "ftp://phish.invalid/a", Danger, false),
        ("phish.invalid", "https://phish.invalid/a", Danger, true),
        (
            "phish.invalid",
            "https://phish.invalid.Gracias",
            Danger,
            true,
        ),
        ("phish.invalid", "Mira phish.invalid.Gracias", Danger, true),
        ("phish.invalid", "ana@phish.invalid\u{2033}", Danger, false),
        (
            "phish.invalid",
            "\u{2122}phish.invalid\u{2122} hoy",
            Danger,
            false,
        ),
        (
            "phish.invalid",
            "%70h\u{2064}ish.invalid hoy",
            Danger,
            false,
        ),
        ("phish.invalid", "phi\nsh.invalid", Danger, true),
        // The part before the link is no name on its own.
        ("www.phish.invalid", "%www.phish.invalid", Danger, false),
        ("phiwww.sh.invalid", "phi\nwww.sh.invalid", Danger, false),
        (
            "tmwww.phish.invalid",
            "\u{2122}www.phi\nsh.invalid",
            Danger,
            false,
        ),
        (
            "phish.invalid",
            "Oferta\u{2122}phish.invalid\u{2122}Gracias hoy",
            Danger,
            false,
        ),
        // `www.` starts a link after a sign too, also one that UTS-46 maps to letters.
        (
            "phish.invalid",
            "Banco\u{2122}www.ana:x@phish.invalid看",
            Danger,
            false,
        ),
        (
            "",
            "\u{2033}www.ana:x@phi\u{304}sh.invalid*",
            Caution,
            false,
        ),
        (
            "phish.invalid",
            "Entra en phi\nsh.invalid hoy",
            Danger,
            true,
        ),
        ("xn--acme-o47j.invalid", "ana@acme看.invalid", Danger, false),
        (
            "phish.invalid",
            "https://ana@\u{1F449}phish.invalid",
            Danger,
            false,
        ),
        (
            "phish.invalid",
            "\u{1F449}www.\u{1F449}phish.invalid",
            Danger,
            false,
        ),
        ("", "https://\nphish.invalid/a", Unchecked, false),
        (
            "phish.invalid",
            "https:/\n/phi%73h.invalid/a",
            Danger,
            false,
        ),
        ("", "y/https://\nphish.invalid/a", Unchecked, false),
        ("", "https://\ntienda.test/a", Unchecked, false),
        ("", "\u{201C}https:phi\nsh.invalid", Unchecked, false),
        (
            "",
            "ana@tienda.test;https:phi\nsh.invalid",
            Unchecked,
            false,
        ),
        ("phish.invalid", "https://phi\nsh.invalid/a", Danger, false),
        ("phish.invalid", "https://phish.inva\nlid/a", Danger, false),
        ("phish.invalid", "https:phish.inva\nlid/a", Danger, false),
        ("phish.invalid", "www.phish.inva\nlid/a", Danger, false),
        (
            "phish.invalid",
            "Mira https://phish.inva\nlid/a hoy",
            Danger,
            false,
        ),
        (
            "phish.invalid",
            "https://\u{1F449}phish.invalid",
            Danger,
            false,
        ),
        (
            "xn--imal-gga.invalid",
            "https://i\u{AB}mal.invalid/a",
            Danger,
            false,
        ),
        ("", "https://phish.inva\nlid/a", Unchecked, false),
        ("", "https:phish.inva\nlid/a", Unchecked, false),
        ("", "https://ph\n%zish.test/", Unchecked, false),
        ("", "https://phi\nsh%20a.test/", Unchecked, false),
        // Not listed, a word with a dot is no name.
        ("", "Hola.Gracias", Empty, true),
        ("", "Versi\u{F3}n 1.2.beta", Empty, true),
    ];
    assert_rows(&rows, text);
    assert_rows(&rows, qr);
    let with_sign = "https://phish.invalid\u{2122}";
    for r in [
        text(&lists(&["phish.invalid"]), with_sign),
        qr(&lists(&["phish.invalid"]), with_sign),
    ] {
        assert_eq!(r.level, Danger);
    }
}

/// Lines that are whole names each have their own card in a pasted text; any other name cut by a
/// line break is never clean.
#[test]
fn lines_with_whole_names_are_not_one_cut_name() {
    assert_rows(
        &[
            (
                "",
                "Web: https://tienda.test\nfacebook.test/tienda",
                NoMatch,
                true,
            ),
            ("", "https://tienda.test\ntienda2.test", NoMatch, true),
            ("", "a.test\nb.test\nc.test", NoMatch, true),
            ("", "Lista:\na.test\nb.test\nc.test", NoMatch, true),
            ("", "https://a.test\nb.test\nc.test", NoMatch, true),
            ("", "Ana\nana@correo.test\ntienda.test", NoMatch, true),
            ("", "https://tienda.test\nGracias", NoMatch, true),
            ("", "https://tienda.test\nGracias\nAna", NoMatch, true),
            ("", "https://tienda.test:443\nGracias", NoMatch, true),
            ("", "Hola\nAna", Empty, true),
            ("", "Hola Ana\ntienda.test", NoMatch, true),
            // The joined name is still looked up.
            ("a.testb.test", "a.test\nb.test", Danger, true),
            (
                "tienda.testgracias",
                "https://tienda.test\nGracias",
                Danger,
                true,
            ),
            // It cannot be told from `phi\nsh.test`.
            ("", "Hola\ntienda.test", Unchecked, false),
            ("", "phi\nsh.test", Unchecked, false),
            ("", "Web\nAna\tana.test", Unchecked, false),
            ("", "Oferta/phi\nsh.test", Unchecked, false),
            // Its first label cannot be read, and the sign after it changes its suffix.
            ("", "\u{A70}phish.test\u{2122}", Unchecked, false),
            ("phish.test", "\u{A70}ac.phish.test\u{2122}", Danger, false),
            ("", "xn--zz--9.phish.test\u{2122}", Unchecked, false),
            // The other half is no name of its own, or the joined one is a name.
            ("", "https://banco.es\ntafa.com", NoMatch, true),
            ("", "https://banco.co\nm/a", Unchecked, false),
            ("", "https://tienda.test.\nEs", Unchecked, false),
            ("", "https://phi\nhttps://tienda.test", Unchecked, false),
        ],
        text,
    );
}

/// A URL field, and a whole code that starts with a scheme and has no space, is one address: a
/// line break inside its host never gives a clean card.
#[test]
fn an_address_in_a_qr_code_is_one_address() {
    assert_rows(
        &[
            ("", "https://banco.es\ntafa.com", Unchecked, false),
            ("", "https://a.test\nhttps://b.test", Unchecked, false),
            ("", "https://tienda.test\nGracias", Unchecked, false),
            ("", "https://ana\n@banco.es\ntafa.com/", Unchecked, false),
            (
                "banco.estafa.com",
                "https://banco.es\ntafa.com",
                Danger,
                false,
            ),
            ("", "https://tienda.test/a\nb", NoMatch, true),
            ("", "https://tienda.test\n", NoMatch, true),
            (
                "",
                "MECARD:N:Ana;URL:https\\://banco.es\ntafa.com;;",
                Unchecked,
                false,
            ),
            (
                "",
                "MECARD:N:Ana;URL:banco.es\ntafa.com;;",
                Unchecked,
                false,
            ),
            (
                "",
                "MECARD:N:Ana;EMAIL:ana@banco.es\ntafa.com;;",
                Unchecked,
                false,
            ),
            // It needs no known suffix.
            (
                "ph-ish.invalid",
                "MECARD:N:Ana;URL:ph\u{FF0D}ish.invalid;;",
                Danger,
                false,
            ),
            (
                "phish.invalid",
                "MECARD:N:Ana;URL:phi\nsh.invalid;;",
                Danger,
                false,
            ),
            ("", "MECARD:N:Ana;URL:phi\nsh.invalid;;", Unchecked, false),
            // Read as a text.
            ("", "a.test\nb.test", NoMatch, true),
            ("", "Visita https://tienda.test\nGracias", NoMatch, true),
        ],
        qr,
    );
}

/// The value of a form that is an address, and any value that starts with a scheme, is one address
/// too, whatever form it comes in. A message that starts with one and has a space is a message.
#[test]
fn an_address_in_any_field_of_a_qr_code_is_one_address() {
    let vcard = |line: &str| format!("BEGIN:VCARD\nVERSION:3.0\nFN:Ana\n{line}\nEND:VCARD");
    let link = "https://banco.test\ntafa.test";
    let codes = [
        format!("URL:{link}"),
        format!("uri: {link}"),
        "URL:banco.test\ntafa.test".to_string(),
        format!("URLTO:Web:{link}"),
        "URLTO:Web:banco.test\ntafa.test".to_string(),
        format!("MEBKM:TITLE:Web;URL:{};;", mecard_escaped(link)),
        "MEBKM:TITLE:Web; URL:banco.test\ntafa.test;;".to_string(),
        "MATMSG:TO:ana@banco.test\ntafa.test;SUB:Hola;BODY:Hola;;".to_string(),
        "BIZCARD:N:Ana;E:ana@banco.test\ntafa.test;;".to_string(),
        format!("MECARD:N:Ana; URL:{};;", mecard_escaped(link)),
        format!("MECARD:URL :{};;", mecard_escaped(link)),
        format!("MECARD:N:Ana;NOTE:{};;", mecard_escaped(link)),
        "bitcoin:abc?r=https%3A%2F%2Fbanco.test%0Atafa.test".to_string(),
        "sms:600111222?body=https%3A%2F%2Fbanco.test%0Atafa.test".to_string(),
        format!("SMSTO:600111222:{link}"),
        "geo:1,2?q=https%3A%2F%2Fbanco.test%0Atafa.test".to_string(),
        vcard("IMPP:https://banco.test\\ntafa.test"),
        vcard("SOURCE:https://banco.test\\ntafa.test"),
        "BEGIN:VEVENT\nURL:https://banco.test\\ntafa.test\nEND:VEVENT".to_string(),
        "BEGIN:VCALENDAR\nURL:banco.test\\ntafa.test\nEND:VCALENDAR".to_string(),
    ];
    let (clean, listed) = (lists(&[]), lists(&["banco.testtafa.test"]));
    for code in &codes {
        let r = qr(&clean, code);
        assert_eq!(
            (r.level, r.complete()),
            (Unchecked, false),
            "{code:?}: {r:#?}"
        );
        assert!(
            r.items.iter().all(|i| i.level != NoMatch),
            "{code:?}: {r:#?}"
        );
        assert_eq!(qr(&listed, code).level, Danger, "{code:?}");
    }
    assert_rows(
        &[(
            "",
            "SMSTO:600111222:https://banco.test\ntafa.test y gracias",
            NoMatch,
            true,
        )],
        qr,
    );
}

/// The values of a card are read one by one.
#[test]
fn each_value_of_a_qr_code_is_read_alone() {
    let vcard = |lines: &str| format!("BEGIN:VCARD\nVERSION:3.0\nFN:Ana\n{lines}\nEND:VCARD");
    assert_rows(
        &[
            ("", "MECARD:N:Ana;URL:phi\nsh.test;;", Unchecked, false),
            (
                "phish.test",
                "MECARD:N:Ana;URL:phi\nsh.test;;",
                Danger,
                false,
            ),
            ("", &vcard("URL:phish.\\ntest"), Unchecked, false),
            ("phish.test", &vcard("URL:phish.\\ntest"), Danger, false),
            (
                "",
                "MECARD:N:Ana;URL:https\\://tienda.test;URL:otra.test;;",
                NoMatch,
                true,
            ),
            // Nobody joins two values.
            (
                "tienda.testotra.test",
                "MECARD:N:Ana;URL:https\\://tienda.test;URL:otra.test;;",
                NoMatch,
                true,
            ),
        ],
        qr,
    );
}

/// A percentage is a `%` right after a digit, whatever is before the digits; after a letter,
/// nobody can read the name.
#[test]
fn a_percentage_is_a_percent_sign_after_a_digit() {
    let rows = [
        ("", "descuento10%.tienda.test", Unchecked, false),
        ("", "IVA21%tienda.test", Unchecked, false),
        ("", "Hasta-50%tienda.test", Unchecked, false),
        ("tienda.test", "IVA21%tienda.test", Danger, false),
        ("", "IVA%tienda.test", Unchecked, false),
        ("", "ph%zish.test", Unchecked, false),
        ("", "10%ph%zish.test", Unchecked, false),
        ("", "Entra en %B8%80al.test", Unchecked, false),
        ("", "Entra en ph%30%B9ish.test", Unchecked, false),
    ];
    assert_rows(&rows, text);
    assert_rows(&rows, qr);
}

/// A sign inside the name of a link makes it another name, and its pieces are no name of the text.
/// What follows the `%` of an escape is read as written too, and the name whole is another one.
#[test]
fn a_sign_or_an_escape_inside_a_name_never_gives_a_clean_check() {
    let rows = [
        ("", "https://i\u{2764}mal.test", Unchecked, false),
        ("mal.test", "https://i\u{2764}mal.test", Danger, false),
        (
            "xn--imal-lw4b.test",
            "https://i\u{2764}mal.test",
            Danger,
            false,
        ),
        ("", "https://i\u{AB}mal.test", Unchecked, false),
        ("mal.test", "https://i\u{201C}mal.test", Danger, false),
        ("", "https://i\u{300C}mal.test", Unchecked, false),
        ("", "x5%73h.test", Unchecked, false),
        ("x5sh.test", "x5%73h.test", Danger, false),
        ("73h.test", "x5%73h.test", Danger, false),
    ];
    assert_rows(&rows, text);
    assert_rows(&rows, qr);
    assert_rows(&rows, |lists, t| {
        qr(lists, &format!("MECARD:N:Ana;URL:{};;", mecard_escaped(t)))
    });
}

/// Two listed names in one text are two cards, and a hosting site does not hide a listed piece of
/// the same stretch.
#[test]
fn every_stretch_has_its_own_card() {
    let lists = lists(&["phish.test", "malo.test"]);
    let r = text(&lists, "\u{2122}phish.test y \u{2122}malo.test");
    for name in ["phish.test", "malo.test"] {
        assert!(
            r.items.iter().any(|i| i.text == name && i.level == Danger),
            "{name}: {:#?}",
            r.items
        );
    }
}

/// A name as long as a host can be is read in every disguise.
#[test]
fn a_disguised_name_may_be_as_long_as_a_host() {
    let label = "a".repeat(60);
    let mut name = String::new();
    for _ in 0..3 {
        write!(name, "{label}.").expect("a string");
    }
    let name = format!("{name}phish.test");
    assert!(name.len() > 190);
    for before in ["\u{1F449}", "\u{2122}", "x%C2%AB", "\u{2163}"] {
        let r = text(&lists(&[&name]), &format!("{before}{name}"));
        assert_eq!(r.level, Danger, "{before}: {:#?}", r.items);
    }
}

/// A reader may take what follows the `%` of an escape as it is written, or stop at a letter that
/// UTS-46 changes.
#[test]
fn an_escape_and_a_changed_letter_may_end_a_name() {
    let rows = [
        ("70hish.test", "%70hish.test", Danger, false),
        ("20hish.test", "x%20hish.test", Danger, false),
        ("phish.test", "\u{2163}phish.test", Danger, false),
        ("", "\u{2163}phish.test", Unchecked, false),
    ];
    assert_rows(&rows, text);
    assert_rows(&rows, qr);
}

/// A note, or any other text a contacts, calendar or mail app shows, is read as a message; a value
/// in an encoding nobody decoded is never clean.
#[test]
fn every_value_of_a_qr_code_is_read() {
    let vcard = |lines: &str| format!("BEGIN:VCARD\nVERSION:3.0\nFN:Ana\n{lines}\nEND:VCARD");
    let sepa = |name: &str, remittance: &str| {
        format!("BCD\n002\n1\nSCT\n\n{name}\nES00\nEUR1\n{remittance}\n\n\n")
    };
    let link = "https://phish.test/";
    let escaped = "https%3A%2F%2Fphish.test%2F";
    let payloads = [
        format!("MECARD:N:Ana;NOTE:{};;", mecard_escaped(link)),
        format!("MECARD:NOTE:{};;", r"phi\sh\.test"),
        r"MEBKM:TITLE:Web;URL:https\://phi\sh.test;;".to_string(),
        "BEGIN:VEVENT\nDESCRIPTION:Entra en https://phi\n sh.test/\nEND:VEVENT".to_string(),
        "BEGIN:VEVENT\nLOCATION:Calle 1 \\nphish.test\nEND:VEVENT".to_string(),
        format!("MECARD:N:Ana;ORG:{};;", "phish.test"),
        "MECARD:N:phish.test;;".to_string(),
        "MECARD:N:Ana;phish.test;;".to_string(),
        "MECARD:N:Ana;Web phish.test :Hola;;".to_string(),
        vcard("X-WEB phish.test :Hola"),
        "sms:600111222?phish.test%20x=Hola".to_string(),
        "MECARD:N:Ana;TEL:phish.test;;".to_string(),
        vcard(&format!("NOTE:{link}")),
        vcard(&format!("item1.X-CUALQUIERA:{link}")),
        vcard("ORG:phish.test"),
        vcard("N:phish.test;Ana"),
        vcard("ADR;LABEL=\"phish.test\":;;Calle"),
        vcard("VERSION:phish.test"),
        vcard("LOGO;VALUE=uri:https://phish.test/a.png"),
        vcard("PHOTO;X=\"phish.test\";ENCODING=b:cGhpc2g="),
        vcard("phish.test"),
        "BEGIN:VCARD\nNOTE:phish.test\nEND:VCARD".to_string(),
        format!("sms:600111222?body=Hola&x={escaped}"),
        "sms:600111222;x=phish.test".to_string(),
        "tel:600111222;x=phish.test".to_string(),
        "mailto:ana@tienda.test?cc=ana@phish.test".to_string(),
        "mailto:ana@tienda.test?bcc=ana@phish.test".to_string(),
        "mailto:ana@tienda.test?body=Hola&body=phish.test".to_string(),
        "geo:40.1,-3.7;x=phish.test".to_string(),
        format!("geo:40.1,-3.7?q=Madrid&z={escaped}"),
        "bitcoin:abc123?phish.test".to_string(),
        "ethereum:phish.test".to_string(),
        "ethereum:0xabc/phish.test".to_string(),
        sepa("phish.test", ""),
        sepa("Ana", "phish.test"),
        "WIFI:T:phish.test;S:Casa;;".to_string(),
    ];
    let (listed, clean) = (lists(&["phish.test"]), lists(&[]));
    for payload in &payloads {
        let r = qr(&listed, payload);
        assert_eq!(r.level, Danger, "{payload:?}: {r:#?}");
        // With nothing listed the only doubt is that some are not written plainly.
        let r = qr(&clean, payload);
        let not_plain = r.level == Unchecked && r.issues == [IssueCode::Unparsable];
        assert!(r.complete() || not_plain, "{payload:?}: {r:#?}");
    }
    for encoded in [
        "URL;ENCODING=QUOTED-PRINTABLE:https=3A//phish=2Etest/",
        "NOTE;QUOTED-PRINTABLE:phish=2Etest",
        "NOTE;CHARSET=UTF-8;ENCODING=quoted-printable:Hola=20Ana=\nmal",
        "NOTE;ENCODING=b:cGhpc2gudGVzdA==",
        "URL;BASE64:cGhpc2gudGVzdA==",
        "PHOTO;ENCODING=b:https://phi=73h.test/a.png",
        "NOTE:data:text/plain;base64,cGhpc2gudGVzdA==",
        "PHOTO;ENCODING=QUOTED-PRINTABLE:https=3A//phish=2Etest/a",
        "LOGO;ENCODING=QUOTED-PRINTABLE:https=3A//phish=2Etest/a",
        "SOUND;QUOTED-PRINTABLE:https=3A//phish=2Etest/a",
        "KEY;ENCODING=QUOTED-PRINTABLE;ENCODING=b:https=3A//phish=2Etest/a",
        "PHOTO;QUOTED-PRINTABLE:phish=2Etest",
        "PHOTO:data:text/html;base64,PGEgaHJlZj0iaHR0cHM6Ly9waGlzaC50ZXN0Ij4=",
        "PHOTO;ENCODING=b:data:text/html;base64,cGhpc2gudGVzdA==",
        "X-WEB:data:text/html,hola",
    ] {
        let r = qr(&listed, &vcard(encoded));
        assert!(!r.complete() && r.level != Empty, "{encoded}: {r:#?}");
    }
    let event = |line: &str| format!("BEGIN:VEVENT\nSUMMARY:Hola\n{line}\nEND:VEVENT");
    for encoded in [
        event("URL;ENCODING=QUOTED-PRINTABLE:https=3A//phish=2Etest"),
        event("DESCRIPTION;ENCODING=QUOTED-PRINTABLE:Hola=20Ana"),
        event("ATTACH;VALUE=URI:data:text/html;base64,cGhpc2gudGVzdA=="),
        event("ATTACH;ENCODING=BASE64;VALUE=BINARY:cGhpc2gudGVzdA=="),
        "data:text/html;base64,cGhpc2gudGVzdA==".to_string(),
        r"MECARD:N:Ana;URL:data\:text/html\;base64,cGhpc2gudGVzdA==;;".to_string(),
        "MECARD:N:Ana;NOTE:data:text/html,hola;;".to_string(),
        "sms:600111222?body=data:text/html,hola".to_string(),
    ] {
        let r = qr(&listed, &encoded);
        assert!(!r.complete() && r.level != Empty, "{encoded}: {r:#?}");
    }
    // A picture holds no address.
    for picture in [
        "PHOTO:data:image/jpeg;base64,cGhpc2gudGVzdA==",
        "PHOTO;ENCODING=b;TYPE=JPEG:cGhpc2gudGVzdA==",
        "PHOTO;ENCODING=BASE64;JPEG:cGhpc2gudGVzdA==\n cGhpc2gudGVzdA==",
    ] {
        let r = qr(&listed, &vcard(picture));
        assert_eq!((r.level, r.complete()), (Empty, true), "{picture}: {r:#?}");
    }
}

/// A line of a card that goes on in the next one is read without the space that says so, and with
/// it, as a reader of vCard 2.1 does. If the names are not the same, nobody can say which is right.
#[test]
fn a_folded_line_is_read_with_its_space_and_without_it() {
    let card = |version: &str, lines: &str| {
        format!("BEGIN:VCARD\nVERSION:{version}\nFN:Ana\n{lines}\nEND:VCARD")
    };
    let event = |lines: &str| format!("BEGIN:VEVENT\nSUMMARY:Hola\n{lines}\nEND:VEVENT");
    let (listed, clean) = (lists(&["phish.test"]), lists(&[]));
    for lines in [
        "NOTE:Entra en\n phish.test hoy",
        "ORG:Banco\n phish.test",
        "NOTE:Web\n\tphish.test",
        "ADR:;;Calle 1\n phish.test;;",
        "NOTE:Entra en\n https://phish.test\n hoy",
        "NOTE:Entra en phish.test\n hoy",
        "NOTE:Entra en https://phi\n sh.test/",
        "URL:https://phi\r\n sh.test/",
        "EMAIL:ana@phish.test\n x",
    ] {
        for code in [card("2.1", lines), card("3.0", lines), event(lines)] {
            let r = qr(&listed, &code);
            assert_eq!((r.level, r.complete()), (Danger, false), "{code:?}: {r:#?}");
            let r = qr(&clean, &code);
            assert_eq!(
                (r.level, r.complete()),
                (Unchecked, false),
                "{code:?}: {r:#?}"
            );
        }
    }
    // The names are the same: the fold is in a path, or between words.
    for (lines, level) in [
        ("URL:https://banco.test/una/ruta/lar\n ga", NoMatch),
        ("NOTE:Hola, soy A\n na y vendo pan", Empty),
        ("NOTE:Mira banco.test y\n luego llama", NoMatch),
        ("PHOTO;ENCODING=b:cGhpc2gu\n dGVzdA==", Empty),
    ] {
        let r = qr(&clean, &card("3.0", lines));
        assert_eq!((r.level, r.complete()), (level, true), "{lines:?}: {r:#?}");
    }
}

/// The contacts of Android end a line at a CR too, alone, and go past the empty lines: a line that goes
/// on after one is read as they do, and if the names are not the same, nobody can say which is right.
#[test]
fn a_card_is_read_as_who_ends_its_lines_at_a_carriage_return_does() {
    let (listed, clean) = (lists(&["phish.test"]), lists(&[]));
    let card = |version: &str, lines: &str| {
        format!("BEGIN:VCARD\r\nVERSION:{version}\r\nFN:Ana\r\n{lines}\r\nEND:VCARD")
    };
    let event = |lines: &str| format!("BEGIN:VEVENT\r\nSUMMARY:Hola\r\n{lines}\r\nEND:VEVENT");
    for lines in [
        "URL:https://phi\r sh.test/a",
        "URL:https://phi\r\tsh.test/a",
        "URL:https://phi\r\r sh.test/a",
        "URL:https://phi\r\n\r sh.test/a",
        "URL:https://phi\r\n\r\n sh.test/a",
        "URL:https://phi\n\n sh.test/a",
        "NOTE:https://phi\r sh.test/a",
        "NOTE:Entra en phi\r sh.test hoy",
        "NOTE:https://a.test/phi\r sh.test",
        "DESCRIPTION:https://phi\r sh.test/a",
    ] {
        let codes = [card("2.1", lines), card("3.0", lines), event(lines)];
        let by_cr = codes.clone().map(|code| code.replace("\r\n", "\r"));
        for code in codes.iter().chain(&by_cr) {
            let r = qr(&listed, code);
            assert!(!r.complete() && r.level != NoMatch, "{code:?}: {r:#?}");
            // The other one of the last two names is in a path, and both have the card of the host.
            if !lines.contains("a.test/phi") {
                let r = qr(&clean, code);
                assert!(!r.complete() && r.level != NoMatch, "{code:?}: {r:#?}");
            }
        }
    }
    // Its names are the same.
    for (lines, level) in [
        ("URL:https://banco.test/una/ruta/lar\r ga", NoMatch),
        ("NOTE:Hola, soy A\r na y vendo pan", Empty),
        ("NOTE:Mira banco.test y\r\n\r\n luego llama", NoMatch),
    ] {
        let r = qr(&clean, &card("3.0", lines));
        assert_eq!((r.level, r.complete()), (level, true), "{lines:?}: {r:#?}");
    }
}

/// Whatever starts on each side of a line break, the name that a browser reads across it is asked.
#[test]
fn a_name_across_a_break_is_asked_whatever_starts_on_each_side() {
    let before = [
        "phi",
        "https://phi",
        "www.phi",
        "\u{2122}www.phi",
        "ana@phi",
    ];
    let after = ["sh.test", "www.sh.test", "%73h.test", "\u{2122}sh.test"];
    for (start, end) in before
        .iter()
        .flat_map(|b| after.iter().map(move |a| (b, a)))
    {
        let host = start.rsplit(['/', '@']).next().unwrap_or_default();
        let name = format!("{host}{end}").replace("%73", "s");
        let listed = name.replace('\u{2122}', "tm");
        for around in ["", " hoy", "/x", "\nGracias"] {
            let written = format!("{start}\n{end}{around}");
            let r = text(&lists(&[&listed]), &written);
            assert_eq!(r.level, Danger, "{written:?} [{listed}]: {:#?}", r.items);
        }
    }
}

/// A text that is one link with breaks in it, but not in the host that a browser opens: with no card of
/// that host, the cards are of its pieces and the result is not good.
#[test]
fn a_host_that_a_browser_opens_and_no_card_shows_is_never_clean() {
    let clean = lists(&[]);
    for link in [
        "https://x.ex\tam@\nple/",
        "https://x.ex\taM@\n\nple/",
        "https://X.ex\r@\nample/a",
        "www.x.ex\tam@\nple/",
        "https://banco.test\t@\nphish.invalid/a",
        // A shortener, a look-alike or an address would be a caution, with a card.
        "https://banco.test\t@\n3232235777/",
        "https://banco.test\t@\n[::1]/",
        "https:\\\n[::1]/",
        // The standard refuses these hosts, and a browser opens the first four.
        "https://banco.test\t@\nxn--a/",
        "https://banco.test\t@\nx.xn--a/",
        "https://banco.test\t@\n%20a/",
        "Web:https://banco.test\t@\n\u{BB}",
        "https://banco.test\t@\ne%es/",
        "https://banco.test\t@\n",
    ] {
        for r in [text(&clean, link), qr(&clean, link)] {
            assert!(!r.complete() && r.level != NoMatch, "{link:?}: {r:#?}");
            assert!(
                r.issues.contains(&IssueCode::Unparsable),
                "{link:?}: {r:#?}"
            );
        }
    }
    // In a text with spaces only an IP address is said, in any writing.
    for link in [
        "Entra en https://banco.test\t@\n3232235777/",
        "Entra en https://banco.test\t@\n0x7f.1",
        "Entra en https://banco.test\t@\n0x7f.1.",
        "Entra en www.banco.test\r\n@\r\n[::1]/a hoy",
        "https://banco.test\t@\n3405803781/a b",
    ] {
        for r in [text(&clean, link), qr(&clean, link)] {
            assert!(!r.complete() && r.level != NoMatch, "{link:?}: {r:#?}");
            assert!(
                r.issues.contains(&IssueCode::Unparsable),
                "{link:?}: {r:#?}"
            );
        }
    }
    for (link, level) in [
        ("Mira https://tienda.test\n@Ana", NoMatch),
        ("Mira https://tienda.test\n@ana_99, gracias", NoMatch),
        ("Mira https://tienda.test\n600123123", NoMatch),
        ("Tu acceso: https://tienda.test\nClave:p@ss1!", NoMatch),
        // It has a card, and a number is a caution.
        ("Mira https://tienda.test\n@1234567", Caution),
    ] {
        let r = text(&clean, link);
        assert_eq!((r.level, r.complete()), (level, true), "{link:?}: {r:#?}");
    }
    // Its host has a card, or its lines are whole names or words after one.
    for link in [
        "https://banco.test\n@tienda",
        "https://banco.test\nana@tienda.test",
        "https://banco.test/\n@tienda",
        "https://banco.test\nGracias",
        "https://banco.test\notra.test",
        // With no `@`, what no browser opens is no doubt.
        "https://banco.test\n100%",
    ] {
        let r = text(&clean, link);
        assert_eq!((r.level, r.complete()), (NoMatch, true), "{link:?}: {r:#?}");
    }
}

/// A browser refuses a space in a host, and its address bar takes what is after it for another word: the
/// card is of the name that is read there, also when a break or a tab cuts the link.
#[test]
fn the_name_after_a_space_in_a_host_is_looked_up() {
    let listed = lists(&["phish.test"]);
    for link in [
        "https://exa mple.phish.test/",
        "https:/\n/exa mple.phish.test/",
        "https://exa mple\t.phish.test/",
        "https://exa phish.test/",
    ] {
        for r in [text(&listed, link), qr(&listed, link)] {
            assert_eq!(r.level, Danger, "{link:?}: {r:#?}");
        }
    }
    // A break or a tab anywhere in the name: it is looked up joined, and has its card.
    let name = "phish.test";
    let cut = (0..=name.len()).flat_map(|at| {
        let (before, after) = name.split_at(at);
        ['\n', '\t'].map(|sign| format!("https://exa {before}{sign}{after}/"))
    });
    for link in cut.chain(["https://exa mple\t.phish.test/".to_string()]) {
        for r in [text(&listed, &link), qr(&listed, &link)] {
            let is_told = r.items.iter().any(|item| {
                let host = item.host.as_deref().unwrap_or_default();
                item.level == Danger && (host == name || host.ends_with(".phish.test"))
            });
            assert!(r.level == Danger && is_told, "{link:?}: {r:#?}");
        }
    }
    // The same cut in a name that no list has: it has no card.
    let r = text(&listed, "https://exa mple.tes\nt/");
    let hosts: Vec<_> = r.items.iter().map(|item| item.host.as_deref()).collect();
    assert_eq!(hosts, [Some("exa")], "{r:#?}");
}

/// Chromium opens some addresses of the sixth version that the URL Standard refuses, and an address in
/// numbers needs no DNS: one that no card shows is never «no links», whether it can be read here or not.
#[test]
fn an_address_in_brackets_that_no_card_shows_is_never_clean() {
    let clean = lists(&[]);
    for link in [
        "http:\n//[1:0:2:0:3:0%30:4:0]/",
        "http:\n//[::01.2.3.4]/",
        "http:\n//[1:0:2:0:3:0%30:4:0]",
        "http:\n//[::01.2.3.4]",
        "http:\n//ana@[1:0:2:0:3:0%30:4:0]:80/a",
        // The break is in the address too, and the second one parses.
        "http:\n//[1:0\n:2:0:3:0%30:4:0]/",
        "http:\n//[1:0\n:2:0:3:0:4:0]/",
        // Chromium takes the port off, reads the escapes and the full width, and then sees the brackets.
        "http:\n//\u{FF3B}::1\u{FF3D}:80/",
        "http:\n//%5B::1%5D:80/",
        "http:\n//%5B::1]/",
        "http://\u{FF3B}::1\u{FF3D}:80/",
        "http://%5B::1%5D:80/",
        "http://%5B::1]/",
        // No break and one slash or none, which the gate does not take for a link.
        "http:/\u{FF3B}::1\u{FF3D}:80/",
        "http:\u{FF3B}::1\u{FF3D}:80/",
        "http:\\\u{FF3B}::1\u{FF3D}:80/",
        "http:/\u{FF3B}::1\u{FF3D}/",
        "http:/\u{FF3B}2001:db8::7\u{FF3D}:80/pago",
        "http:/%5B::1%5D:80/",
        // A `%` that is one only after the mapping, and the escape it starts.
        "http:\n//\u{FF05}5B::1\u{FF05}5D:80/",
        "http:\n//\u{FE6A}5B::1\u{FE6A}5D:80/",
        "http:\n//[\u{FF05}3A\u{FF05}3A1]/",
        "http:/\u{FF05}5B::1\u{FF05}5D:80/",
        "http:/[\u{FF05}3A\u{FF05}3A1]/",
    ] {
        let codes = [link.to_string(), format!("MECARD:N:Ana;URL:{link};;")];
        let texts = [link.to_string(), format!("Entra en {link}")];
        let of_codes = codes.iter().map(|code| (code, qr(&clean, code)));
        for (written, r) in texts.iter().map(|t| (t, text(&clean, t))).chain(of_codes) {
            let got = (r.level, r.complete());
            assert_eq!(got, (Unchecked, false), "{written:?}: {r:#?}");
        }
    }
}

/// Two places where the host parts do not see an address in numbers: after a user with a space, which a
/// browser takes, and after a scheme of its own line.
#[test]
fn an_address_in_numbers_after_a_user_with_a_space_or_a_line_is_never_clean() {
    let clean = lists(&[]);
    for link in [
        "https://ana maria@[::1]/",
        "https:/ana maria@[2001:db8::7]:80/pago",
        "https://banco.test seguro@[2001:db8::7]",
        "https://banco.test\nseguro y@[::1]/",
        "Hola\nhttp:\n[::1]/",
        "Hola\nhttp:\n[1:0:2:0:3:0%30:4:0]/",
        "https://banco.test\nhttp:\n[1:0:2:0:3:0%30:4:0]/",
        // The same server in `0x`, with a path or a port.
        "https://banco.test seguro@0x7f000001/",
        "https://banco.test seguro@0x7f000001\\a",
        "https://banco.test seguro@0x7f000001:80",
        "https://banco.test seguro@0x7f0\n00001/",
        "https://banco.test seguro@0x7f000001:8\n0/",
        "Hola\nhttp:\n0x7f000001/",
    ] {
        let contact = format!("MECARD:N:Ana;URL:{};;", link.replace('\\', r"\\"));
        for r in [text(&clean, link), qr(&clean, link), qr(&clean, &contact)] {
            assert_eq!(
                (r.level, r.complete()),
                (Unchecked, false),
                "{link:?}: {r:#?}"
            );
        }
    }
    // Another number may be a telephone, an hour, a date, a colour or the code of an error: nothing is said
    // of it.
    for link in [
        "https://tienda.test llama @600111222",
        "https://tienda.test quedamos @10:30",
        "https://tienda.test\nnos vemos @20:00",
        "https://tienda.test quedamos @24/12",
        "https://tienda.test nacido @19901225/x",
        "https://tienda.test llama @600111222/600111333",
        "https://tienda.test llama @0034600111222/0034600111333",
        // These are an address for a browser, and people write them: two telephones and an order.
        "https://tienda.test llama @3001234567/3009876543",
        "https://tienda.test llama @01143211234/01143215678",
        "https://tienda.test pedido @1766620800/2",
        // Nothing tells them from a server written the same way.
        "https://banco.test seguro@2130706433/",
        "https://banco.test seguro@017700000001/",
        "https://soporte.test ¿qué es el error @0x80070005?",
        "https://soporte.test error @0x80070005",
        "https://soporte.test color @0xFF00FF/negro",
        "https://tienda.test escribe a ana@tienda.test",
        "https://tienda.test/a escribe a ana@tienda.test [Ana]",
        "https://tienda.test mira @[enlace]",
    ] {
        for r in [text(&clean, link), qr(&clean, link)] {
            assert_eq!((r.level, r.complete()), (NoMatch, true), "{link:?}: {r:#?}");
        }
    }
}

/// Chromium makes a `\u{FF05}` or a `\u{FE6A}` a `%`, and only then reads the escape: a listed name written
/// with one is never behind a complete report, wherever it is.
#[test]
fn a_listed_name_with_a_changed_percent_sign_is_never_a_complete_report() {
    let listed = lists(&["phish.test", "127.0.0.1"]);
    for name in [
        "phish.te\u{FF05}73t",
        "phish.te\u{FE6A}73t",
        "phish\u{FF05}2Etest",
        "phish.te\u{FF05}\u{FF17}\u{FF13}t",
        "phish.te\u{FF05}\u{AD}73t",
        "phish.te\u{FF05}\u{2466}3t",
        "phish.te%EF%BC%8573t",
        "\u{FF05}70hish.test",
    ] {
        for before in [
            "",
            "Entra en ",
            "https://",
            "Entra en https://",
            "https://good.test @",
            "https://good.test\n@",
            "Hola\nhttps:\n",
            "https://zz.test/r?u=https://",
            "https://zz.test/r?u=https%3A%2F%2F",
        ] {
            for after in ["", "/x", " hoy"] {
                let link = format!("{before}{name}{after}");
                let mecard = format!("MECARD:N:Ana;URL:{link};;");
                let note = format!("BEGIN:VCARD\nVERSION:3.0\nFN:Ana\nNOTE:{link}\nEND:VCARD");
                for r in [
                    text(&listed, &link),
                    qr(&listed, &link),
                    qr(&listed, &mecard),
                    qr(&listed, &note),
                ] {
                    assert!(!r.complete() || r.level == Danger, "{link:?}: {r:#?}");
                }
            }
        }
    }
}

/// And of a name in no danger list, the host that a browser opens after a user, which no card shows, is a
/// doubt when it has one of these signs and no blank.
#[test]
fn a_host_with_a_changed_percent_sign_that_no_card_shows_is_never_clean() {
    let clean = lists(&[]);
    for link in [
        "https://good.test @corto\u{FF05}2Etest/x",
        "https://good.test @corto.te\u{FE6A}73t/x",
        "https://good.test @corto.te\u{FF05}\u{FF17}\u{FF13}t:80/x",
        "https://good.test @corto\u{FF05}2Etest",
        "https://good.test\n@corto\u{FF05}2Etest/x",
        "https://corto\u{FF05}2Etest/x",
        "Hola\nhttps:\ncorto\u{FF05}2Etest/x",
        "https://ana maria@0x7f00000\u{FF05}31/",
        "https://good.test @127.0.0.\u{FF05}31/x",
    ] {
        let mecard = format!("MECARD:N:Ana;URL:{link};;");
        for r in [text(&clean, link), qr(&clean, link), qr(&clean, &mecard)] {
            assert_eq!(
                (r.level, r.complete()),
                (Unchecked, false),
                "{link:?}: {r:#?}"
            );
        }
    }
    // A percentage is one.
    for link in [
        "https://tienda.test 50\u{FF05}de descuento",
        "https://tienda.test Ana @tienda 50\u{FF05}de descuento",
        // A letter for who reads the escape, but no browser opens a host with a blank.
        "https://tienda.test Ana @tienda 20\u{FF05}50\u{FF05} de descuento",
    ] {
        for r in [text(&clean, link), qr(&clean, link)] {
            assert_eq!((r.level, r.complete()), (NoMatch, true), "{link:?}: {r:#?}");
        }
    }
    for lines in ["50\u{FF05}de descuento", "Rebajas 50\u{FF05}"] {
        for r in [text(&clean, lines), qr(&clean, lines)] {
            assert_eq!((r.level, r.complete()), (Empty, true), "{lines:?}: {r:#?}");
        }
    }
}

/// A doubt about the whole text is said by the report itself, also if the card of another link has the same one:
/// a second link that nobody can read must not make the card of the first one better.
#[test]
fn a_link_that_nobody_can_read_takes_no_doubt_of_the_whole_text_away() {
    let clean = lists(&[]);
    let unread = "https://xn--a.test/";
    for (code, content) in [
        // A host that a browser opens and no card shows.
        (false, "https://banco.test\t@\n0x7f.1/ y "),
        (true, "https://banco.test\t@\n0x7f.1/ y "),
        (false, "https://banco.test @corto\u{FF05}2Etest/x y "),
        // An address that a code declares.
        (true, "MECARD:N:Ana;URL:banco.test\t@\t3232235777/;NOTE:"),
        // A link of its texts, as who shows them has it.
        (
            true,
            "BEGIN:VCARD\nVERSION:3.0\nFN:Ana\nNOTE:https://banco.test https:https://ana@otro.test/a ",
        ),
        // Two readings of the lines of a card.
        (
            true,
            "BEGIN:VCARD\nVERSION:3.0\nFN:Ana\nNOTE:Entra en\n banco.test y ",
        ),
        // An address inside a link.
        (
            false,
            "https://tienda.test/a?u=https%3A%2F%2Fbanco.test,x.z.test y ",
        ),
        (
            true,
            "https://tienda.test/a?u=https%3A%2F%2Fbanco.test,x.z.test y ",
        ),
    ] {
        for link in ["https://otra.test/", unread] {
            let whole = format!("{content}{link}");
            let whole = whole.as_str();
            let r = if code {
                qr(&clean, whole)
            } else {
                text(&clean, whole)
            };
            assert!(
                r.issues.contains(&IssueCode::Unparsable),
                "{whole:?}: {r:#?}"
            );
            assert!(!r.complete() && r.level != NoMatch, "{whole:?}: {r:#?}");
            let mut items = r.items.iter();
            assert!(items.any(|item| item.level == NoMatch), "{whole:?}: {r:#?}");
        }
    }
    // The doubt of an item that has its card is of that card alone.
    let r = text(&clean, &format!("https://banco.test/ y {unread}"));
    assert_eq!(
        (r.issues.as_slice(), r.complete()),
        (&[][..], false),
        "{r:#?}"
    );
}

/// A percentage in the line after a link is no escape of a host when the sign that it would give is none that a
/// name can have. One that is a letter, a figure or a dot is a doubt, also if a browser drops it or changes it.
#[test]
fn a_percentage_in_the_line_after_a_link_is_no_host() {
    let clean = lists(&[]);
    for lines in [
        "https://tienda.test\n50\u{FF05}de descuento",
        "https://shop.test\n全品50\u{FF05}\n12月25日まで",
        "https://tienda.test\n80\u{FF05}\nABC",
        "https://tienda.test\n全场80\u{FF05}\nABC",
        // An escape written plainly is no changed one.
        "https://tienda.test\n50\u{FF05}20%2570x",
        "https://tienda.test\n\u{FF05}20%2570",
    ] {
        let r = text(&clean, lines);
        assert_eq!(
            (r.level, r.complete()),
            (NoMatch, true),
            "{lines:?}: {r:#?}"
        );
    }
    for lines in [
        // `0`: nobody opens it, and it may be a host.
        "https://tienda.test\n50\u{FF05}\n30日",
        "https://ana maria@0x7f00000\u{FF05}31/",
        "https://good.test @corto.te\u{FF05}E2\u{FF05}80\u{FF05}8Bst/x",
        "https://good.test @corto\u{FF05}C3\u{FF05}B1test/x",
        "https://good.test @corto\u{FF05}D7\u{FF05}90test/x",
        "https://good.test @corto\u{FF05}E3\u{FF05}80\u{FF05}82test/x",
        "https://good.test @corto\u{FF05}20\u{FF05}2Etest/x",
        // After a byte that is no text.
        "https://tienda.test\n%25FF\u{FF05}70",
        "https://tienda.test\n%25FF%25FF\u{FF05}70 hola",
        // Not the first escape, nor one that follows it.
        "https://tienda.test\n\u{FF05}20-\u{FF05}70",
        "https://tienda.test\n50\u{FF05}20x\u{FF05}70",
    ] {
        let r = text(&clean, lines);
        assert!(!r.complete(), "{lines:?}: {r:#?}");
    }
}

/// Chromium opens a host with one of these signs too, and who owns `z.test` can have it. It is a doubt, or a
/// card is of the name that somebody owns.
#[test]
fn a_changed_escape_of_a_sign_under_a_name_of_somebody_does_not_go_unseen() {
    let every = [
        lists(&[]),
        lists(&["z.test"]),
        lists_with_shortener("z.test"),
    ];
    for sign in " !\"$&'()*+,;=`{}~".bytes() {
        for name in [
            format!("co\u{FF05}{sign:02X}to.z.test"),
            format!("\u{FF05}{sign:02X}corto.z.test"),
            format!("corto\u{FE6A}{sign:02X}.z.test"),
        ] {
            for link in [
                format!("https://{name}/x"),
                format!("https://good.test @{name}/x"),
                format!("https://good.test\n@{name}/x"),
                format!("https:\n{name}/x"),
                format!("Hola\nhttps:\n{name}/x"),
                format!("{name}/x"),
                format!("https://a.test/r?u=https://{name}/x"),
                format!("https://a.test/r?u=https%3A%2F%2F{name}%2Fx"),
                format!("https://a.test/r?u=https%3A%2F%2Fgood.test%20@{name}%2Fx"),
            ] {
                let mecard = format!("MECARD:N:Ana;URL:{link};;");
                for lists in &every {
                    for r in [text(lists, &link), qr(lists, &link), qr(lists, &mecard)] {
                        let is_said = r.items.iter().any(|item| {
                            let host = item.host.as_deref().unwrap_or_default();
                            host.ends_with("z.test")
                        });
                        assert!(!r.complete() || is_said, "{link:?}: {r:#?}");
                    }
                }
            }
        }
    }
}

/// Each of these escapes is read alone, and a text may be full of them.
#[test]
fn a_text_full_of_changed_escapes_takes_little_work() {
    let clean = lists(&[]);
    let size = CheckLimits::default().text_bytes;
    for escape in ["\u{FF05}20", "\u{FF05}E2\u{FF05}80\u{FF05}8B"] {
        for start in ["", "https:\n", "https://good.test\n@"] {
            let full = |size: usize| {
                let times = (size - start.len()) / escape.len();
                format!("{start}{}", escape.repeat(times))
            };
            let check = |text: &str| {
                let deadline = Instant::now() + Duration::from_secs(3600);
                let _ = check_text(&clean, text, deadline, &CheckLimits::default());
            };
            assert_grows_as_the_text(start, size, full, check);
        }
    }
}

/// A link that is too long to read stays a doubt when an address in brackets starts it, also if a card is
/// of that address.
#[test]
fn a_link_too_long_to_read_is_a_doubt_with_an_address_in_brackets_too() {
    let clean = lists(&[]);
    let written = format!("http:/[::1]/\nhttp:\n//[::1]{}", "a".repeat(5_000));
    let r = text(&clean, &written);
    let hosts: Vec<_> = r.items.iter().map(|item| item.host.as_deref()).collect();
    assert_eq!(
        (r.level, r.complete(), hosts),
        (Caution, false, vec![Some("[::1]")])
    );
    // But a long line after a link that was read is no host of it.
    let r = text(
        &clean,
        &format!("https://tienda.test\n{}", "a".repeat(5_000)),
    );
    assert_eq!((r.level, r.complete()), (NoMatch, true));
}

/// Brackets beside a link, or in the `URL:` of a contact, are no address without its shape. And one that is
/// well written keeps its card.
#[test]
fn brackets_that_are_no_address_are_no_doubt() {
    let clean = lists(&[]);
    for (written, level) in [
        ("Pincha en http:\n[enlace] y listo", Empty),
        (
            "Comprueba que empieza por https:\n[1] Consejo del banco",
            Empty,
        ),
        ("La web usa https:\n[Ver más]", Empty),
        ("Usa https:\n[00:11:22] y listo", Empty),
        // `::` or six `:`, but with a sign that no address has.
        ("https:\n[Nota:: recuerda pagar]", Empty),
        ("http:\n\u{FF3B}注：：重要\u{FF3D} aviso", Empty),
        ("http:\n[std::vector]", Empty),
        ("Reunión 10:00::11:00 en http:\n[sala::2]", Empty),
        ("https:\n[a:1,b:2,c:3,d:4,e:5,f:6]", Empty),
        (
            "[Paquetix:: aviso] Su envio sale hoy https://otra.test/x",
            NoMatch,
        ),
        ("[Lun:Mar:Mie:Jue:Vie:Sab:Dom] https://otra.test/x", NoMatch),
        // Words that are not ASCII, with a `:` and a link, and no break inside or one at the end.
        ("Reunión: mañana, más en https://otra.test/día", NoMatch),
        ("Más:https://españa.test\n", NoMatch),
        ("[enlace]\nhttps://tienda.test/a", NoMatch),
        ("[texto](\nhttps://tienda.test/a)", NoMatch),
        ("[Paquetix] Su envio sale hoy https://otra.test/x", NoMatch),
        (
            "[12:30:05] Ana: https://tienda.test\n[12:31:10] Luis: vale",
            NoMatch,
        ),
    ] {
        let contact = format!("MECARD:N:Ana;URL:{written};;");
        for r in [
            text(&clean, written),
            qr(&clean, written),
            qr(&clean, &contact),
        ] {
            assert_eq!(
                (r.level, r.complete()),
                (level, true),
                "{written:?}: {r:#?}"
            );
        }
    }
    for written in ["http://[::1]/", "Mira http://[::1]\nGracias"] {
        let contact = format!("MECARD:N:Ana;URL:{written};;");
        for r in [
            text(&clean, written),
            qr(&clean, written),
            qr(&clean, &contact),
        ] {
            let hosts: Vec<_> = r.items.iter().map(|item| item.host.as_deref()).collect();
            assert_eq!(
                (r.level, hosts),
                (Caution, vec![Some("[::1]")]),
                "{written:?}"
            );
        }
    }
}

/// A number is an IP address for a browser, and after a break and an `@` it is a user, a telephone or a
/// part of a key: without a scheme nothing is doubtful for it.
#[test]
fn a_number_after_an_at_is_no_doubt_without_a_scheme() {
    let clean = lists(&[]);
    for (lines, level) in [
        ("Hola\n@600111222", Empty),
        ("Reserva\nMesa@5", Empty),
        ("Usuario:ana\nClave:p@55", Empty),
        ("Wifi:casa\nClave:hola@2024", Empty),
        ("tienda.test\n@600111222", NoMatch),
        ("tienda.test\n(@1234567)", NoMatch),
        ("Mira tienda.test\n@1234567", NoMatch),
        ("Entra en tienda.test\nClave:hola@2024", NoMatch),
        ("Entra en tienda.test\nUsuario:ana\nClave:p@55", NoMatch),
    ] {
        let r = text(&clean, lines);
        assert_eq!((r.level, r.complete()), (level, true), "{lines:?}: {r:#?}");
    }
}

/// The signs that end a line are not in its card, nor in the host that a browser would open with the
/// lines together: an ordinary list of a link and an address, a user or a key has no doubt for them.
#[test]
fn the_signs_at_the_end_of_a_line_are_no_other_host() {
    let clean = lists(&[]);
    for lines in [
        "https://tienda.test\nana@tienda.test,",
        "https://tienda.test\nana@tienda.test;",
        "https://tienda.test\nana@tienda.test!",
        "https://tienda.test\nana@tienda.test?!",
        "https://tienda.test\n(ana@tienda.test)",
        "https://tienda.test\n[ana@tienda.test]",
        "https://tienda.test\n\"ana@tienda.test\"",
        "https://tienda.test\n«ana@tienda.test».",
        "https://tienda.test\n@Ana!",
        "https://tienda.test\n(@ana)",
        "www.tienda.test\r\nana@tienda.test,",
    ] {
        for r in everywhere(&clean, lines, later(), &CheckLimits::default()) {
            // Without `https` it is a caution.
            let is_plain = r.level == NoMatch || lines.starts_with("www.");
            assert!(r.complete() && is_plain, "{lines:?}: {r:#?}");
        }
    }
    // In a code these are one address, whose host goes on up to the `:`.
    for lines in [
        "https://tienda.test\nClave:p@ss1!",
        "https://tienda.test\nUsuario:ana\nClave:p@ss1!",
    ] {
        let r = text(&clean, lines);
        assert_eq!((r.level, r.complete()), (NoMatch, true), "{r:#?}");
    }
    // With them the host is still one that no card shows.
    for link in [
        "https://x.ex\tam@\nple,",
        "https://banco.test\t@\nphish.invalid!",
        "https://banco.test\t@\n(3232235777)",
    ] {
        for r in [text(&clean, link), qr(&clean, link)] {
            assert!(!r.complete() && r.level != NoMatch, "{link:?}: {r:#?}");
        }
    }
}

/// What starts or ends with a dot or a hyphen at a line break is not a whole name: the name goes on.
#[test]
fn a_dot_at_a_line_break_goes_on_with_the_name() {
    for name in [
        "https://banco.test\n.phish.test",
        "https://banco.test.\nphish.test",
        "https://banco.test\n.phish.test/acceso",
        "https://banco.test\r\n\u{3002}phish.test",
        "https://banco.test\n%2Ephish.test",
        "https://banco.test\n\u{AD}.phish.test",
        "https://banco.test-\nphish.test",
        "www.banco.test\n.phish.test",
    ] {
        for r in [text(&lists(&[]), name), qr(&lists(&[]), name)] {
            // Without `https` it is a caution.
            assert!(!r.complete() && r.level != NoMatch, "{name:?}: {r:#?}");
            assert!(
                r.items.iter().all(|i| i.level != NoMatch),
                "{name:?}: {r:#?}"
            );
        }
        assert_eq!(
            text(&lists(&["phish.test"]), name).level,
            Danger,
            "{name:?}"
        );
    }
    assert_rows(
        &[
            ("", "Mira https://banco.test\n.Gracias", NoMatch, true),
            ("", "https://banco.test\n- Uno\n- Dos", NoMatch, true),
            ("", "https://banco.test\nphish.test", NoMatch, true),
        ],
        text,
    );
}

/// A user, a sign or a break before the host of a link, however long the link is.
#[test]
fn a_host_that_nobody_reads_is_never_clean_however_long_the_link() {
    let long = format!("/{}", "a".repeat(4_200));
    let (clean, listed) = (lists(&[]), lists(&["phish.test"]));
    for (before, host) in [
        ("ana@correo.test/https://", "ph%zish.test"),
        ("https://", "p\u{4E2D}hish.test"),
        ("https://", "phi\u{AB}sh.test"),
        ("https://", "phi\u{AB}phish.test"),
        ("https://", "\nphish.test"),
        ("https://", "phi\nsh.test"),
    ] {
        for path in ["", "/", long.as_str()] {
            let link = format!("{before}{host}{path}");
            let r = text(&clean, &link);
            assert!(
                !r.complete() && r.level == Unchecked,
                "{before}{host}: {r:#?}"
            );
            // What is on each side of a sign may be a word and a name of the text.
            let cut = host.contains("phi\n") || host.contains('%');
            let of_user = |text: &str| text == "correo.test";
            assert!(
                r.items
                    .iter()
                    .all(|i| !cut || i.level != NoMatch || of_user(&i.text)),
                "{before}{host}: {r:#?}"
            );
            if host.replace('\n', "").ends_with("phish.test") {
                assert_eq!(text(&listed, &link).level, Danger, "{before}{host}");
            }
        }
    }
}

/// The path of an address may hold another one. Read as it is escaped, a break inside its name does
/// not hide it; and a piece of what is still escaped is no name of the text.
#[test]
fn an_address_escaped_in_a_path_is_asked_and_gives_no_piece() {
    let (clean, listed) = (lists(&[]), lists(&["phish.test"]));
    for link in [
        "banco.test/r?u=https://p%0Ahish.test",
        "https://banco.test/r?u=https://p%0D%0Ahish.test",
        "banco.test/r?u=https%3A%2F%2Fp%09hish.test%2Fa",
        "market://details?id=x&url=https%253A%252F%252Fphish.test",
        "banco.test/r?u=https%253A%252F%252Fphish.test",
        "banco.test/r?u=https%25253A%25252F%25252Fphish.test%25252Fa",
    ] {
        for check in [text, qr] {
            let r = check(&listed, link);
            assert_eq!(r.level, Danger, "{link}: {r:#?}");
            let r = check(&clean, link);
            for item in &r.items {
                let whole = ["banco.test", "phish.test"].iter().any(|name| {
                    item.text == *name
                        || item.text == format!("https://{name}")
                        || item.text == link
                });
                assert!(whole || item.level != NoMatch, "{link}: {r:#?}");
            }
        }
    }
}

/// A name in a wifi password that a list names is an address, whatever its suffix.
#[test]
fn a_listed_name_in_a_password_is_said_whatever_its_suffix() {
    let listed = lists(&["phish.invalid"]);
    for (password, holds) in [
        ("phish.invalid", true),
        ("ver phish.invalid", true),
        ("phi\nsh.invalid", true),
        ("x\u{2764}phish.invalid", true),
        ("casa.invalid", false),
    ] {
        let r = qr(&listed, &format!("WIFI:S:casa;T:WPA;P:{password};;"));
        let said = r.issues.contains(&IssueCode::WifiPasswordHoldsAddress);
        assert_eq!(said, holds, "{password}: {r:#?}");
        assert_eq!(r.complete(), !holds, "{password}: {r:#?}");
        assert!(!format!("{r:?}").contains("phish"), "{password}: {r:#?}");
    }
}

/// What a code hides is searched with the time and the questions of its check, not with its own.
#[test]
fn a_slow_password_does_not_outlive_the_deadline() {
    let listed = lists(&["phish.test"]);
    let slow = |head: &str, piece: &str| {
        let times = (4_091 - head.len()) / piece.len();
        format!("{head}{}", piece.repeat(times))
    };
    let encoded = format!(r"P:{}%2525252561\=3D41;", "\u{F1}.".repeat(20));
    for code in [
        slow("WIFI:S:c;X:", &encoded),
        slow("WIFI:S:c;", &encoded),
        slow("MECARD:N:a;NOTE:WIFI:S:c;", &encoded),
    ] {
        let start = Instant::now();
        let deadline = start + Duration::from_millis(100);
        let r = check_qr(&listed, &code, deadline, &CheckLimits::default()).expect("fits");
        // Far more than it needs, for a busy machine without optimisations.
        let took = start.elapsed();
        assert!(took < Duration::from_secs(3), "{took:?}: {code:.60}");
        assert!(!r.complete() && r.level != NoMatch, "{code:.60}: {r:#?}");
        assert!(!format!("{r:?}").contains("%25"), "{code:.60}: {r:#?}");
    }
    // Late is not «it holds an address»: nobody knows.
    let past = Instant::now();
    let code = "WIFI:S:casa;T:WPA;P:clave-larga;;";
    let r = check_qr(&listed, code, past, &CheckLimits::default()).expect("fits");
    assert_eq!(r.issues, [IssueCode::TimeLimit], "{r:#?}");
    let long = format!("WIFI:S:casa;T:WPA;P:{}phish.test;;", "a ".repeat(1_000));
    let r = check_qr(&listed, &long, past, &CheckLimits::default()).expect("fits");
    assert_eq!(r.issues, [IssueCode::TimeLimit], "{r:#?}");
    // And it takes no time from the cards.
    let code = slow("https://phish.test/a\nWIFI:S:c;", &encoded);
    let deadline = Instant::now() + Duration::from_millis(300);
    let r = check_qr(&listed, &code, deadline, &CheckLimits::default()).expect("fits");
    assert_eq!((r.level, r.complete()), (Danger, false), "{r:#?}");
}

/// A text full of ends of a line that may go or not has many readings, and each one goes over it once.
#[test]
fn a_text_full_of_soft_ends_does_not_outlive_the_deadline() {
    let listed = lists(&["phish.test"]);
    let limits = CheckLimits::default();
    let code = |start: &str, end: &str, size: usize| {
        let times = (size - start.len() - end.len()) / 2;
        format!("{start}{}{end}", "= ".repeat(times))
    };
    for (start, end) in [
        ("BEGIN:VCARD\nVERSION:3.0\nN:Ana\nNOTE:", "\nEND:VCARD"),
        (
            "BEGIN:VEVENT\nDTSTART:20261224\nDESCRIPTION:",
            "\nEND:VEVENT",
        ),
    ] {
        let long = code(start, end, limits.qr_bytes);
        let begun = Instant::now();
        let deadline = begun + Duration::from_millis(1);
        let r = check_qr(&listed, &long, deadline, &limits).expect("fits");
        // Far more than it needs, for a busy machine without optimisations.
        let took = begun.elapsed();
        assert!(took < Duration::from_secs(3), "{took:?}: {start:?}");
        assert!(r.issues.contains(&IssueCode::TimeLimit), "{r:#?}");
        assert_eq!((r.level, r.complete()), (Unchecked, false), "{r:#?}");
        // And with all the time, it does not go up with the square of the size.
        assert_grows_as_the_text(
            start,
            limits.qr_bytes,
            |size| code(start, end, size),
            |text| {
                let _ = qr(&listed, text);
            },
        );
    }
}

/// Some apps read `\n` as a line break in these codes too: a name may end there.
#[test]
fn a_line_break_of_a_field_ends_a_name() {
    let (clean, listed) = (lists(&[]), lists(&["phish.test"]));
    for code in [
        r"MATMSG:TO:a@b.es;SUB:x;BODY:Pague en phish.test\nGracias;;",
        r"MEBKM:TITLE:x;URL:https\://phish.test\n;;",
        r"BIZCARD:N:Ana;C:phish.test\nMadrid;;",
        r"BIZCARD:N:Ana;C:phish.test\NMadrid;;",
        r"MECARD:NOTE:phish.test\nMadrid;;",
        r"MATMSG:TO:a@b.es;ZZ:phish.test\nGracias;;",
        r"MATMSG:TO:a@b.es;phish.test\nGracias;;",
        r"BIZCARD:N:Ana;C:Madrid\nphish.test;;",
    ] {
        let r = qr(&listed, code);
        assert_eq!(r.level, Danger, "{code}: {r:#?}");
        let mut items = r.items.iter().filter(|item| item.level == Danger);
        let is_named = items.any(|item| item.host.as_deref() == Some("phish.test"));
        assert!(is_named, "{code}: {r:#?}");
        assert_ne!(qr(&clean, code).level, Danger, "{code}");
    }
    // The letter alone, as before.
    let listed = lists(&["nphish.test"]);
    let r = qr(&listed, r"BIZCARD:N:Ana;C:Madrid \nphish.test;;");
    assert_eq!(r.level, Danger, "{r:#?}");
}

/// The name of a stretch that is not written plainly is only looked up in the danger lists, says
/// what its card could not check, and has the time of the check.
#[test]
fn a_name_that_is_not_plain_has_the_bounds_of_a_card() {
    let odd = "Info/\u{2776}ana.test";
    let absent = Some((ListSlot::Shorteners, MissingWhy::NotGiven));
    let r = text(&lists_without(&["ana.test"], absent), odd);
    let missing = IssueCode::ListMissing(ListSlot::Shorteners);
    assert_eq!(r.level, Danger, "{r:#?}");
    assert_eq!(r.items[0].issues, [missing], "{r:#?}");
    // Past the deadline it is not looked up.
    let listed = lists(&["ana.test"]);
    let r = check_text(&listed, odd, Instant::now(), &CheckLimits::default());
    assert_eq!(r.level, Unchecked, "{r:#?}");
    assert!(r.issues.contains(&IssueCode::TimeLimit), "{r:#?}");
    // A shortener is no danger.
    let r = text(&lists_with_shortener("ana.test"), odd);
    assert_eq!(r.level, Unchecked, "{r:#?}");
}

/// What only the last net asked needs the danger lists too.
#[test]
fn a_name_that_only_the_net_sees_needs_the_danger_lists() {
    for slot in [ListSlot::Phishing, ListSlot::Malware] {
        let lists = lists_without(&[], Some((slot, MissingWhy::NotGiven)));
        let r = qr(&lists, "WIFI:S:casa;T:WPA;P:_clave.ana_;;");
        assert_eq!(r.issues, [IssueCode::ListMissing(slot)], "{r:#?}");
        // A figure is no name.
        let r = qr(&lists, "WIFI:S:casa;T:WPA;P:clave_1.5;;");
        assert!(r.complete(), "{r:#?}");
    }
}

/// Whenever the deadline passes, a password that nobody could read is no good result.
#[test]
fn no_deadline_makes_a_password_good() {
    let clean = lists(&[]);
    for code in [
        "WIFI:S:casa;T:WPA;P:ph%zish.test;;".to_string(),
        format!("WIFI:S:casa;T:WPA;P:{}ph%zish.test;;", "hola ".repeat(40)),
    ] {
        let start = Instant::now();
        assert!(!qr(&clean, &code).complete(), "{code:.60}");
        let whole = start.elapsed();
        for part in 0..600 {
            let deadline = Instant::now() + whole * part / 500;
            let r = check_qr(&clean, &code, deadline, &CheckLimits::default()).expect("fits");
            assert!(!r.complete(), "{part}: {code:.60}: {r:#?}");
        }
    }
}

/// The group and the name of a property of a contact are text when nobody knows them.
#[test]
fn a_name_before_the_colon_of_a_property_is_read() {
    let card = |line: &str| format!("BEGIN:VCARD\nVERSION:3.0\nFN:Ana\n{line}\nEND:VCARD");
    for line in [
        "phish.test:hola",
        "phish.test;TYPE=x:hola",
        "www.phish.test:hola",
    ] {
        assert_eq!(
            qr(&lists(&["phish.test"]), &card(line)).level,
            Danger,
            "{line}"
        );
        assert_ne!(qr(&lists(&[]), &card(line)).level, Empty, "{line}");
    }
    let r = qr(&lists(&["phish.tel"]), &card("phish.tel:600111222"));
    assert_eq!(r.level, Danger, "{r:#?}");
    let r = qr(
        &lists(&[]),
        &card("item1.TEL:600111222\nitem1.X-ABLabel:Casa"),
    );
    assert_eq!((r.level, r.complete()), (Empty, true), "{r:#?}");
}

/// The issues of a report come out in the order that docs/formats.md says.
#[test]
fn the_issues_of_a_report_have_one_order() {
    let code = "WIFI:S:a.test b.test data:,a;T:WPA;P:phish.test;;";
    let limits = CheckLimits {
        items: 1,
        ..CheckLimits::default()
    };
    let past = Instant::now();
    let r = check_qr(&lists(&[]), code, past, &limits).expect("within the limit");
    assert_eq!(
        r.issues,
        [
            IssueCode::TooManyItems,
            IssueCode::TimeLimit,
            IssueCode::WifiPasswordHoldsAddress,
            IssueCode::Unparsable,
        ],
    );
}

/// Each of these was lost by one change that no other row noticed.
#[test]
fn what_nobody_reads_is_said_on_every_path() {
    let clean = lists(&[]);
    let r = qr(&clean, "WIFI:S:casa;T:WPA;P:phish.te\nst;;");
    assert_eq!(r.issues, [IssueCode::WifiPasswordHoldsAddress], "{r:#?}");
    let r = qr(&clean, "MECARD:N:Ana;URL:ph%zish.invalid;;");
    assert_eq!((r.level, r.complete()), (Unchecked, false), "{r:#?}");
    assert_eq!(r.items.len(), 1, "{r:#?}");
    let r = text(&clean, "a\n.%C3");
    assert_eq!((r.level, r.complete()), (Unchecked, false), "{r:#?}");
    assert_eq!(r.items.len(), 1, "{r:#?}");
    let absent = Some((ListSlot::Shorteners, MissingWhy::NotGiven));
    let r = text(&lists_without(&["phish.invalid"], absent), "phish.invalid");
    assert_eq!((r.level, r.complete()), (Danger, false), "{r:#?}");
    let missing = [IssueCode::ListMissing(ListSlot::Shorteners)];
    assert_eq!(r.items[0].issues, missing, "{r:#?}");
    let many: String = (0..24).map(|n| format!("h{n} www.\na{n}b ")).collect();
    let r = text(&clean, &many);
    assert!(r.issues.contains(&IssueCode::TooManyItems), "{r:#?}");
}

/// More links than the limit, then `last`: in a text, and in a code with a value for each.
fn past_the_limit(last: &str) -> [(bool, String); 2] {
    let clean = (0..25).map(|n| format!("https://t{n}.test/x"));
    let all: Vec<String> = clean.chain([last.to_string()]).collect();
    let values = all
        .iter()
        .map(|t| format!("URL:{};", mecard_escaped(t)))
        .collect::<String>();
    [
        (false, all.join(" ")),
        (true, format!("MECARD:N:Ana;{values};")),
    ]
}

/// Past the limit of items, a link is still asked to the danger lists by its host, as a bare name is.
#[test]
fn a_listed_link_past_the_limit_is_danger() {
    let listed = lists(&["phish.test"]);
    for (last, host) in [
        ("https://phish.test", "phish.test"),
        ("https://phish.test/x", "phish.test"),
        ("http://phish.test:8080/x?y=1#z", "phish.test"),
        ("www.phish.test", "www.phish.test"),
        ("https://ana@phish.test", "phish.test"),
        ("https://sub.phish.test", "sub.phish.test"),
        // These two were asked before.
        ("phish.test", "phish.test"),
        ("ana@phish.test", "phish.test"),
    ] {
        for (code, all) in past_the_limit(last) {
            let read = if code { qr } else { text };
            let r = read(&listed, &all);
            assert_eq!((r.level, r.complete()), (Danger, false), "{last:?} {r:#?}");
            assert!(
                r.issues.contains(&IssueCode::TooManyItems),
                "{last:?} {r:#?}"
            );
            assert!(r.more >= 6, "{last:?} {r:#?}");
            let bad: Vec<_> = r.items.iter().filter(|i| i.level == Danger).collect();
            assert_eq!(bad.len(), 1, "{last:?} {r:#?}");
            assert_eq!(bad[0].host.as_deref(), Some(host), "{last:?} {r:#?}");
            assert_eq!(r.items.len(), 21, "{last:?} {r:#?}");
        }
    }
}

/// A listed name on the line after a link whose host ends its line: the readers go on over the break, so the name
/// was taken for a part of that host and, past the limit, nobody asked for it.
#[test]
fn a_listed_name_on_the_line_after_the_last_link_is_danger() {
    let listed = lists(&["phish.test"]);
    for between in ["\n", "\r\n", "\n\n"] {
        for last in ["phish.test", "phish.test/x", "https://\nphish.test/x"] {
            for links in [19, 20, 21, 40] {
                let clean: String = (0..links)
                    .map(|n| format!("https://t{n}.test{between}"))
                    .collect();
                let all = format!("{clean}{last}");
                for r in [text(&listed, &all), qr(&listed, &all)] {
                    assert_eq!(r.level, Danger, "{links} {between:?} {last:?} {r:#?}");
                    let hosts = r.items.iter().filter_map(|i| i.host.as_deref());
                    let bad = hosts.filter(|host| *host == "phish.test").count();
                    assert_eq!(bad, 1, "{links} {between:?} {last:?} {r:#?}");
                    assert!(links < 20 || !r.complete(), "{links} {last:?} {r:#?}");
                }
            }
        }
    }
}

/// Nor is a word glued after its full stop a reason not to ask for it, alone or in a mail.
#[test]
fn a_listed_name_with_a_word_glued_after_it_past_the_limit_is_danger() {
    let listed = lists(&["phish.test"]);
    for last in ["phish.test.Gracias", "ana@phish.test.Gracias"] {
        let [(_, all), _] = past_the_limit(last);
        let r = text(&listed, &all);
        assert_eq!((r.level, r.complete()), (Danger, false), "{last:?} {r:#?}");
        let hosts = r.items.iter().filter_map(|i| i.host.as_deref());
        let bad = hosts.filter(|host| *host == "phish.test").count();
        assert_eq!(bad, 1, "{last:?} {r:#?}");
    }
}

/// Only the danger lists are asked, and only about the host: what else a link past the limit may be, or have
/// inside, is not said.
#[test]
fn what_no_danger_list_names_past_the_limit_has_no_card() {
    let lists = load(&["phish.test"], &["corto.test"], None);
    for last in [
        "https://corto.test/x",
        "https://1.2.3.4/x",
        "https://[::1]/x",
        "https://ana@otra.test/x",
        "http://phish",
    ] {
        for (code, all) in past_the_limit(last) {
            let read = if code { qr } else { text };
            let r = read(&lists, &all);
            assert_eq!(
                (r.level, r.complete()),
                (Unchecked, false),
                "{last:?} {r:#?}"
            );
            // With a user, the name before the `@` is one more in a text.
            assert_eq!(r.items.len(), 20, "{last:?} {r:#?}");
            assert!(r.more >= 6, "{last:?} {r:#?}");
        }
    }
    // Nor what is written inside it, unless it is among the first ones of its own value.
    for (code, all) in past_the_limit("https://otra.test/?u=https%3A%2F%2Fphish.test") {
        let read = if code { qr } else { text };
        let r = read(&lists, &all);
        let level = if code { Danger } else { Unchecked };
        assert_eq!((r.level, r.complete()), (level, false), "{r:#?}");
    }
    // A name cut by a line break is as it was.
    for (code, all) in past_the_limit("https://phi\nsh.test/x") {
        let read = if code { qr } else { text };
        let r = read(&lists, &all);
        assert_eq!((r.level, r.complete()), (Danger, false), "{r:#?}");
    }
}

/// A listed link that is written again and again past the limit has one card, and a name that must never be
/// blocked has none.
#[test]
fn a_host_past_the_limit_is_said_once_and_never_if_it_is_spared() {
    let listed = lists(&["phish.test"]);
    let many: String = (0..200)
        .map(|n| format!(" https://phish.test/{n}"))
        .collect();
    let [(_, all), _] = past_the_limit(&many);
    let r = text(&listed, &all);
    let bad = r.items.iter().filter(|i| i.level == Danger).count();
    assert_eq!((bad, r.items.len(), r.more), (1, 21, 205), "{r:#?}");
    let sparing = load_sparing(&["phish.test"], &[], None, &["phish.test"]);
    for (code, all) in past_the_limit("https://phish.test/x") {
        let read = if code { qr } else { text };
        let r = read(&sparing, &all);
        assert_eq!((r.level, r.items.len()), (Unchecked, 20), "{r:#?}");
    }
}

/// A card that another reading gives stays as it is, with its own text, and so do the doubts.
#[test]
fn a_host_past_the_limit_changes_no_other_card() {
    let listed = lists(&["phish.test"]);
    let [_, (_, all)] = past_the_limit("https://uno.test/ https://login.phish.test/ dos.test");
    let r = qr(&listed, &all);
    let bad: Vec<_> = r.items.iter().filter(|i| i.level == Danger).collect();
    assert_eq!(bad.len(), 1, "{r:#?}");
    assert_eq!(bad[0].text, "https://login.phish.test", "{r:#?}");
    let [(_, all), _] = past_the_limit("https://phish.test/x");
    let r = text(&listed, &all);
    let issues = [IssueCode::TooManyItems, IssueCode::Unparsable];
    assert_eq!(r.issues, issues, "{r:#?}");
}

/// What nobody can read in the path of an address says nothing about the address: it was read, a browser
/// opens it, and its card is there. The pieces of that name have none.
#[test]
fn an_address_keeps_its_card_whatever_is_in_its_path() {
    let (clean, listed) = (lists(&[]), lists(&["phish.test"]));
    let names = [
        "\u{AD}\u{30FC}\u{200B}.\u{DF4}.test/x",
        "\u{200B}\u{4E2D}\u{200B}.x.test",
        "\u{AD}\u{E44}\u{AD}.x.test/y",
        "hola\u{200B}\u{4E2D}\u{200B}.x.test",
    ];
    for start in [
        "https://tienda.test/",
        "https://tienda.test/r?u=",
        "https://tienda.test/a?x=1#",
    ] {
        for name in names {
            let link = format!("{start}{name}");
            let texts = [link.clone(), format!("Entra en {link} hoy")];
            let reports = texts.iter().map(|t| text(&clean, t));
            for r in reports.chain([qr(&clean, &link)]) {
                assert_eq!((r.level, r.complete()), (NoMatch, true), "{link:?}: {r:#?}");
                let hosts: Vec<_> = r.items.iter().map(|i| i.host.as_deref()).collect();
                assert_eq!(hosts, [Some("tienda.test")], "{link:?}: {r:#?}");
            }
            // With a listed name there too, it is no good result.
            for bad in ["phish.test", "phish%2Etest", "phish\u{FF05}2Etest"] {
                for link in [format!("{link}/{bad}"), format!("{start}{bad}/{name}")] {
                    for r in [text(&listed, &link), qr(&listed, &link)] {
                        assert!(!r.complete() || r.level == Danger, "{link:?}: {r:#?}");
                    }
                }
            }
            let short = lists_with_shortener("tienda.test");
            assert_eq!(text(&short, &link).level, Caution, "{link:?}");
        }
    }
    // Nor has a piece of a link in the path that nobody can read.
    for (start, link, host) in [
        (
            "https://tienda.test/r?u=%20",
            "\u{4E2D}\u{6587}&=www.)x.test/",
            "tienda.test",
        ),
        ("a.test/", "https://\\u{2776}ana.test", "a.test"),
    ] {
        for r in [
            text(&clean, &format!("{start}{link}")),
            qr(&clean, &format!("{start}{link}")),
        ] {
            let hosts: Vec<_> = r.items.iter().map(|i| i.host.as_deref()).collect();
            assert_eq!(hosts, [Some(host)], "{link:?}: {r:#?}");
        }
    }
    // Another link says nothing for the first one.
    let r = text(
        &clean,
        &format!("https://tienda.test/{} https://otra.test", names[1]),
    );
    assert_eq!((r.level, r.items.len()), (NoMatch, 2), "{r:#?}");
}

/// A text that is one link that was read is never «there are no links», whatever its path has.
#[test]
fn a_text_with_a_link_that_was_read_is_never_empty() {
    let clean = lists(&[]);
    let chars = (0x21..0x3_0000).step_by(101).filter_map(char::from_u32);
    for c in chars.chain(['\u{AD}', '\u{200B}', '\u{4E2D}', '\u{30FC}', '\u{E44}']) {
        for path in [
            format!("{c}.x.test"),
            format!("{c}\u{4E2D}.x.test"),
            format!("\u{200B}{c}\u{200B}.x.test"),
        ] {
            let link = format!("https://tienda.test/{path}");
            for r in [text(&clean, &link), qr(&clean, &link)] {
                assert!(r.level != Empty && !r.items.is_empty(), "{link:?}: {r:#?}");
            }
        }
    }
}

/// The address inside a link that the text cuts is of a shortener for who opens all of it.
#[test]
fn a_shortener_after_the_cut_of_an_address_inside_a_link_has_its_card() {
    let lists = load(&[], &["corto.test"], None);
    let link = "https://tienda.test/a?u=https%3A%2F%2Fbanco.test\u{4E2D}.corto.test%2Fx";
    let whole = "https://banco.xn--test-3f5f.corto.test";
    for (r, complete) in [(text(&lists, link), false), (qr(&lists, link), true)] {
        let card = r.items.iter().find(|item| item.text == whole);
        assert_eq!(card.map(|card| card.level), Some(Caution), "{r:#?}");
        assert!(
            r.items.iter().all(|item| item.text != "https://banco.test"),
            "{r:#?}"
        );
        assert_eq!((r.level, r.complete()), (Caution, complete), "{r:#?}");
    }
}

/// The value of an address field is one address, with a space or without one: who reads it opens it whole.
#[test]
fn an_address_field_with_a_space_is_one_address() {
    let clean = lists(&[]);
    for address in [
        "https://banco.test\t@\nxn--a hoy",
        "https://banco.test\t@\n[enlace] hoy",
    ] {
        let value = mecard_escaped(address);
        let r = qr(&clean, &format!("MECARD:N:Ana;URL:{value};;"));
        assert_eq!(
            (r.level, r.complete()),
            (Unchecked, false),
            "{address:?}: {r:#?}"
        );
        // In a message these are words.
        assert!(text(&clean, address).complete(), "{address:?}");
    }
}

/// A link over the limit whose host is cut by a break is still never clean, and still looked up.
#[test]
fn a_long_link_with_a_cut_host_is_never_clean() {
    let (clean, listed) = (lists(&[]), lists(&["phish.test"]));
    let paths = [
        format!("/{}", "a".repeat(4_200)),
        format!("?x={}", "%20".repeat(1_500)),
        format!("/{}#z", "b/".repeat(2_100)),
    ];
    for cut in ["\n", "\r", "\t", "\r\n", "\n\t"] {
        for scheme in ["https://", "http://", "HTTPS://", "www."] {
            for path in &paths {
                let link = format!("{scheme}phi{cut}sh.test{path}");
                for frame in [
                    link.clone(),
                    format!("Entra en {link} hoy"),
                    format!("Hola.\n\n{link}"),
                ] {
                    let shown: String = frame.chars().take(40).collect();
                    let r = text(&clean, &frame);
                    assert!(!r.complete() && r.level != NoMatch, "{shown:?}: {r:#?}");
                    let is_bad = |level| level != NoMatch;
                    assert!(r.items.iter().all(|i| is_bad(i.level)), "{shown:?}: {r:#?}");
                    assert_eq!(text(&listed, &frame).level, Danger, "{shown:?}");
                }
            }
        }
    }
}

/// A `+` at the end of an address inside a link is a blank: a shortener before it is still told, after a user, in a
/// mail and before more text, escaped once and twice.
#[test]
fn a_shortener_with_a_blank_after_it_inside_a_link_is_told() {
    let lists = lists_with_shortener("corto.test");
    for (value, is_user) in [
        ("b.test+@corto.test+", true),
        ("b.test+ana%40corto.test+", false),
        ("b.test+ana%40corto.test+%23ofertas", false),
    ] {
        let once = format!("https%3A%2F%2F{value}");
        let twice = once.replace('%', "%25").replace('+', "%2B");
        for value in [once, twice] {
            let link = format!("https://a.test/r?u={value}");
            for report in [text(&lists, &link), qr(&lists, &link)] {
                assert_eq!(report.level, Caution, "{link:?}: {report:#?}");
                assert_eq!(report.complete(), !is_user, "{link:?}");
                let mut items = report.items.iter();
                let own = items.find(|item| item.text == "https://corto.test");
                let own = own.expect("a card of the shortener");
                let codes: Vec<&str> = own.signals.iter().map(|s| s.code.code()).collect();
                assert!(codes.contains(&"shortener"), "{link:?}: {codes:?}");
                assert_eq!(codes.contains(&"userinfo"), is_user, "{link:?}");
            }
        }
    }
}
