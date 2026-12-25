// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
//! What is found inside a link, and what is said of it.

use super::*;
use crate::check::gate::tests::{lists, pasted, qr};
use crate::check::{CheckReport, IssueCode, Level, SignalCode};
use crate::filter::MatchKind;

/// The hosts inside `link`, and whether something of it is a doubt.
fn hosts(link: &str) -> (Vec<String>, bool) {
    let found = inside(link, 0, &CheckLimits::default(), &mut Clock::endless());
    let Some(found) = found else {
        return (Vec::new(), false);
    };
    let hosts = found.found.iter().filter_map(|url| url.host.as_ref());
    (hosts.map(|host| host.ascii.clone()).collect(), found.doubt)
}

/// `text` with each of its bytes as `%XX`, `times` times.
fn escaped(text: &str, times: usize) -> String {
    (0..times).fold(text.to_string(), |text, _| {
        text.bytes().map(|b| format!("%{b:02X}")).collect()
    })
}

/// The cards after the first one: text, level and codes.
fn cards(report: &CheckReport) -> Vec<(&str, Level, Vec<&str>)> {
    let cards = report.items.iter().skip(1);
    cards
        .map(|item| {
            let codes = item.signals.iter().map(|signal| signal.code.code());
            (item.text.as_str(), item.level, codes.collect())
        })
        .collect()
}

#[test]
fn an_address_may_be_in_each_place_of_a_link() {
    for (link, found) in [
        // After a `=`, in the query, the path and the fragment.
        ("https://a.test/r?u=https://b.test/x", vec!["b.test"]),
        ("https://a.test?u=http%3A%2F%2Fb.test", vec!["b.test"]),
        ("http://a.test/RU=https%3a%2f%2fb.test/RK=2", vec!["b.test"]),
        ("https://a.test/#url=HTTPS%3A%2F%2FB.Test", vec!["b.test"]),
        ("https://a.test/r?u=//b.test/x", vec!["b.test"]),
        ("https://a.test/r?u=%2F%2Fb.test%2Fx", vec!["b.test"]),
        // After a `/`.
        ("https://a.test/web/2024/https://b.test/x", vec!["b.test"]),
        ("https://a.test/L0/https:%2F%2Fb.test%2Fx/1", vec!["b.test"]),
        // The whole query, and the whole fragment.
        ("https://a.test/r?https://b.test/x", vec!["b.test"]),
        ("https://a.test?https%3A%2F%2Fb.test", vec!["b.test"]),
        ("https://a.test/r#https://b.test", vec!["b.test"]),
        // The value ends where the link says.
        ("https://a.test/r?u=https://b.test&x=1", vec!["b.test"]),
        ("https://a.test/r?https://b.test&x=1", vec!["b.test"]),
        ("https://a.test/r?u=https://b.test;x=1", vec!["b.test"]),
        ("https://a.test/r?u=https://b.test+Hola", vec!["b.test"]),
        ("https://a.test/r?u=https://b.test%20Hola", vec!["b.test"]),
        ("https://a.test/r?u=https://b.test#c", vec!["b.test"]),
        ("https://a.test/r?u=https://b.test%3Fc=1", vec!["b.test"]),
        // Some, and the same one twice.
        (
            "https://a.test/r?u=https://b.test/&v=https%3A%2F%2Fc.test%2F&w=https://b.test",
            vec!["b.test", "c.test"],
        ),
        (
            "https://a.test/https://b.test/https://c.test",
            vec!["b.test", "c.test"],
        ),
        // No address: a name, another scheme, one slash, a text with an address after a word.
        ("https://a.test/r?u=b.test", vec![]),
        ("https://a.test/r?u=ftp://b.test", vec![]),
        ("https://a.test/https:/b.test", vec![]),
        ("https://a.test//b.test", vec![]),
        ("https://a.test/r?t=Mira%20https%3A%2F%2Fb.test", vec![]),
        ("https://a.test/r?u=https://", vec![]),
        ("https://a.test/r?u=https", vec![]),
        ("https://a.test", vec![]),
        ("ftp://a.test/r?u=https://b.test", vec![]),
    ] {
        let found = found.iter().map(ToString::to_string).collect();
        assert_eq!(hosts(link), (found, false), "{link:?}");
    }
}

#[test]
fn an_address_is_read_up_to_three_times() {
    for times in 0..=MAX_READ {
        let link = format!("https://a.test/r?u={}", escaped("https://b.test/x", times));
        assert_eq!(
            hosts(&link),
            (vec!["b.test".to_string()], false),
            "{link:?}"
        );
    }
    let link = format!(
        "https://a.test/r?u={}",
        escaped("https://b.test/x", MAX_READ + 1)
    );
    assert_eq!(hosts(&link), (vec![], false));
}

/// Who writes the link chooses what each reader sees: what is not the same for all is a doubt, and
/// every host is given.
#[test]
fn what_is_not_the_same_each_time_is_a_doubt() {
    for (value, found, doubt) in [
        // `/`, `?`, `#` and `\` before an `@`, escaped once or twice.
        ("https://b.test%2F@c.test/", vec!["c.test", "b.test"], true),
        ("https://b.test%3F@c.test/", vec!["c.test", "b.test"], true),
        ("https://b.test%23@c.test/", vec!["c.test", "b.test"], true),
        ("https://b.test%5C@c.test/", vec!["c.test", "b.test"], true),
        (
            "https://b.test%252F@c.test/",
            vec!["c.test", "b.test"],
            true,
        ),
        (
            "https://b.test%25252F@c.test/",
            vec!["c.test", "b.test"],
            true,
        ),
        // And one time more than what is read.
        ("https://b.test%2525252F@c.test/", vec!["c.test"], true),
        // The user is not the site, however it is written.
        ("https://b.test@c.test/", vec!["c.test"], false),
        ("https%3A%2F%2Fb.test%40c.test", vec!["c.test"], false),
        ("https://b.test%2540c.test", vec!["c.test"], false),
        ("https://b.test%26x@c.test", vec!["c.test"], false),
        // A `\` is a `/`.
        ("https:\\\\b.test\\@c.test", vec!["b.test"], false),
        ("https%3A%5C%5Cb.test%5C%40c.test", vec!["b.test"], false),
        ("/\\b.test", vec!["b.test"], false),
        ("https:///b.test/", vec!["b.test"], false),
        // What a browser drops, and the rest of the ways to write a name.
        ("https%3A%2F%2Fb.te%0Ast", vec!["b.test"], false),
        ("ht%09tps://b.test", vec!["b.test"], false),
        ("%20https://b.test", vec!["b.test"], false),
        ("https://b%2Etest", vec!["b.test"], false),
        ("https://b%252Etest", vec!["b.test"], false),
        ("https://b%E3%80%82test", vec!["b.test"], false),
        ("https://b.test:8080/", vec!["b.test"], false),
        ("https://3232235777/", vec!["192.168.1.1"], false),
        ("https://[::1]/", vec!["[::1]"], false),
        // No name, and nothing that a browser opens.
        ("https://b!.test/", vec![], true),
        ("https://b..test/", vec![], true),
        ("https://b|c.test/", vec![], false),
        ("https://b.test:x/", vec![], false),
        ("https://@/", vec![], false),
    ] {
        let found: Vec<String> = found.iter().map(ToString::to_string).collect();
        let link = format!("https://a.test/r?u={value}");
        assert_eq!(hosts(&link), (found, doubt), "{link:?}");
    }
    let long = format!("https://a.test/r?u=https://{}.test/", "b".repeat(300));
    assert_eq!(hosts(&long), (vec![], true));
}

#[test]
fn a_card_inside_has_the_scheme_and_the_host_and_every_signal_but_http() {
    let lists = lists(&["phish.test"], MatchKind::Suffix);
    for (value, expected) in [
        (
            "https%3A%2F%2Fb.test%2Fa%3Fb%3D1",
            ("https://b.test", Level::NoMatch, vec![]),
        ),
        (
            "http%3A%2F%2Fb.test%2Fa",
            ("http://b.test", Level::NoMatch, vec![]),
        ),
        (
            "https%3A%2F%2Fx.phish.test",
            ("https://x.phish.test", Level::Danger, vec!["list_phishing"]),
        ),
        (
            "https%3A%2F%2Fb.test%3A8443",
            ("https://b.test", Level::Caution, vec!["port"]),
        ),
        (
            "https%3A%2F%2Fejemplo.test%40b.test",
            ("https://b.test", Level::Caution, vec!["userinfo"]),
        ),
        (
            "http%3A%2F%2F0x7f.1%2F",
            ("http://127.0.0.1", Level::Caution, vec!["ip_host"]),
        ),
        (
            "//ejemplo-pago.test",
            (
                "https://ejemplo-pago.test",
                Level::Caution,
                vec!["brand_in_domain"],
            ),
        ),
    ] {
        let link = format!("https://a.test/r?u={value}");
        for report in [
            pasted(&lists, &format!("Mira {link} hoy")),
            qr(&lists, &link),
        ] {
            assert_eq!(cards(&report), vec![expected.clone()], "{link:?}");
            assert_eq!(report.level, expected.1, "{link:?}");
            assert_eq!(report.items[0].level, Level::NoMatch, "{link:?}");
        }
    }
}

#[test]
fn the_site_of_the_link_and_a_site_with_its_own_card_have_none() {
    let clean = lists(&[], MatchKind::Exact);
    for text in [
        "https://www.a.test/entrar?next=https%3A%2F%2Fcorreo.a.test%2F",
        "https://a.test/r?u=https://a.test/x",
        "http://10.0.0.1/r?u=http%3A%2F%2F10.0.0.1%2F",
    ] {
        assert_eq!(pasted(&clean, text).items.len(), 1, "{text:?}");
    }
    let twice = "Mira https://b.test/x o https://a.test/r?u=https%3A%2F%2Fb.test%2Fx";
    assert_eq!(pasted(&clean, twice).items.len(), 2);
    // Another customer of the same suffix is another site.
    let other = "https://a.co.uk/r?u=https%3A%2F%2Fb.co.uk%2F";
    assert_eq!(pasted(&clean, other).items.len(), 2);
    // The one that says more is shown.
    let user = "https://b.test y https://a.test/r?u=https%3A%2F%2Fejemplo.test%40b.test";
    let report = pasted(&clean, user);
    assert_eq!(report.items.len(), 3);
    assert_eq!(report.items[2].signals[0].code, SignalCode::Userinfo);
}

#[test]
fn more_than_four_addresses_are_a_doubt() {
    let clean = lists(&[], MatchKind::Exact);
    let link = |hosts: usize| {
        let all = (0..hosts).map(|n| format!("u=https%3A%2F%2Fb{n}.test"));
        format!("https://a.test/r?{}", all.collect::<Vec<_>>().join("&"))
    };
    let four = pasted(&clean, &link(4));
    assert_eq!((four.items.len(), four.complete()), (5, true));
    let five = pasted(&clean, &link(5));
    assert_eq!((five.items.len(), five.level), (5, Level::Unchecked));
    assert_eq!(five.issues, [IssueCode::Unparsable]);
    // Of the link's own site there may be more, but not without end.
    let own = |times: usize| format!("https://a.test/r?{}", "u=//a.test&".repeat(times));
    assert!(pasted(&clean, &own(MAX_VALUES)).complete());
    assert!(!pasted(&clean, &own(MAX_VALUES + 1)).complete());
}

/// A break inside the address of a code is not there for who opens it, and in a message it ends the
/// link.
#[test]
fn a_break_in_the_address_of_a_code_does_not_cut_what_is_inside() {
    let clean = lists(&[], MatchKind::Exact);
    for link in [
        "https://a.test/r?u=https%3A%2F%2Fphi\nsh.test",
        "https://a.test/r?u=htt\r\nps://phish.te\tst/x",
        "https://a.test/r?u=https%3A%2F%2\nFphish.test",
    ] {
        for code in [format!("URL:{link}"), format!("URLTO:Web:{link}")] {
            let report = qr(&clean, &code);
            let has = |text: &str| report.items.iter().any(|item| item.text == text);
            assert!(has("https://phish.test") && !has("https://phi"), "{code:?}");
        }
    }
    let text = "https://a.test/r?u=https%3A%2F%2Fb.test\nGracias";
    let report = pasted(&clean, text);
    assert_eq!(cards(&report), [("https://b.test", Level::NoMatch, vec![])]);
    assert!(report.complete());
}

/// The cards take no doubt away: a listed name in view is still one, whatever they say, and a written
/// `://` is not a plain way to write a link.
#[test]
fn a_card_inside_makes_nothing_complete() {
    let listed = lists(&["phish.test"], MatchKind::Exact);
    for text in [
        "https://a.test/r?u=https://phish.test/x",
        "https://a.test/r?u=https%3A%2F%2Fphish.test%2Fx",
        "https://a.test/r?u=https%253A%252F%252Fphish.test",
    ] {
        for report in [pasted(&listed, text), qr(&listed, text)] {
            assert_eq!(
                (report.level, report.complete()),
                (Level::Danger, false),
                "{text:?}"
            );
        }
    }
    let clean = lists(&[], MatchKind::Exact);
    let written = pasted(&clean, "https://a.test/r?u=https://b.test/x");
    assert_eq!(
        (written.level, written.complete()),
        (Level::Unchecked, false)
    );
    // Nothing good about what is inside a link that nobody could read.
    let unread = pasted(&clean, "https://ph%zish.test/r?u=https%3A%2F%2Fb.test");
    assert_eq!((unread.level, unread.items.len()), (Level::Unchecked, 1));
}

#[test]
fn a_link_full_of_addresses_takes_little_work() {
    let clean = lists(&[], MatchKind::Exact);
    for piece in [
        "/",
        "=",
        "=%",
        "/https://",
        "=https%3A%2F%2F",
        "=%2568",
        "=//b.test/",
        "/%2F%2F",
    ] {
        let link = format!("https://a.test/{}", piece.repeat(4_000 / piece.len()));
        let text = format!("{link} ").repeat(15);
        let start = std::time::Instant::now();
        let _ = pasted(&clean, &text);
        assert!(
            start.elapsed().as_secs() < 20,
            "{piece:?}: {:?}",
            start.elapsed()
        );
    }
}
