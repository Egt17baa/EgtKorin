// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
//! What is found inside a link, and what is said of it.

use super::*;
use crate::check::gate::tests::{lists, pasted, qr};
use crate::check::{CheckReport, IssueCode, Level, SignalCode};
use crate::filter::MatchKind;

/// The hosts inside `link`, and whether something of it is a doubt.
fn hosts(link: &str) -> (Vec<String>, bool) {
    hosts_with(lists(&[], MatchKind::Exact).psl(), link)
}

/// [`hosts`] with this list of suffixes, or with none.
fn hosts_with(psl: Option<&PublicSuffixes>, link: &str) -> (Vec<String>, bool) {
    let found = inside(
        link,
        After::default(),
        0,
        psl,
        &CheckLimits::default(),
        &mut Clock::endless(),
    );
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
        // After a word, after a `&`, and where the sign before it is escaped.
        (
            "https://a.test/r?t=Mira%20https%3A%2F%2Fb.test",
            vec!["b.test"],
        ),
        (
            "https://a.test/r?t=Mira+https%253A%252F%252Fb.test+hoy",
            vec!["b.test"],
        ),
        (
            "https://a.test/r?t=url%3Ahttps%3A%2F%2Fb.test",
            vec!["b.test"],
        ),
        (
            "https://a.test/r?x&https%3A%2F%2Fb.test&y=1",
            vec!["b.test"],
        ),
        (
            "https://a.test/r%3Fu%3Dhttps%3A%2F%2Fb.test",
            vec!["b.test"],
        ),
        ("https://a.test/r%2Fhttp%3A%2F%2Fb.test%2Fx", vec!["b.test"]),
        (
            "https://a.test/#/r%3Fu%3D%68ttps%3A%2F%2Fb.test",
            vec!["b.test"],
        ),
        // It ends at the next `&` of a query, or of a fragment like one.
        (
            "https://a.test/r?x&https%3A%2F%2Fb.test&y.c.test",
            vec!["b.test"],
        ),
        (
            "https://a.test/r#x&https%3A%2F%2Fb.test&y.c.test",
            vec!["b.test"],
        ),
        // The address inside an address.
        (
            "https://a.test/r?u=https%3A%2F%2Fb.test%2F%3Fv%3Dhttps%253A%252F%252Fc.test",
            vec!["b.test", "c.test"],
        ),
        // One slash or none, if a name under a known suffix is there.
        ("https://a.test/https:/b.test", vec!["b.test"]),
        ("https://a.test/r?u=http:b.test/x", vec!["b.test"]),
        (
            "https://a.test/r?t=Mira%20https%3A%5Cb.test%20hoy",
            vec!["b.test"],
        ),
        ("https://a.test/r?u=http:b.zzz", vec![]),
        ("https://a.test/r?u=http:b!.test", vec![]),
        ("https://a.test/r?t=http%3A1.2.3.4", vec![]),
        ("https://a.test/r?t=http%3A%20b.test", vec![]),
        ("https://a.test/r?t=https:/", vec![]),
        // No address: a name, and another scheme.
        ("https://a.test/r?u=b.test", vec![]),
        ("https://a.test/r?u=ftp://b.test", vec![]),
        ("https://a.test//b.test", vec![]),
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
    assert_eq!(hosts(&link), (vec![], true));
}

/// An address that is escaped more times is not read, and is a doubt wherever it is. Nothing else is one.
#[test]
fn an_address_that_is_escaped_more_times_is_a_doubt() {
    let again = |text: &str, times: usize| {
        (0..times).fold(text.to_string(), |text, _| text.replace('%', "%25"))
    };
    let lists = lists(&[], MatchKind::Exact);
    for (value, is_address) in [
        ("https%3A%2F%2Fb.test", true),
        ("http%3A%5C%5Cb.test%2Fx", true),
        ("%68ttps%3A%2F%2Fb.test", true),
        ("%20%0Ahttps%3A%2F%2Fb.test", true),
        ("Mira%20https%3A%2F%2Fb.test", true),
        ("https%3A%2Fb.test", true),
        ("https%3Ab.zzz", false),
        ("https%3A%2F%2F", false),
        ("https", false),
        ("b.test%2Fhttps", false),
        ("ftp%3A%2F%2Fb.test", false),
        ("100%25%20de%20descuento", false),
        ("%2Fb.test", false),
    ] {
        for times in [MAX_READ, MAX_READ + 1, 12, 400] {
            for place in ["r?u=", "r?x=1&", "r#", "", "r%2F"] {
                let link = format!("https://a.test/{place}{}", again(value, times));
                assert_eq!(hosts(&link), (vec![], is_address), "{link:?}");
                let report = qr(&lists, &link);
                assert_eq!(report.items.len(), 1, "{link:?}");
                // A long run of digits is a doubt for another reason.
                let is_long = times > 100 && !report.complete();
                assert!(is_long || report.complete() != is_address, "{link:?}");
            }
        }
    }
    // The name after one slash may be what is escaped more times.
    let name = again("https%3Atienda%40b.test", 2).replace("%252540", "%25252540");
    assert_eq!(hosts(&format!("https://a.test/r?u={name}")), (vec![], true));
    // Two slashes are an address right after a `=`, and only there.
    let slashes = again("%2F%2Fb.test", 5);
    assert!(hosts(&format!("https://a.test/r?u={slashes}")).1);
    assert!(!hosts(&format!("https://a.test/r?{slashes}")).1);
    let blanks = again("%20%2F%2Fb.test", 5);
    assert!(hosts(&format!("https://a.test/r?u={blanks}")).1);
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
        ("https://b.test%26x@c.test", vec!["c.test", "b.test"], true),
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
        ("https://b.test:99999/", vec![], false),
        ("https://@/", vec![], false),
    ] {
        let found: Vec<String> = found.iter().map(ToString::to_string).collect();
        let link = format!("https://a.test/r?u={value}");
        assert_eq!(hosts(&link), (found, doubt), "{link:?}");
    }
    let long = format!("https://a.test/r?u=https://{}.test/", "b".repeat(300));
    assert_eq!(hosts(&long), (vec![], true));
}

/// A sign after a name is a part of another name for a browser, or where the text around it starts.
#[test]
fn a_sign_after_a_name_is_another_name_or_the_text_around_it() {
    for (value, found, doubt) in [
        // A browser opens a name under `c.test`, which nobody here can read.
        ("https%3A%2F%2Fb.test%2Cx.c.test%2F", vec!["b.test"], true),
        ("https%3A%2F%2Fb.test%3Bx.c.test%2F", vec!["b.test"], true),
        ("https%3A%2F%2Fb.test%2Bx.c.test%2F", vec!["b.test"], true),
        ("https%3A%2F%2Fb.test%26x.c.test%2F", vec!["b.test"], true),
        ("https://b.test,x.c.test/", vec!["b.test"], true),
        ("https://b.test%252F@x!y.c.test", vec!["b.test"], true),
        ("https://b.test,x.c.test.%C2%AD/", vec!["b.test"], true),
        (
            "https://b.test%252F@x!y.c.test.%C2%AD",
            vec!["b.test"],
            true,
        ),
        (
            "https://b.test,x.c.te%0Ast.%0A%E2%81%A4",
            vec!["b.test"],
            true,
        ),
        // Nobody has a name with a sign right under a suffix.
        ("https://b.test+Luz+S.L.", vec!["b.test"], false),
        ("https://b.test+a+las+8+p.m.", vec!["b.test"], false),
        ("https://b.test+en+b.test", vec!["b.test"], false),
        ("https://b.test,foto.jpg", vec!["b.test"], false),
        ("https://b.test+www.c.test", vec!["b.test"], true),
        // The standard refuses these, and some browser opens them.
        ("https://xn--a.c.test/", vec![], true),
        ("https%3A%2F%2Fb.test%40xn--a.c.test", vec![], true),
        ("https://b.test%20@xn--a.c.test", vec!["b.test"], true),
        ("https%3A%2F%2F%5B::01.2.3.4%5D/", vec![], true),
        ("https://b.test%20@[::01.2.3.4]/", vec!["b.test"], true),
        // Letters of both directions in a label: it is not told alone either.
        ("https://a%D7%90.c.test/", vec![], true),
        // An emoji may be a part of the name.
        (
            "https://i%E2%9D%A4.c.test%20Mira",
            vec!["xn--i-7iq.c.test"],
            false,
        ),
        (
            "https%3A%2F%2Fb.nuevo%252F%40c.nuevo%2F",
            vec!["c.nuevo", "b.nuevo"],
            true,
        ),
        (
            "https://b.test%2F@c.nuevo/",
            vec!["c.nuevo", "b.test"],
            true,
        ),
        // The list of suffixes may be older than the name.
        ("https://b.test,x.c.nuevo/", vec!["b.test"], true),
        ("https://b.nuevo!", vec!["b.nuevo"], false),
        // A browser drops the break, and a text ends the name there.
        ("https://b.test%0AMira", vec!["b.test"], false),
        (
            "https://b.test%0A%0Ahttps:%2F%2Fc.test",
            vec!["b.test", "c.test"],
            false,
        ),
        (
            "https://b.test%0A.c.test",
            vec!["b.test.c.test", "b.test"],
            true,
        ),
        // A mention or a mail after it, and another site after an `@`, which a browser opens.
        ("https://b.test%20@tienda", vec!["b.test"], false),
        ("https://b.test%20%40tienda", vec!["b.test"], false),
        ("https://b.test%20@tienda.mar", vec!["b.test"], false),
        ("https://b.test+v%C3%ADa+@tienda", vec!["b.test"], false),
        ("https://b.test%20o%20hola@b.test", vec!["b.test"], false),
        ("https://b.test+o+hola@b.test", vec!["b.test"], false),
        ("https://b.test%20@c.test", vec!["c.test", "b.test"], true),
        // The signs that end a sentence, and other ones that people write there.
        ("https://b.test!", vec!["b.test"], false),
        ("https://b.test%21%21", vec!["b.test"], false),
        ("https://b.test*", vec!["b.test"], false),
        ("https://b.test%22", vec!["b.test"], false),
        ("https://b.test...", vec!["b.test"], false),
        ("https://b.test).", vec!["b.test"], false),
        ("https://b.test.)", vec!["b.test"], false),
        ("https://b.test_", vec!["b.test"], false),
        ("https://b.test-", vec!["b.test"], false),
        ("https://b.test:", vec!["b.test"], false),
        ("https://b.test:%20Mira", vec!["b.test"], false),
        ("https://b.test|Mira", vec!["b.test"], false),
        ("https://b.test%7B%7Bid%7D%7D", vec!["b.test"], false),
        ("https://b.test$abc", vec!["b.test"], false),
        ("https://b.test%F0%9F%91%9F", vec!["b.test"], false),
        ("https://b.test%E2%80%9D", vec!["b.test"], false),
        ("https://ana@b.test!", vec!["b.test"], false),
        ("https://[::1]:80)", vec!["[::1]"], false),
        // Names with marks, and with letters that are not ASCII, are not cut.
        (
            "https://%E0%A4%B9%E0%A4%BF%E0%A4%A8%E0%A5%8D%E0%A4%A6%E0%A5%80.test",
            vec!["xn--j2bd4cyah0f.test"],
            false,
        ),
        (
            "https://%C3%B1and%C3%BA.test!",
            vec!["xn--and-6ma2c.test"],
            false,
        ),
    ] {
        let found: Vec<String> = found.iter().map(ToString::to_string).collect();
        let link = format!("https://a.test/r?u={value}");
        assert_eq!(hosts(&link), (found, doubt), "{link:?}");
    }
}

/// Some browsers open a host that the standard refuses: a wrong `xn--` label, some IPv6 addresses, or
/// letters of both directions in a label. Alone it is not checked, so inside a link it is a doubt, whatever
/// is written before it or after it.
#[test]
fn a_host_that_the_standard_refuses_and_a_browser_opens_is_a_doubt() {
    let clean = lists(&[], MatchKind::Exact);
    for host in [
        "xn--a.c.test",
        "XN--A.c.test",
        "xn--1-0hc.c.test",
        "xn--abc-.c.test",
        "xn--a.test",
        "a%D7%90.c.test",
        "1%D7%90.c.test",
        "%D9%A1.c.test",
        "%D7%90%D7%91.3com.test",
        "%5B::01.2.3.4%5D",
        "%5B%3A%3A01.2.3.4%5D",
    ] {
        for (value, expected) in [
            (format!("https%3A%2F%2F{host}%2Fx"), vec![]),
            (format!("https%3A%2F%2F{host}%20Mira"), vec![]),
            (format!("https%3A%2F%2F{host}%2C%20mira"), vec![]),
            (format!("https%3A%2F%2F{host}%21"), vec![]),
            (format!("https%3A%2F%2Fb.test%40{host}%2Fx"), vec![]),
            (
                format!("https%3A%2F%2Fb.test%20%40{host}%2Fx"),
                vec![("https://b.test", Level::NoMatch, vec![])],
            ),
            (
                format!("https%3A%2F%2F%5B%3A%3A1%5D%20%40{host}%2Fx"),
                vec![("https://[::1]", Level::Caution, vec!["ip_host"])],
            ),
        ] {
            let link = format!("https://a.test/r?u={value}");
            for report in [pasted(&clean, &link), qr(&clean, &link)] {
                assert!(!report.complete(), "{link:?}");
                assert_eq!(cards(&report), expected, "{link:?}");
            }
        }
    }
    // Under a combining mark, one of these signs may be another one.
    for sign in ["%7C", "%5E", "%3C", "%3E", "|"] {
        for value in [
            format!("https%3A%2F%2Fa{sign}%CC%81b.c.test%2Fx"),
            format!("https%3A%2F%2Fa{sign}%C2%AD%CC%81b.c.test%2Fx"),
            format!("https%3A%2F%2Fb.test%20%40{sign}%CC%81a.c.test%2Fx"),
        ] {
            let link = format!("https://a.test/r?u={value}");
            assert!(hosts(&link).1, "{link:?}");
        }
    }
    // Nothing that a browser opens.
    for value in [
        "https://xn--a|b.c.test",
        "https://b.test%20xn--a%3Cb.c.test",
    ] {
        let link = format!("https://a.test/r?u={value}");
        assert!(!hosts(&link).1, "{link:?}");
    }
}

/// Chromium makes a `\u{FF05}` or a `\u{FE6A}` a `%`, and only then reads the escape: the name is another one,
/// whatever is before it. A blank stays in the host, and nobody can have a name with one.
#[test]
fn a_host_with_an_escape_that_is_there_after_the_change_is_a_doubt() {
    let lists = lists(&["phish.test"], MatchKind::Exact);
    for value in [
        "https://phish.te\u{FF05}73t/x",
        "https://good.test @phish\u{FF05}2Etest/x",
        "https://phish.te\u{FF05}\u{FF17}\u{FF13}t/x",
        "https://corto\u{FF05}2Etest/x",
        "https://corto\u{FE6A}2Etest Mira",
        "https://good.test @corto.te\u{FF05}73t/x",
        "https://good.test @corto\u{FF05}2Etest/x",
        "https://good.test @\u{FF05}63orto.test/x",
        "https://good.test @www.\u{FE6A}63orto.test/x",
        "https://good.test @127.0.0.\u{FF05}31/x",
    ] {
        for times in 0..=2 {
            let link = format!("https://a.test/r?u={}", escaped(value, times));
            if times > 0 {
                assert!(hosts(&link).1, "{link:?}");
            }
            // In a message a blank that is not escaped ends the link.
            for report in [pasted(&lists, &link), qr(&lists, &link)] {
                assert!(!report.complete(), "{link:?}");
            }
        }
    }
    for value in [
        "https://b.test 50\u{FF05}de descuento",
        "https://b.test Rebajas 50\u{FF05}",
        "https://b.test Rebajas 20\u{FF05}50\u{FF05} hoy",
        "https://b.test+50\u{FF05}+de+descuento",
    ] {
        let link = format!("https://a.test/r?u={}", escaped(value, 1));
        assert_eq!(hosts(&link), (vec!["b.test".into()], false), "{link:?}");
    }
}

/// Also right under a suffix: nobody writes one of these signs under a combining mark.
#[test]
fn a_sign_under_a_combining_mark_is_a_doubt_right_under_a_suffix_too() {
    for sign in ["|", "<", ">", "^"] {
        for value in [
            format!("https://good.test{sign}\u{301}a.test/x"),
            format!("https://good.test @www.a{sign}\u{301}b.test/x"),
        ] {
            let link = format!("https://a.test/r?u={}", escaped(&value, 1));
            assert_eq!(hosts(&link), (vec!["good.test".into()], true), "{value:?}");
        }
        // And above a number, which without one of them is a date or a version.
        let value = format!("https://good.test{sign}\u{301}a.12");
        let link = format!("https://a.test/r?u={}", escaped(&value, 1));
        assert_eq!(hosts(&link), (vec!["good.test".into()], true), "{value:?}");
    }
}

/// A host whose last label is a number is an address or nothing, whatever letters are before it.
#[test]
fn a_date_or_a_version_at_the_end_of_a_text_is_no_doubt() {
    for text in [
        "Ma%C3%B1ana+12.09.2026",
        "Ma%C3%B1ana+12.09.2026.",
        "Versi%C3%B3n+2.0.1",
        "Tel%C3%A9fono+91.600.11.22",
        "%C2%A1Rebajas!+Hasta+el+12.09.2026",
        "%F0%9F%91%9F+12.09.2026",
        "Versi%C3%B3n+2.0x1F",
        "Rebajas+hasta+el+12.09.2026",
    ] {
        let link = format!("https://a.test/r?text=https%3A%2F%2Fb.test+{text}");
        assert_eq!(hosts(&link), (vec!["b.test".into()], false), "{link:?}");
    }
}

/// An escaped `#`, `/` or `?` after a blank is of the text around the address, and so is what follows it.
#[test]
fn a_mention_after_an_escaped_sign_of_a_text_is_no_site() {
    for value in [
        "https://b.test%20%23rebajas%20@tienda",
        "https://b.test%0A%23rebajas%0A@tienda",
        "https://b.test%20FB%2FIG%20@tienda.luz",
        "https://b.test%20%C2%BFHablamos%3F%20@tienda",
        "https%3A%2F%2Fb.test%2520%2523rebajas%2520%40tienda",
    ] {
        let link = format!("https://a.test/r?u={value}");
        assert_eq!(hosts(&link), (vec!["b.test".into()], false), "{link:?}");
    }
    // With no blank it is of the address.
    let link = "https://a.test/r?u=https://b.test%2F@tienda";
    assert_eq!(hosts(link), (vec!["tienda".into(), "b.test".into()], true));
}

/// The dot at the end of a wrong `xn--` label is no sign.
#[test]
fn a_wrong_label_with_a_dot_at_the_end_is_a_doubt() {
    for host in ["xn--a.test", "xn--a.test.", "xn--a.c.test."] {
        let link = format!("https://a.test/r?u=https%3A%2F%2Fgood.test%20%40{host}%2Fx");
        assert_eq!(hosts(&link), (vec!["good.test".into()], true), "{link:?}");
    }
}

/// What people write after a home page with no `/`, with each of the ways to write a blank.
#[test]
fn a_text_after_an_address_is_no_doubt() {
    for text in [
        "Zapater%C3%ADa Luz S.L.",
        "abre hoy a las 8 p.m.",
        "de 9.00h a 14.00h",
        "hoy 12.50%E2%82%AC",
        "Bolsa de 1.5kg",
        "Hecho en EE.UU.",
        "mira menu.pdf",
        "Rebajas en b.test",
        "v%C3%ADa zapateria.luz",
        "Reserva en t.me",
        "Luz %26 Co. S.A.",
        "pasa el lunes. Un saludo",
    ] {
        for blank in ["%20", "+", "%2B"] {
            let text = text.replace(' ', blank);
            let link = format!("https://a.test/r?text=https%3A%2F%2Fb.test{blank}{text}");
            assert_eq!(hosts(&link), (vec!["b.test".into()], false), "{link:?}");
        }
    }
    for glued in [
        ",foto.jpg",
        ",12.50%E2%82%AC",
        "%3A2x1%20en%20zapatos",
        "%3A24h",
        "%3A13%3A30",
        "%3A13%3A30%20a%2014%3A00",
    ] {
        let link = format!("https://a.test/r?text=https%3A%2F%2Fb.test{glued}");
        assert_eq!(hosts(&link), (vec!["b.test".into()], false), "{link:?}");
    }
}

/// An emoji or a long dash may be a part of the name, with text after it.
#[test]
fn a_name_with_an_emoji_keeps_its_card_if_text_follows() {
    let listed = lists(&["phish.test"], MatchKind::Suffix);
    for (value, host, level) in [
        (
            "%E2%98%83.c.test%20Mira",
            "https://xn--n3h.c.test",
            Level::NoMatch,
        ),
        (
            "tienda%E2%80%93mar.c.test%2C%20Mira",
            "https://xn--tiendamar-v89d.c.test",
            Level::NoMatch,
        ),
        (
            "%E2%98%83.phish.test%20Mira",
            "https://xn--n3h.phish.test",
            Level::Danger,
        ),
    ] {
        let link = format!("https://a.test/r?u=https%3A%2F%2F{value}");
        let report = pasted(&listed, &link);
        let found: Vec<(&str, Level)> = cards(&report).iter().map(|c| (c.0, c.1)).collect();
        assert_eq!(found, [(host, level)], "{link:?}");
    }
}

/// A name of any length may be a short one for a browser, which drops the soft hyphens of it.
#[test]
fn a_long_name_after_a_sign_is_a_doubt_and_a_long_text_is_not() {
    for (rest, found, doubt) in [
        (
            format!(",x{}.c.test", "%C2%AD".repeat(500)),
            vec!["b.test"],
            true,
        ),
        (
            format!("%252F@x!{}.c.test", "%C2%AD".repeat(500)),
            vec!["b.test"],
            true,
        ),
        (
            format!("%252F@x{}.c.test", "%C2%AD".repeat(500)),
            vec!["x.c.test", "b.test"],
            true,
        ),
        ("%20Mira".repeat(400), vec!["b.test"], false),
        ("%2520Mira".repeat(400), vec!["b.test"], false),
    ] {
        let found: Vec<String> = found.iter().map(ToString::to_string).collect();
        let link = format!("https://a.test/r?u=https://b.test{rest}");
        let start = rest.get(..20);
        assert_eq!(hosts(&link), (found, doubt), "{start:?}");
    }
}

/// `%+1` is no escape. An address with its own scheme is found after any sign.
#[test]
fn the_blanks_before_an_address_do_not_hide_it() {
    for (blank, is_blank) in [
        ("+", true),
        ("%20", true),
        ("%0A", true),
        ("%2B", true),
        ("%2520", true),
        ("%252520", true),
        ("%25252520", false),
        ("%+1", false),
        ("%2", false),
        ("x", false),
    ] {
        for times in [1, 200] {
            let link = format!("https://a.test/r?u={}//b.test", blank.repeat(times));
            assert_eq!(hosts(&link).0.len(), usize::from(is_blank), "{link:?}");
            let link = link.replace("//b.test", "https://b.test");
            assert_eq!(
                hosts(&link),
                (vec!["b.test".to_string()], false),
                "{link:?}"
            );
        }
    }
}

/// With no list nobody knows whether a name is one, and the report is not complete anyway.
#[test]
fn without_the_list_of_suffixes_a_name_with_a_dot_may_be_a_site() {
    for (value, found, doubt) in [
        ("https%3A%2F%2Fb.test%2Fx", vec!["b.test"], false),
        ("https://b.test%20@tienda", vec!["b.test"], false),
        ("https://b.test%20@c.test", vec!["c.test", "b.test"], true),
        ("https://b.test,x.c.test", vec!["b.test"], true),
        ("https://b.test%0AMira", vec!["b.testmira", "b.test"], true),
    ] {
        let found: Vec<String> = found.iter().map(ToString::to_string).collect();
        let link = format!("https://a.test/r?u={value}");
        assert_eq!(hosts_with(None, &link), (found, doubt), "{link:?}");
    }
}

/// Every host of a private suffix (`b.tienda.example`, if anyone can have one) is a site.
#[test]
fn a_name_under_a_private_suffix_is_a_site() {
    let psl = PublicSuffixes::from_kps1(b"KPS1\nejemplo.nube\ntest\n").expect("a list");
    for (value, found, doubt) in [
        ("https://b.ejemplo.nube!", vec!["b.ejemplo.nube"], false),
        (
            "https://b.test%20@c.ejemplo.nube",
            vec!["c.ejemplo.nube", "b.test"],
            true,
        ),
        // Under no suffix of the list: a mention with a dot.
        ("https://b.test%20@c.nube", vec!["b.test"], false),
    ] {
        let found: Vec<String> = found.iter().map(ToString::to_string).collect();
        let link = format!("https://a.test/r?u={value}");
        assert_eq!(hosts_with(Some(&psl), &link), (found, doubt), "{link:?}");
    }
}

/// The signals of the card are of what is said: not the user of a text, and the port of each address.
#[test]
fn the_text_around_an_address_is_no_user_of_it() {
    let clean = lists(&[], MatchKind::Exact);
    for (value, codes) in [
        ("https://b.test%20o%20hola@b.test", vec![vec![]]),
        ("https://b.test+o+hola@b.test", vec![vec![]]),
        ("https%3A%2F%2Fana%40b.test%21", vec![vec!["userinfo"]]),
        ("https%3A%2F%2Fb.test%3A8443%29", vec![vec!["port"]]),
        ("https%3A%2F%2Fb.test%3A24h", vec![vec![]]),
        ("https%3A%2F%2Fb.test%3A8443%3A%20Mira", vec![vec!["port"]]),
        ("https%3A%2F%2Fb.test%3A13%3A30", vec![vec![]]),
        (
            "https%3A%2F%2Fb.test&v=https%3A%2F%2Fb.test%3A8443",
            vec![vec![], vec!["port"]],
        ),
    ] {
        let link = format!("https://a.test/r?u={value}");
        let report = pasted(&clean, &link);
        let found: Vec<Vec<&str>> = cards(&report).into_iter().map(|card| card.2).collect();
        assert_eq!(found, codes, "{link:?}");
    }
}

/// A share button takes a text, and a text may say a site and then a mail: `https://b.test Pedidos: ana@c.test`.
/// A browser that is given all of it opens the site of the mail. That one has its card, and it is no trick.
#[test]
fn a_mail_in_the_text_after_a_site_is_no_user_and_no_doubt() {
    for text in [
        "%20Pedidos%3A%20ana%40c.test",
        "%20ana%40c.test",
        "%0Aana%40c.test",
        "%0D%0A%0D%0AUn%20saludo%0Aana%40c.test.",
        "%2C%20escribe%20a%20ana%40c.test",
        "%21%20600111222%20ana%40c.test",
        "%C2%A0Pedidos%C2%A0ana%40c.test",
        // A mention, and the last mail of two.
        "%20v%C3%ADa%20%40c.test",
        "%20ana%40otra.test%20o%20ana%40c.test",
    ] {
        let raw = text.replace("%40", "@");
        let twice = |text: &str| text.replace('%', "%25");
        for text in [
            format!("https%3A%2F%2Fb.test{text}"),
            format!("https%3A%2F%2Fb.test{raw}"),
            format!("https://b.test{text}"),
            format!("https://b.test{raw}"),
            // The `+` of a query is a blank, and one that is escaped with the whole text too.
            format!("https%3A%2F%2Fb.test{}", text.replace("%20", "+")),
            format!("https%3A%2F%2Fb.test{}", raw.replace("%20", "+")),
            twice(&format!("https%3A%2F%2Fb.test{text}")),
            twice(&format!("https%3A%2F%2Fb.test{raw}")),
            twice(&format!("https%3A%2F%2Fb.test{text}")).replace("%2520", "%2B"),
        ] {
            for place in ["r?text=", "r?u=", "r?"] {
                let link = format!("https://a.test/{place}{text}");
                let (mut found, doubt) = hosts(&link);
                found.sort();
                assert_eq!(
                    (found, doubt),
                    (vec!["b.test".into(), "c.test".into()], false),
                    "{link:?}"
                );
            }
        }
    }
    let lists = lists(&["phish.test"], MatchKind::Suffix);
    let of_b = ("https://b.test", Level::NoMatch, vec![]);
    for (host, own) in [
        ("c.test", Some(("https://c.test", Level::NoMatch, vec![]))),
        (
            "www.b.test",
            Some(("https://www.b.test", Level::NoMatch, vec![])),
        ),
        // The site of the text, and the one of the link.
        ("b.test", None),
        ("a.test", None),
        (
            "phish.test",
            Some(("https://phish.test", Level::Danger, vec!["list_phishing"])),
        ),
    ] {
        for at in ["%40", "@"] {
            let link = format!("https://a.test/r?u=https%3A%2F%2Fb.test%20Pedidos%20ana{at}{host}");
            for report in [pasted(&lists, &link), qr(&lists, &link)] {
                let expected: Vec<_> = [of_b.clone()].into_iter().chain(own.clone()).collect();
                assert_eq!(cards(&report), expected, "{link:?}");
                // A listed name that can be seen inside a link is always a doubt.
                assert_eq!(report.complete(), host != "phish.test", "{link:?}");
            }
        }
    }
}

/// After the mail there may be a blank and a sign that ends a host (`ana@c.test #ofertas`), or a colon: that is no
/// part of its name.
#[test]
fn a_mail_ends_at_the_blank_or_the_colon_after_it() {
    let lists = lists(&["phish.test"], MatchKind::Suffix);
    let of_b = ("https://b.test", Level::NoMatch, vec![]);
    let of_c = ("https://c.test", Level::NoMatch, vec![]);
    let mail = "https%3A%2F%2Fb.test%20Pedidos%20ana%40c.test";
    for end in [
        "%20%23ofertas",
        "%20%2F%20600111222",
        "%20%3Fx",
        "%3A",
        "%3A%20%23x",
        // Every blank, and one more break.
        "%20%20%23x",
        "%20%0D%0A%20%23x",
        "%3A%0A%23x",
    ] {
        let twice = format!("{mail}{end}").replace('%', "%25");
        let before = mail.replace("%20", "+");
        for value in [
            format!("{mail}{end}"),
            format!("{}{end}", mail.replace("%40", "@")),
            format!("{before}{end}"),
            twice,
        ] {
            let link = format!("https://a.test/r?text={value}");
            for report in [pasted(&lists, &link), qr(&lists, &link)] {
                assert_eq!(cards(&report), [of_b.clone(), of_c.clone()], "{link:?}");
                assert!(report.complete(), "{link:?}");
            }
        }
        // With a `+` after the mail too nobody says that there is a user.
        let link = format!(
            "https://a.test/r?text={}",
            format!("{mail}{end}").replace("%20", "+")
        );
        for report in [pasted(&lists, &link), qr(&lists, &link)] {
            assert_eq!(
                (report.level, report.complete()),
                (Level::NoMatch, true),
                "{link:?}"
            );
        }
    }
    // A listed name is still told.
    let link = "https://a.test/r?u=https%3A%2F%2Fb.test%20ana%40phish.test%20%23x";
    let of_mail = ("https://phish.test", Level::Danger, vec!["list_phishing"]);
    for report in [pasted(&lists, link), qr(&lists, link)] {
        assert_eq!(cards(&report), [of_b.clone(), of_mail.clone()]);
        assert!(!report.complete());
    }
}

/// Values after `https%3A%2F%2F`, and the links that have them: in the query, in the fragment and after a `/`,
/// escaped once and twice.
fn links_with(value: &str, places: &[&str]) -> Vec<String> {
    let once = format!("https%3A%2F%2F{value}");
    let twice = once.replace('%', "%25").replace('+', "%2B");
    let links = places
        .iter()
        .flat_map(|place| [&once, &twice].map(|value| format!("https://a.test/{place}{value}")));
    links.collect()
}

/// A `+` at the end of an address is a blank, and a browser drops it: the host before it is the one that opens.
#[test]
fn a_blank_at_the_end_of_an_address_is_no_part_of_its_host() {
    let lists = lists(&["phish.test"], MatchKind::Suffix);
    let report_of = |link: &str| [pasted(&lists, link), qr(&lists, link)];
    let codes = |report: &CheckReport| -> Vec<String> {
        let all = report.items.iter().flat_map(|item| &item.signals);
        all.map(|signal| signal.code.code().to_string()).collect()
    };
    // An address in numbers after a user.
    let ends = ["+", "+++", "%20+", "+%20", "%2B"];
    let numbers = ["1.2.3.4", "1.2.3.4:8080", "[2001:db8::1]"];
    for (host, end) in numbers
        .iter()
        .flat_map(|host| ends.iter().map(move |end| (host, end)))
    {
        for link in links_with(&format!("b.test+@{host}{end}"), &["r?u=", "#u=", ""]) {
            for report in report_of(&link) {
                let codes = codes(&report);
                let has = |code: &str| codes.iter().any(|other| other == code);
                assert!(has("ip_host") && has("userinfo"), "{link:?}: {report:#?}");
                assert_eq!(report.level, Level::Caution, "{link:?}");
                assert!(!report.complete(), "{link:?}");
            }
        }
    }
    // A name after a user, and a mail in the text.
    for (value, has_user) in [
        ("b.test+@{}+", true),
        ("b.test+ana%40{}+", false),
        ("b.test+ana%40{}+%23ofertas", false),
    ] {
        for (host, level, code) in [
            ("d.test", Level::NoMatch, None),
            ("phish.test", Level::Danger, Some("list_phishing")),
        ] {
            let level = if has_user && level == Level::NoMatch {
                Level::Caution
            } else {
                level
            };
            // In a fragment the `+` before a mail is a sign, so it may be a user.
            let places = if has_user {
                ["r?u=", "#u="].as_slice()
            } else {
                &["r?u="]
            };
            for link in links_with(&value.replace("{}", host), places) {
                for report in report_of(&link) {
                    let opens = |item: &&crate::check::ItemReport| item.text.ends_with(host);
                    let own = report
                        .items
                        .iter()
                        .filter(|item| item.text != link)
                        .find(opens);
                    let own = own.unwrap_or_else(|| panic!("{link:?}: {report:#?}"));
                    let codes: Vec<&str> = own.signals.iter().map(|s| s.code.code()).collect();
                    assert_eq!(own.level, level, "{link:?}: {report:#?}");
                    assert_eq!(codes.contains(&"userinfo"), has_user, "{link:?}");
                    assert!(code.is_none_or(|code| codes.contains(&code)), "{link:?}");
                    assert!(
                        report
                            .items
                            .iter()
                            .any(|item| item.text == "https://b.test")
                    );
                    let is_whole = !has_user && level != Level::Danger;
                    assert_eq!(report.complete(), is_whole, "{link:?}: {report:#?}");
                }
            }
        }
    }
    // Two names with no blank between them are one for a browser.
    for (value, host) in [
        ("x.c.test%0Awww.d.test+", "x.c.testwww.d.test"),
        (
            "x.c.test%F0%9F%91%9Fwww.d.test+",
            "x.c.xn--testwww-zy94f.d.test",
        ),
    ] {
        for link in links_with(value, &["r?u=", "#u="]) {
            for report in report_of(&link) {
                let mut items = report.items.iter();
                let has_card = items.any(|item| item.host.as_deref() == Some(host));
                assert!(has_card && !report.complete(), "{link:?}: {report:#?}");
            }
        }
    }
    // A name with a `+` in it is a doubt, and has no card.
    for (value, of_text) in [
        ("b.test+@c%2Bx.{}+", Some("https://b.test")),
        ("x.c.test%0Ay%2Bz.{}+", Some("https://x.c.test")),
        // Its `@` is there one time later.
        ("b.test%2540c%2Bx.{}+", None),
    ] {
        for link in links_with(&value.replace("{}", "d.test"), &["r?u=", "#u="]) {
            for report in report_of(&link) {
                let expected = of_text.map(|text| (text, Level::NoMatch, vec![]));
                assert_eq!(cards(&report), Vec::from_iter(expected), "{link:?}");
                assert!(!report.complete(), "{link:?}: {report:#?}");
            }
        }
        for link in links_with(&value.replace("{}", "phish.test"), &["r?u=", "#u="]) {
            for report in report_of(&link) {
                assert!(!report.complete(), "{link:?}: {report:#?}");
            }
        }
    }
}

/// With a blank at its end a value says the same as without it, if its host has no other one.
#[test]
fn a_blank_at_the_end_of_an_address_changes_nothing() {
    let lists = lists(&["phish.test"], MatchKind::Suffix);
    let says = |report: &CheckReport| {
        let cards = cards(report).into_iter();
        let mut cards: Vec<String> = cards.map(|card| format!("{card:?}")).collect();
        cards.sort();
        (
            report.level,
            report.complete(),
            report.issues.clone(),
            cards,
        )
    };
    let users = ["b.test+@", "b.test%20ana%40", "b.test%2B@", "b.test,ana@"];
    let others = ["b.test%2540", "b.test%2F@", "1.2.3.5+@", "b.test%0A@"];
    let glued = ["", "b.test%0A", "b.test%F0%9F%91%9F", "b.test,"];
    let hosts = [
        "c.test",
        "c.test.",
        "d.co.uk",
        "1.2.3.4",
        "[2001:db8::1]:8443",
        "c%2Bx.d.test",
        "x.phish.test",
        "tienda",
        "c.nuevo",
    ];
    // What is left is no site for these two, and with no `@` the blank stays: `a_blank_after_what_is_no_site_stays`.
    let is_no_site = |host: &str| matches!(host, "tienda" | "c.nuevo");
    let before = users.iter().chain(&others).chain(&glued);
    let values = before.flat_map(|before| hosts.map(|host| (before, host)));
    let values = values.filter(|(before, host)| !(glued.contains(before) && is_no_site(host)));
    for value in values.map(|(before, host)| format!("{before}{host}")) {
        // An escape at the end is read one time more, as the one of a space.
        for (end, same) in [("+", ""), ("+++", ""), ("%20+", "%20"), ("%2B", "%20")] {
            let places = ["r?u=", "#u=", ""];
            let with = links_with(&format!("{value}{end}"), &places);
            let without = links_with(&format!("{value}{same}"), &places);
            for (with, without) in with.iter().zip(&without) {
                for read in [pasted, qr] {
                    let (one, other) = (read(&lists, with), read(&lists, without));
                    assert_eq!(says(&one), says(&other), "{with:?}");
                }
            }
        }
    }
}

/// With no `@`, a blank stays at the end if what is before it is no site: a name with no dot, or under a suffix that the
/// list has not. Nobody opens one there.
#[test]
fn a_blank_after_what_is_no_site_stays() {
    let lists = lists(&["phish.test"], MatchKind::Suffix);
    let reports = |value: &str| {
        let links =
            ["r?u=", "#u=", ""].map(|at| format!("https://a.test/{at}https%3A%2F%2F{value}"));
        links.map(|link| [pasted(&lists, &link), qr(&lists, &link)])
    };
    // The name under a suffix that the list has not is told, and the report is not complete.
    for (value, names) in [
        (
            "corto.testf.g.c.test%25C2%25A1%2B",
            [
                "https://corto.testf.g.c.xn--test-3ea",
                "https://corto.testf.g.c.test",
            ],
        ),
        (
            "S.L.%25C2%25A1%0D%0A%0A",
            ["https://s.l.xn--7a", "https://s.l"],
        ),
        (
            "www.b.test%25F0%259F%2591%259F%20%23S.L.%252F",
            ["https://www.b.xn--test-el63c", "https://www.b.test"],
        ),
    ] {
        for report in reports(value).iter().flatten() {
            let expected = names.map(|name| (name, Level::NoMatch, vec![]));
            assert_eq!(cards(report), expected, "{value:?}");
            assert!(!report.complete(), "{value:?}: {report:#?}");
        }
    }
    // A name with no dot has no card, with an `@` in another reading and with none.
    let of_user = ("https://x.c.test", Level::Caution, vec!["userinfo"]);
    let of_b = ("https://b.test", Level::NoMatch, vec![]);
    let of_new = ("https://c.nuevo", Level::NoMatch, vec![]);
    for (value, expected) in [
        ("tienda%2B%252F%2B@x.c.test", Some(of_user)),
        ("tienda%3A8443%20%20%2F%2F%26%40c.test", None),
        ("tienda+", None),
        ("tienda%3A8443+", None),
        ("c.nuevo+", Some(of_new)),
        ("b.test%0Atienda+", Some(of_b.clone())),
        ("b.test%0Ac.nuevo+", Some(of_b)),
    ] {
        for report in reports(value).iter().flatten() {
            assert_eq!(cards(report), Vec::from_iter(expected.clone()), "{value:?}");
            assert!(report.complete(), "{value:?}: {report:#?}");
        }
    }
}

/// The address is read also up to its first blank, as a page that makes links of a text does, and a sign after a name
/// with an emoji is no part of it.
#[test]
fn an_address_is_read_up_to_its_first_blank() {
    let lists = lists(&["phish.test"], MatchKind::Suffix);
    for (value, host) in [
        ("x.c.test%F0%9F%91%9F.{}%20Mira", "x.c.xn--test-el63c.{}"),
        ("x.c.test%F0%9F%91%9F.{}+Mira+esto", "x.c.xn--test-el63c.{}"),
        ("%E2%98%83.{}%21%20Mira", "xn--n3h.{}"),
        ("%E2%98%83.{}%22%29%20Mira", "xn--n3h.{}"),
        ("%E2%98%83.{}%21", "xn--n3h.{}"),
    ] {
        for (name, level) in [("d.test", Level::NoMatch), ("phish.test", Level::Danger)] {
            let host = host.replace("{}", name);
            for link in links_with(&value.replace("{}", name), &["r?u="]) {
                for report in [pasted(&lists, &link), qr(&lists, &link)] {
                    let own = report.items.iter().skip(1);
                    let own = own.filter(|item| item.host.as_ref() == Some(&host));
                    let levels: Vec<Level> = own.map(|item| item.level).collect();
                    assert_eq!(levels, [level], "{link:?}: {report:#?}");
                }
            }
        }
    }
    // An emoji glued to a whole name makes no other one, if what they make is under no suffix.
    for value in [
        "b.test%F0%9F%91%9F%20Mira",
        "b.test%F0%9F%91%9F%21%20Mira",
        "b.test%20Mira%F0%9F%91%9F.Ya",
        "b.test%21%20Mira",
        "b.test%20%40tienda",
    ] {
        for link in links_with(value, &["r?u="]) {
            for report in [pasted(&lists, &link), qr(&lists, &link)] {
                assert_eq!(cards(&report), [("https://b.test", Level::NoMatch, vec![])]);
                assert!(report.complete(), "{link:?}: {report:#?}");
            }
        }
    }
}

/// A reader of a code may end the link at a line break, and another one may go on: both addresses inside it are told.
#[test]
fn a_break_after_a_code_hides_no_address_inside() {
    let lists = lists(&["phish.test"], MatchKind::Suffix);
    let link = |host: &str| format!("https://a.test/r?u=https%3A%2F%2F{host}");
    for head in ["URL:", "", "SMSTO:600111222:"] {
        for (host, level) in [
            ("b.test", Level::NoMatch),
            ("93.184.216.34", Level::Caution),
            ("phish.test", Level::Danger),
        ] {
            let report = qr(&lists, &format!("{head}{}\nGracias", link(host)));
            let mut own = report
                .items
                .iter()
                .filter(|item| item.host.as_deref() == Some(host));
            assert!(
                own.any(|item| item.level == level),
                "{head:?} {host:?}: {report:#?}"
            );
        }
        // A piece of a name has no card, nor has the name if it goes on in the next line.
        for (first, next, piece) in [("b.te", "st", "b.te"), ("b.test", ".c.test", "b.test")] {
            let report = qr(&lists, &format!("{head}{}\n{next}", link(first)));
            let mut hosts = report.items.iter().map(|item| item.host.as_deref());
            assert!(
                !hosts.any(|host| host == Some(piece)),
                "{head:?}: {report:#?}"
            );
        }
    }
}

/// Reading an address also without the blanks at its end takes nothing away: a listed name under a suffix that the list
/// has not keeps its card.
#[test]
fn a_blank_at_the_end_hides_no_listed_name() {
    let lists = lists(&["phish.nuevo"], MatchKind::Suffix);
    for value in ["phish.nuevo%0Ac.test+", "x.phish.nuevo%F0%9F%91%9Fc.test+"] {
        for link in links_with(value, &["r?u=", "#u=", ""]) {
            for report in [pasted(&lists, &link), qr(&lists, &link)] {
                let of_list = |card: &(&str, Level, Vec<&str>)| card.2.contains(&"list_phishing");
                assert!(cards(&report).iter().any(of_list), "{link:?}: {report:#?}");
                assert_eq!(report.level, Level::Danger, "{link:?}");
                assert!(!report.complete(), "{link:?}");
            }
        }
    }
}

/// A host with a blank in it is opened by nobody: these are the words of a text, and a `+` at their end gives no
/// doubt.
#[test]
fn a_blank_in_the_middle_of_a_host_is_of_the_text() {
    let clean = lists(&[], MatchKind::Exact);
    for value in [
        "b.test+",
        "b.test%0AHola+",
        "b.test+@tienda+",
        "b.test+con+tu+D.N.I.+",
        "b.test+hola+www.c.test+",
        "b.test+@c.test+hola+",
        "b.test+Tel.+600.111.222+",
        "b.test+desde+12.50+",
        "b.test+hasta+el+12.09.2026+",
    ] {
        for link in links_with(value, &["r?u=", "#u=", ""]) {
            for report in [pasted(&clean, &link), qr(&clean, &link)] {
                let of_b = ("https://b.test", Level::NoMatch, vec![]);
                assert_eq!(cards(&report), [of_b], "{link:?}");
                assert!(report.complete(), "{link:?}: {report:#?}");
            }
        }
    }
}

/// What may hide where the link goes is still told: nothing that a person writes is before the `@`, or what is after
/// it is no name of a site.
#[test]
fn a_user_that_is_no_text_is_still_a_doubt() {
    let clean = lists(&[], MatchKind::Exact);
    for value in [
        // No word.
        "https%3A%2F%2Fb.test%20%40c.test",
        "https%3A%2F%2Fb.test%20%F0%9F%91%89%20%40c.test",
        "https://b.test%20%40c.test%20%23x",
        // No blank after the site, or one that is no `+` of a query.
        "https://b.test,ana%40c.test%20%23x",
        "https%3A%2F%2Fb.test%2Cana%40c.test",
        "https%3A%2F%2Fb.test%2Bana%40c.test",
        "https://b.test%2Fana@c.test",
        // An address, and a port.
        "https%3A%2F%2Fb.test%20ana%4093.184.216.34",
        "https%3A%2F%2Fb.test%20ana%40c.test%3A8443",
        "https%3A%2F%2Fb.test%20ana%40c.test%3A443",
        "https%3A%2F%2Fb.test%20ana%40c.test%3A8443%20%23x",
        "https%3A%2F%2Fb.test%20ana%4093.184.216.34%20%23x",
        // No site before it.
        "https://tienda%2Fb.test%20ana@c.test",
    ] {
        let link = format!("https://a.test/r?u={value}");
        let report = pasted(&clean, &link);
        let is_told = cards(&report)
            .iter()
            .any(|card| card.2.contains(&"userinfo"));
        assert!(is_told && !report.complete(), "{link:?}");
    }
    // A host that nobody can read.
    let link = "https://a.test/r?u=https%3A%2F%2Fb.test%20ana%40xn--a.c.test";
    assert_eq!(hosts(link), (vec!["b.test".into()], true));
    // In a path a `+` is a `+`.
    let link = "https://a.test/https:%2F%2Fb.test+ana@c.test";
    assert_eq!(hosts(link), (vec!["c.test".into(), "b.test".into()], true));
    // With no list of suffixes nobody knows what is a site.
    let link = "https://a.test/r?u=https%3A%2F%2Fb.test%20ana%40c.test";
    assert_eq!(
        hosts_with(None, link),
        (vec!["c.test".into(), "b.test".into()], true)
    );
}

/// The name around an address may go on where the text cuts it.
#[test]
fn a_mail_around_an_address_that_the_text_cuts_is_a_doubt() {
    let clean = lists(&[], MatchKind::Exact);
    let link = "https://a.test/r?u=https%3A%2F%2Fb.test%20ana%40c.test";
    for rest in ["中.z.test", "\n.z.test", "\n-z.test"] {
        let text = format!("{link}{rest}");
        let report = pasted(&clean, &text);
        assert!(!report.complete(), "{text:?}");
        let is_clean = |item: &crate::check::ItemReport| {
            item.text == "https://c.test" && item.level == Level::NoMatch
        };
        assert!(!report.items.iter().any(is_clean), "{text:?}");
    }
    for rest in ["", " hoy", "\nGracias", "请看"] {
        let text = format!("{link}{rest}");
        let report = pasted(&clean, &text);
        assert!(
            report.complete() && report.level == Level::NoMatch,
            "{text:?}"
        );
    }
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

/// The worst ones are shown, and the level counts all of them.
#[test]
fn the_worst_four_addresses_are_shown_and_all_count() {
    let lists = lists(&["phish.test"], MatchKind::Suffix);
    let pairs = |value: &dyn Fn(usize) -> String, count: usize| {
        let all = (0..count).map(|n| format!("a{n}={}&", value(n)));
        all.collect::<String>()
    };
    let words = (0..4).map(|n| format!("%20https%3A%2F%2Fb{n}.test"));
    let before = [
        format!("t=Mira{}&", words.collect::<String>()),
        pairs(
            &|n| format!("https%3A%2F%2Fb{n}.test%F0%9F%91%9F.c{n}.test%21%20hola"),
            2,
        ),
        pairs(
            &|n| format!("https%3A%2F%2Fb{n}.test%F0%9F%91%9F.c{n}.test+"),
            2,
        ),
        pairs(&|n| format!("https%3A%2F%2Fb{n}.test"), 4),
        pairs(&|n| format!("https%3A%2F%2Fb{n}.test"), 7),
    ];
    for (last, card) in [
        ("phish.test", ("https://phish.test", Level::Danger)),
        ("1.2.3.4", ("https://1.2.3.4", Level::Caution)),
    ] {
        for before in &before {
            let link = format!("https://a.test/r?{before}u=https%3A%2F%2F{last}%2Fx");
            for report in [pasted(&lists, &link), qr(&lists, &link)] {
                let shown = cards(&report);
                let last = shown.last().map(|(text, level, _)| (*text, *level));
                assert_eq!((last, shown.len()), (Some(card), 4), "{link:?}");
                assert_eq!(report.level, card.1, "{link:?}");
                assert_eq!(report.issues, [IssueCode::Unparsable], "{link:?}");
            }
        }
    }
    // Five of them, and the one that is not shown is a warning too.
    let five = pairs(&|n| format!("https%3A%2F%2Fx{n}.phish.test"), 5);
    for report in [
        pasted(&lists, &format!("https://a.test/r?{five}")),
        qr(&lists, &format!("https://a.test/r?{five}")),
    ] {
        let shown: Vec<_> = cards(&report).iter().map(|card| card.0).collect();
        let first = (0..4).map(|n| format!("https://x{n}.phish.test"));
        assert_eq!(shown, first.collect::<Vec<_>>());
        assert_eq!(report.level, Level::Danger);
        assert_eq!(report.issues, [IssueCode::Unparsable]);
    }
}

/// However many addresses are in a link, a listed one is said wherever it is.
#[test]
fn many_addresses_hide_no_listed_one() {
    let lists = lists(&["phish.test"], MatchKind::Suffix);
    let signs = |host: &str| format!("&u=https%3A%2F%2F{host}%2Fx");
    let words = |host: &str| format!("%20https%3A%2F%2F{host}%2Fx");
    let places: [&dyn Fn(&str) -> String; 2] = [&signs, &words];
    for count in [0, 3, 4, 5, 31, 32, 33, 64, 65, 200] {
        for many in places {
            for same in [false, true] {
                let other = |n: usize| {
                    many(&if same {
                        "b.es".into()
                    } else {
                        format!("b{n}.es")
                    })
                };
                for listed in places {
                    let listed = listed("phish.test");
                    for before in [count, count / 2, 0] {
                        let first: String = (0..before).map(other).collect();
                        let last: String = (before..count).map(other).collect();
                        let link = format!("https://a.test/r?t=Mira{first}{listed}{last}");
                        if link.len() > CheckLimits::default().link_bytes {
                            continue;
                        }
                        for report in [pasted(&lists, &link), qr(&lists, &link)] {
                            assert_eq!(report.level, Level::Danger, "{link:?}");
                            let mut cards = report.items.iter();
                            let is_said = cards.any(|card| card.text == "https://phish.test");
                            assert!(is_said, "{link:?}");
                        }
                    }
                }
            }
        }
    }
}

/// The ones in a text take no place from the ones after a sign of the link, which are read whole.
#[test]
fn addresses_in_a_text_take_no_place_from_the_others() {
    let clean = lists(&[], MatchKind::Exact);
    for word in ["%20https%3A%2F%2Fa.test", "&t=https%3A%2Fa.test"] {
        let words = word.repeat(MAX_VALUES);
        let signs = "&u=https%3A%2F%2Fa.test".repeat(MAX_VALUES - 1);
        let link = format!("https://a.test/r?t=Mira{words}{signs}&u=https%3A%2F%2F1.2.3.4%2Fx");
        for report in [pasted(&clean, &link), qr(&clean, &link)] {
            assert_eq!(report.level, Level::Caution);
            assert!(report.complete());
        }
    }
}

/// Of the ones after the first 32 only the start is read, and a host that ends there is no piece of another one.
#[test]
fn the_start_of_a_late_address_accuses_no_other_site() {
    let lists = lists(&["phish.test"], MatchKind::Suffix);
    let many = "u=%2F%2Fb.test&".repeat(MAX_VALUES);
    let start = "https://ana:";
    // The cut is right after `end` and a value of `START_BYTES` bytes.
    let cut_after = |end: &str, rest: &str| {
        let pad = "x".repeat(START_BYTES - start.len() - end.len());
        format!("{start}{pad}{end}{rest}")
    };
    let late = |link: &str, after: After| -> Vec<String> {
        let (limits, mut clock) = (CheckLimits::default(), Clock::endless());
        let found = inside(link, after, 0, lists.psl(), &limits, &mut clock);
        let late = found.map(|found| found.late).unwrap_or_default();
        let hosts = late.into_iter().filter_map(|url| url.host);
        hosts.map(|host| host.ascii).collect()
    };
    for (value, is_said) in [
        (cut_after("@phish.test", ".tienda.example/"), false),
        (cut_after("@phish.test", "%2Etienda.example/"), false),
        (cut_after("@phish.test.", "tienda.example/"), false),
        (cut_after("@phish.test:", "80@b.example/"), false),
        (cut_after("@phish.test/", "x"), true),
        (cut_after("@phish.test%2F", "x"), true),
        (cut_after("@phish.test", ""), true),
        (format!("https://phish.test{}", "%20hola".repeat(50)), true),
    ] {
        let link = format!("https://a.test/r?{many}v={value}");
        let late = late(&link, After::default());
        assert_eq!(late.contains(&"phish.test".into()), is_said, "{link:?}");
    }
    for (rest, level) in [
        ("/x", Level::Danger),
        (".tienda.example/", Level::Unchecked),
    ] {
        let link = format!(
            "https://a.test/r?{many}v={}",
            cut_after("@phish.test", rest)
        );
        let link = if rest == "/x" {
            link.replace("xx@", "@")
        } else {
            link
        };
        for report in [pasted(&lists, &link), qr(&lists, &link)] {
            assert_eq!(report.level, level, "{link:?}");
            assert!(!report.complete(), "{link:?}");
        }
    }
    // With the text after the link.
    let link = format!("https://a.test/r?{many}v=https%3A%2F%2Fc.test");
    let after = After {
        glued: "中.phish.test",
        ..After::default()
    };
    assert!(
        late(&link, after)
            .iter()
            .any(|host| host.ends_with(".phish.test"))
    );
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

/// Who copies two lines of a message opens them as one address. Nothing good is said of an address that goes up
/// to the end of the first one if the next one starts like the rest of a name, or if it is no whole name.
#[test]
fn an_address_that_goes_on_in_the_next_line_has_no_clean_card() {
    let clean = lists(&["phish.test"], MatchKind::Exact);
    let link = "https://a.test/r?u=https%3A%2F%2F";
    let is_said = |text: &str, card: &str| {
        let report = pasted(&clean, text);
        assert!(report.complete(), "{text:?}");
        report.items.iter().any(|item| item.text == card)
    };
    for next in [
        ".z.test",
        ".z.test/x",
        "-x.z.test/x",
        "\u{ad}.z.test",
        "。z.test",
        "-Ana",
        "%2Ez.test",
    ] {
        for gap in ["\n", "\r\n", "\t", "\n\n"] {
            let text = format!("{link}b.test{gap}{next}");
            let report = pasted(&clean, &text);
            let is_clean = |text: &str| report.items.iter().any(|item| item.text == text);
            assert!(!is_clean("https://b.test"), "{text:?}");
        }
    }
    for (first, next) in [("b.te", "st"), ("b.te", "st/x"), ("b", "ank.test")] {
        let text = format!("{link}{first}\n{next}");
        assert!(!is_said(&text, &format!("https://{first}")), "{text:?}");
    }
    for next in [
        "Gracias",
        "z.test",
        "www.z.test/x",
        "ana@z.test",
        "600111222",
        "https://z.test",
        "- Ana",
        "...",
        " .z.test",
        "",
    ] {
        let text = format!("{link}b.test\n{next}");
        assert!(is_said(&text, "https://b.test"), "{text:?}");
    }
    // The name ends before the line does.
    for end in ["/", "%2Fx", "&a=1", " "] {
        let text = format!("{link}b.test{end}\n.z.test");
        assert!(is_said(&text, "https://b.test"), "{text:?}");
    }
    // What is bad stays said.
    let report = pasted(&clean, &format!("{link}phish.test\n.z.test"));
    assert_eq!(report.level, Level::Danger);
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

/// What may be written without end in a link.
const PIECES: [&str; 39] = [
    "/",
    "=",
    "=%",
    "/https://",
    "=https%3A%2F%2F",
    "=%2568",
    "=//b.test/",
    "=//b.es&",
    "/https://b.es",
    "/%2F%2F",
    "h",
    "h%",
    "https://%",
    "%68",
    "%2568",
    "%",
    "%25",
    "%2525252525",
    "https:",
    "https:%2F",
    "https:%",
    "=//a@%2%",
    "https%3A%2F%2Fa.test%20",
    "https%3A%2F%2Fb.es%20",
    "+",
    "%20",
    "%2B",
    "+%2B",
    "%0A",
    "%09",
    "%00",
    "%2520",
    "%252B",
    "%25252B",
    "%252520",
    "%2525252520",
    "=%20",
    "=http:%20",
    "%E2%80%8B",
];

/// A message with so many links of `bytes` full of `piece`, each with this after it.
fn full_of(piece: &str, after: &str, links: usize, bytes: usize) -> String {
    let all = piece.repeat((bytes - after.len()) / piece.len());
    let links = (10..10 + links).map(|n| format!("https://a.test/{n}?u={all}{after} "));
    links.collect()
}

/// Nanoseconds that this thread has had a processor, whatever else runs: with the other tests at the same time a
/// clock on the wall says three times as many. Where the system does not say it, since the first call.
fn worked() -> u64 {
    static START: std::sync::LazyLock<std::time::Instant> =
        std::sync::LazyLock::new(std::time::Instant::now);
    // The system adds up what has run until now.
    std::thread::yield_now();
    let said = std::fs::read_to_string("/proc/thread-self/schedstat").unwrap_or_default();
    let said = said.split(' ').next().and_then(|first| first.parse().ok());
    said.filter(|said| *said > 0)
        .unwrap_or_else(|| u64::try_from(START.elapsed().as_nanos()).unwrap_or(u64::MAX))
}

/// Four times the links, or links four times as long, take about four times the work, and not sixteen. How long it
/// takes is for a build with optimisation: `message_of_64_kib_with_real_brands_runs_under_200_ms`.
#[test]
fn the_work_of_a_link_full_of_addresses_grows_as_it_does() {
    /// Known: each blank of this one is escaped more times than they are read, so all the ones after it are
    /// gone through from each. A link has a limit of 4 096 bytes.
    const GROWS_MORE: &str = "%2525252520";
    let clean = lists(&[], MatchKind::Exact);
    let mut wrong = Vec::new();
    for piece in PIECES {
        for after in ["", "中hola"] {
            let work = |links, bytes| {
                let text = full_of(piece, after, links, bytes);
                let start = worked();
                let _ = pasted(&clean, &text);
                (worked() - start).max(1) as f64
            };
            let growth = || {
                let one = work(4, 1_000);
                [work(16, 1_000) / one, work(4, 4_000) / one]
            };
            let bytes = if piece == GROWS_MORE { 16.0 } else { 6.0 };
            // What else the machine does may spoil one measure, and not five.
            let all: Vec<[f64; 2]> = (0..5)
                .map(|_| growth())
                .take_while(|[of_links, of_bytes]| *of_links > 6.0 || *of_bytes > bytes)
                .collect();
            if all.len() == 5 {
                wrong.push(format!("{piece:?} {after:?}: {all:.1?}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// In a text a link ends where the script changes and at some signs, and who copies the text opens what goes
/// on after them. An address inside the link that is cut there is read on as in a code: the host of the whole
/// has the card, or it is a doubt, and nothing good is said of the piece.
#[test]
fn an_address_that_the_text_cuts_is_read_on_and_its_piece_is_not_clean() {
    let lists = lists(&["phish.test"], MatchKind::Suffix);
    let long = "https://banco.xn--test-3f5f.z.test";
    for (link, whole, level) in [
        (
            "https://tienda.test/a?u=https%3A%2F%2Fbanco.test中.z.test%2Fx",
            long,
            Level::NoMatch,
        ),
        (
            "https://tienda.test/r?u=https%3A%2F%2Fbanco.test\u{200b}中\u{200b}.z.test%2Fx",
            long,
            Level::NoMatch,
        ),
        // With nothing after it, after a `/`, alone in the query or in the fragment.
        (
            "https://tienda.test/a?u=https%3A%2F%2Fbanco.test中.z.test",
            long,
            Level::NoMatch,
        ),
        (
            "https://tienda.test/a?https%3A%2F%2Fbanco.test中.z.test%2Fx&v=1",
            long,
            Level::NoMatch,
        ),
        (
            "https://tienda.test/a#https%253A%252F%252Fbanco.test中.z.test%252Fx",
            long,
            Level::NoMatch,
        ),
        (
            "www.tienda.test/https:%2F%2Fbanco.test中.z.test/x",
            long,
            Level::NoMatch,
        ),
        (
            "https://tienda.test/a?u=%2F%2Fbanco.test中.z.test%2Fx",
            long,
            Level::NoMatch,
        ),
        (
            "https://tienda.test/a?u=//banco.test中.z.test/x",
            long,
            Level::NoMatch,
        ),
        // The piece is of the site of the link.
        (
            "https://tienda.test/a?u=https%3A%2F%2Ftienda.test中.z.test%2Fx",
            "https://tienda.xn--test-3f5f.z.test",
            Level::NoMatch,
        ),
        // The piece is the user.
        (
            "https://tienda.test/a?u=https%3A%2F%2Fbanco.test中%40z.test%2Fx",
            "https://z.test",
            Level::Caution,
        ),
        (
            "https://tienda.test/a?u=https%3A%2F%2Fbanco.test中%40127.0.0.1%2Fx",
            "https://127.0.0.1",
            Level::Caution,
        ),
        (
            "https://tienda.test/a?u=https%3A%2F%2Fbanco.test中.phish.test%2Fx",
            "https://banco.xn--test-3f5f.phish.test",
            Level::Danger,
        ),
    ] {
        for text in [link.to_string(), format!("Mira {link} hoy")] {
            let report = pasted(&lists, &text);
            let card = report.items.iter().find(|item| item.text == whole);
            assert_eq!(card.map(|card| card.level), Some(level), "{text:?}");
            let is_piece = |text: &str| {
                matches!(
                    text,
                    "https://banco.test" | "http://banco.test" | "https://tienda.test"
                )
            };
            assert!(
                !report.items.iter().any(|item| is_piece(&item.text)),
                "{text:?}"
            );
            assert!(!report.complete(), "{text:?}");
        }
        // Who opens the code gets all of it.
        let report = qr(&lists, link);
        assert!(
            report.items.iter().any(|item| item.text == whole),
            "{link:?}"
        );
    }
}

/// A sign that ends the link in a text may be a part of the host too: as in a code, both are said, and it is a
/// doubt.
#[test]
fn an_address_that_a_sign_of_the_text_cuts_is_a_doubt() {
    let clean = lists(&[], MatchKind::Exact);
    for sign in ["\"", "'", "»", "」", "“", "，", "！", "!\"", ".»", ")」"] {
        for tail in [
            ".z.test%2Fx",
            "x.z.test",
            "%40z.test%2Fx",
            "%40[::01.2.3.4]",
        ] {
            let link = format!("https://tienda.test/a?u=https%3A%2F%2Fbanco.test{sign}{tail}");
            for text in [link.clone(), format!("Mira {link} hoy")] {
                assert!(!pasted(&clean, &text).complete(), "{text:?}");
            }
        }
    }
    // However many signs that a browser drops, or whatever long user, are in it.
    for middle in [
        "\u{ad}".repeat(4_000),
        "\u{2064}".repeat(4_000),
        "%C2%AD".repeat(4_000),
        format!("{}%40", "a".repeat(9_000)),
    ] {
        let text = format!("https://tienda.test/a?u=https%3A%2F%2Fbanco.test中{middle}.z.test%2Fx");
        let text = text.replace("%40.", "%40");
        let start = text.get(..80);
        let report = pasted(&clean, &text);
        assert!(!report.complete(), "{start:?}");
        let is_said = |card: &str| report.items.iter().any(|item| item.text == card);
        assert!(!is_said("https://banco.test"), "{start:?}");
        // One line of soft hyphens is too long for the cards of the text.
        let is_short = middle.starts_with(['\u{2064}', '%']);
        assert!(
            !is_short || is_said("https://banco.xn--test-3f5f.z.test"),
            "{start:?}"
        );
    }
}

/// The host that a browser opens after an `@` starts a link of its own, and the text cuts what is inside it too.
#[test]
fn an_address_in_the_link_after_a_cut_user_is_read_on() {
    let clean = lists(&[], MatchKind::Exact);
    for user in ["https://x.test\"", "https:x»中", "https://x.test」"] {
        for (rest, piece) in [
            ("banco.test中.z.test%2Fx", "https://banco.test"),
            ("banco.test\n.z.test", "https://banco.test"),
            ("banco.te\nst/x", "https://banco.te"),
        ] {
            let text = format!("{user}@tienda.test/a?u=https%3A%2F%2F{rest}");
            let report = pasted(&clean, &text);
            assert!(!report.complete(), "{text:?}");
            let is_said = |card: &str| report.items.iter().any(|item| item.text == card);
            assert!(!is_said(piece), "{text:?}: {report:#?}");
            let whole = "https://banco.xn--test-3f5f.z.test";
            assert_eq!(is_said(whole), rest.contains('中'), "{text:?}");
        }
    }
}

/// What the piece of a cut address says of a site that the whole address has too is not said: with the sign after
/// it, the port is no port, and the site is said without the words before it.
#[test]
fn a_piece_says_nothing_more_of_a_site_that_the_whole_address_has() {
    let clean = lists(&[], MatchKind::Exact);
    for rest in ["».z.test", "\"%40z.test"] {
        let text = format!("https://tienda.test/a?u=//b.test+ana@b.test%3A80{rest}");
        let report = pasted(&clean, &text);
        let said = cards(&report);
        let of_b: Vec<_> = said
            .iter()
            .filter(|card| card.0 == "https://b.test")
            .collect();
        assert_eq!(
            of_b,
            [&("https://b.test", Level::NoMatch, vec![])],
            "{text:?}"
        );
        assert!(!report.complete(), "{text:?}");
    }
}

/// The card of the piece that warns of something stays.
#[test]
fn the_piece_of_a_cut_address_keeps_a_warning() {
    let lists = lists(&["phish.test"], MatchKind::Exact);
    let text = "https://tienda.test/a?u=https%3A%2F%2Fphish.test中.z.test%2Fx";
    let report = pasted(&lists, text);
    let card = report
        .items
        .iter()
        .find(|item| item.text == "https://phish.test");
    assert_eq!(card.map(|card| card.level), Some(Level::Danger));
    assert!(!report.complete());
}

/// The same link twice, and only one is cut: the other one has its card.
#[test]
fn the_same_link_cut_once_and_whole_once_says_both() {
    let clean = lists(&[], MatchKind::Exact);
    let whole = "https://tienda.test/a?u=https%3A%2F%2Fbanco.test";
    let cut = format!("{whole}中.z.test%2Fx");
    for text in [format!("{whole} {cut}"), format!("{cut} {whole}")] {
        let report = pasted(&clean, &text);
        for card in ["https://banco.test", "https://banco.xn--test-3f5f.z.test"] {
            assert!(
                report.items.iter().any(|item| item.text == card),
                "{text:?}"
            );
        }
        assert!(!report.complete(), "{text:?}");
    }
}

/// Who writes in Chinese or in Japanese puts no space after a link, and a sentence ends with its signs.
#[test]
fn a_text_glued_to_a_link_changes_nothing() {
    let clean = lists(&[], MatchKind::Exact);
    let link = "https://tienda.test/a?u=https%3A%2F%2Fbanco.test";
    let paragraph = "我们的商店今天开门，请看。谢谢！再见。".repeat(180);
    assert!(paragraph.len() > 10_000);
    let sentence = "请点击链接查看今天的优惠和新的商品目录以及全部商店的营业时间安排".repeat(3);
    for glued in [
        "请看",
        "です",
        "».",
        "\"",
        "\",",
        "」。",
        "»,foto.jpg",
        "请看。谢谢。再见",
        "，今天。明天。后天。",
        "！全场50\u{FF05}折扣",
        "を見て。12.09.2026",
        "\">Banco</a>",
        "\",\"v\":\"www.z.test\"}",
        "（商店）",
        "」@tienda",
        &sentence,
        &format!("{sentence}。谢谢。再见"),
        &paragraph[..paragraph.len() / 3],
        &paragraph,
    ] {
        for (before, after) in [("", ""), ("Mira ", " hoy")] {
            let text = format!("{before}{link}{glued}{after}");
            let start: String = text.chars().take(90).collect();
            let begin = std::time::Instant::now();
            let report = pasted(&clean, &text);
            let card = ("https://banco.test", Level::NoMatch);
            let is_card =
                |item: &crate::check::ItemReport| (item.text.as_str(), item.level) == card;
            assert!(report.items.iter().any(is_card), "{start:?}");
            // No stretch that is longer than a link may be is read whole.
            assert_eq!(report.complete(), glued.len() < 4_000, "{start:?}");
            assert!(begin.elapsed().as_secs() < 20, "{start:?}");
        }
    }
}
