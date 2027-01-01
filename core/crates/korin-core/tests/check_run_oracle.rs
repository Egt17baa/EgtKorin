// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
//! Bad news from any reading, good news only from the whole (`support/check_oracle.rs`), about a
//! listed name written with every Unicode character and every `%XX` in four positions. Each one is
//! read in a few of the oracle's frames (userinfo, glued text, tails), chosen by a fixed seed; the
//! fuzz targets read any name in any frame. The whole sweep is `#[ignore]`d and runs in release in
//! `core.yml`; a part of it runs always.

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

use korin_core::check::{
    CheckLimits, CheckLists, CheckReport, HostKind, IssueCode, Level, check_qr, check_text,
    parse_host,
};
use korin_core::filter::MatchKind;

#[path = "support/check_oracle.rs"]
mod check_oracle;
use check_oracle::{
    Fault, Frame, HIDDEN_DOTS, assert_agrees, check, faults, has_card_of, has_clean_piece,
    has_no_suffix, has_open_end, host_of, is_not_asked, lists, path_fault, right_of, www_pair_of,
};

/// Where the character is written.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Position {
    /// At the start of the first label.
    Start,
    /// Inside the first label.
    Inside,
    /// Instead of the dot before the suffix.
    Dot,
    /// Inside the suffix.
    Suffix,
    /// Beside the dot, inside the name (tab and line breaks only).
    BesideDot,
}

const POSITIONS: [Position; 4] = [
    Position::Start,
    Position::Inside,
    Position::Dot,
    Position::Suffix,
];

/// The name written with `unit` at `position`: `phish.test` for the exact entry, a subdomain of it
/// for the suffix entry. With `other`, under a suffix that is not in the list.
fn written(unit: &str, position: Position, kind: MatchKind, other: bool) -> String {
    let (start, middle) = match kind {
        MatchKind::Exact => ("ph", "ish"),
        MatchKind::Suffix => ("ac", "ceso.phish"),
    };
    let (te, st) = if other { ("inva", "lid") } else { ("te", "st") };
    match position {
        Position::Start => format!("{unit}{start}{middle}.{te}{st}"),
        Position::Inside => format!("{start}{unit}{middle}.{te}{st}"),
        Position::Dot => format!("{start}{middle}{unit}{te}{st}"),
        Position::Suffix => format!("{start}{middle}.{te}{unit}{st}"),
        Position::BesideDot => format!("{start}{middle}.{unit}{te}{st}"),
    }
}

/// What a unit is, for the counts.
fn class(unit: &str) -> &'static str {
    if unit.starts_with('%') {
        return "escape";
    }
    if unit.contains(['\t', '\n', '\r']) {
        return "tab or line break";
    }
    let probe = format!("a{unit}b");
    let alnum = unit.chars().all(char::is_alphanumeric);
    match parse_host(&probe) {
        Ok(h) if h.unicode == probe && alnum => "letter",
        Ok(h) if h.unicode == probe => "valid symbol",
        Ok(h) if h.unicode == "ab" => "ignored",
        Ok(_) if alnum => "mapped letter",
        Ok(_) => "mapped sign",
        Err(_) => "rejected alone",
    }
}

type Counts = BTreeMap<(Fault, &'static str, Position, String), (usize, String)>;

/// The names with one of `units`, each in `frames` frames.
fn sweep(units: &[String], frames: usize) -> Counts {
    let clean = lists([]);
    let psl = clean.psl().expect("the PSL loads");
    let fixed = [MatchKind::Exact, MatchKind::Suffix].map(|k| lists([("phish.test", k)]));
    let pieces = lists(["ish.test", "ceso.phish.test"].map(|n| (n, MatchKind::Exact)));
    let is_fixed =
        |h: &str| ["phish.test", "acceso.phish.test", "www.acceso.phish.test"].contains(&h);
    let mut counts = Counts::new();
    for units in units.chunks(512) {
        let mut cases = Vec::new();
        for unit in units {
            let seed = unit.bytes().fold(20_261_222usize, |h, b| {
                h.wrapping_mul(131).wrapping_add(usize::from(b))
            });
            let cut = unit.contains(['\t', '\n', '\r']);
            let beside = cut.then_some(Position::BesideDot);
            for (p, position) in POSITIONS.into_iter().chain(beside).enumerate() {
                for f in 0..frames {
                    let pick = seed.wrapping_add((p * frames + f).wrapping_mul(7_919));
                    let kind = [MatchKind::Exact, MatchKind::Suffix][(pick / 3) % 2];
                    let frame = Frame::nth(pick);
                    // Only a link needs no suffix of the list.
                    let other = frame.is_link() && (pick / 6).is_multiple_of(4);
                    let name = written(unit, position, kind, other);
                    let host = host_of(&name, frame, psl);
                    cases.push((unit, position, kind, frame, name, host));
                }
            }
        }
        // The hosts that are not the fixed names, all in one list: it does not have the fixed ones.
        let others: Vec<(&str, MatchKind)> = cases
            .iter()
            .filter_map(|(.., host)| host.as_deref())
            .filter(|h| !is_fixed(h) && !h.ends_with(".phish.test"))
            .map(|h| (h, MatchKind::Exact))
            .collect();
        let others = lists(others);
        for (unit, position, kind, frame, name, host) in &cases {
            let mut listed: Vec<&CheckLists> = Vec::new();
            match host.as_deref() {
                Some("phish.test") => listed.push(&fixed[0]),
                Some(h) if h.ends_with(".phish.test") && *kind == MatchKind::Suffix => {
                    listed.push(&fixed[1]);
                }
                Some(h) if h.ends_with("phish.test") && *position != Position::Start => {
                    listed.push(&fixed[1]);
                }
                Some(h) if !h.ends_with(".phish.test") => listed.push(&others),
                _ => {}
            }
            match right_of(name) {
                Some("phish.test") => listed.push(&fixed[0]),
                Some("ish.test" | "ceso.phish.test") => listed.push(&pieces),
                _ => {}
            }
            if listed.is_empty() && !name.contains(HIDDEN_DOTS) {
                continue;
            }
            for fault in faults(name, *frame, &listed, &clean) {
                let row = counts
                    .entry((fault, class(unit), *position, frame.class()))
                    .or_insert_with(|| (0, frame.text(name)));
                row.0 += 1;
            }
        }
        for unit in units {
            for rest in [format!("/r?u={unit}x.test"), format!("?q=x{unit}y.test")] {
                if let Some(fault) = path_fault("banco.test", &rest, &clean) {
                    let row = counts
                        .entry((fault, class(unit), Position::Inside, "path".into()))
                        .or_insert_with(|| (0, rest));
                    row.0 += 1;
                }
            }
        }
    }
    counts
}

fn assert_none(counts: &Counts) {
    let total: usize = counts.values().map(|(n, _)| n).sum();
    let mut by_class: BTreeMap<(Fault, &str), usize> = BTreeMap::new();
    for ((fault, class, ..), (n, _)) in counts {
        *by_class.entry((*fault, class)).or_default() += n;
    }
    let by_class: Vec<String> = by_class
        .iter()
        .map(|((fault, class), n)| format!("{fault:?} | {class} | {n}"))
        .collect();
    let rows: Vec<String> = counts
        .iter()
        .map(|((fault, class, position, frame), (n, example))| {
            format!("{fault:?} | {class} | {position:?} | {frame} | {n} | {example:?}")
        })
        .collect();
    assert!(
        counts.is_empty(),
        "{total} disagreements\n{}\n\n{}",
        by_class.join("\n"),
        rows.join("\n")
    );
}

/// Every `%XX` in both letter cases, some characters written with more than one, and the line break
/// of two characters.
fn sequences() -> impl Iterator<Item = String> {
    let escaped = |c: char| -> String {
        let mut bytes = [0; 4];
        let bytes = c.encode_utf8(&mut bytes).bytes();
        bytes.map(|b| format!("%{b:02X}")).collect()
    };
    let signs = "\u{F1}\u{AD}\u{2122}\u{3002}\u{FF0D}\u{1F449}\u{770B}\u{2064}";
    (0..=255u8)
        .flat_map(|b| [format!("%{b:02X}"), format!("%{b:02x}")])
        .chain(signs.chars().map(escaped))
        .chain(["\r\n".to_string(), "\n\n".to_string()])
}

/// The characters no host can hold say nothing about a reading: only a few of them are swept.
fn is_swept(c: char) -> bool {
    c.is_ascii()
        || HIDDEN_DOTS.contains(&c)
        || u32::from(c).is_multiple_of(499)
        || !matches!(class(c.encode_utf8(&mut [0; 4])), "rejected alone")
}

/// The rows that the oracle does not ask for after a user, in a text with spaces, and nothing else. Their result is
/// fixed here, so that a change of it is seen.
#[test]
fn the_rows_that_the_oracle_does_not_ask_for() {
    let clean = lists([]);
    let frame = Frame {
        before: "Entra en ",
        scheme: "https://",
        user: "banco.test\t@\n",
        after: "/acceso",
    };
    let read = |text: &str| -> CheckReport {
        let later = Instant::now() + Duration::from_secs(600);
        check_text(&clean, text, later, &CheckLimits::default())
    };
    // The last three are no host for a browser.
    for name in ["ple", "ejemplo-pago", "PLE", "ph%zish", "a%20b", "a..test"] {
        let text = frame.text(name);
        assert!(is_not_asked(name, frame, &text), "{name}");
        let r = read(&text);
        assert_eq!((r.level, r.complete()), (Level::NoMatch, true), "{r:#?}");
        assert_eq!(faults(name, frame, &[], &clean), [], "{name}");
        let alone = text.replace("Entra en ", "");
        assert!(!is_not_asked(name, frame, &alone), "{name}");
    }
    // A name of two labels under a suffix that is not in the list.
    let r = read(&frame.text("phish.invalid"));
    assert_eq!((r.level, r.complete()), (Level::NoMatch, true), "{r:#?}");
    for name in [
        "ph%zish.test",
        "a%20b.test",
        "a|b.test",
        "a.b%zz",
        "phish.test",
        "phish.invalid",
    ] {
        let text = frame.text(name);
        assert!(!is_not_asked(name, frame, &text), "{name}");
        assert_eq!(faults(name, frame, &[], &clean), [], "{name}");
    }
    let r = read(&frame.text("ph%zish.test"));
    assert!(r.issues.contains(&IssueCode::Unparsable), "{r:#?}");
}

/// The card is of the name before the `@`, and nobody read the link: whatever its name is, also one that no
/// browser opens, it is never a good result.
#[test]
fn a_long_link_after_a_user_with_breaks_is_never_a_good_result() {
    let clean = lists([]);
    let frame = Frame {
        before: "\u{AB}",
        scheme: "https://",
        user: "banco.test\t@\n",
        after: "/acceso",
    };
    let limits = CheckLimits {
        link_bytes: 300,
        ..CheckLimits::default()
    };
    let is_good = |text: &str| {
        let later = Instant::now() + Duration::from_secs(600);
        let report = check_text(&clean, text, later, &limits);
        report.complete() && matches!(report.level, Level::NoMatch | Level::Empty)
    };
    let long = |name: &str| frame.text(name) + &"a".repeat(300);
    // The first is an input of the fuzz target `check_url`.
    for name in [
        "e%es",
        "e%25es",
        "e%7Ces",
        "e%5Ees",
        "e%3Ces",
        "e%3Ees",
        "e%3Aes",
        "e%40es",
        "e%5Bes",
        "e%5Des",
        "e%2Fes",
        "e%5Ces",
        "e%3Fes",
        "e%23es",
        "e%00es",
        "e%09es",
        "e%7Fes",
        "e%ADes",
        "phish.test",
        "e%2Ees",
        "ple",
        "xn--a.corto.test",
        "ph%7Cish.test",
    ] {
        assert!(!is_good(&long(name)), "{name}");
        assert_eq!(faults(name, frame, &[], &clean), [], "{name}");
        assert_agrees(name);
    }
}

/// No list has a site whose last label starts or ends with a hyphen: the oracle asks there only that the
/// result is never good. With a suffix after it, the same writing is «Peligro».
#[test]
fn a_host_that_no_list_can_have_is_only_never_good() {
    let clean = lists([]);
    let frame = Frame {
        before: "\u{1F517} \u{2192}",
        scheme: "www.",
        user: "",
        after: "\u{770B}\u{770B}",
    };
    // The first is an input of the fuzz target `check_url`.
    for (name, host, level) in [
        ("-\n2", "www.-2", Level::Caution),
        ("-\n2.test", "www.-2.test", Level::Danger),
        ("phish-\n2.test", "www.phish-2.test", Level::Danger),
        ("phish.te\nst", "www.phish.test", Level::Danger),
    ] {
        assert_eq!(has_no_suffix(host), level != Level::Danger, "{host}");
        let listed = lists([(host, MatchKind::Exact)]);
        let report = check(&listed, &frame.text(name));
        assert_eq!(report.level, level, "{name:?}: {report:#?}");
        assert!(
            level == Level::Danger || !report.complete(),
            "{name:?}: {report:#?}"
        );
        assert_eq!(faults(name, frame, &[&listed], &clean), [], "{name:?}");
    }
}

/// A sign that ends the text is no part of the name in the card, as in every card (`\u{AB}https://…\u{BB}`): with it,
/// the host ends in a suffix that no list has. The card has to be there.
#[test]
fn a_sign_at_the_end_of_the_text_is_not_asked_in_the_card() {
    let clean = lists([]);
    let frame = Frame {
        before: "",
        scheme: "https://",
        user: "banco.test\t@\n",
        after: "",
    };
    // With the last one, which the standard refuses, the report is a doubt too.
    for (sign, level) in [
        ("\u{BB}", Level::NoMatch),
        ("\u{201D}", Level::NoMatch),
        ("\u{300D}", Level::Unchecked),
    ] {
        let name = format!("corto.test{sign}");
        assert_eq!(faults(&name, frame, &[], &clean), [], "{name}");
        let mut report = check(&clean, &frame.text(&name));
        assert_eq!(
            (report.level, report.complete()),
            (level, level == Level::NoMatch),
            "{report:#?}"
        );
        assert!(has_card_of(&name, frame, &report), "{report:#?}");
        // Without that card, or with something after the name, it is a fault.
        report
            .items
            .retain(|item| item.host.as_deref() != Some("corto.test"));
        assert!(
            !report.items.is_empty() && !has_card_of(&name, frame, &report),
            "{name}"
        );
        let after = Frame {
            after: "/acceso",
            ..frame
        };
        let report = check(&clean, &frame.text("corto.test"));
        assert!(!has_card_of(&name, after, &report), "{name}");
        // The sign ends the name, and is not the whole of it.
        assert!(!has_card_of(sign, frame, &report), "{sign}");
    }
    let report = check(&clean, &frame.text("ple\u{BB}"));
    let has_card = report
        .items
        .iter()
        .any(|item| item.host.as_deref() == Some("ple"));
    assert!(!report.complete() || has_card, "{report:#?}");
    assert_eq!(faults("ple\u{BB}", frame, &[], &clean), []);
}

/// A sign that a browser changes into letters is part of the name also at the end of the text.
#[test]
fn a_sign_at_the_end_of_the_text_that_is_letters_is_asked_in_the_card() {
    let clean = lists([]);
    let frame = Frame {
        before: "",
        scheme: "https://",
        user: "banco.test\t@\n",
        after: "",
    };
    let name = "corto.ho\u{2121}";
    assert_eq!(parse_host(name).expect("a host").ascii, "corto.hotel");
    // The card of another site is not the one of the host that opens.
    let other = check(&clean, "https://corto.ho");
    assert!(has_card_of("corto.ho", frame, &other), "{other:#?}");
    assert!(!has_card_of(name, frame, &other), "{other:#?}");
    assert_eq!(faults(name, frame, &[], &clean), []);
}

/// A clean card of a piece is a fault if a person reads «Sin coincidencias» on it: the report has no issue of its
/// own, nor has the card. It is one too if the only issue is of another card.
#[test]
fn a_clean_piece_is_a_fault_if_nothing_is_said_against_it() {
    let clean = lists([]);
    for (scheme, sign) in [
        ("https://", '\u{AD}'),
        ("https://", '\u{200B}'),
        ("www.", '\u{AD}'),
    ] {
        let frame = Frame {
            before: "Entra en ",
            scheme,
            user: "",
            after: " hoy",
        };
        let name = format!("ph{sign}\u{770B}ish.test");
        let is_fault = |report: &CheckReport| has_clean_piece(&name, frame, report);
        let report = check(&clean, &frame.text(&name));
        let mut pieces = report.items.iter();
        let piece = pieces.position(|item| item.text == "\u{770B}ish.test");
        let piece = piece.expect("the piece has a card");
        assert_eq!(report.items[piece].level, Level::NoMatch, "{report:#?}");
        assert_eq!(report.issues, [IssueCode::Unparsable], "{report:#?}");
        assert!(!is_fault(&report), "{report:#?}");
        assert_eq!(faults(&name, frame, &[], &clean), [], "{name:?}");

        let mut unsaid = report.clone();
        unsaid.issues.clear();
        assert!(is_fault(&unsaid), "{unsaid:#?}");
        // With its own issue the card says it.
        let mut said = unsaid.clone();
        said.items[piece].issues.push(IssueCode::Unparsable);
        assert!(!is_fault(&said), "{said:#?}");
        // The one of another card says nothing of this one.
        let mut other = unsaid.items[piece].clone();
        other.text = "https://otra.test".into();
        other.level = Level::Unchecked;
        other.issues.push(IssueCode::Unparsable);
        unsaid.items.push(other);
        assert!(is_fault(&unsaid), "{unsaid:#?}");
    }
}

/// More letters glued to a last label that mixes them with ASCII: nobody can tell where the name ends, and no
/// list has a site with such a suffix. The result is only never good.
#[test]
fn a_last_label_that_goes_on_in_the_text_is_only_never_good() {
    let clean = lists([]);
    let frame = Frame {
        before: "\"",
        scheme: "www.",
        user: "",
        after: "\u{770B}\u{770B}",
    };
    for name in ["x\u{BB}7", "\u{770B}3", "x.\u{770B}_3"] {
        let host = parse_host(&format!("www.{name}")).expect("a host").ascii;
        assert!(has_open_end(&host, frame), "{host}");
        let listed = lists([(host.as_str(), MatchKind::Exact)]);
        for lists in [&listed, &clean] {
            let report = check(lists, &frame.text(name));
            assert!(!report.complete(), "{name:?}: {report:#?}");
        }
        assert_eq!(faults(name, frame, &[&listed], &clean), [], "{name:?}");
        // Of a name that ends there, the danger is asked.
        let alone = Frame { after: "", ..frame };
        assert!(!has_open_end(&host, alone), "{host}");
        assert_eq!(faults(name, alone, &[&listed], &clean), [], "{name:?}");
        // And of a result that does not know the danger, never good is asked too.
        let other = Frame {
            after: " hoy",
            ..frame
        };
        assert_ne!(faults(name, other, &[&clean], &clean), [], "{name:?}");
    }
    // A suffix may have ASCII letters and others of the same script.
    for host in [
        "www.phish.test",
        "www.xn--fiq228c.test",
        "www.xn--fiqs8s",
        "phish.verm\u{F6}gensberater",
    ] {
        assert!(!has_open_end(host, frame), "{host}");
    }
}

/// The same with a last label of ASCII that has a `_`: with letters of another script glued to it, it goes on for a
/// browser. No other label of ASCII is spared.
#[test]
fn a_last_label_with_a_low_line_that_goes_on_in_the_text_is_only_never_good() {
    let clean = lists([]);
    let glued = "\u{770B}\u{770B}";
    let after_a_user = Frame {
        before: "y/",
        scheme: "www.",
        user: "banco.test@",
        after: glued,
    };
    let quoted = Frame {
        before: "'",
        scheme: "www.",
        user: "",
        after: glued,
    };
    for (name, host, frame) in [
        (
            "-b-\u{C2}\u{770B}\u{FF0E}_3",
            "xn---b--kla9532m._3",
            after_a_user,
        ),
        (
            "\u{E9}\u{C2}\u{2789}2\u{AB}\u{FF0E}_3",
            "www.xn--2-rca7n1a5550c._3",
            quoted,
        ),
    ] {
        assert!(has_open_end(host, frame), "{host}");
        let listed = lists([(host, MatchKind::Exact)]);
        for lists in [&listed, &clean] {
            let report = check(lists, &frame.text(name));
            assert!(!report.complete(), "{name:?}: {report:#?}");
        }
        assert_eq!(faults(name, frame, &[&listed], &clean), [], "{name:?}");
        // Of a name that ends there, the danger is asked.
        let alone = Frame { after: "", ..frame };
        assert!(!has_open_end(host, alone), "{host}");
        assert_ne!(faults(name, alone, &[&clean], &clean), [], "{name:?}");
        // And of a suffix of letters or digits, whatever is glued to it.
        for host in ["phish.test", "www.phish.test", "phish.t3st", "phish.33"] {
            assert!(!has_open_end(host, frame), "{host}");
        }
        let phish = lists([("phish.test", MatchKind::Suffix)]);
        assert_eq!(
            check(&phish, &frame.text("phish.test")).level,
            Level::Danger
        );
        assert_eq!(faults("phish.test", frame, &[&phish], &clean), []);
        assert_ne!(faults("phish.test", frame, &[&clean], &clean), []);
    }
}

/// A host that the standard refuses and that some browser opens is no good result after a user with breaks
/// or with a space.
#[test]
fn a_wrong_punycode_label_after_a_user_is_never_a_good_result() {
    let clean = lists([]);
    for link in [
        "https://banco.test\t@\nxn--a.corto.test/",
        "https://banco.test seguro@xn--a.corto.test/",
    ] {
        let later = Instant::now() + Duration::from_secs(600);
        let limits = CheckLimits::default();
        let as_code = check_qr(&clean, link, later, &limits).expect("a short code");
        for r in [check_text(&clean, link, later, &limits), as_code] {
            assert!(!r.complete(), "{link:?}: {r:#?}");
        }
    }
}

/// An IP address that a browser opens after a user with breaks is no good result in any text, however it
/// is written.
#[test]
fn no_address_goes_unseen_after_a_user_with_breaks() {
    let clean = lists([]);
    for at in 0..Frame::COUNT {
        let frame = Frame::nth(at);
        if !frame.user.contains('\n') || !frame.is_link() {
            continue;
        }
        for name in [
            "3232235777",
            "0x7f.1",
            "[::1]",
            "192.168.1.1",
            "0300.0250.257",
        ] {
            assert_eq!(
                faults(name, frame, &[], &clean),
                [],
                "{:?}",
                frame.text(name)
            );
        }
    }
}

/// A part of the sweep: the sequences, every ASCII character, one in 11 of the others below U+3100
/// that are not letters or digits, one in 997 of all, and the signs people write.
#[test]
fn no_reading_is_missed_and_no_piece_is_clean() {
    let some = ('\u{0}'..=char::MAX)
        .filter(|&c| {
            let one_in = |n: u32| u32::from(c).is_multiple_of(n);
            c.is_ascii()
                || HIDDEN_DOTS.contains(&c)
                || "\u{FF0D}\u{FF3F}\u{2122}\u{2121}\u{2116}\u{2033}\u{2064}\u{AD}\u{200B}\u{2460}"
                    .contains(c)
                || c < '\u{3100}' && !c.is_alphanumeric() && one_in(11)
                || one_in(997)
        })
        .map(String::from);
    let units: Vec<String> = sequences().chain(some).collect();
    assert_none(&sweep(&units, 6));
}

/// The whole sweep: every character a host can hold. Run in release by `core.yml`.
#[test]
#[ignore = "every Unicode character: run in release"]
fn no_reading_is_missed_and_no_piece_is_clean_for_every_character() {
    let frames = std::env::var("ORACLE_FRAMES").map_or(8, |n| n.parse().expect("a number"));
    let units: Vec<String> = sequences()
        .chain(
            ('\u{0}'..=char::MAX)
                .filter(|&c| is_swept(c))
                .map(String::from),
        )
        .collect();
    let threads = std::thread::available_parallelism().map_or(1, usize::from);
    let mut all = Counts::new();
    std::thread::scope(|scope| {
        // Interleaved, so that each thread gets its share of each kind of character.
        let parts: Vec<_> = (0..threads)
            .map(|t| {
                let part: Vec<String> = units.iter().skip(t).step_by(threads).cloned().collect();
                scope.spawn(move || sweep(&part, frames))
            })
            .collect();
        for part in parts {
            for (key, (n, example)) in part.join().expect("a part of the sweep") {
                all.entry(key).or_insert_with(|| (0, example)).0 += n;
            }
        }
    });
    assert_none(&all);
}

/// Names with two odd characters at once, each anywhere in the name, `count` of them.
fn two_characters(units: &[String], count: usize, seed: usize) -> Vec<String> {
    let clean = lists([]);
    let psl = clean.psl().expect("the PSL loads");
    let mut state = 0x9E37_79B9_7F4A_7C15_u64 ^ seed as u64;
    let mut pick = |below: usize| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state >> 16) as usize % below
    };
    let mut found = Vec::new();
    for _ in 0..count {
        let mut name = ["phish.test", "acceso.phish.test", "phish.invalid"][pick(3)].to_string();
        for _ in 0..2 {
            let at = loop {
                let at = pick(name.len());
                if name.is_char_boundary(at) {
                    break at;
                }
            };
            let unit = &units[pick(units.len())];
            // Now and then instead of the character there.
            let len = name[at..].chars().next().map_or(0, char::len_utf8);
            let end = if pick(3) == 0 { at + len } else { at };
            name.replace_range(at..end, unit);
        }
        // Two dots in a row, or one at an end, may be the end of a sentence.
        let bare: String = name.chars().filter(|c| !"\t\n\r".contains(*c)).collect();
        let dots = ['.', '\u{3002}', '\u{FF0E}', '\u{FF61}'];
        let plain = bare
            .replace(['\u{2024}', '\u{FE52}'], ".")
            .replace(dots, ".");
        if plain.contains("..")
            || bare.starts_with(dots)
            || bare.ends_with(dots)
            || bare.contains([' ', '/', '?', '#'])
        {
            continue;
        }
        let frame = Frame::nth(pick(Frame::COUNT));
        let host = host_of(&name, frame, psl);
        // Its own entry, and the one of the same name with or without `www.`.
        let pair = host.as_deref().and_then(www_pair_of);
        let entries = host.iter().chain(&pair);
        let listed = entries.map(|h| lists([(h.as_str(), MatchKind::Exact)]));
        let listed: Vec<CheckLists> = listed.collect();
        let listed: Vec<&CheckLists> = listed.iter().collect();
        for fault in faults(&name, frame, &listed, &clean) {
            found.push(format!("{fault:?} {:?}", frame.text(&name)));
        }
    }
    found
}

fn assert_no_faults(found: &[String]) {
    let shown = found.iter().take(60).cloned().collect::<Vec<_>>();
    assert!(found.is_empty(), "{}\n{}", found.len(), shown.join("\n"));
}

/// The characters of the pairs: every sequence and the signs that are no letter, one in `one_in`.
fn odd_units(one_in: u32) -> Vec<String> {
    let odd = ('\u{80}'..=char::MAX)
        .filter(|&c| !c.is_alphanumeric() && u32::from(c).is_multiple_of(one_in) && is_swept(c));
    let letters = "\u{F1}\u{E9}\u{44F}\u{770B}\u{2160}\u{FF50}\u{1D429}\u{212A}".chars();
    sequences()
        .chain(odd.chain(letters).map(String::from))
        .chain(["%zi", "%", "%%", "%.%", "%4", "\t", "\n", "\r"].map(String::from))
        .collect()
}

#[test]
fn no_reading_is_missed_with_two_odd_characters() {
    assert_no_faults(&two_characters(&odd_units(7), 5_000, 1));
}

/// Many more of them (`ORACLE_PAIRS` in each of four threads). Run in release by `core.yml`.
#[test]
#[ignore = "many pairs: run in release"]
fn no_reading_is_missed_with_two_odd_characters_many() {
    let units = odd_units(1);
    let pairs = std::env::var("ORACLE_PAIRS").map_or(100_000, |n| n.parse().expect("a number"));
    let found = std::thread::scope(|scope| {
        let units = &units;
        let parts: Vec<_> = (0..4)
            .map(|t| scope.spawn(move || two_characters(units, pairs, 100 + t)))
            .collect();
        let mut found = Vec::new();
        for part in parts {
            found.extend(part.join().expect("a part of the pairs"));
        }
        found
    });
    assert_no_faults(&found);
}

/// Names split by symbols, by a change of script, by escapes and by line breaks at once, most of
/// them found by the fuzz targets, which make the same check, in every frame.
#[test]
fn no_reading_is_missed_about_mixed_names() {
    let clean = lists([]);
    let psl = clean.psl().expect("the PSL loads");
    let mut found = Vec::new();
    for name in [
        "ph\u{AB}i.\u{70B}.ish.test",
        "ph\u{AB}iwww.\u{70B}.ish.test",
        "ph%33\u{3C27}ish.test",
        "ph%2E\u{2F8B}ish.test",
        "ph\u{1F449}c\u{600B}es.ish.test",
        "ph\u{600B}es.\u{1F449}ish.test",
        "ph\u{1F449}ish\u{600B}es\u{27D1}ish.test",
        "ph.%69sh\u{200B}%2Etest",
        "%70%68\u{FE52}test",
        "50%25off.test",
        "exa%20mple.%70hish.test",
        "%70h\u{FF0D}ish.test",
        "ph\u{FF0D}i\nsh.test",
        "ph%69\tsh.te\r\nst",
        "i\u{2764}\nmal.test",
        "ph%zish.test",
        "ph%deish.test",
        "acceso.\u{33C2}\u{1F405}hish.test",
        "ph\u{2488}\u{1F405}ish.test",
        "ph\u{2024}\u{1F405}ish.test",
        "ph%%ish.test",
        "ph%.%%ish.test",
        "ph%2\u{2122}.test",
        "50%off.ph%zish.test",
        "ple",
        "0x7f.1",
    ] {
        for frame in (0..Frame::COUNT).map(Frame::nth) {
            let host = host_of(name, frame, psl);
            let listed = host.map(|h| lists([(h.as_str(), MatchKind::Exact)]));
            let listed: Vec<&CheckLists> = listed.iter().collect();
            for fault in faults(name, frame, &listed, &clean) {
                found.push(format!("{fault:?} {:?}", frame.text(name)));
            }
        }
        assert_agrees(name);
    }
    assert_no_faults(&found);
}

// --- The host that a browser opens for an address inside a link ----------------------------------

/// `text` with its `%XX` read once.
fn read_once(text: &str) -> String {
    let mut out = Vec::new();
    let mut bytes = text.as_bytes();
    while let Some((&first, rest)) = bytes.split_first() {
        let code = rest.get(..2).filter(|_| first == b'%');
        let code = code.and_then(|code| std::str::from_utf8(code).ok());
        let code = code.and_then(|code| u8::from_str_radix(code, 16).ok());
        out.push(code.unwrap_or(first));
        bytes = if code.is_some() { &rest[2..] } else { rest };
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// What `value` may say to the page that has it, read up to three times: each time a `+` is a sign, or a blank as
/// in a form. A page reads its query like that, and may read its fragment too.
fn readings_of(value: &str) -> BTreeSet<String> {
    let mut all = BTreeSet::new();
    let mut last = vec![value.to_string()];
    for _ in 0..3 {
        let next = last
            .iter()
            .flat_map(|text| [text.clone(), text.replace('+', " ")]);
        last = next.map(|text| read_once(&text)).collect();
        all.extend(last.iter().cloned());
    }
    all
}

/// The host, as written, that a browser opens for `text`, if it is a whole address: the blanks around it and the
/// breaks in it are dropped, and the host is after the last `@`.
fn opened_by(text: &str) -> Option<String> {
    let text = text.trim_matches(|c| c <= ' ').replace(is_a_break, "");
    let authority = authority_of(&text)?;
    let host = authority.rsplit('@').next()?;
    let port = host.rfind(':').filter(|at| !host[*at..].contains(']'));
    let (host, port) = host.split_at(port.unwrap_or(host.len()));
    let is_port = port.chars().skip(1).all(|c| c.is_ascii_digit());
    // With one slash or none only a name that can be read is an address.
    let is_name = |host: &str| {
        let host = parse_host(host);
        host.is_ok_and(|host| host.ascii.trim_end_matches('.').ends_with(".test"))
    };
    (is_port && (text.contains("//") || is_name(host))).then(|| host.to_string())
}

/// What is between the `//` of an address and the next sign that ends it. The page is `https`, so is one with no
/// scheme.
fn authority_of(text: &str) -> Option<&str> {
    let heads = [
        "https://", "http://", "//", "https:/", "http:/", "https:", "http:",
    ];
    let rest = heads.iter().find_map(|head| text.strip_prefix(head))?;
    rest.split(['/', '\\', '?', '#']).next()
}

fn is_a_break(c: char) -> bool {
    matches!(c, '\t' | '\n' | '\r')
}

/// A complete report about `link` does not say the host that opens for `value`, the one that `link` has inside. Only
/// a host that somebody can have is asked: an IP address, or a name under a suffix of the list; also one that the
/// check cannot read, if it only has a sign below that name.
fn hidden_host(link: &str, value: &str, report: &CheckReport) -> Option<String> {
    if !report.complete() {
        return None;
    }
    let known = |host: &str| {
        let host = parse_host(host).ok()?;
        let has_suffix = host.ascii.trim_end_matches('.').ends_with(".test");
        (host.kind != HostKind::Domain || has_suffix).then_some(host.ascii)
    };
    let is_said = |host: &String| {
        let mut items = report.items.iter();
        items.any(|item| item.text != link && item.host.as_ref() == Some(host))
    };
    // Who makes links of a text ends one at the first blank, and leaves out the signs after the name.
    let up_to_a_blank = |text: &String| {
        let text = text.trim_start_matches(|c| c <= ' ' || c == '+');
        let word = text
            .split([' ', '+', '\t', '\n', '\r'])
            .next()
            .unwrap_or_default();
        word.trim_end_matches(['!', ')', '"']).to_string()
    };
    let readings = readings_of(value);
    let words: Vec<String> = readings.iter().map(up_to_a_blank).collect();
    readings.iter().chain(&words).find_map(|text| {
        let host = opened_by(text)?;
        let Some(ascii) = known(&host) else {
            // No host has a blank, a bracket or an `@` that is escaped.
            if host.contains([' ', '[', ']', '%']) {
                return None;
            }
            let below = host.split_once('.').and_then(|(_, name)| known(name));
            let is_name = below.is_some_and(|name| name.trim_end_matches('.').ends_with(".test"));
            return is_name.then_some(host);
        };
        (!is_said(&ascii)).then_some(ascii)
    })
}

/// `count` addresses inside a link, in its query, in its fragment and after a `/`, made of a scheme, a site, what may be between it and
/// another host, that host, and blanks at the end, escaped one to three times. Gives the hosts that open and that a complete report hides.
fn hosts_inside_a_link(count: usize, seed: u64) -> Vec<String> {
    const SITES: [&str; 5] = ["", "b.test", "www.b.test", "1.2.3.5", "tienda"];
    const BETWEEN: [&str; 16] = [
        "+@",
        "%20@",
        "+ana%40",
        "%20Pedidos%3A%20ana@",
        "%2B@",
        "%2Cana@",
        "%0Aana%40",
        "%2F@",
        "%2540",
        ":80@",
        "%0A",
        "%F0%9F%91%9F",
        "%F0%9F%91%9F.",
        ",",
        "+hola+",
        "+con+tu+",
    ];
    const HOSTS: [&str; 10] = [
        "c.test",
        "www.c.test",
        "c.test.",
        "1.2.3.4",
        "1.2.3.4:8080",
        "[2001:db8::1]",
        "0x7f.1",
        "c%2Bx.d.test",
        "%C3%B1u.test",
        "x.c.test%0Awww.d.test",
    ];
    const ENDS: [&str; 17] = [
        "",
        "+",
        "+++",
        "+%20",
        "%20+",
        "%2B",
        "%20",
        "+%23hola",
        "%01+",
        "%C2%AD+",
        "%E2%80%8B+",
        ":+",
        ".+",
        "%20Mira",
        "%21%20Mira",
        "+Mira+esto",
        "%22%29",
    ];
    // An address with no scheme is one only just after a `=`.
    const HEADS: [&str; 5] = [
        "https%3A%2F%2F",
        "http%3A%2F%2F",
        "https%3A%2F",
        "http%3A",
        "%2F%2F",
    ];
    const PLACES: [&str; 11] = [
        "r?u=",
        "r?x=1&u=",
        "r#u=",
        "r#",
        "",
        "r/",
        "r?x&",
        "r?u=Mira+",
        "r#Mira%20",
        "r%3Fu%3D",
        "r%2F",
    ];
    let clean = lists([]);
    let mut state = seed;
    let mut pick = |below: usize| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state >> 16) as usize % below
    };
    let mut found = Vec::new();
    for _ in 0..count {
        let mut value = SITES[pick(SITES.len())].to_string();
        for _ in 0..pick(3) {
            value += BETWEEN[pick(BETWEEN.len())];
            value += HOSTS[pick(HOSTS.len())];
        }
        let place = PLACES[pick(PLACES.len())];
        let heads = if place.ends_with('=') { 5 } else { 4 };
        value = format!("{}{value}{}", HEADS[pick(heads)], ENDS[pick(ENDS.len())]);
        for _ in 0..pick(3) {
            value = value.replace('%', "%25").replace('+', "%2B");
        }
        let link = format!("https://banco.test/{place}{value}");
        let as_code = check_qr(
            &clean,
            &link,
            Instant::now() + Duration::from_secs(600),
            &CheckLimits::default(),
        );
        // A reader of a code may end the link at the break.
        let with_a_line = check_qr(
            &clean,
            &format!("{link}\nGracias"),
            Instant::now() + Duration::from_secs(600),
            &CheckLimits::default(),
        );
        let codes = [as_code, with_a_line].map(|report| report.expect("a short code"));
        for report in std::iter::once(check(&clean, &link)).chain(codes) {
            if let Some(host) = hidden_host(&link, &value, &report) {
                found.push(format!("{host} in {link:?}"));
            }
        }
    }
    found
}

#[test]
fn no_complete_report_hides_a_host_inside_a_link() {
    assert_no_faults(&hosts_inside_a_link(5_000, 20_261_225));
}
