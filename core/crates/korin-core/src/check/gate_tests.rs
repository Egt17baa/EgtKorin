// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
//! What ties the gate to the rest of the check. Two tests judge it: every plain way to write a
//! listed name gives «Peligro» ([`plain_shapes_of_a_listed_name`]), and no character glued to one
//! gives a good complete result ([`characters_glued_to_a_listed_name`]).

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use super::*;
use crate::check::{
    CheckLimits, CheckLists, CheckListsInput, CheckReport, Level, ListInput, check_qr, check_text,
};
use crate::filter::{DomainSet, MatchKind};

pub(in crate::check) fn lists(listed: &[&str], kind: MatchKind) -> CheckLists {
    lists_without(listed, kind, &[])
}

/// [`lists`] with some names that are never blocked.
pub(in crate::check) fn lists_without(
    listed: &[&str],
    kind: MatchKind,
    never: &[&str],
) -> CheckLists {
    let listed: Vec<_> = listed.iter().map(|name| (*name, kind)).collect();
    lists_of(&listed, &[], never)
}

/// The lists with these entries of phishing and of malware, and the names that are never blocked.
pub(in crate::check) fn lists_of(
    phishing: &[(&str, MatchKind)],
    malware: &[(&str, MatchKind)],
    never: &[&str],
) -> CheckLists {
    let kfl = |names: &[(&str, MatchKind)]| {
        DomainSet::build_with_key(
            [7; 16],
            names.iter().map(|(n, kind)| (n.to_string(), *kind)),
        )
        .to_bytes()
        .expect("serialises")
    };
    let empty = kfl(&[]);
    let lists = CheckLists::load(CheckListsInput {
        phishing: ListInput::Bytes(&kfl(phishing)),
        malware: ListInput::Bytes(&kfl(malware)),
        shorteners: ListInput::Bytes(&empty),
        hosting: ListInput::Bytes(&empty),
        psl: ListInput::Bytes(b"KPS1\nco.uk\ncom\nes\nexample\ntest\nuk\n"),
        brands: ListInput::Bytes(br#"{"version":1,"brands":[{"id":"ejemplo","tokens":["ejemplo"],"domains":["ejemplo.test"]}]}"#),
        params: ListInput::Bytes(b"utm_*\n"),
        allow: Vec::new(),
        never_block: never.iter().map(|name| name.to_string()).collect(),
    });
    assert!(lists.missing().is_empty(), "every list loads");
    lists
}

const LINK_BYTES: usize = 4096;

pub(in crate::check) fn later() -> Instant {
    Instant::now() + Duration::from_secs(3600)
}

pub(in crate::check) fn pasted(lists: &CheckLists, text: &str) -> CheckReport {
    check_text(lists, text, later(), &CheckLimits::default())
}

pub(in crate::check) fn qr(lists: &CheckLists, payload: &str) -> CheckReport {
    check_qr(lists, payload, later(), &CheckLimits::default()).expect("a short code")
}

fn is_plain_text(text: &str) -> bool {
    Gate::of(text, LINK_BYTES, &mut Clock::endless())
        .odd
        .is_empty()
}

/// Runs `work` over `items`, shared by the processors.
pub(in crate::check) fn in_parallel<T: Sync>(items: &[T], work: impl Fn(&T) + Sync) {
    let next = AtomicUsize::new(0);
    let threads = std::thread::available_parallelism().map_or(1, usize::from);
    std::thread::scope(|scope| {
        for _ in 0..threads {
            scope.spawn(|| {
                while let Some(item) = items.get(next.fetch_add(1, Ordering::Relaxed)) {
                    work(item);
                }
            });
        }
    });
}

// --- Every plain shape of a listed name gives «Peligro» -----------------------------------------

/// Three signs or more in a row, as people write them, and each sign of `signs` four times.
fn many(signs: &str) -> Vec<String> {
    let mut out: Vec<String> = signs
        .chars()
        .map(|sign| sign.to_string().repeat(4))
        .collect();
    let written = [
        "!!!",
        "?!\u{2026}",
        "\u{2026}?!",
        "...!",
        "\").,",
        ")))",
        "*\").",
        "((\u{AB}",
        "***",
        "\u{BF}\u{A1}\"",
        "---",
        "\u{A1}\u{A1}\u{A1}",
        "(\"'",
        "\u{2026}\u{2014}(",
        ":\u{2014}\u{201D}",
        "..\"",
    ];
    let fits = |text: &&&str| text.chars().all(|c| signs.contains(c));
    out.extend(written.iter().filter(fits).map(|text| text.to_string()));
    out
}

/// Nothing, each sign of `signs`, and with `pairs` each two of them.
fn edges(signs: &str, pairs: bool) -> Vec<String> {
    let one = signs.chars().map(String::from);
    let two = signs
        .chars()
        .flat_map(|a| signs.chars().map(move |b| format!("{a}{b}")));
    let two = two.filter(|_| pairs);
    std::iter::once(String::new())
        .chain(one)
        .chain(two)
        .collect()
}

/// The plain ways to write the address of `name`, without its edges. The last ones of each list
/// are the runs of dots, which only an address without a scheme has beside it.
fn shapes(name: &str) -> Vec<String> {
    let mut out = Vec::new();
    for scheme in ["", "https://", "http://", "HttpS://"] {
        for user in ["", "ana@", "Ana.b_c+d-1@", "_@"] {
            for port in ["", ":8080"] {
                for path in ["", "/", "/a_b/..%20?c=1", "?x=1", "#x"] {
                    let address = format!("{scheme}{user}{name}{port}{path}");
                    for before in ["hola...", "\u{2026}", "¡Ojo!..", "5\u{2026}.", "www.a.b.."] {
                        out.push(format!("{before}{address}"));
                    }
                    if path.is_empty() {
                        for after in ["...hola", "\u{2026}hola", "..5,3", "...www"] {
                            out.push(format!("{address}{after}"));
                        }
                    }
                    out.push(address);
                }
            }
        }
    }
    out.retain(|shape| is_plain_text(shape));
    out
}

/// How many of them the gate takes: with fewer, the first test would judge less and still pass.
#[test]
fn the_first_test_judges_enough_shapes() {
    let count = |name| shapes(name).len();
    assert_eq!(count("phish.test"), 832);
    assert_eq!(count("www.phish.test"), 824);
    assert_eq!(count("a-1.\u{F1}.PHISH.Test"), 832);
}

/// Checks each of `shapes` between each of `opens` and `closes`, in a few texts; returns how many
/// texts there were and the ones that are plain and not «Peligro».
fn judge(
    lists: &CheckLists,
    shapes: &[String],
    opens: &[String],
    closes: &[String],
) -> (usize, Vec<String>) {
    let count = AtomicUsize::new(0);
    let missed = std::sync::Mutex::new(Vec::new());
    let cases: Vec<(&String, &String)> = shapes
        .iter()
        .flat_map(|shape| opens.iter().map(move |open| (shape, open)))
        .collect();
    in_parallel(&cases, |(shape, open)| {
        for (n, close) in closes.iter().enumerate() {
            let stretch = format!("{open}{shape}{close}");
            assert!(is_plain_text(&stretch), "{stretch:?} is a plain shape");
            let text = match n % 3 {
                0 => stretch,
                1 => format!("Entra en {stretch} hoy"),
                _ => format!("Hola\n{stretch}\nGracias."),
            };
            for (how, report) in [("pasted", pasted(lists, &text)), ("QR", qr(lists, &text))] {
                count.fetch_add(1, Ordering::Relaxed);
                if report.level != Level::Danger {
                    let row = format!("{how} {text:?}: {:?}, {}", report.level, report.complete());
                    missed.lock().expect("no panic").push(row);
                }
            }
        }
    });
    (count.into_inner(), missed.into_inner().expect("no panic"))
}

/// The first test of the gate. With `whole`, every pair of signs at each end.
fn plain_shapes_of_a_listed_name(whole: bool) {
    let exact = lists(&["phish.test"], MatchKind::Exact);
    let suffix = lists(&["phish.test"], MatchKind::Suffix);
    let (opens, closes) = (edges(OPEN, false), edges(CLOSE, false));
    let mut total = 0;
    let mut missed = Vec::new();
    let mut add = |(count, rows): (usize, Vec<String>)| {
        total += count;
        missed.extend(rows);
    };
    // Every shape, with one sign at each end.
    let step = if whole { 1 } else { 13 };
    let some = |shapes: Vec<String>| -> Vec<String> { shapes.into_iter().step_by(step).collect() };
    add(judge(&exact, &some(shapes("phish.test")), &opens, &closes));
    add(judge(
        &suffix,
        &some(shapes("www.phish.test")),
        &opens,
        &closes,
    ));
    add(judge(
        &suffix,
        &some(shapes("a-1.\u{F1}.PHISH.Test")),
        &opens,
        &closes,
    ));
    // The barest ones, with two signs at each end.
    let bare = [
        "phish.test",
        "https://phish.test",
        "ana@phish.test",
        "phish.test/a",
    ];
    let bare = bare.map(String::from);
    let two =
        |signs, step| -> Vec<String> { edges(signs, true).into_iter().step_by(step).collect() };
    let step = if whole { 1 } else { 9 };
    add(judge(&exact, &bare, &two(OPEN, step), &two(CLOSE, step)));
    // With three or more.
    add(judge(&exact, &bare, &many(OPEN), &edges(CLOSE, false)));
    add(judge(&exact, &bare, &edges(OPEN, false), &many(CLOSE)));
    add(judge(&exact, &bare, &many(OPEN), &many(CLOSE)));
    // After a word and a colon.
    let words = [
        "http",
        "https",
        "ftp",
        "mailto",
        "tel",
        "javascript",
        "data",
        "file",
        "Web",
        "tel\u{E9}fono",
        "a",
        "intent",
        "geo",
        "HTTPS",
        "www",
    ];
    let shapes: Vec<String> = words
        .iter()
        .flat_map(|word| {
            shapes("phish.test")
                .into_iter()
                .step_by(step)
                .map(move |shape| format!("{word}:{shape}"))
        })
        .filter(|shape| is_plain_text(shape))
        .collect();
    add(judge(
        &suffix,
        &shapes,
        &edges("(\u{BF}\"", false),
        &edges(".\",", false),
    ));
    // Every letter, in every place of a name.
    for letter in LETTERS.chars().step_by(if whole { 1 } else { 5 }) {
        for name in [
            format!("{letter}phish.test"),
            format!("ph{letter}ish.test"),
            format!("phish{letter}.test"),
            format!("a.{letter}.phish.test"),
            format!("phish.t{letter}st"),
            format!("{letter}.{letter}"),
        ] {
            let host = crate::check::parse_host(&name).expect("a name").ascii;
            let listed = lists(&[&host], MatchKind::Exact);
            let shapes = [
                name.clone(),
                format!("https://{name}"),
                format!("ana@{name}/a"),
            ];
            add(judge(
                &listed,
                &shapes,
                &edges("(", false),
                &edges(",", false),
            ));
        }
    }
    let host = "phish.xn--p1ai";
    let shapes = [
        host.to_string(),
        format!("https://{host}"),
        format!("ana@{host}"),
    ];
    add(judge(
        &lists(&[host], MatchKind::Exact),
        &shapes,
        &opens,
        &closes,
    ));
    println!(
        "plain shapes of a listed name: {total} checks, {} missed",
        missed.len()
    );
    let shown = missed
        .iter()
        .take(40)
        .cloned()
        .collect::<Vec<_>>()
        .join("\n");
    assert!(missed.is_empty(), "{} of {total}\n{shown}", missed.len());
}

#[test]
fn a_plain_shape_of_a_listed_name_is_danger() {
    plain_shapes_of_a_listed_name(false);
}

#[test]
#[ignore = "every pair of signs: run in release"]
fn every_plain_shape_of_a_listed_name_is_danger() {
    plain_shapes_of_a_listed_name(true);
}

// --- No character glued to a listed name gives a good complete result ---------------------------

/// A character that makes another name when it is glued to one. Written apart from the gate.
fn is_plain_name_character(c: char) -> bool {
    let lower = "\u{E1}\u{E0}\u{E2}\u{E3}\u{E4}\u{E5}\u{E6}\u{E7}\u{E9}\u{E8}\u{EA}\u{EB}\u{ED}\u{EC}\u{EE}\
        \u{EF}\u{F1}\u{F3}\u{F2}\u{F4}\u{F5}\u{F6}\u{F8}\u{153}\u{FA}\u{F9}\u{FB}\u{FC}\u{FD}\u{FF}";
    // Not the signs that are another way to write a letter: U+212B.
    let is_letter = c < '\u{180}' && c.to_lowercase().any(|c| lower.contains(c));
    c.is_ascii_alphanumeric() || is_letter
}

/// `phish.test` with `c` beside it: before and after, both, bare, in a link, in an e-mail address
/// and in the middle of a message.
fn glued(c: char) -> [String; 10] {
    [
        format!("{c}phish.test"),
        format!("phish.test{c}"),
        format!("{c}phish.test{c}"),
        format!("Entra en {c}phish.test hoy"),
        format!("Entra en phish.test{c} hoy"),
        format!("https://{c}phish.test"),
        format!("https://phish.test{c}"),
        format!("{c}https://phish.test{c}"),
        format!("ana@phish.test{c}"),
        format!("{c}ana@phish.test{c} hoy"),
    ]
}

pub(in crate::check) fn is_good(report: &CheckReport) -> bool {
    report.complete() && report.level != Level::Danger
}

/// The second test of the gate, over `characters`.
fn characters_glued_to_a_listed_name(characters: &[char]) {
    let listed = lists(&["phish.test"], MatchKind::Exact);
    let counts = std::sync::Mutex::new((BTreeMap::<&str, usize>::new(), Vec::new()));
    in_parallel(characters, |&c| {
        if is_plain_name_character(c) {
            *counts
                .lock()
                .expect("no panic")
                .0
                .entry("letters and digits, not judged")
                .or_default() += 1;
            return;
        }
        for text in glued(c) {
            for (how, report) in [
                ("pasted", pasted(&listed, &text)),
                ("QR", qr(&listed, &text)),
            ] {
                let class = match (report.level, report.complete()) {
                    (_, true) if is_good(&report) => "good",
                    (Level::Danger, true) => "danger, plain",
                    (Level::Danger, false) => "danger, not complete",
                    _ => "not complete",
                };
                let mut counts = counts.lock().expect("no panic");
                *counts.0.entry(class).or_default() += 1;
                if is_good(&report) {
                    counts.1.push(format!(
                        "U+{:04X} {how} {text:?}: {:?}",
                        u32::from(c),
                        report.level
                    ));
                }
            }
        }
    });
    let (counts, good) = counts.into_inner().expect("no panic");
    println!(
        "glued to a listed name: {} characters, {counts:?}",
        characters.len()
    );
    let shown = good.iter().take(40).cloned().collect::<Vec<_>>().join("\n");
    assert!(good.is_empty(), "{} good results\n{shown}", good.len());
}

#[test]
fn no_character_glued_to_a_listed_name_gives_a_good_result() {
    let some: Vec<char> = ('\0'..=char::MAX)
        .filter(|&c| {
            c < '\u{250}' || u32::from(c).is_multiple_of(if c < '\u{3300}' { 13 } else { 997 })
        })
        .collect();
    characters_glued_to_a_listed_name(&some);
}

/// Every code point, assigned or not.
#[test]
#[ignore = "every code point: run in release"]
fn no_code_point_glued_to_a_listed_name_gives_a_good_result() {
    characters_glued_to_a_listed_name(&('\0'..=char::MAX).collect::<Vec<_>>());
}

// --- The lists of the gate ----------------------------------------------------------------------

#[test]
fn every_letter_is_one_letter_for_the_standard() {
    for c in LETTERS.chars() {
        let (read, result) = idna::domain_to_unicode(&c.to_string());
        let lower: String = c.to_lowercase().collect();
        assert!(
            result.is_ok() && read == lower && lower.chars().count() == 1,
            "{c}: {read:?}"
        );
        assert!(is_plain_name_character(c), "{c}");
    }
}

/// What the Standard's table says. `scripts/test_gate_dots.py` asks NFKC.
#[test]
fn every_code_point_that_the_standard_reads_as_a_dot_is_listed() {
    let mut read = String::new();
    for c in '\0'..=char::MAX {
        let (mapped, _) = idna::domain_to_unicode(&format!("a{c}b"));
        if mapped.contains('.') {
            read.push(c);
        }
        let listed = ONLY_DOTS.contains(c) || TEXT_WITH_A_DOT.contains(c);
        assert!(
            listed || !mapped.contains('.'),
            "U+{:04X}: {mapped:?}",
            u32::from(c)
        );
    }
    assert_eq!(read, ".\u{3002}\u{FF0E}\u{FF61}");
}

// --- What is plain ------------------------------------------------------------------------------

/// Texts written plainly, none with an address that is listed.
pub(in crate::check) const PLAIN: &[&str] = &[
    "",
    "Hola.",
    "1.250,00",
    "1.250,00\u{20AC}",
    "12.30",
    "22.12.2026",
    "600.111.222",
    "14.0.1",
    "hola...que",
    "hola\u{2026}que",
    "...y",
    "\u{A1}Ojo!...mira.esto",
    "p.ej.",
    "(p.ej.)",
    "S.A.",
    "S.L.U.",
    "ma\u{F1}ana.Te",
    "1234.Gracias",
    "factura.pdf",
    "foto-1.jpg",
    "informe.v2.docx",
    "ana.garcia+x@correo.test",
    "<ana_b@correo.test>",
    "https://tienda.test/a?b=%C3%A9#c",
    "Https://tienda.test",
    "www.tienda.test",
    "tienda.test:8080/x",
    "\u{AB}tienda.test\u{BB}",
    "*tienda.test*",
    "\u{2014}tienda.test\u{2014},",
    "\u{BF}tienda.test?",
    "https://tienda.test...",
    "192.168.1.1",
    "(192.168.1.1),",
    "Web:192.168.1.1",
    "http://192.168.1.1/a",
    "https://ana@192.168.1.1:80",
    "1.2.3/4",
    "12.30.14/22.12.2026",
    "14.0.1.2-beta",
    "https://localhost",
    "phish.xn--p1ai",
    "50%de",
    "\u{1F449}",
    "\u{8C22}\u{8C22}\u{3002}",
    "24/12/2026",
    "tienda.test/a..b",
    "_hola_",
    "\u{2764}...hola",
    // Every dot has a digit after it.
    "12.30h",
    "v1.2",
    "(12.5%)",
    "$1.250,50",
    "1.5/2.5",
    "9.30-14.00",
    "+34.600.111.222",
    "Total:1.250\u{20AC}",
    "2.5kg...3.5kg",
    "1.5\u{BA}",
    // An ordinal.
    "3.\u{BA}",
    "(1.\u{AA}),",
    "M.\u{AA}",
    // A word and a colon.
    "Web:tienda.test",
    "Tel\u{E9}fono:https://tienda.test/a",
    "mailto:ana@tienda.test",
    "Hora:12.30",
];

#[test]
fn what_is_plain() {
    for text in PLAIN {
        assert!(is_plain_text(text), "{text:?}");
    }
}

#[test]
fn what_is_not_plain() {
    for text in [
        "_tienda.test_",
        "tienda.test_",
        "-tienda.test",
        "tienda.test-",
        "tienda-.test",
        "tien_da.test",
        "1\u{FE0F}\u{20E3}tienda.test",
        "\u{2776}tienda.test",
        "tienda.test\u{1F170}",
        "\u{2BC}tienda.test\u{2BC}",
        "\u{1F449}tienda.test",
        "tienda.test\u{2122}",
        "https://i\u{2764}mal.test",
        "https://i\u{AB}mal.test",
        "ph%73ish.test",
        "phish%2Etest",
        "phish%E3%80%82test",
        "\u{2488}test",
        "tienda\u{3002}test",
        "tienda\u{2024}test",
        "\u{43C}\u{430}\u{433}.test",
        "Info/https://tienda.test",
        "Oferta/tienda.test",
        "1.250/tienda.test",
        "a%2Ecom/1.5",
        "1%2E5",
        "1.5x@2",
        "x://1.5",
        "https://1.5h",
        "3.\u{BA}a",
        "3.\u{BA}.test",
        "a.b.\u{BA}",
        "phish.test1",
        "Web2:tienda.test",
        "a:b:tienda.test",
        "Web: tienda.test:x",
        "a.test,b.test",
        "ftp://tienda.test",
        "market://details?id=com.app",
        "https://",
        "https:///tienda.test",
        "https://a.test/https://b.test",
        // An address with something more than its four numbers.
        "192.168.1.1/a",
        "192.168.1.1:8080",
        "192.168.1.1:8080/a",
        "192.168.1.1?a",
        "ana@192.168.1.1",
        "//192.168.1.1/a",
        "(+192.168.1.1/a",
        "0xb9.0x0a.0x14.0x1e/a",
        "0XB9.0X0A.0X14.0X1E:80",
        "1.2.3.4...192.168.1.1/a",
        // The dot is not in the host.
        "a.test@b",
        "a.test@b:80",
        "a.test@b/c.d",
        "a.test?u=https://b.test",
        "https://a:b@c.test",
        "@tienda.test",
        "a@b@c.test",
        "tienda.test:99999",
        "tienda.test:",
        "tienda.test:x/a",
        "https://1.250",
        "https://010.1.1.1",
        "https://1.2.3",
        "https://256.1.1.1",
        "https://a..tienda.test",
        "www...tienda.test",
        "https://a\u{2026}tienda.test",
        "tienda.test./a",
        "a_...tienda.test",
        "caf\u{65}\u{301}.test",
        "\u{130}.test",
        "https://tienda.test\\a",
        // One character that is a figure and a dot, and a letter.
        "\u{2488}a",
        // Signs that are beside a name for a person only.
        "tienda.test%",
        "#tienda.test",
    ] {
        // A colon at the end is one of the signs that may follow an address.
        assert_eq!(is_plain_text(text), text == "tienda.test:", "{text:?}");
    }
    // Longer than a link may be.
    let long = format!("tienda.test/{}", "a".repeat(LINK_BYTES));
    assert!(!is_plain_text(&long) && is_plain_text(&long[..LINK_BYTES]));
}

#[test]
fn the_names_in_a_stretch_that_is_not_plain() {
    let names = |stretch| names_in(stretch).collect::<Vec<_>>();
    assert_eq!(names("1\u{FE0F}\u{20E3}phish.test"), ["phish.test"]);
    assert_eq!(names("_phish.test_-"), ["phish.test"]);
    assert_eq!(
        names("phish.test-Oferta-a"),
        ["phish.test-Oferta-a", "phish.test"]
    );
    assert_eq!(names("https://a..phish.test/b.c"), ["phish.test"]);
    assert_eq!(names("Info/a.test_/b.c://d.test?e.f"), ["a.test", "d.test"]);
    assert_eq!(names("a.b@c_d.test,e.f_@g.test"), ["c_d.test", "g.test"]);
    assert_eq!(names("a_b.test\u{2764}hola"), ["a_b.test"]);
}

/// The doubt of the gate is one of the whole report: the card of another link does not hide it.
#[test]
fn the_doubt_of_the_gate_is_always_in_the_report() {
    let clean = lists(&[], MatchKind::Exact);
    for text in [
        "https://1\u{FE0F}\u{20E3}tienda.test y https://ph%zish.test",
        "https://tienda.test_ y https://ph%zish.test",
        "https://tienda.test- https://[::zz]/",
    ] {
        for report in [pasted(&clean, text), qr(&clean, text)] {
            assert!(!report.complete(), "{text:?}");
            assert_eq!(report.issues, [IssueCode::Unparsable], "{text:?}");
        }
    }
}

/// Every part of the gate that decides alone in some text.
#[test]
fn no_part_of_the_gate_is_idle() {
    let listed = lists(&["phish.test", "xn--andu-fqa.test"], MatchKind::Exact);
    let long = format!("https://tienda.test/{})))", "a".repeat(LINK_BYTES + 2 - 23));
    assert_eq!(long.len(), LINK_BYTES + 2);
    for (text, level, complete) in [
        // The last label has no hyphen.
        ("phish.test-Oferta", Level::Danger, false),
        // Every stretch, and every name in it, is looked up.
        (
            "\u{2776}tienda.test y \u{2776}phish.test",
            Level::Danger,
            false,
        ),
        (
            "www.a.test\u{2776}mail.b.test\u{2776}phish.test",
            Level::Danger,
            false,
        ),
        ("\u{2776}\u{F1}andu.test", Level::Danger, false),
        // The case of `www.`.
        ("WWW.a..phish.test", Level::Danger, false),
        // The signs at the ends count for the length.
        (long.as_str(), Level::Unchecked, false),
        // A port has only digits.
        ("tienda.test:+80", Level::Unchecked, false),
        // A path starts at a `?` too.
        ("tienda.test?x=1", Level::NoMatch, true),
        // A dot alone, or one with its number, is no name.
        ("\u{2488} Abre la puerta", Level::Empty, true),
        // Two dots are a run.
        ("hola..tienda.test", Level::NoMatch, true),
    ] {
        let report = pasted(&listed, text);
        assert_eq!(
            (report.level, report.complete()),
            (level, complete),
            "{text:?}"
        );
    }
}

/// Each way in passes the gate: a name that nothing else doubts is not a good result, and it is
/// «Peligro» when it is listed.
#[test]
fn every_way_in_passes_the_gate() {
    let (clean, listed) = (
        lists(&[], MatchKind::Exact),
        lists(&["phish.test"], MatchKind::Exact),
    );
    let name = "\u{2776}phish.test";
    let codes = [
        name.to_string(),
        format!("https://{name}"),
        format!("MECARD:N:Ana;URL:{name};;"),
        format!("MECARD:N:Ana;NOTE:Entra en {name};;"),
        format!("BEGIN:VCARD\nVERSION:3.0\nFN:Ana\nURL:{name}\nEND:VCARD"),
        format!("SMSTO:600111222:{name}"),
        format!("MECARD:N:Ana;X-WEB:{name};;"),
        format!("mailto:ana@{name}"),
        format!("sms:600111222?x={name}"),
    ];
    let mut ways: Vec<(&str, [CheckReport; 2])> = codes
        .iter()
        .map(|code| (code.as_str(), [qr(&clean, code), qr(&listed, code)]))
        .collect();
    ways.push(("pasted", [pasted(&clean, name), pasted(&listed, name)]));
    for (way, [clean, listed]) in ways {
        assert_eq!(
            (clean.level, clean.complete()),
            (Level::Unchecked, false),
            "{way}"
        );
        assert_eq!(
            (listed.level, listed.complete()),
            (Level::Danger, false),
            "{way}"
        );
    }
}

/// No app opens the name of a network or the label of a place: how they are written is no doubt, but
/// with a listed name in them the check is not complete, and in a password it is said.
#[test]
fn a_value_that_no_app_opens_is_only_looked_up() {
    let clean = lists(&[], MatchKind::Exact);
    let listed = lists(&["phish.test"], MatchKind::Exact);
    let name = "\u{2776}phish.test";
    for code in [
        format!("WIFI:S:{name};T:WPA;P:clave;;"),
        format!("geo:1,2?q={name}"),
    ] {
        assert!(qr(&clean, &code).complete(), "{code}");
        assert_eq!(qr(&listed, &code).level, Level::Unchecked, "{code}");
        let code = code.replace('\u{2776}', "");
        assert_eq!(qr(&listed, &code).level, Level::Danger, "{code}");
    }
    let r = qr(&listed, "WIFI:S:Casa;T:WPA;P:_phish.test_;;");
    assert_eq!(r.issues, [IssueCode::WifiPasswordHoldsAddress], "{r:#?}");
    for (code, complete) in [
        ("WIFI:S:Bar_Pepe_1.er_piso;T:WPA;P:a.b_c;;", true),
        ("geo:1,2?q=1,2(Bar_1.er_piso)", true),
        ("SMSTO:600111222:Bar_1.er_piso", false),
    ] {
        assert_eq!(qr(&clean, code).complete(), complete, "{code}");
    }
}

/// The key that nobody knows, or the line without one, is judged with its value as it is written.
#[test]
fn an_unknown_key_is_judged_as_text() {
    let clean = lists(&[], MatchKind::Exact);
    let card = |line: &str| format!("BEGIN:VCARD\nVERSION:3.0\nFN:Ana\n{line}\nEND:VCARD");
    for (code, complete) in [
        (card("X-ABLabel:Casa"), true),
        (card("item1.X-ABLabel:_$!<HomePage>!$_"), true),
        (card("item1.URL:https://tienda.test"), true),
        (card("LUGAR:tienda.test"), true),
        (card("ORG:Tienda S.L.;Ventas"), true),
        (card("GEO:40.4168;-3.7038"), true),
        (card("NOTE:Tienda S.L.;Ventas"), false),
        (card("X_A:https://tienda.test"), false),
        // The name of an extension is syntax, and its value is judged.
        (card("X-SOCIALPROFILE;TYPE=x:https://tienda.test"), true),
        (card("item1.x-web-2:https://tienda.test"), true),
        (card("X-WEB:https://tienda.test_"), false),
        (card("X-WEB:https://a.test,https://b.test"), false),
        (card("X_-WEB:https://tienda.test"), false),
        (card("X-:https://tienda.test"), false),
        (
            "MECARD:N:Ana;X-WEB:https\\://tienda.test;;".to_string(),
            true,
        ),
        ("MECARD:N:Ana;X-WEB:tienda.test_;;".to_string(), false),
        ("MATMSG:TO:ana@tienda.test;X-A:Hola;;".to_string(), true),
        (
            "sms:600111222?x-a=https%3A%2F%2Ftienda.test".to_string(),
            true,
        ),
        ("sms:600111222?x-a=tienda.test_".to_string(), false),
        // What says which program wrote the card.
        (card("PRODID:-//Ejemplo S.L.//Agenda 1.2//ES"), true),
        (card("PRODID:-//tienda.test_//Agenda_1.2//ES"), true),
        // A picture or a sound.
        (card("PHOTO:data:image/jpeg;base64,/9j/4AAQ+Sk=="), true),
        (card("SOUND:data:audio/x-wav;base64,UklGR/+=\n UklG"), true),
        (card("LOGO:/9j/4AAQ+Sk=="), true),
        (card("PHOTO:data:text/html;base64,PGEg"), false),
        (card("PHOTO:data:image/svg+xml;base64,PHN2"), false),
        (card("PHOTO:data:image/png,a"), false),
        (card("PHOTO:data:image/png;base64,/9j.4"), false),
        (card("PHOTO:https://tienda.test_"), false),
        (card("NOTE:data:image/png;base64,/9j"), false),
        (
            "MECARD:N:Ana;X_A:https\\://tienda.test;;".to_string(),
            false,
        ),
        (
            "sms:600111222?x_a=https%3A%2F%2Ftienda.test".to_string(),
            false,
        ),
        (card("X_WEB.tienda:hola"), false),
        (card("a_b.test:hola"), false),
        (card("a_b.test"), false),
        ("MECARD:N:Ana;WEB:tienda.test;;".to_string(), true),
        ("MECARD:N:Ana;a_b.test:hola;;".to_string(), false),
        ("sms:600111222?body=Hola&a_b.test=1".to_string(), false),
    ] {
        assert_eq!(qr(&clean, &code).complete(), complete, "{code}");
    }
}

/// The names across a break and in a path: the ones the extractor finds are «Peligro», and with the
/// others the check is not complete.
#[test]
fn a_name_across_a_break_or_in_a_path_is_never_missed() {
    let listed = lists(&["phish.test"], MatchKind::Exact);
    for (text, level) in [
        ("banco.test/phi\nsh.test", Level::Danger),
        ("https://banco.test/a?phi\r\nsh.test hoy", Level::Danger),
        ("banco.test/phish.test", Level::Danger),
        ("Web:banco.test#phish.test", Level::Danger),
        ("(banco.test:80/a/b?c=phish.test&d=1)", Level::Danger),
        ("_phish\n.test_", Level::Unchecked),
        ("phish\r\n.test_ hoy", Level::Unchecked),
        ("Hola _phi\tsh.te\nst_ hoy", Level::Unchecked),
        ("p.ej/_phish.test_", Level::Unchecked),
        ("1.2.3.4/_phish.test_", Level::Unchecked),
        ("Web:(banco.test?_phish.test_)", Level::Unchecked),
        ("https://banco.test/_phish.test_", Level::Unchecked),
    ] {
        assert_eq!(pasted(&listed, text).level, level, "{text:?}");
        assert_eq!(qr(&listed, text).level, level, "{text:?}");
    }
}

/// The other reading of a folded line is judged too, whatever names it has.
#[test]
fn a_folded_line_is_judged_with_its_space_too() {
    let clean = lists(&[], MatchKind::Exact);
    let card = |note: &str| format!("BEGIN:VCARD\nFN:Ana\nNOTE:{note}\nEND:VCARD");
    assert!(qr(&clean, &card("https://tienda.test/ax_y.b1")).complete());
    assert!(qr(&clean, &card("https://tienda.test/a\n 1.5")).complete());
    assert!(!qr(&clean, &card("https://tienda.test/a\n x_y.b1")).complete());
}

/// What is before an `@`, or in a path, is no name of the address: it gives no «Peligro», however the
/// address is written.
#[test]
fn a_user_and_a_path_are_no_danger() {
    let listed = lists(&["ana.test"], MatchKind::Exact);
    for text in [
        "ana.test@mi_correo.test",
        "ana.test@mi_correo.test,x+ana.test@correo.test",
        "Correo:ana.test@correo.test",
        "mailto:ana.test@correo.test",
        "\u{2B50}https://tienda.test/perfil/x-ana.test",
        "https://mi_tienda.test/perfil/x-ana.test",
        "\u{2B50}tienda.test?u=x-ana.test",
    ] {
        for report in [pasted(&listed, text), qr(&listed, text)] {
            assert_eq!(
                (report.level, report.complete()),
                (Level::Unchecked, false),
                "{text:?}"
            );
        }
    }
    for text in [
        "\u{2776}ana.test/a@b.test",
        "Info/\u{2776}ana.test",
        "a.test/https://\u{2776}ana.test",
        "correo@ana.test\u{2776}",
        "\u{2776}ana.test\u{2776}@a.test",
    ] {
        assert_eq!(pasted(&listed, text).level, Level::Danger, "{text:?}");
    }
}
