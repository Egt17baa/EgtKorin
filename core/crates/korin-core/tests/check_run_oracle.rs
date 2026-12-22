// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
//! Two readers of one text must agree: what the extractor takes as a name in a text and the host
//! `parse_url` reads there (`support/check_oracle.rs`). The sweep writes every Unicode character
//! and every `%XX` in four positions of a listed name, in five frames, with an exact and with a
//! suffix entry. The whole sweep is `#[ignore]`d and runs in release in `core.yml`; a part of it
//! runs always.

use std::collections::BTreeMap;

use korin_core::check::{CheckLists, parse_host};
use korin_core::filter::MatchKind;

#[path = "support/check_oracle.rs"]
mod check_oracle;
use check_oracle::{Fault, Frame, assert_agrees, faults, lists};

const KPS1: &str = "KPS1\nco.uk\ncom\nes\nexample\ntest\nuk\n";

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
}

const POSITIONS: [Position; 4] = [
    Position::Start,
    Position::Inside,
    Position::Dot,
    Position::Suffix,
];

/// The name written with `unit` at `position`: `phish.test` for the exact entry, a subdomain of it
/// for the suffix entry.
fn written(unit: &str, position: Position, kind: MatchKind) -> String {
    let (start, middle) = match kind {
        MatchKind::Exact => ("ph", "ish"),
        MatchKind::Suffix => ("ac", "ceso.phish"),
    };
    match position {
        Position::Start => format!("{unit}{start}{middle}.test"),
        Position::Inside => format!("{start}{unit}{middle}.test"),
        Position::Dot => format!("{start}{middle}{unit}test"),
        Position::Suffix => format!("{start}{middle}.te{unit}st"),
    }
}

/// What a unit is, for the counts.
fn class(unit: &str) -> &'static str {
    if unit.starts_with('%') && unit.len() == 3 {
        return "escape";
    }
    let probe = format!("a{unit}b");
    let alnum = unit.chars().all(char::is_alphanumeric);
    match parse_host(&probe) {
        Ok(h) if h.unicode == probe && alnum => "letter",
        Ok(h) if h.unicode == probe => "valid symbol",
        Ok(h) if h.unicode == "ab" => "ignored",
        Ok(_) if alnum => "mapped letter",
        Ok(_) => "mapped symbol",
        Err(_) => "rejected alone",
    }
}

type Counts = BTreeMap<(Fault, &'static str, Position, Frame), (usize, String)>;

fn sweep(units: &[String]) -> Counts {
    let entries: Vec<(MatchKind, CheckLists)> = [MatchKind::Exact, MatchKind::Suffix]
        .into_iter()
        .map(|kind| (kind, lists(KPS1, &[("phish.test", kind)])))
        .collect();
    let mut counts = Counts::new();
    for unit in units {
        for position in POSITIONS {
            for (kind, listed) in &entries {
                let is_listed = |host: &str| {
                    host == "phish.test"
                        || (*kind == MatchKind::Suffix && host.ends_with(".phish.test"))
                };
                let run = written(unit, position, *kind);
                for frame in Frame::ALL {
                    for fault in faults(&run, frame, listed, &is_listed, KPS1) {
                        let row = counts
                            .entry((fault, class(unit), position, frame))
                            .or_insert_with(|| (0, frame.text(&run)));
                        row.0 += 1;
                    }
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
    let rows: Vec<String> = counts
        .iter()
        .map(|((fault, class, position, frame), (n, example))| {
            format!("{fault:?} | {class} | {position:?} | {frame:?} | {n} | {example:?}")
        })
        .collect();
    assert!(
        counts.is_empty(),
        "{total} disagreements\n{by_class:#?}\n{}",
        rows.join("\n")
    );
}

/// Every character but tab, line feed and carriage return: a browser removes them from a link, and
/// in a text they separate two words, so the check reads two.
fn characters() -> impl Iterator<Item = char> {
    ('\u{0}'..=char::MAX).filter(|c| !matches!(c, '\t' | '\n' | '\r'))
}

fn escapes() -> impl Iterator<Item = String> {
    (0..=255u8).map(|b| format!("%{b:02X}"))
}

/// Every `%XX` and every ASCII character, one in 11 of the others below U+3100 that are not letters
/// or digits, and one in 997 of all.
#[test]
fn the_extractor_agrees_with_parse_url_about_a_run() {
    let some = characters()
        .filter(|&c| {
            let one_in = |n: u32| u32::from(c) % n == 0;
            c.is_ascii() || c < '\u{3100}' && !c.is_alphanumeric() && one_in(11) || one_in(997)
        })
        .map(String::from);
    let units: Vec<String> = escapes().chain(some).collect();
    assert_none(&sweep(&units));
}

/// The whole sweep. Run in release by `core.yml`.
#[test]
#[ignore = "every Unicode character: run in release"]
fn the_extractor_agrees_with_parse_url_about_every_character() {
    let units: Vec<String> = escapes().chain(characters().map(String::from)).collect();
    let threads = std::thread::available_parallelism().map_or(1, usize::from);
    let mut all = Counts::new();
    std::thread::scope(|scope| {
        // Interleaved, so that each thread gets its share of the assigned characters.
        let parts: Vec<_> = (0..threads)
            .map(|t| {
                let part: Vec<String> = units.iter().skip(t).step_by(threads).cloned().collect();
                scope.spawn(move || sweep(&part))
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

/// Runs of more than one such character, in every frame: names split by symbols, by a change of
/// script and by escapes at once (most of them found by the fuzz targets, which make the same
/// check).
#[test]
fn the_extractor_agrees_with_parse_url_about_mixed_runs() {
    for run in [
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
    ] {
        for padding in 0..Frame::ALL.len() {
            // The length chooses the frame; what follows the space is not in the run.
            assert_agrees(&format!("{run} {}", "x".repeat(padding)));
        }
    }
}
