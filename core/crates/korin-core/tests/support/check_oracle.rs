// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
//! The oracle «the extractor may not disagree with `parse_url` about a run», shared by the sweep
//! (`check_run_oracle.rs`) and by the fuzz targets `check_extract`, `check_url` and
//! `check_message`.
//!
//! A *run* is a name written in a text, in one of the [`Frame`]s. `H` is the host `parse_url` gives
//! for it as a link. When `H` is a name with a known suffix:
//! - the check asks the lists about `H`, or it is incomplete: with `H` listed, a complete result
//!   is «Peligro». It is never a complete «Sin coincidencias» nor a complete «no hay enlaces»;
//! - no item is a part of the run cut at a percent escape or at a code point UTS-46 maps or
//!   ignores (a cut at a script written without spaces, or at one of the full stops `。．｡`, is a
//!   documented second reading and does not count).
//!
//! When nobody can read the run as a host, and it is written with ASCII name characters and escapes,
//! has a dot and may end in a known suffix, the result is not a complete good one either.
//! (`50%de` has no dot: it is no name.)

use std::time::{Duration, Instant};

use korin_core::check::{
    CheckLimits, CheckLists, CheckListsInput, CheckReport, HostKind, Level, ListInput,
    PublicSuffixes, check_text, parse_host, parse_url,
};
use korin_core::filter::{DomainSet, MatchKind};

/// Where the run is written.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Frame {
    /// `https://<run>/acceso`
    Https,
    /// `www.<run>/acceso`
    Www,
    /// `<run>/acceso`
    Path,
    /// The run inside a sentence.
    Sentence,
    /// The run is the whole text.
    Whole,
}

impl Frame {
    pub const ALL: [Frame; 5] = [
        Frame::Https,
        Frame::Www,
        Frame::Path,
        Frame::Sentence,
        Frame::Whole,
    ];

    /// The text with `run` in this frame.
    pub fn text(self, run: &str) -> String {
        match self {
            Frame::Https => format!("https://{run}/acceso"),
            Frame::Www => format!("www.{run}/acceso"),
            Frame::Path => format!("{run}/acceso"),
            Frame::Sentence => format!("Entra en {run} hoy mismo"),
            Frame::Whole => run.to_string(),
        }
    }

    /// The host as written in this frame.
    fn host(self, run: &str) -> String {
        match self {
            Frame::Www => format!("www.{run}"),
            _ => run.to_string(),
        }
    }
}

/// How the check disagrees with `parse_url`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Fault {
    /// `H` is listed and the result is a complete «Sin coincidencias».
    ListedNoMatch,
    /// `H` is a name and the result is a complete «no hay enlaces».
    Empty,
    /// The result is complete and the lists were not asked about `H`.
    NotAsked,
    /// An item is a part of the run cut at an escape or at a mapped or ignored code point.
    Part,
    /// Nobody can read the run, it has an escape, and the result is complete and good.
    UnreadableEscape,
}

const BRANDS: &str =
    r#"{"version":1,"brands":[{"id":"ejemplo","tokens":["ejemplo"],"domains":["ejemplo.test"]}]}"#;

/// The lists of the oracle: a small PSL, one brand, and these phishing entries. Every list loads:
/// with one missing, no result would be complete and the oracle would say nothing.
pub fn lists(kps1: &str, phishing: &[(&str, MatchKind)]) -> CheckLists {
    let kfl = |entries: &[(&str, MatchKind)]| {
        DomainSet::build_with_key([7; 16], entries.iter().map(|(n, k)| (n.to_string(), *k)))
            .to_bytes()
            .expect("serialises")
    };
    let empty = kfl(&[]);
    let lists = CheckLists::load(CheckListsInput {
        phishing: ListInput::Bytes(&kfl(phishing)),
        malware: ListInput::Bytes(&empty),
        shorteners: ListInput::Bytes(&empty),
        hosting: ListInput::Bytes(&empty),
        psl: ListInput::Bytes(kps1.as_bytes()),
        brands: ListInput::Bytes(BRANDS.as_bytes()),
        params: ListInput::Bytes(b"utm_*\n"),
        allow: Vec::new(),
        never_block: Vec::new(),
    });
    assert!(lists.missing().is_empty(), "every list of the oracle loads");
    lists
}

pub fn check(lists: &CheckLists, text: &str) -> CheckReport {
    let deadline = Instant::now() + Duration::from_secs(3600);
    check_text(lists, text, deadline, &CheckLimits::default())
}

/// `host` (ASCII) ends in a suffix the PSL names, with a label before it.
fn has_known_suffix(host: &str, psl: &PublicSuffixes) -> bool {
    host.match_indices('.')
        .any(|(dot, _)| psl.is_known_suffix(&host[dot + 1..]))
}

/// The host `parse_url` reads in `run` written in `frame`, if it is a name with a known suffix.
pub fn host_of(run: &str, frame: Frame, psl: &PublicSuffixes) -> Option<String> {
    let url = parse_url(
        &format!("http://{}", frame.host(run)),
        &CheckLimits::default(),
    );
    let host = url.ok()?.host?;
    (host.kind == HostKind::Domain && has_known_suffix(&host.ascii, psl)).then_some(host.ascii)
}

/// `run`, percent-decoded, has a dot inside, and what follows the last one is a known suffix or
/// cannot be a label (a number can: it is no suffix, though a browser refuses the name).
fn may_end_in_suffix(run: &str, psl: &PublicSuffixes) -> bool {
    let mut decoded = Vec::new();
    let mut rest = run.as_bytes();
    while let [first, after @ ..] = rest {
        let hex = |b: u8| {
            char::from(b)
                .to_digit(16)
                .and_then(|d| u8::try_from(d).ok())
        };
        rest = match *after {
            [a, b, ref next @ ..] if *first == b'%' && hex(a).is_some() && hex(b).is_some() => {
                decoded.push(hex(a).unwrap_or(0) * 16 + hex(b).unwrap_or(0));
                next
            }
            _ => {
                decoded.push(*first);
                after
            }
        };
    }
    let name = String::from_utf8_lossy(&decoded);
    name.trim_matches('.')
        .rsplit_once('.')
        .is_some_and(|(_, last)| {
            [last, &format!("{last}g")]
                .iter()
                .all(|last| parse_host(&format!("a.{last}")).is_err())
                || psl.is_known_suffix(&last.to_ascii_lowercase())
        })
}

/// `run` has an escape, and nothing but escapes, ASCII letters and digits, `-`, `_` and `.`. In a
/// text, any other character, two dots in a row and a dot at the start may be outside of the name.
fn is_plain_with_escapes(run: &str) -> bool {
    let plain = |c: char| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '%');
    run.chars().all(plain)
        && !run.contains("..")
        && !run.starts_with('.')
        && run.contains('%')
        && run.matches('%').count() == uncut(run).len()
}

/// The byte ranges of `run` where nothing may be cut: percent escapes, and code points UTS-46
/// maps or ignores.
fn uncut(run: &str) -> Vec<(usize, usize)> {
    let bytes = run.as_bytes();
    let hex = |i: usize| bytes.get(i).is_some_and(u8::is_ascii_hexdigit);
    run.char_indices()
        .filter_map(|(at, c)| {
            if c == '%' {
                return (hex(at + 1) && hex(at + 2)).then_some((at, at + 3));
            }
            (!c.is_ascii() && is_remapped(c)).then_some((at, at + c.len_utf8()))
        })
        .collect()
}

/// UTS-46 maps `c` to something else, or ignores it, and the result can be in a name. Not for the
/// full stops `。．｡`, the East Asian punctuation that ends a link (`－＿｟｠｢｣､･`), nor the
/// letters of scripts written without spaces.
pub fn is_remapped(c: char) -> bool {
    let probe = format!("a{c}b");
    !matches!(
        c,
        '\u{3002}' | '\u{FF0D}' | '\u{FF0E}' | '\u{FF3F}' | '\u{FF5F}'..='\u{FF65}'
    ) && !is_spaceless(c)
        && parse_host(&probe).is_ok_and(|h| h.unicode != probe)
}

/// A letter of a script written without spaces.
fn is_spaceless(c: char) -> bool {
    matches!(c, '\u{0E00}'..='\u{0EFF}' | '\u{1000}'..='\u{11FF}' | '\u{1780}'..='\u{17FF}'
            | '\u{2E80}'..='\u{2FDF}' | '\u{3005}'..='\u{3007}' | '\u{3021}'..='\u{3029}'
            | '\u{3031}'..='\u{318F}' | '\u{31A0}'..='\u{31FF}' | '\u{3400}'..='\u{4DBF}'
            | '\u{4E00}'..='\u{9FFF}' | '\u{A960}'..='\u{A97F}' | '\u{AC00}'..='\u{D7FF}'
            | '\u{F900}'..='\u{FAFF}' | '\u{FF66}'..='\u{FFDC}' | '\u{1B000}'..='\u{1B16F}'
            | '\u{20000}'..='\u{3FFFF}')
}

/// Panics if the check disagrees with `parse_url` about a run made from arbitrary `text`: its first
/// characters that can be in a host, alone and inside a name, in a frame the text chooses.
pub fn assert_agrees(text: &str) {
    const KPS1: &str = "KPS1\nco.uk\ncom\nes\nexample\ntest\nuk\n";
    const RUN_CHARS: usize = 48;
    let ends = |c: char| {
        c.is_whitespace() || c.is_ascii_control() || matches!(c, '/' | '\\' | '?' | '#' | ':' | '@')
    };
    let piece: String = text
        .chars()
        .take_while(|&c| !ends(c))
        .take(RUN_CHARS)
        .collect();
    let frame = Frame::ALL[text.len() % Frame::ALL.len()];
    let empty = lists(KPS1, &[]);
    let Some(psl) = empty.psl() else { return };
    for run in [piece.clone(), format!("ph{piece}ish.test")] {
        let found = match host_of(&run, frame, psl) {
            Some(host) => {
                let listed = lists(KPS1, &[(&host, MatchKind::Exact)]);
                faults(&run, frame, &listed, &|h| h == host, KPS1)
            }
            None => faults(&run, frame, &empty, &|_| false, KPS1),
        };
        assert!(found.is_empty(), "{found:?} in {:?}", frame.text(&run));
    }
}

/// Every way the check of `run` in `frame` disagrees with `parse_url`. `listed` are the lists the
/// text is checked with, and `is_listed` says whether they list a host.
pub fn faults(
    run: &str,
    frame: Frame,
    listed: &CheckLists,
    is_listed: &dyn Fn(&str) -> bool,
    kps1: &str,
) -> Vec<Fault> {
    let Some(psl) = listed.psl() else {
        return Vec::new();
    };
    let text = frame.text(run);
    let report = check(listed, &text);
    let good = report.complete && matches!(report.level, Level::NoMatch | Level::Empty);
    let mut out = Vec::new();
    let Some(host) = host_of(run, frame, psl) else {
        let url = format!("http://{}", frame.host(run));
        if good
            && is_plain_with_escapes(run)
            && may_end_in_suffix(run, psl)
            && parse_url(&url, &CheckLimits::default()).is_err()
        {
            out.push(Fault::UnreadableEscape);
        }
        return out;
    };
    if good && report.level == Level::Empty {
        out.push(Fault::Empty);
    } else if good && is_listed(&host) {
        out.push(Fault::ListedNoMatch);
    } else if report.complete
        && !report.items.iter().any(|i| i.host.as_ref() == Some(&host))
        && check(&lists(kps1, &[(&host, MatchKind::Exact)]), &text).level != Level::Danger
    {
        out.push(Fault::NotAsked);
    }
    let written = frame.host(run);
    let whole = uncut(&written);
    let cut = report.items.iter().any(|i| {
        let part = i.text.trim_start_matches("https://");
        let part = part.trim_start_matches("http://");
        let part = part.strip_suffix("/acceso").unwrap_or(part);
        if i.host.as_ref() == Some(&host) {
            return false;
        }
        written.find(part).is_some_and(|from| {
            let to = from + part.len();
            // A cut beside a letter of a script written without spaces is a documented one, unless
            // an escape is on the other side.
            let beside_spaceless = |at: usize| {
                let (before, after) = written.split_at(at);
                before.chars().next_back().is_some_and(is_spaceless)
                    || after.chars().next().is_some_and(is_spaceless)
            };
            whole.iter().any(|&(s, e)| {
                let cut = |at: usize| written[s..].starts_with('%') || !beside_spaceless(at);
                (s < from && from <= e && cut(from)) || (s <= to && to < e && cut(to))
            })
        })
    });
    if cut {
        out.push(Fault::Part);
    }
    out
}
