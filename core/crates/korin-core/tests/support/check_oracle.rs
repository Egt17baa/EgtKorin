// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
//! The oracle of the checker's readings, shared by the sweep (`check_run_oracle.rs`) and by the
//! fuzz targets `check_extract`, `check_url` and `check_message`: **bad news may come from any
//! reading of a text, good news only from the whole.**
//!
//! It never looks for a name in a text. It builds the text from its parts ([`Frame`]: something
//! before, a scheme, userinfo, the name as written, something after), so it knows every reading
//! without asking the extractor. The host of a name comes from `parse_host`, the reader compared
//! with a browser elsewhere (`check_url.rs`, `HostParityTest`). The rest is written down here: the
//! signs of the frames, and what may be cut.
//!
//! - **Danger from every reading** ([`Fault::Missed`]): the name as written is what a person copies
//!   or a messaging app links, whatever is glued to it. With its host listed, the result is
//!   «Peligro». So is what follows a sign or an escape inside the name ([`right_of`]). Of a host that
//!   no list can have ([`has_no_suffix`], [`has_open_end`]), it is only never good.
//! - **Clean only from the whole** ([`Fault::CleanPiece`]): with nothing listed, no item that says
//!   «Sin coincidencias» ends at a valid escape or at a sign UTS-46 maps or ignores. When the
//!   escapes make the whole no host for the URL Standard, nobody opens it and its pieces are
//!   ordinary; but if an escape that hides a character of a name was cut, the result is not
//!   complete. A piece may start after an ignored sign where the script changes, if a card says the whole
//!   host ([`starts_where_the_script_changes`]).
//! - **Tab, line feed and carriage return**, which a browser removes: inside a name after a scheme
//!   or `www.`, or in a text that is one single span, the same two halves hold for the joined name
//!   ([`Fault::CleanCut`]), unless the lines are whole names, or the first is one and what follows
//!   is another word. Across the lines of any other text only the first half does. When they are
//!   in the user before the name, the host that a browser opens has a card, or the result is not
//!   good ([`Fault::NotShown`]). The signs that end the text are no part of it ([`has_card_of`]).
//! - **A `%` that is no escape, or no text, after a letter** (`ph%zish.test`, not `ph5%zish.test`): nobody can read the
//!   name ([`Fault::Unreadable`]).
//! - **After a scheme or `www.` a name needs no suffix of the list** ([`host_of`]).
//! - **A link longer than the limit is never clean** ([`Fault::Long`]).
//! - **The address of a contact's code** is one address: the same two halves hold for the name in it,
//!   and a cut name is never clean ([`Fault::Field`]).
//! - **The path says nothing about the host** ([`path_fault`]): when the host part is plain, the
//!   result without a scheme is as complete as with one.
// Each of its users takes a part of it.
#![allow(dead_code)]

use std::time::{Duration, Instant};

use korin_core::check::{
    CheckLimits, CheckLists, CheckListsInput, CheckReport, HostKind, Level, ListInput,
    PublicSuffixes, check_qr, check_text, parse_host,
};
use korin_core::filter::{DomainSet, MatchKind};

/// The suffixes of the oracle.
pub const KPS1: &str = "KPS1\nco.uk\ncom\nes\nexample\ntest\nuk\n";

/// How the check breaks the rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Fault {
    /// A reading is listed and the result is not «Peligro»: a complete «Sin coincidencias», a
    /// complete «no hay enlaces», or not complete.
    Missed(Instead),
    /// A «Sin coincidencias» about a piece cut where nothing may be cut.
    CleanPiece,
    /// A complete good result about the pieces of a name cut by a tab or a line break.
    CleanCut,
    /// A complete good result about a link whose host, after a user with breaks, no card shows.
    NotShown,
    /// A complete good result about a name nobody can read.
    Unreadable,
    /// A complete good result about a link that nobody read.
    Long,
    /// In the address of a contact's code: a missed reading, or a complete good result about the
    /// pieces of a cut name.
    Field,
    /// Less complete without a scheme than with one, for something in the path.
    Path,
}

/// What a missed reading gave.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Instead {
    NoMatch,
    Empty,
    NotComplete,
}

/// The parts of a text around a name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Frame {
    pub before: &'static str,
    pub scheme: &'static str,
    pub user: &'static str,
    pub after: &'static str,
}

const SCHEMES: [&str; 3] = ["", "https://", "www."];
const USERS: [&str; 4] = ["", "banco.test@", "ana:clave@", "banco.test\t@\n"];
const BEFORE: [&str; 20] = [
    "",
    "Entra en ",
    "\u{1F449}",
    "\u{AB}",
    "(",
    "\"",
    "\u{A1}",
    "\u{2014}",
    "*",
    "'",
    "Web:",
    "\u{2705}",
    "\u{1F517} \u{2192}",
    // A word and a slash are no address.
    "Oferta/",
    "y/",
    // Letters of other scripts.
    "\u{770B}\u{770B}",
    "\u{41F}\u{440}\u{438}\u{432}\u{435}\u{442}",
    // Signs UTS-46 maps.
    "Banco\u{2122}",
    "\u{2121}",
    "\u{2033}",
];
const AFTER: [&str; 31] = [
    "",
    "/acceso",
    " hoy",
    "/acceso hoy",
    "?x=1",
    ":443",
    ":8080/x",
    ":8080, mira",
    ".",
    ";",
    ":",
    "'",
    "*",
    "\u{1F512}",
    "\u{26A0}\u{FE0F}",
    ", mira",
    "!",
    ")",
    "]",
    "\u{BB}",
    "\u{201D}",
    "\u{1F448}",
    "\u{2014}",
    "\u{2122}",
    "\u{2033}",
    "\u{770B}\u{770B}",
    "%20hoy",
    "%2Facceso",
    "%40banco.test",
    ".Gracias",
    "\u{3002}",
];

impl Frame {
    /// How many frames there are.
    pub const COUNT: usize = SCHEMES.len() * USERS.len() * BEFORE.len() * AFTER.len();

    /// The frame number `at` (modulo [`Frame::COUNT`]).
    pub fn nth(at: usize) -> Frame {
        let (scheme, at) = (SCHEMES[at % SCHEMES.len()], at / SCHEMES.len());
        let (user, at) = (USERS[at % USERS.len()], at / USERS.len());
        let (after, at) = (AFTER[at % AFTER.len()], at / AFTER.len());
        Frame {
            before: BEFORE[at % BEFORE.len()],
            scheme,
            user,
            after,
        }
    }

    /// The text with `name` in this frame.
    pub fn text(self, name: &str) -> String {
        let Frame {
            before,
            scheme,
            user,
            after,
        } = self;
        format!("{before}{scheme}{user}{name}{after}")
    }

    /// The host as written: a `www.` belongs to it, unless it starts the userinfo.
    fn host(self, name: &str) -> String {
        if self.scheme == "www." && self.user.is_empty() {
            format!("www.{name}")
        } else {
            name.to_string()
        }
    }

    /// A link starts right before the name or its user: `www.` right after a letter starts none. Its
    /// name needs no known suffix.
    pub fn is_link(self) -> bool {
        self.scheme == "https://"
            || self.scheme == "www." && !self.before.ends_with(char::is_lowercase)
    }

    /// The classes of the frame, for the counts.
    pub fn class(self) -> String {
        let user = if self.user.is_empty() { "" } else { "user@ " };
        let glue = match (glued(self.before), glued(self.after)) {
            (false, false) => "",
            (true, false) => "glued before",
            (false, true) => "glued after",
            (true, true) => "glued both",
        };
        format!("{:<8} {user}{glue}", self.scheme)
    }
}

fn glued(side: &str) -> bool {
    !(side.is_empty() || side.ends_with(' ') || side.starts_with([' ', '/', '?', ':']))
}

const BRANDS: &str =
    r#"{"version":1,"brands":[{"id":"ejemplo","tokens":["ejemplo"],"domains":["ejemplo.test"]}]}"#;

/// The lists of the oracle: a small PSL, one brand, and these phishing entries. Every list loads:
/// with one missing, no result would be complete and the oracle would say nothing.
pub fn lists<'a>(phishing: impl IntoIterator<Item = (&'a str, MatchKind)>) -> CheckLists {
    let kfl = |entries: Vec<(String, MatchKind)>| {
        DomainSet::build_with_key([7; 16], entries)
            .to_bytes()
            .expect("serialises")
    };
    let phishing = phishing.into_iter().map(|(n, k)| (n.to_string(), k));
    let empty = kfl(Vec::new());
    let lists = CheckLists::load(CheckListsInput {
        phishing: ListInput::Bytes(&kfl(phishing.collect())),
        malware: ListInput::Bytes(&empty),
        shorteners: ListInput::Bytes(&empty),
        hosting: ListInput::Bytes(&empty),
        psl: ListInput::Bytes(KPS1.as_bytes()),
        brands: ListInput::Bytes(BRANDS.as_bytes()),
        params: ListInput::Bytes(b"utm_*\n"),
        allow: Vec::new(),
        never_block: Vec::new(),
    });
    assert!(lists.missing().is_empty(), "every list of the oracle loads");
    lists
}

pub fn check(lists: &CheckLists, text: &str) -> CheckReport {
    check_until_done(lists, text, &CheckLimits::default())
}

fn check_until_done(lists: &CheckLists, text: &str, limits: &CheckLimits) -> CheckReport {
    let deadline = Instant::now() + Duration::from_secs(3600);
    check_text(lists, text, deadline, limits)
}

fn is_good(report: &CheckReport) -> bool {
    report.complete() && matches!(report.level, Level::NoMatch | Level::Empty)
}

fn is_break(c: char) -> bool {
    matches!(c, '\t' | '\n' | '\r')
}

/// The host a browser opens for `name` as written in `frame`, without its tabs and line breaks, if
/// it is a name with a known suffix, or with any after a scheme or `www.`.
pub fn host_of(name: &str, frame: Frame, psl: &PublicSuffixes) -> Option<String> {
    let joined: String = name.chars().filter(|&c| !is_break(c)).collect();
    let host = parse_host(&frame.host(&joined)).ok()?;
    let known = |ascii: &str| {
        ascii
            .match_indices('.')
            .any(|(dot, _)| frame.is_link() || psl.is_known_suffix(&ascii[dot + 1..]))
    };
    (host.kind == HostKind::Domain && known(&host.ascii)).then_some(host.ascii)
}

/// The host after a user with breaks, in a text with spaces, has no card and no doubt, however long the
/// link is, if it is not two labels with a dot between them. Its lines are read as the ones of a message.
/// A name of two labels is never one of them, readable or not, nor is an IP address.
pub fn is_unseen(name: &str, frame: Frame, text: &str) -> bool {
    let host = frame.host(name);
    let is_none = match parse_host(&host) {
        Ok(host) => host.kind == HostKind::Domain && !host.ascii.contains('.'),
        Err(_) => {
            let dotted = host.replace("%2E", ".").replace("%2e", ".");
            let mut labels = dotted.split(['.', '\u{3002}', '\u{FF0E}', '\u{FF61}']);
            labels.clone().count() < 2 || labels.any(str::is_empty)
        }
    };
    frame.user.ends_with(is_break) && text.contains(' ') && is_none
}

/// The lines of `name` are no name cut in two: each is a whole name with a known suffix, or the
/// first is one and the joined text is none (`tienda.test⏎Gracias`).
fn has_whole_lines(name: &str, psl: &PublicSuffixes) -> bool {
    let is_whole = |line: &str| {
        parse_host(line).is_ok_and(|host| {
            let mut dots = host.ascii.match_indices('.');
            dots.any(|(dot, _)| psl.is_known_suffix(&host.ascii[dot + 1..]))
        })
    };
    let mut lines = name.split(is_break).filter(|line| !line.is_empty());
    let joined: String = lines.clone().collect();
    lines.next().is_some_and(is_whole) && (lines.all(is_whole) || !is_whole(&joined))
}

/// What follows the last escape or sign of `name`, if `name` has one and what follows is a name:
/// `phish.test` in `%20phish.test` and in `\u{2122}phish.test`.
pub fn right_of(name: &str) -> Option<&str> {
    let marks = marks(name);
    let after = |at: usize| name.get(at..).unwrap_or_default();
    let end = marks.last()?.end;
    // An ignored character written as a letter hides nothing; the piece is the same name.
    let piece = after(end);
    let plain = |c: char| c.is_ascii_lowercase() || c == '.';
    (piece.contains('.') && !piece.starts_with('.') && piece.chars().all(plain)).then_some(piece)
}

/// An escape or a sign of a name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Mark {
    start: usize,
    end: usize,
    /// A clean card may not end here.
    whole: bool,
    /// An escape that hides a character of a name, not one that no host can hold.
    hides: bool,
    /// The character, unless its escapes are no text.
    text: Option<char>,
}

/// The escapes and signs of `text`: every `%XX` (the ones that are one character together, one
/// mark), and every character past ASCII that is no letter, digit or combining mark. The full stops
/// `。．｡` are dots.
fn marks(text: &str) -> Vec<Mark> {
    let hex = |at: usize| {
        let digits = text.get(at..at + 3)?.strip_prefix('%')?;
        digits
            .bytes()
            .all(|b| b.is_ascii_hexdigit())
            .then_some(())?;
        u8::from_str_radix(digits, 16).ok()
    };
    let mut out: Vec<Mark> = Vec::new();
    let mut at = 0;
    while let Some(c) = text.get(at..).and_then(|r| r.chars().next()) {
        if c != '%' {
            let end = at + c.len_utf8();
            let letter = c.is_alphanumeric() || is_mark(c);
            if !c.is_ascii() && !letter && !matches!(c, '\u{3002}' | '\u{FF0E}' | '\u{FF61}') {
                let whole = is_remapped(c);
                out.push(Mark {
                    start: at,
                    end,
                    whole,
                    hides: whole,
                    text: Some(c),
                });
            }
            at = end;
            continue;
        }
        let Some(first) = hex(at) else {
            at += 1;
            continue;
        };
        // The bytes of one UTF-8 character.
        let len = match first {
            0xC2..=0xDF => 2,
            0xE0..=0xEF => 3,
            0xF0..=0xF4 => 4,
            _ => 1,
        };
        let bytes: Option<Vec<u8>> = (0..len).map(|i| hex(at + 3 * i)).collect();
        let decoded = bytes.and_then(|b| String::from_utf8(b).ok());
        let text = decoded.as_deref().and_then(|d| d.chars().next());
        let (len, hides) = match decoded.as_deref().and_then(|d| d.chars().next()) {
            Some(d) => (
                len,
                !d.is_control() && !" #%/:<>?@[\\]^|".contains(d) && {
                    d.is_ascii_alphanumeric()
                        || "-_.".contains(d)
                        || parse_host(&format!("a{d}b")).is_ok()
                },
            ),
            None => (1, false),
        };
        out.push(Mark {
            start: at,
            end: at + 3 * len,
            whole: true,
            hides,
            text,
        });
        at += 3 * len;
    }
    out
}

/// A combining mark of the common blocks: part of the letter before it.
fn is_mark(c: char) -> bool {
    matches!(c, '\u{300}'..='\u{36F}' | '\u{483}'..='\u{489}' | '\u{591}'..='\u{5C7}'
        | '\u{610}'..='\u{61A}' | '\u{64B}'..='\u{670}' | '\u{6D6}'..='\u{6ED}'
        | '\u{900}'..='\u{EFF}' | '\u{1AB0}'..='\u{1AFF}' | '\u{1DC0}'..='\u{1DFF}'
        | '\u{20D0}'..='\u{20FF}' | '\u{302A}'..='\u{302F}' | '\u{3099}' | '\u{309A}'
        | '\u{FE20}'..='\u{FE2F}')
}

/// A full stop, as a browser reads it in a host.
fn is_dot(c: char) -> bool {
    matches!(c, '.' | '\u{3002}' | '\u{FF0E}' | '\u{FF61}')
}

/// A browser reads `c` inside a name as something else, or drops it.
pub fn is_remapped(c: char) -> bool {
    let probe = format!("a{c}b");
    parse_host(&probe).is_ok_and(|h| h.unicode != probe)
}

/// The characters that UTS-46 maps to a text that ends in a dot, and `parse_host` refuses.
pub const HIDDEN_DOTS: [char; 8] = [
    '\u{2024}',
    '\u{FE52}',
    '\u{2488}',
    '\u{249B}',
    '\u{1F100}',
    '\u{33C2}',
    '\u{33C7}',
    '\u{33D8}',
];

/// Whether something of `name` would be read together with the letters `frame` glues to it: then
/// nobody can tell where the name starts or ends, and the oracle says nothing.
fn is_ambiguous(name: &str, frame: Frame) -> bool {
    let ends_ascii = |c: Option<char>| c.is_some_and(|c| c.is_ascii_alphanumeric() || c == '%');
    let letters = |s: &str| s.chars().any(|c| c.is_alphabetic() && !c.is_ascii());
    let before = frame.scheme.is_empty() && frame.user.is_empty() && letters(frame.before);
    (before && !ends_ascii(name.chars().next()))
        || (letters(frame.after) && !ends_ascii(name.chars().next_back()))
        // `www.` after a letter starts no link, and `Gracias` is no last label after a dot.
        || (frame.after == ".Gracias" && !ends_ascii(name.chars().next_back()))
}

/// The name that is the same site as `host` in a danger list, by its definition: with one `www.`
/// before it, or without the one it has.
pub fn www_pair_of(host: &str) -> Option<String> {
    let labels: Vec<&str> = host.split('.').collect();
    match labels.as_slice() {
        ["www", "www", _, _, ..] | [_] => None,
        ["www", rest @ ..] if rest.len() > 1 => Some(rest.join(".")),
        _ => Some(format!("www.{host}")),
    }
}

/// The last label of `host` starts or ends with a hyphen (`www.-2`). The rules of host names do not allow it,
/// so no suffix is written like that and no real site is there.
pub fn has_no_suffix(host: &str) -> bool {
    let last = host.rsplit('.').next().unwrap_or_default();
    last.starts_with('-') || last.ends_with('-')
}

/// The last label of `host`, the one of a name in `frame`, is not ASCII, and no suffix can be like it: it has a
/// digit or a sign, or ASCII letters beside the ones of a script written without spaces. And more letters are glued
/// to it (`www.看3` in `www.看3看看`): the label goes on for a browser, and nobody can tell where the name ends.
pub fn has_open_end(host: &str, frame: Frame) -> bool {
    let Ok(host) = parse_host(host) else {
        return false;
    };
    let last = host.unicode.rsplit('.').next().unwrap_or_default();
    let has_sign = last.contains(|c: char| !(c.is_alphabetic() || is_mark(c) || c == '-'));
    let is_mixed = last.contains(is_spaceless) && last.contains(|c: char| c.is_ascii_alphabetic());
    let is_letter = |c: char| c.is_alphabetic() && !c.is_ascii();
    !last.is_ascii() && (has_sign || is_mixed) && frame.after.starts_with(is_letter)
}

/// A card of `report` has the host of `name` in `frame`. At the end of the text, also without the signs
/// that end its last label: a closing quote is no part of a name (`«https://tienda.test»`), and no suffix
/// has one. A sign that a browser changes into letters is part of it (`corto.ho℡` is `corto.hotel`).
pub fn has_card_of(name: &str, frame: Frame, report: &CheckReport) -> bool {
    let is_shown = |name: &str| {
        let host = parse_host(name).ok().map(|host| host.ascii);
        host.is_some() && report.items.iter().any(|item| item.host == host)
    };
    let is_sign = |c: char| !(c.is_alphanumeric() || is_mark(c) || is_dot(c) || is_remapped(c));
    is_shown(name) || frame.after.is_empty() && is_shown(name.trim_end_matches(is_sign))
}

/// The ways the check of `name` in `frame` breaks the rule. `listed` holds each reading asked
/// about, with the lists that have it; `clean` are the lists that have nothing.
pub fn faults(name: &str, frame: Frame, listed: &[&CheckLists], clean: &CheckLists) -> Vec<Fault> {
    let mut out = Vec::new();
    if is_ambiguous(name, frame) {
        return out;
    }
    let Some(psl) = clean.psl() else { return out };
    let text = frame.text(name);
    let cut = name.trim_matches(is_break).contains(is_break);
    let spans = text
        .trim()
        .split(|c: char| c.is_whitespace() && !is_break(c));
    let joins = frame.is_link() || spans.count() == 1;
    let host = host_of(name, frame, psl);
    let is_no_site = |host: &str| has_no_suffix(host) || has_open_end(host, frame);
    let is_no_site = host.as_deref().is_some_and(is_no_site);
    let is_missed =
        |report: &CheckReport| report.level != Level::Danger && (!is_no_site || is_good(report));
    for lists in listed {
        let report = check(lists, &text);
        if is_missed(&report) {
            out.push(Fault::Missed(match report.level {
                Level::NoMatch if report.complete() => Instead::NoMatch,
                Level::Empty if report.complete() => Instead::Empty,
                _ => Instead::NotComplete,
            }));
        }
    }
    // With a line break the link as written ends there, and it is short.
    let one_line = name.is_ascii() && !name.contains(is_break);
    let unseen = is_unseen(name, frame, &text);
    if frame.is_link() && frame.after == "/acceso" && one_line && !unseen {
        let limits = CheckLimits {
            link_bytes: 300,
            ..CheckLimits::default()
        };
        let long = format!("{text}{}", "a".repeat(limits.link_bytes));
        let read = |lists| check_until_done(lists, &long, &limits);
        if listed.iter().chain([&clean]).any(|l| is_good(&read(l))) {
            out.push(Fault::Long);
        }
    }
    // In any text, an IP address that a browser opens has a card, or the result is not good.
    let opens_ip = frame.user.ends_with(is_break)
        && frame.is_link()
        && matches!(frame.after, "" | "/acceso" | " hoy");
    if opens_ip
        && let Ok(ip) = parse_host(&frame.host(name))
        && ip.kind != HostKind::Domain
    {
        let report = check(clean, &text);
        if is_good(&report)
            && report
                .items
                .iter()
                .all(|item| item.host.as_ref() != Some(&ip.ascii))
        {
            out.push(Fault::NotShown);
        }
    }
    if frame.before.is_empty() && host.is_some() {
        let payload = contact_with(&text);
        let read = |lists: &CheckLists| {
            let deadline = Instant::now() + Duration::from_secs(3600);
            check_qr(lists, &payload, deadline, &CheckLimits::default()).expect("a short code")
        };
        if listed.iter().any(|l| is_missed(&read(l))) || cut && is_good(&read(clean)) {
            out.push(Fault::Field);
        }
    }
    let report = check(clean, &text);
    if cut && joins && is_good(&report) && host.is_some() && !has_whole_lines(name, psl) {
        out.push(Fault::CleanCut);
    }
    // The host after a user with breaks, in a text with no space. More of it may be glued after it.
    let opens = frame.user.ends_with(is_break) && frame.is_link() && !cut;
    let one_link = !text.contains(' ') && matches!(frame.after, "" | "/acceso");
    let is_host = parse_host(name).is_ok();
    if opens && one_link && is_good(&report) && is_host && !has_card_of(name, frame, &report) {
        out.push(Fault::NotShown);
    }
    if !cut && is_good(&report) && name.contains(HIDDEN_DOTS) && !name.starts_with(HIDDEN_DOTS) {
        // With its dot written, it is a name with a suffix.
        let dotted = name.replace(HIDDEN_DOTS, "x.");
        if host_of(&dotted, frame, psl).is_some() {
            out.push(Fault::Unreadable);
        }
    }
    if !cut && is_good(&report) && has_broken_percent(name, frame) {
        out.push(Fault::Unreadable);
    }
    if has_clean_piece(name, frame, &report, clean) {
        out.push(Fault::CleanPiece);
    }
    out.dedup();
    out
}

/// The code of a contact whose address is `url`.
fn contact_with(url: &str) -> String {
    let escaped: String = url
        .chars()
        .flat_map(|c| "\\;:,\"".contains(c).then_some('\\').into_iter().chain([c]))
        .collect();
    format!("MECARD:N:Ana;URL:{escaped};;")
}

/// `name`, in ASCII and under `.test`, or `.invalid` in a link, has a `%` between a letter and a name
/// character that is no escape, or whose escapes are no text. A space, a `/` or another such sign
/// written as an escape starts another word.
fn has_broken_percent(name: &str, frame: Frame) -> bool {
    let suffix = name.ends_with(".test") || (frame.is_link() && name.ends_with(".invalid"));
    if !name.is_ascii() || !suffix {
        return false;
    }
    let marks = marks(name);
    let mut letter = false;
    let mut at = 0;
    while let Some(c) = name.get(at..).and_then(|r| r.chars().next()) {
        if c != '%' {
            // Right after a digit, a `%` is a percentage, but not in the host of a link.
            letter = c.is_ascii_alphabetic() || letter && (frame.is_link() || !c.is_ascii_digit());
            at += 1;
            continue;
        }
        let Some(mark) = marks.iter().find(|m| m.start == at) else {
            let after = name.get(at + 1..).unwrap_or_default();
            let after = after.trim_start_matches(['%', '.']);
            if letter && after.starts_with(|c: char| c.is_ascii_alphanumeric()) {
                return true;
            }
            at += 1;
            continue;
        };
        if mark
            .text
            .is_none_or(|c| c.is_control() && !c.is_whitespace())
        {
            if letter {
                return true;
            }
            // A percent sign: what follows it is written.
            at += 1;
            continue;
        }
        letter = (mark.hides && letter) || mark.text.is_some_and(char::is_alphabetic);
        at = mark.end;
    }
    false
}

/// A browser drops `c` from a name.
fn is_ignored(c: char) -> bool {
    parse_host(&format!("a{c}b")).is_ok_and(|host| host.ascii == "ab")
}

/// Some letters of the scripts written without spaces: Thai, Lao, Myanmar, Hangul, Khmer, the ones of Japanese,
/// and Han.
fn is_spaceless(c: char) -> bool {
    c.is_alphanumeric()
        && matches!(c, '\u{E00}'..='\u{EFF}' | '\u{1000}'..='\u{109F}' | '\u{1100}'..='\u{11FF}'
            | '\u{1780}'..='\u{17FF}' | '\u{2E80}'..='\u{2FDF}' | '\u{3040}'..='\u{30FF}'
            | '\u{3130}'..='\u{318F}' | '\u{3400}'..='\u{4DBF}' | '\u{4E00}'..='\u{9FFF}'
            | '\u{A960}'..='\u{A97F}' | '\u{AC00}'..='\u{D7FF}' | '\u{F900}'..='\u{FAFF}'
            | '\u{20000}'..='\u{3FFFF}')
}

/// The piece `part`, at `from` in `text`, starts where a name goes on in a script written without spaces, with
/// ignored signs just before: `看ish.test` in `ph\u{AD}看ish.test`. Without the signs the check cuts the name in the
/// same place (`ph看ish.test`), so the sign hides nothing.
fn starts_where_the_script_changes(
    text: &str,
    from: usize,
    part: &str,
    clean: &CheckLists,
) -> bool {
    let before = text.get(..from).unwrap_or_default();
    let name = before.trim_end_matches(is_ignored);
    let last = name.chars().next_back();
    let is_spaced =
        |c: char| (c.is_alphanumeric() || is_mark(c) || "-_".contains(c)) && !is_spaceless(c);
    let without = |text: &str| -> String { text.chars().filter(|c| !is_ignored(*c)).collect() };
    let part_without = without(part);
    let is_cut_too = || {
        let report = check(clean, &without(text));
        let mut items = report.items.iter();
        items.any(|item| item.level == Level::NoMatch && host_part(&item.text) == part_without)
    };
    name.len() < before.len()
        && last.is_some_and(is_spaced)
        && part.starts_with(is_spaceless)
        && is_cut_too()
}

/// The host and the port of the item `text`.
fn host_part(text: &str) -> &str {
    let part = text.trim_start_matches("https://");
    let part = part.trim_start_matches("http://");
    let part = part.split(['/', '?', '#']).next().unwrap_or_default();
    part.rsplit('@').next().unwrap_or_default()
}

/// A card of `report` says the whole host of `name` in `frame`, or of `name` with what is glued to it, which is
/// what a browser opens for the text.
fn has_whole_card(name: &str, frame: Frame, report: &CheckReport) -> bool {
    let end = |c: char| c.is_whitespace() || "/?#:".contains(c);
    let glued = frame.after.split(end).next().unwrap_or_default();
    [String::new(), glued.to_string()].iter().any(|glued| {
        let host = parse_host(&frame.host(&format!("{name}{glued}"))).ok();
        host.is_some_and(|host| {
            let mut items = report.items.iter();
            items.any(|item| item.host.as_ref() == Some(&host.ascii))
        })
    })
}

/// An item of `report` says «Sin coincidencias» about a piece of the host part of the text of `name` in `frame`
/// cut at a mark where nothing may be cut.
pub fn has_clean_piece(name: &str, frame: Frame, report: &CheckReport, clean: &CheckLists) -> bool {
    let text = frame.text(name);
    let text = text.as_str();
    let is_whole_said = has_whole_card(name, frame, report);
    let authority = frame.before.len() + frame.scheme.len();
    let host_end = text
        .get(authority..)
        .and_then(|r| r.find(['/', '?', '#']))
        .map_or(text.len(), |at| authority + at);
    let marks: Vec<Mark> = marks(text)
        .into_iter()
        .filter(|m| m.end <= host_end)
        .collect();
    // The stretch around a mark that is written without a space or an ASCII sign.
    let stretch = |mark: &Mark| {
        let hard = |c: char| {
            c.is_whitespace() || (c.is_ascii() && !c.is_ascii_alphanumeric() && !"%-_.".contains(c))
        };
        let from = text[..mark.start].rfind(hard).map_or(0, |at| {
            at + text[at..].chars().next().map_or(1, char::len_utf8)
        });
        let to = text[mark.end..]
            .find(hard)
            .map_or(text.len(), |at| mark.end + at);
        (from, to)
    };
    report
        .items
        .iter()
        .filter(|i| i.level == Level::NoMatch)
        .any(|item| {
            let part = host_part(&item.text);
            let mut places = text.match_indices(part).peekable();
            !part.is_empty()
                && places.peek().is_some()
                && places.all(|(from, _)| {
                    let to = from + part.len();
                    let ends_at_a_mark = |m: &Mark| m.start <= to && to < m.end;
                    if is_whole_said
                        && !marks.iter().any(|m| m.whole && ends_at_a_mark(m))
                        && starts_where_the_script_changes(text, from, part, clean)
                    {
                        return false;
                    }
                    marks.iter().filter(|m| m.whole).any(|m| {
                        let at_mark = (m.start < from && from <= m.end) || ends_at_a_mark(m);
                        let (start, end) = stretch(m);
                        // An escape no host can hold: nobody opens the whole.
                        let no_host = marks
                            .iter()
                            .any(|m| m.whole && !m.hides && start <= m.start && m.end <= end);
                        at_mark && (!no_host || (m.hides && report.complete()))
                    })
                })
        })
}

/// The result of `host` and `rest` (which starts with `/`, `?` or `#`) is less complete without a
/// scheme than with one. `host` is plain. A link of its own in `rest` is another address, which
/// nobody may be able to read.
pub fn path_fault(host: &str, rest: &str, clean: &CheckLists) -> Option<Fault> {
    let lower = rest.to_ascii_lowercase();
    if lower.contains("www.") || lower.contains("http") {
        return None;
    }
    let with = check(clean, &format!("https://{host}{rest}"));
    let without = check(clean, &format!("{host}{rest}"));
    (with.complete() && !without.complete()).then_some(Fault::Path)
}

/// Panics if the check breaks the rule about a name made from arbitrary `text`: its first
/// characters that can be in a host, alone and inside a name, in frames the text chooses; and about
/// the same characters in a path.
pub fn assert_agrees(text: &str) {
    const NAME_CHARS: usize = 48;
    let ends = |c: char| {
        (c.is_whitespace() || c.is_ascii_control() || c.is_ascii_punctuation())
            && !is_break(c)
            && !"%-_.".contains(c)
    };
    let mut rest = text.chars();
    let piece: String = rest
        .by_ref()
        .take_while(|&c| !ends(c))
        .take(NAME_CHARS)
        .collect();
    let seed = text.bytes().fold(text.len(), |h, b| {
        h.wrapping_mul(31).wrapping_add(usize::from(b))
    });
    let clean = lists([]);
    let Some(psl) = clean.psl() else { return };
    for (n, name) in [piece.clone(), format!("ph{piece}ish.test")]
        .into_iter()
        .enumerate()
    {
        let frame = Frame::nth(seed.wrapping_add(n * 7));
        // Two dots in a row, or one at an end, may be the end of a sentence.
        let dots = ['.', '\u{3002}', '\u{FF0E}', '\u{FF61}'];
        let bare: String = name.chars().filter(|&c| !is_break(c)).collect();
        if bare.starts_with(dots) || bare.ends_with(dots) || bare.is_empty() {
            continue;
        }
        let host = host_of(&name, frame, psl);
        // Each of the two names lists the other.
        let pair = host.as_deref().and_then(www_pair_of);
        let listed: Vec<CheckLists> = host
            .iter()
            .chain(&pair)
            .map(|h| lists([(h.as_str(), MatchKind::Exact)]))
            .collect();
        let listed: Vec<&CheckLists> = listed.iter().collect();
        let found = faults(&name, frame, &listed, &clean);
        assert!(
            found.is_empty(),
            "{found:?} in {:?} ({host:?})",
            frame.text(&name)
        );
    }
    let path = format!("/r?u={piece}");
    if !piece.contains(is_break) {
        assert_eq!(path_fault("banco.test", &path, &clean), None, "{path:?}");
    }
}
