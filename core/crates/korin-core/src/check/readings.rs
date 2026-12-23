// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
//! The readings of a name written in a text. **Bad news may come from any reading; good news only
//! from the whole.**
//!
//! A *stretch* is what a browser could read as one host ([`wide_len`]). It has *marks*, where some
//! readers stop and others go on: a percent escape, a character UTS-46 maps or ignores, a symbol
//! (an emoji, a quote, a dash), a change of script, a full stop `。｡`. A tab or a line break that a
//! browser removes is one too.
//!
//! - [`readings`] lists the names a stretch can be read as: the whole, and every piece between two
//!   marks. The check looks all of them up in the danger lists (`check::run`).
//! - [`kind_of_run`] says which of them may be a card of its own, and so may be clean: the run
//!   whole, never a piece cut at an escape or at a mapped or ignored character. When its escapes
//!   make the whole no host for the URL Standard (`exa%20mple.example`), nobody opens it and it is
//!   read as the text they say (`exa mple.example`), unless an escape hides a character of a name
//!   (`%70hish.example%20hoy`) or is broken after a letter (`ph%zish.example`): then nobody can say
//!   what it is.
//!
//! The work is bounded by a [`Budget`] for the whole text. A reading over it, or over
//! [`MAX_HOST_INPUT_BYTES`], is not looked up, and the check is not complete.

use std::collections::HashSet;
use std::ops::Range;

use super::extract::{
    Reading, UseInName, has_known_suffix, has_mapped_dot, is_changed_letter, is_cjk_punctuation,
    is_dot, is_end_char, is_ideographic_stop, is_ignored, is_label_char, is_mark, is_spaceless,
    last_label_looks_glued, needs_reading, read_name, use_in_name,
};
use super::limits::{MAX_HOST_INPUT_BYTES, MAX_NAME_BYTES};
use super::psl::PublicSuffixes;
use super::scripts::{ScriptClass, script_of};
use super::url::{HostKind, decoded_host, escape_len, parse_host};

/// Bytes read as hosts for the readings of one text. An ordinary message needs a few hundred; this
/// takes some 20 ms.
const BUDGET_BYTES: usize = 256 * 1024;
/// What one reading costs besides its bytes.
const READING_BYTES: usize = 64;
/// Labels of the longest suffix looked for.
const SUFFIX_LABELS: usize = 3;
/// Escapes inside escapes (`%2570`) read to see whether they hide a name.
const NESTED: usize = 4;

/// What is left to read of a text.
#[derive(Debug)]
pub(super) struct Budget {
    left: usize,
    /// A reading was not looked up.
    pub(super) over: bool,
}

impl Default for Budget {
    fn default() -> Self {
        Budget {
            left: BUDGET_BYTES,
            over: false,
        }
    }
}

impl Budget {
    /// Takes the cost of reading `text`, if it is within the bounds.
    fn take(&mut self, text: &str) -> bool {
        let left = self.left.checked_sub(text.len() + READING_BYTES);
        match left.filter(|_| text.len() <= MAX_HOST_INPUT_BYTES) {
            Some(left) => self.left = left,
            None => self.over = true,
        }
        left.is_some() && text.len() <= MAX_HOST_INPUT_BYTES
    }
}

/// One name a stretch can be read as.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Found {
    /// Where it is in the stretch, without outer dots.
    pub(super) range: Range<usize>,
    /// Its host, as the lists have it.
    pub(super) host: String,
    /// It is the whole stretch, but for the quotes and full stops around it.
    pub(super) whole: bool,
    /// It has a known suffix.
    pub(super) known: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// A letter, a digit, `-` or `_`, as it is.
    Letter,
    /// A full stop.
    Dot,
    /// A mark that a host can hold.
    Mark { ignored: bool },
    /// Something no host can hold.
    Stop,
}

/// A character of a stretch, as written or as escapes.
#[derive(Debug, Clone, Copy)]
struct Unit {
    start: usize,
    end: usize,
    kind: Kind,
    /// It reads as a dot. A [`Kind::Stop`] that does is one that a browser may read
    /// ([`has_mapped_dot`]).
    dot: bool,
    escape: bool,
    /// How many characters come before it. The ignored ones, and the marks that may be one letter
    /// with what is before them, do not count: a host has at most [`MAX_NAME_BYTES`] of the others,
    /// and any number of those.
    count: usize,
}

/// The [`Kind`] of a character, and whether it reads as a dot. `escaped`: it was written as an
/// escape, a mark whatever it is.
fn kind_of(c: char, escaped: bool) -> (Kind, bool) {
    let mark = |ignored| Kind::Mark { ignored };
    if is_dot(c) {
        return (if escaped { mark(false) } else { Kind::Dot }, true);
    }
    if has_mapped_dot(c) {
        return (Kind::Stop, true);
    }
    let kind = if is_ignored(c) {
        mark(true)
    } else if is_label_char(c) {
        if escaped || is_changed_letter(c) {
            mark(false)
        } else {
            Kind::Letter
        }
    } else {
        match use_in_name(c) {
            UseInName::Ends => Kind::Stop,
            UseInName::Mapped => mark(parse_host(&format!("a{c}b")).is_ok_and(|h| h.ascii == "ab")),
            UseInName::Symbol => mark(false),
        }
    };
    (kind, false)
}

/// `c` may be one letter with what is before it: a mark, or a vowel or a final of Hangul.
fn joins(c: char) -> bool {
    is_mark(c) || matches!(c, '\u{1160}'..='\u{11FF}')
}

/// The units of `text`. The escapes that are one character together are one unit; a byte that is
/// no UTF-8 is a [`Kind::Stop`].
fn units(text: &str) -> Vec<Unit> {
    let mut out: Vec<Unit> = Vec::new();
    let mut at = 0usize;
    let mut count = 0usize;
    let mut push = |start, end, (kind, dot), escape, joins: bool| {
        out.push(Unit {
            start,
            end,
            kind,
            dot,
            escape,
            count,
        });
        count += usize::from(kind != Kind::Mark { ignored: true } && !joins);
        end
    };
    while let Some(rest) = text.get(at..) {
        let Some(c) = rest.chars().next() else { break };
        if escape_len(rest).is_none() {
            at = push(at, at + c.len_utf8(), kind_of(c, false), false, joins(c));
            continue;
        }
        // The shortest run of escapes that is a character.
        let mut len = 0usize;
        let decoded = (0..4).find_map(|_| {
            len += rest.get(len..).and_then(escape_len)?;
            let decoded = decoded_host(rest.get(..len)?);
            let mut chars = decoded.chars();
            chars
                .next()
                .filter(|&c| c != char::REPLACEMENT_CHARACTER && chars.next().is_none())
        });
        let end = at + if decoded.is_some() { len } else { 3 };
        let kind = decoded.map_or((Kind::Stop, false), |c| kind_of(c, true));
        at = push(at, end, kind, true, decoded.is_some_and(joins));
    }
    out
}

/// What the check makes of a run of name characters, escapes and marks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum RunKind {
    /// It is read whole.
    Whole,
    /// No browser opens it whole, and what it hides may be a name: it cannot be read.
    Unread,
    /// No browser opens it whole and it hides nothing: it is read as the text its escapes say.
    Pieces(Vec<Piece>),
}

/// A part of the decoded text of a run, between two characters no host can hold.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Piece {
    pub(super) text: String,
    /// It may be a card: written with no escape in it, and not right after a `%` that nobody can
    /// read.
    pub(super) shown: bool,
    /// An `@` comes before it, and after it.
    pub(super) after_at: bool,
    pub(super) before_at: bool,
    /// An escaped tab or line break comes before it.
    pub(super) after_break: bool,
    /// An escaped `%` comes before it: it starts with what was still escaped.
    pub(super) escaped: bool,
}

/// The [`RunKind`] of `run`.
pub(super) fn kind_of_run(run: &str, psl: &PublicSuffixes) -> RunKind {
    let units = units(run);
    if !units.iter().any(|u| u.kind == Kind::Stop && !u.dot) {
        return RunKind::Whole;
    }
    let (pieces, broken) = pieces_of(run, &units);
    if hides_a_name(run, psl, NESTED) || (broken && may_be_a_name(run, psl)) {
        RunKind::Unread
    } else {
        RunKind::Pieces(pieces)
    }
}

/// The pieces of the decoded text of `run`.
pub(super) fn pieces(run: &str) -> Vec<Piece> {
    pieces_of(run, &units(run)).0
}

/// The pieces of `run`, and whether it has a `%` that is no escape, or no text, and no percent sign
/// either. One right after a digit (`50%off.example`, `IVA21%tienda.example`), or with no letter
/// before it, is a percent sign, and the name after it starts there.
fn pieces_of(run: &str, units: &[Unit]) -> (Vec<Piece>, bool) {
    let new = |text: &str, shown, says: &str| Piece {
        text: text.to_string(),
        shown,
        after_at: says == "@",
        after_break: matches!(says, "\t" | "\n" | "\r"),
        escaped: says == "%",
        before_at: false,
    };
    let (mut out, mut broken, mut letters) = (Vec::new(), false, false);
    let mut piece = new("", true, "");
    // A digit as written: one of an escape (`%B8%80x.example`, `%30%zx.example`) makes no percentage.
    let mut after_digit = false;
    for unit in units {
        let written = run.get(unit.start..unit.end).unwrap_or_default();
        let text = decoded_host(written);
        if unit.kind != Kind::Stop || unit.dot {
            piece.shown &= !unit.escape;
            letters |= text.contains(char::is_alphabetic);
            after_digit = !unit.escape && text.ends_with(|c: char| c.is_ascii_digit());
            piece.text.push_str(&text);
            continue;
        }
        let says =
            |c: char| c != char::REPLACEMENT_CHARACTER && (c.is_whitespace() || !c.is_control());
        let next = if unit.escape && text.chars().all(says) {
            letters = false;
            piece.before_at = text == "@";
            new("", true, &text)
        } else {
            let shown = after_digit || !letters;
            broken |= !shown;
            let after = written.trim_start_matches('%');
            letters |= after.contains(char::is_alphabetic);
            new(after, shown, "")
        };
        after_digit = !unit.escape && next.text.ends_with(|c: char| c.is_ascii_digit());
        out.push(std::mem::replace(&mut piece, next));
    }
    out.push(piece);
    (out, broken)
}

/// `text`, or a part of it, ends in a known suffix as a name does, whether or not what comes before
/// can be read. A text too long to tell may.
pub(super) fn holds_a_name(text: &str, psl: &PublicSuffixes) -> bool {
    let mut budget = Budget {
        left: 4 * MAX_HOST_INPUT_BYTES,
        over: false,
    };
    // A character that may be a dot is one.
    let mut dotted = String::with_capacity(text.len());
    for unit in units(text) {
        let written = text.get(unit.start..unit.end).unwrap_or_default();
        let hidden = unit.kind == Kind::Stop && unit.dot;
        dotted.push_str(if hidden { "." } else { written });
    }
    // Not one that ends where the next word is glued on: that name is read on its own.
    let glued = |end: usize| {
        let after = dotted.get(end..).unwrap_or_default();
        let word = after.trim_start_matches(is_dot);
        word.len() < after.len() && word.starts_with(is_label_char)
    };
    let units = units(&dotted);
    let holds = parts(&dotted, &units, &[], false, false)
        .iter()
        .any(|part| {
            let ends = part.ends(part.places().1, psl, &mut budget);
            ends.iter().any(|(end, _)| !glued(end.at))
        });
    holds || budget.over
}

/// `text`, with something that needs reading, is a name or nobody can tell, whole or without its
/// last label, which may be the next word, glued on.
fn may_be_a_name(text: &str, psl: &PublicSuffixes) -> bool {
    let head = text.rsplit_once(is_dot).map(|(head, _)| head);
    let is_name = |name: &str| !matches!(read_name(name, psl), Reading::Other);
    is_name(text) || head.is_some_and(is_name)
}

/// A character that UTS-46 maps to a full stop and nothing more, and [`is_dot`] does not count.
fn is_plain_dot(c: char) -> bool {
    matches!(c, '\u{2024}' | '\u{FE52}')
}

/// The first name of `stretch` that goes across a character that a browser may read as a dot
/// ([`has_mapped_dot`]) and nobody can read, if it has one.
pub(super) fn hidden_dot_name<'a>(
    stretch: &'a str,
    psl: &PublicSuffixes,
    budget: &mut Budget,
) -> Option<&'a str> {
    if !stretch.contains(has_mapped_dot) {
        return None;
    }
    let mut dotted = String::with_capacity(stretch.len());
    // Where each hidden dot is in `dotted`, and the bytes left out up to there and with it.
    let mut hidden: Vec<(usize, usize)> = Vec::new();
    let mut left_out = 0usize;
    for c in stretch.chars() {
        if has_mapped_dot(c) {
            // Most of them are something and a dot (`1.`, `a.m.`).
            let read = if is_plain_dot(c) { "." } else { "x." };
            left_out += c.len_utf8() - read.len();
            dotted.push_str(read);
            hidden.push((dotted.len() - 1, left_out));
        } else {
            dotted.push(c);
        }
    }
    let written = |at: usize| {
        let before = hidden.partition_point(|h| h.0 < at);
        let last = before.checked_sub(1).and_then(|i| hidden.get(i));
        stretch.ceil_char_boundary(at + last.map_or(0, |h| h.1))
    };
    readings(&dotted, &[], false, false, psl, budget)
        .into_iter()
        .map(|found| found.range)
        .find(|r| hidden.iter().any(|h| r.contains(&h.0)))
        .and_then(|r| stretch.get(written(r.start)..written(r.end)))
}

/// A part of `text` between two things no host can hold has a mark and may be a name, as written or
/// once its escapes are read.
fn hides_a_name(text: &str, psl: &PublicSuffixes, nested: usize) -> bool {
    let mut from = 0usize;
    let units = units(text);
    let stops = units.iter().filter(|u| u.kind == Kind::Stop && !u.dot);
    let ends = stops.map(|u| (u.start, u.end));
    for (start, end) in ends.chain([(text.len(), text.len())]) {
        let part = text.get(from..start).unwrap_or_default();
        let part = part.trim_matches(is_dot);
        if needs_reading(part) && may_be_a_name(part, psl) {
            return true;
        }
        from = end;
    }
    let decoded = decoded_host(text);
    let has_escape = |t: &str| {
        t.match_indices('%')
            .any(|(at, _)| t.get(at..).and_then(escape_len).is_some())
    };
    has_escape(&decoded)
        && decoded.len() < text.len()
        && (nested == 0 || hides_a_name(&decoded, psl, nested - 1))
}

/// A place where a reading may start or end, and how many characters come before it
/// ([`Unit::count`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Place {
    at: usize,
    count: usize,
}

/// The names `text` can be read as, each host once: the whole first, then the shortest pieces.
/// `breaks` are the places where a tab or a line break was removed. With `local`, an `@` follows:
/// what touches it is no domain. With `any_suffix` (after a scheme or `www.`), a name needs no
/// known one.
pub(super) fn readings(
    text: &str,
    breaks: &[usize],
    local: bool,
    any_suffix: bool,
    psl: &PublicSuffixes,
    budget: &mut Budget,
) -> Vec<Found> {
    let mut out = Vec::new();
    // Without a mark there is one reading, and it is an item.
    if text.is_ascii() && breaks.is_empty() && !text.contains('%') {
        return out;
    }
    let units = units(text);
    let mut hosts = HashSet::new();
    for part in parts(text, &units, breaks, local, any_suffix) {
        part.readings(psl, budget, &mut hosts, &mut out);
    }
    out
}

/// The parts of `text`, whose units are `units`, for [`readings`].
fn parts<'a>(
    text: &'a str,
    units: &'a [Unit],
    breaks: &'a [usize],
    local: bool,
    any_suffix: bool,
) -> Vec<Part<'a>> {
    let mut out = Vec::new();
    let mut from = 0usize;
    // The place after the `%` of the escape before the part: `50%descuento.example`.
    let mut early = None;
    // No host has an empty label.
    let double = |i: usize| {
        let dot = |i: usize| units.get(i).is_some_and(|u| u.dot);
        dot(i) && i > 0 && dot(i - 1)
    };
    for i in 0..=units.len() {
        let unit = units.get(i);
        if unit.is_some_and(|u| u.kind != Kind::Stop) && !double(i) {
            continue;
        }
        out.push(Part {
            text,
            units: units.get(from..i).unwrap_or_default(),
            early,
            breaks,
            local: local && unit.is_none(),
            any_suffix,
        });
        from = i + 1;
        early = unit.filter(|u| u.escape).map(|u| u.end - 2);
    }
    out
}

/// A part of a stretch with nothing in it that no host can hold.
struct Part<'a> {
    text: &'a str,
    units: &'a [Unit],
    early: Option<usize>,
    breaks: &'a [usize],
    local: bool,
    any_suffix: bool,
}

impl Part<'_> {
    /// The places where a reading may start, and where it may end, in order.
    fn places(&self) -> (Vec<Place>, Vec<Place>) {
        let (mut starts, mut ends): (Vec<Place>, Vec<Place>) = (Vec::new(), Vec::new());
        let (Some(first), Some(last)) = (self.units.first(), self.units.last()) else {
            return (starts, ends);
        };
        let place = |at, count| Place { at, count };
        starts.extend(self.early.map(|at| place(at, first.count)));
        starts.push(place(first.start, first.count));
        // The script of the letters before, and where the digits after them start.
        let mut script: Option<Script> = None;
        let mut digits: Option<Place> = None;
        let mut before_ignored = false;
        // Only the breaks inside the part: there may be many of both.
        let before = self.breaks.partition_point(|&at| at <= first.start);
        let breaks = self.breaks.get(before..).unwrap_or_default();
        let mut breaks = breaks.iter().peekable();
        for unit in self.units {
            while let Some(&&at) = breaks.peek()
                && at <= unit.start
            {
                breaks.next();
                if at == unit.start {
                    starts.push(place(at, unit.count));
                    ends.push(place(at, unit.count));
                }
            }
            let c = self.text.get(unit.start..).and_then(|r| r.chars().next());
            let c = c.unwrap_or_default();
            let ignored = unit.kind == Kind::Mark { ignored: true };
            let here = place(unit.start, unit.count);
            let after = place(unit.end, unit.count + usize::from(!ignored));
            let cut = match unit.kind {
                Kind::Letter if is_mark(c) && !is_spaceless(c) => false,
                Kind::Letter => {
                    let new = Script::of(c);
                    if new == Script::Any {
                        digits = digits.or(Some(here));
                    } else {
                        if script.is_some_and(|script| script != new) {
                            for place in digits.into_iter().chain([here]) {
                                starts.push(place);
                                ends.push(place);
                            }
                        }
                        script = Some(new);
                        digits = None;
                    }
                    // A digit after a script written without spaces is of another one.
                    if new == Script::Any && script == Some(Script::Spaceless) {
                        starts.push(here);
                        ends.push(here);
                    }
                    false
                }
                Kind::Dot => is_ideographic_stop(c),
                Kind::Mark { .. } => true,
                Kind::Stop => false,
            };
            if unit.kind != Kind::Letter {
                (script, digits) = (None, None);
            }
            if cut {
                // Ignored characters in a row are one mark.
                if ignored && before_ignored {
                    starts.pop();
                } else {
                    ends.push(here);
                }
                if unit.escape {
                    starts.push(place(unit.end - 2, after.count));
                }
                if !ignored {
                    starts.push(here);
                    ends.push(after);
                }
                starts.push(after);
            }
            before_ignored = ignored && cut && !unit.escape;
        }
        if !self.local {
            ends.push(place(last.end, last.count + 1));
        }
        starts.sort_by_key(|p| p.at);
        starts.dedup_by_key(|p| p.at);
        ends.sort_by_key(|p| p.at);
        ends.dedup_by_key(|p| p.at);
        (starts, ends)
    }

    /// The ones of `places` that end a name with a known suffix, each with the start of its last dot.
    fn ends(
        &self,
        places: Vec<Place>,
        psl: &PublicSuffixes,
        budget: &mut Budget,
    ) -> Vec<(Place, usize)> {
        let mut ends: Vec<(Place, usize)> = Vec::new();
        let dots: Vec<&Unit> = self.units.iter().filter(|u| u.dot).collect();
        let Some(first_dot) = dots.first() else {
            return ends;
        };
        for end in places.into_iter().filter(|e| e.at > first_dot.start) {
            let before = dots.partition_point(|d| d.end <= end.at);
            let mut dots = dots.get(..before).unwrap_or_default();
            // The outer dots.
            let mut at = end.at;
            while let Some((dot, rest)) = dots.split_last()
                && dot.end == at
            {
                (at, dots) = (dot.start, rest);
            }
            let Some(dot) = dots.last() else { continue };
            let end = Place { at, ..end };
            let known = self.has_suffix(dots, end, psl, budget);
            if known {
                ends.push((end, dot.start));
            }
            // The next word glued to the name after a full stop.
            if let Some((glued, dots)) = dots.split_last()
                && (!known
                    || last_label_looks_glued(self.text.get(glued.start..at).unwrap_or_default()))
                && let Some(dot) = dots.last()
            {
                let end = Place {
                    at: glued.start,
                    count: glued.count,
                };
                if self.has_suffix(dots, end, psl, budget) {
                    ends.push((end, dot.start));
                }
            }
        }
        ends.dedup();
        ends
    }

    fn readings(
        &self,
        psl: &PublicSuffixes,
        budget: &mut Budget,
        hosts: &mut HashSet<String>,
        out: &mut Vec<Found>,
    ) {
        let (Some(first), Some(last)) = (self.units.first(), self.units.last()) else {
            return;
        };
        let (starts, places) = self.places();
        if starts.len() < 2 && places.len() < 2 && self.is_an_item(first, last) {
            return;
        }
        let ends = self.ends(places, psl, budget);
        // By how many places a reading leaves out between its ends, so the shortest come first.
        let mut nexts: Vec<(Place, usize)> = ends
            .iter()
            .map(|&(end, dot)| (end, starts.partition_point(|s| s.at < dot)))
            .collect();
        let whole = nexts.last().zip(starts.first());
        if let Some((&(end, _), &start)) = whole
            && fits(start, end)
        {
            self.read(start, end, psl, budget, hosts, out);
        }
        while !nexts.is_empty() {
            nexts.retain_mut(|(end, next)| {
                let start = next.checked_sub(1).and_then(|at| starts.get(at));
                let Some(&start) = start else { return false };
                *next -= 1;
                fits(start, *end) && self.read(start, *end, psl, budget, hosts, out)
            });
        }
    }

    /// The part is the whole stretch, and has nothing that needs reading: the item is the same.
    fn is_an_item(&self, first: &Unit, last: &Unit) -> bool {
        first.start == 0 && last.end == self.text.len() && !needs_reading(self.text)
    }

    /// The text before `end`, whose dots are `dots`, ends in a suffix that a name may have.
    fn has_suffix(
        &self,
        dots: &[&Unit],
        end: Place,
        psl: &PublicSuffixes,
        budget: &mut Budget,
    ) -> bool {
        if self.any_suffix {
            return true;
        }
        dots.iter().rev().take(SUFFIX_LABELS).any(|dot| {
            let tail = self.text.get(dot.end..end.at).unwrap_or_default();
            let start = Place {
                at: dot.end,
                count: dot.count + 1,
            };
            fits(start, end)
                && budget.take(tail)
                && parse_host(&format!("a.{tail}"))
                    .is_ok_and(|h| h.kind == HostKind::Domain && has_known_suffix(&h.ascii, psl))
        })
    }

    /// Reads `text[start..end]`, and adds it if it is a name. `false` when a longer one is over the
    /// bounds too.
    fn read(
        &self,
        start: Place,
        end: Place,
        psl: &PublicSuffixes,
        budget: &mut Budget,
        hosts: &mut HashSet<String>,
        out: &mut Vec<Found>,
    ) -> bool {
        let written = self.text.get(start.at..end.at).unwrap_or_default();
        let name = written.trim_start_matches(is_dot);
        let from = end.at - name.len();
        if !budget.take(name) {
            return false;
        }
        let Ok(host) = parse_host(name) else {
            return true;
        };
        let known = has_known_suffix(&host.ascii, psl);
        if host.kind == HostKind::Domain
            && (known || self.any_suffix)
            && hosts.insert(host.ascii.clone())
        {
            let quote = |c: char| is_dot(c) || is_end_char(c) || is_cjk_punctuation(c);
            let around = [self.text.get(..from), self.text.get(end.at..)];
            out.push(Found {
                range: from..end.at,
                host: host.ascii,
                whole: around.into_iter().flatten().all(|t| t.chars().all(quote)),
                known,
            });
        }
        true
    }
}

/// A host can be as long as what is between these two places.
fn fits(start: Place, end: Place) -> bool {
    end.count.saturating_sub(start.count) <= MAX_NAME_BYTES
}

/// The script of a letter, as far as people see two in one word.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Script {
    /// One written without spaces between words.
    Spaceless,
    /// Any other.
    Spaced(ScriptClass),
    /// A digit, or a sign that every script has.
    Any,
}

impl Script {
    fn of(c: char) -> Script {
        match script_of(c) {
            _ if is_spaceless(c) => Script::Spaceless,
            ScriptClass::Common => Script::Any,
            script => Script::Spaced(script),
        }
    }
}
