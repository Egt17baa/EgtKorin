// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
//! The last net. No check is complete without it ([`Complete`](super::gate::Complete)): a text with a
//! listed name in view that no «Peligro» card names is not complete, whatever everything else says.
//! It shares nothing with the extractor nor with the letters of the gate, and it only adds a doubt:
//! never a level, never a card, and never the text it found.
//!
//! **In view** is a name with a dot, whole and with its own dots, hyphens and underscores, that has
//! at each side the edge of the text or anything but an ASCII letter or digit. A dot, a hyphen and an
//! underscore are sides too: `phish.test` is in view in `x_phish.test-Oferta.Corre`. It is looked for
//! in every text received (of a QR code, its whole content and each of its values), as it is and
//! decoded, again and again until nothing changes ([`readings`]), and there:
//!
//! - white space other than U+0020 may be anywhere, and is a side too;
//! - each character is read as the Standard maps it (case, width, compatibility forms, its dots), and
//!   as nothing if the Standard ignores it. What is not ASCII as written is a side, whatever it reads
//!   as: `①phish.test`, `ªphish.test`.
//!
//! A name with a character that is not ASCII is looked up as the Standard reads it whole, with each
//! letter and its marks composed and in its Punycode form. At its sides there is anything but a letter.
//!
//! Not in view: a letter or a digit glued to the name (it is another name), a U+0020 inside it, a
//! name written backwards, or with letters that only look like its own.
//!
//! The lists cannot be walked, only asked, so every stretch between two sides is a question. The
//! questions of one check ([`QUESTIONS`]), the readings of a text ([`READINGS`]) and the time
//! ([`Clock`]) are bounded: past any of them, the check is not complete. It comes after everything
//! else, so it takes no time from the cards.

use std::collections::{HashMap, HashSet};

use super::clock::Clock;
use super::url::{parse_host, with_mapped_escapes};

/// Questions of one check, at most. A long ordinary text needs a fifth.
const QUESTIONS: usize = 100_000;
/// How many questions one counts for when the name is not ASCII, and has to be read whole.
const UNICODE_COST: usize = 8;
/// Readings of one text, at most.
const READINGS: usize = 64;
/// Characters of a name and of a label, at most.
const NAME: usize = 253;
const LABEL: usize = 63;
/// What a browser drops from an address before it reads it, and may be inside an escape.
const BREAKS: [char; 3] = ['\t', '\n', '\r'];
/// Where something that some reader drops was. As any white space but U+0020, it may be anywhere in a
/// name and is a side of one, and here it may be in an escape too: so a reading with it is the one of who
/// drops that, and also of who does not.
const SEAM: char = '\u{B}';
/// A [`SEAM`] in the place of the end of a line.
const LINE_SEAM: char = '\u{C}';
/// What is read for a character of [`SEAMS`] that a text has: other white space.
const SPACE: &str = "\u{85}";
const SEAMS: [char; 2] = [SEAM, LINE_SEAM];
/// What may be in an escape for who drops the breaks of an address first.
const DROPPED: [char; 5] = [SEAM, LINE_SEAM, '\t', '\n', '\r'];
/// Characters of the end of a text that say if a coded escape goes on after it: up to three codes.
const CODED: usize = 8;
/// What starts an escape.
const SIGNS: [char; 3] = ['%', '=', '\\'];
/// Characters of a decomposed text that may be one when composed.
const DECOMPOSED: usize = 4;

/// The texts of one check.
#[derive(Default)]
pub(crate) struct Texts<'a> {
    /// What a QR code hides because it may hold a wifi password.
    pub(crate) hidden: Vec<&'a str>,
    pub(crate) read: Vec<&'a str>,
    /// They are of a QR code.
    pub(crate) code: bool,
}

/// What the net asks of a name, lower-case and in ASCII.
pub(crate) struct Lists<'a> {
    /// It is an entry of a danger list.
    pub(crate) is_listed: &'a dyn Fn(&str) -> bool,
    /// A card says so already. It does not count for what is hidden.
    pub(crate) is_said: &'a dyn Fn(&str) -> bool,
    /// The first name is never blocked, although the second, a part of it, is an entry.
    pub(crate) is_spared: &'a dyn Fn(&str, &str) -> bool,
}

/// What was found in the texts of one check. Only [`Net::of`] says that nothing was, and nobody else
/// writes what it says. It has no `Debug`, and it does not keep what it found.
pub(crate) struct Net {
    /// A listed name is in view.
    hit: bool,
    /// And it is in what the code hides.
    in_hidden: bool,
    /// Something was asked that may be a name, not a figure.
    asked: bool,
    /// The deadline passed before the end.
    late: bool,
    /// There was too much to ask.
    over: bool,
    /// The text was too long, and nobody read it.
    unread: bool,
    /// A QR code has a `\uXXXX`, which nobody reads here.
    has_units: bool,
    left: usize,
}

impl Net {
    /// The net of a text that nobody reads: it is never complete.
    pub(crate) fn unread() -> Net {
        Net {
            hit: false,
            in_hidden: false,
            asked: false,
            late: false,
            over: false,
            unread: true,
            has_units: false,
            left: 0,
        }
    }

    /// Looks in `texts` for a name of `lists`, until `clock` says to stop. What is hidden shares the
    /// clock and the questions with the rest.
    pub(crate) fn of(texts: &Texts, lists: &Lists, clock: &mut Clock) -> Net {
        let mut net = Net {
            unread: false,
            left: QUESTIONS,
            ..Net::unread()
        };
        let mut map = Map::default();
        let mut seen: HashSet<String> = HashSet::new();
        let hidden = texts.hidden.iter().map(|text| (text, true));
        for (text, hidden) in hidden.chain(texts.read.iter().map(|text| (text, false))) {
            // Each reading is decoded in every way in its turn.
            let mut waiting = vec![text.replace(SEAMS, SPACE)];
            let mut read = 0;
            while let Some(reading) = waiting.pop() {
                if seen.contains(&reading) {
                    continue;
                }
                read += 1;
                net.over |= read > READINGS;
                net.has_units |= texts.code && has_unit(&reading);
                if !net.is_done() {
                    net.look_in(&reading, &mut map, lists, hidden, clock);
                    net.in_hidden = net.hit && hidden;
                }
                if net.is_done() {
                    return net;
                }
                waiting.extend(readings(&reading, texts.code));
                seen.insert(reading);
            }
        }
        net
    }

    /// A listed name is in view.
    pub(crate) fn hit(&self) -> bool {
        self.hit
    }

    /// And it is in what the code hides.
    pub(crate) fn in_hidden(&self) -> bool {
        self.in_hidden
    }

    /// Something was asked that may be a name, not a figure.
    pub(crate) fn asked(&self) -> bool {
        self.asked
    }

    /// The deadline passed before the end.
    pub(crate) fn late(&self) -> bool {
        self.late
    }

    /// There was too much to ask.
    pub(crate) fn over(&self) -> bool {
        self.over
    }

    /// The text was too long, and nobody read it.
    pub(crate) fn is_unread(&self) -> bool {
        self.unread
    }

    /// A QR code has a `\uXXXX`, which nobody reads here.
    pub(crate) fn has_units(&self) -> bool {
        self.has_units
    }

    fn is_done(&self) -> bool {
        self.hit || self.late || self.over
    }

    fn look_in(
        &mut self,
        text: &str,
        map: &mut Map,
        lists: &Lists,
        hidden: bool,
        clock: &mut Clock,
    ) {
        let mut run = Run::default();
        let mut gap = false;
        for c in text.chars() {
            if clock.step() {
                self.late = true;
                return;
            }
            if c != ' ' && c.is_whitespace() {
                gap = true;
                continue;
            }
            let (mapped, is_letter) = map.read(c);
            // A character that is ignored is a side too.
            gap |= mapped.is_empty();
            for m in mapped.chars() {
                if m.is_ascii_alphanumeric() || ".-_".contains(m) || !m.is_ascii() {
                    run.push(Char {
                        c: m,
                        gap,
                        written: c.is_ascii(),
                        side: !c.is_ascii_alphanumeric(),
                        weak_side: !is_letter,
                    });
                } else {
                    self.look_in_run(&run, lists, hidden, clock);
                    run.clear();
                }
                gap = false;
            }
            if self.is_done() {
                return;
            }
        }
        self.look_in_run(&run, lists, hidden, clock);
    }

    /// Asks about every stretch of `run` between two sides that has a dot.
    fn look_in_run(&mut self, run: &Run, lists: &Lists, hidden: bool, clock: &mut Clock) {
        if !run.text.contains('.') {
            return;
        }
        for (start, first) in run.chars.iter().enumerate() {
            let before = start.checked_sub(1).and_then(|at| run.chars.get(at));
            let after = |side: fn(&Char) -> bool| first.gap || before.is_none_or(side);
            let (strong, weak) = (after(|c| c.side), after(|c| c.weak_side));
            if !strong && !weak {
                continue;
            }
            if clock.step() {
                self.late = true;
                return;
            }
            let (mut ascii, mut dotted, mut label) = (true, false, 0);
            for (len, char) in run.chars.iter().skip(start).enumerate() {
                ascii &= char.c.is_ascii();
                let most = if ascii { 1 } else { DECOMPOSED };
                if len >= NAME * most || !(ascii || weak) {
                    break;
                }
                if char.c == '.' {
                    if label == 0 {
                        break;
                    }
                    (label, dotted) = (0, true);
                    continue;
                }
                label += 1;
                if label > LABEL * most {
                    break;
                }
                let end = start + len + 1;
                let next = run.chars.get(end);
                let is_end = next
                    .is_none_or(|next| next.gap || if ascii { next.side } else { next.weak_side });
                if !dotted || !is_end || (ascii && !strong) {
                    continue;
                }
                let is_hit = |name: &str| {
                    (lists.is_listed)(name)
                        && (hidden || !(lists.is_said)(name))
                        && !run.is_spared(start, end, lists)
                };
                self.ask(run.between(start, end), ascii, &is_hit);
                if self.is_done() {
                    return;
                }
                if clock.step() {
                    self.late = true;
                    return;
                }
            }
        }
    }

    fn ask(&mut self, name: &str, ascii: bool, is_listed: &dyn Fn(&str) -> bool) {
        let cost = if ascii { 1 } else { UNICODE_COST };
        let Some(left) = self.left.checked_sub(cost) else {
            self.over = true;
            return;
        };
        self.left = left;
        let last = name.rsplit('.').next().unwrap_or_default();
        self.asked |= !last.starts_with(|c: char| c.is_ascii_digit());
        self.hit = if ascii {
            is_listed(name)
        } else {
            parse_host(name).is_ok_and(|host| is_listed(&host.ascii))
        };
    }
}

/// A character of a name, as it is read.
struct Char {
    c: char,
    /// Something that is not read was right before it.
    gap: bool,
    /// It is written like this, but for its case.
    written: bool,
    /// It is a side of a name beside it, and of one with a character that is not ASCII.
    side: bool,
    weak_side: bool,
}

/// Characters of names, one after another.
#[derive(Default)]
struct Run {
    text: String,
    /// Where each character starts in `text`.
    starts: Vec<usize>,
    chars: Vec<Char>,
}

impl Run {
    fn push(&mut self, char: Char) {
        self.starts.push(self.text.len());
        self.text.push(char.c);
        self.chars.push(char);
    }

    fn clear(&mut self) {
        self.text.clear();
        self.starts.clear();
        self.chars.clear();
    }

    /// The listed name from `start` to `end` is only the end of a longer one that is never blocked:
    /// written whole, with nothing else beside it, so that every reader has that one.
    fn is_spared(&self, start: usize, end: usize, lists: &Lists) -> bool {
        // `at` goes on from the character before, with nothing dropped between them.
        let goes_on = |at: usize| self.chars.get(at).is_some_and(|char| !char.gap);
        let mut first = start;
        while first > 0 && goes_on(first) {
            first -= 1;
        }
        let mut last = end;
        while goes_on(last) && self.chars.get(last).is_some_and(|char| char.c == '.') {
            last += 1;
        }
        let inside = self.chars.get(first..last).unwrap_or_default();
        if goes_on(last) || !inside.iter().all(|char| char.written) {
            return false;
        }
        let (name, listed) = (self.between(first, end), self.between(start, end));
        let is_spared = |name: &str| {
            let is_name = parse_host(name).is_ok_and(|host| host.ascii == name);
            is_name && (lists.is_spared)(name, listed)
        };
        // Who drops what is before it glues the character before that to it; a dot, one more label.
        let glued = first.checked_sub(1).and_then(|at| self.chars.get(at));
        let is_glued = |char: &Char| {
            let name = format!("{}{name}", char.c);
            char.c != '.' && !is_spared(&name)
        };
        is_spared(name) && !glued.is_some_and(is_glued)
    }

    fn between(&self, start: usize, end: usize) -> &str {
        let at = |i: usize| self.starts.get(i).copied().unwrap_or(self.text.len());
        self.text.get(at(start)..at(end)).unwrap_or_default()
    }
}

/// How the characters of a check are read, each looked up once.
#[derive(Default)]
struct Map(HashMap<char, (String, bool)>);

impl Map {
    /// What `c` is read as, nothing if it is ignored; and whether it is a letter, as written.
    fn read(&mut self, c: char) -> (&str, bool) {
        let (text, is_letter) = self.0.entry(c).or_insert_with(|| {
            let text = read_char(c);
            // One that is read as another (`Ⓐ`, `ａ`) is not what it looks like.
            let is_letter = c.is_alphabetic() && c.to_lowercase().eq(text.chars());
            (text, is_letter)
        });
        (text, *is_letter)
    }
}

/// What the Standard reads `c` as, or a space if no name can have it.
fn read_char(c: char) -> String {
    if c.is_ascii() {
        return c.to_ascii_lowercase().to_string();
    }
    // Compatibility forms of its dots, which it does not take.
    if "\u{2024}\u{FE12}\u{FE52}".contains(c) {
        return ".".to_string();
    }
    let is_read = |text: &str| !text.contains(['\u{FFFD}', ' ']);
    let (alone, _) = idna::domain_to_unicode(&c.to_string());
    if is_read(&alone) {
        return alone;
    }
    // A mark, which cannot be first.
    let (after, _) = idna::domain_to_unicode(&format!("1{c}"));
    match after.strip_prefix('1') {
        Some(mark) if is_read(mark) => mark.to_string(),
        // The whole name says whether it can have it.
        _ if c.is_alphanumeric() || matches!(c, '\u{200C}' | '\u{200D}') => c.to_string(),
        _ => " ".to_string(),
    }
}

/// `text` as each reader that decodes it once has it: with `%XX`, and in a QR code (`code`) also with
/// `=XX`, with its soft line breaks or without any, with `\` escapes, and without the folds of the
/// lines of a card. Readers do not agree on what ends a line, and one reading for each of them would be
/// too many: all of what any of them drops is dropped, and a [`SEAM`] is left there.
///
/// A browser drops every tab and line break first. Here they are only dropped where one would keep
/// an escape from being read: at the end of a name, the next line would be glued to it. And always in
/// another reading: `phish.test%` and `30` in two lines are `phish.test0` for who drops the break, and
/// `phish.test%` for who cuts the text at the line.
///
/// And an escape with a sign that the Standard changes (`\u{FF05}73`) is written in ASCII in one more reading.
fn readings(text: &str, code: bool) -> Vec<String> {
    let has_breaks = text.contains(BREAKS);
    if code {
        // Every other reading of a code is already so.
        let plain = settled(text);
        if plain != text {
            return vec![plain];
        }
    }
    let mut out = Vec::new();
    // Chromium reads the escapes that are there once `\u{FF05}` is a `%`.
    out.extend(with_mapped_escapes(text));
    if text.contains('%') {
        out.push(decoded(text, '%', false));
        if has_breaks {
            out.push(decoded(text, '%', true));
        }
    }
    if code && text.contains('=') {
        let soft = joined(text, Ends::Any);
        out.push(decoded(&soft, '=', false));
        if soft != text {
            // The first `=` of two is no longer beside the second.
            if has_new_escape(&soft) {
                out.push(decoded(text, '=', false));
            }
            // The `=` before the other ends may be of an escape.
            let written = joined(text, Ends::Written);
            out.push(decoded(&written, '=', false));
            if written != soft && written.contains(BREAKS) {
                out.push(decoded(&written, '=', true));
            }
            // What is left together may be another: who joins the lines until there is none drops it too.
            let again = joined(&written, Ends::Written);
            if again != written {
                out.push(decoded(&again, '=', false));
                if again.contains(BREAKS) {
                    out.push(decoded(&again, '=', true));
                }
            }
            let by_lf = joined(text, Ends::Lf);
            // A `=` that is left there ends its line.
            if by_lf != written && by_lf != text && has_cut_escape(&by_lf) {
                out.push(decoded(&by_lf, '=', false));
            }
            // And it may be of an escape, among others that go one after another.
            let again = joined(&by_lf, Ends::Lf);
            if again != by_lf && has_cut_escape(&again) {
                out.push(decoded(&again, '=', true));
            }
            if soft.contains(BREAKS) {
                out.push(decoded(&soft, '=', true));
            }
        }
        // Without its soft breaks it is already there, if none of them is in an escape.
        if has_breaks && (soft == text || has_broken_escape(text)) {
            out.push(decoded(text, '=', true));
        }
    }
    if code && text.contains('\\') {
        out.push(unescaped(text, true));
        out.push(unescaped(text, false));
    }
    if code && has_breaks {
        out.push(unfolded(text, Folds::All));
    }
    let settle = |text: &String| {
        if code { settled(text) } else { tidy(text) }
    };
    out.iter().map(settle).collect()
}

/// `text` with a seam in the place of each fold that is in no escape, and of each `\` that is only
/// before a character: a name in view for who keeps them is in view there too.
fn settled(text: &str) -> String {
    let text = if text.contains(BREAKS) {
        unfolded(text, Folds::Closed)
    } else {
        text.to_string()
    };
    tidy(&unescaped_plain(&text))
}

/// `text` with a [`SEAM`] for each `\` that is not beside another, nor before a line break, written or
/// not, nor before a `u`, nor in another escape.
fn unescaped_plain(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.char_indices().peekable();
    while let Some((_, c)) = chars.next() {
        let is_plain = c == '\\'
            && !out.ends_with('\\')
            && chars.peek().is_some_and(|(next, c)| {
                let is_other = !DROPPED.contains(c) && !SIGNS.contains(c) && !"nNuU ".contains(*c);
                is_other && !is_open(&out, text.get(*next..).unwrap_or_default())
            });
        out.push(if is_plain { SEAM } else { c });
    }
    out
}

/// An escape that `before` ends in may go on in `after`: who drops what is between them reads another
/// character there, and not what comes after it.
fn is_open(before: &str, after: &str) -> bool {
    // A soft break may have blanks after its `=`, and other folds.
    let sign = before.trim_end_matches([' ', '\t', '\n', '\r', SEAM, LINE_SEAM]);
    let before = if sign.ends_with('=') { sign } else { before };
    let mut last = before.chars().rev().filter(|c| !DROPPED.contains(c));
    let last = [last.next(), last.next(), last.next()].map(Option::unwrap_or_default);
    let after = after
        .trim_start_matches(DROPPED)
        .trim_start_matches([' ', '\t']);
    let after = after.trim_start_matches(DROPPED);
    let is_sign = |c: char| c == '%' || c == '=';
    let is_half = is_sign(last[0]) || (is_sign(last[1]) && last[0].is_ascii_hexdigit());
    let is_coded = is_half_of_coded(before) && starts_coded_digit(after);
    let goes_on = |c: char| c.is_ascii_hexdigit() || SIGNS.contains(&c);
    last[0] == '\\'
        || is_coded
        || (is_half && after.starts_with(goes_on))
        || (is_sign(last[2]) && after.starts_with(SIGNS))
}

/// `text` ends in half an escape, the sign or the digit of which is written as another one (`=3D6`,
/// `%25`, `=253D`, `=3D=36`).
fn is_half_of_coded(text: &str) -> bool {
    let last = text.chars().rev().filter(|c| !DROPPED.contains(c));
    let last: Vec<char> = last.take(CODED).collect();
    let is_sign = |c: &char| "%=".contains(*c);
    let is_coded = |mut last: &[char]| {
        while let [low, high, rest @ ..] = last
            && matches!((high, low), ('3', 'D' | 'd') | ('2', '5'))
        {
            last = rest;
        }
        last.first().is_some_and(is_sign)
    };
    let without_digit = match last.as_slice() {
        [low, '3', sign, rest @ ..] if low.is_ascii_digit() && is_sign(sign) => Some(rest),
        [low, '4' | '6', sign, rest @ ..] if ('1'..='6').contains(low) && is_sign(sign) => {
            Some(rest)
        }
        [digit, rest @ ..] if digit.is_ascii_hexdigit() => Some(rest),
        _ => None,
    };
    is_coded(&last) || without_digit.is_some_and(is_coded)
}

/// An escape of `text` is not the same without a soft break: the `=` of that one is its own, or is in it.
fn has_broken_escape(text: &str) -> bool {
    let mut is_half = false;
    text.split('=').any(|part| {
        let mut code = part.chars().filter(|c| !DROPPED.contains(c));
        let mut is_digit = || code.next().is_some_and(|c| c.is_ascii_hexdigit());
        let is_broken = part.starts_with(DROPPED) && is_digit() && (is_half || is_digit());
        let mut code = part.chars().filter(|c| !DROPPED.contains(c));
        is_half = code.next().is_some_and(|c| c.is_ascii_hexdigit()) && code.next().is_none();
        is_broken
    })
}

/// A line of `text` ends with a `=`, and what comes after it may be the digits of an escape.
fn has_cut_escape(text: &str) -> bool {
    let blanks = [' ', '\t', '\n', '\r', SEAM, LINE_SEAM];
    text.split('=').skip(1).any(|after| {
        let next = after.trim_start_matches(blanks);
        let blank = after.strip_suffix(next).unwrap_or_default();
        blank.contains(['\n', '\r']) && starts_digit(next)
    })
}

/// In `soft`, without its soft breaks, one of them was in an escape, or in one written as others.
fn has_new_escape(soft: &str) -> bool {
    let mut parts = soft.split_inclusive(LINE_SEAM).peekable();
    let mut is_new = false;
    while let Some(before) = parts.next() {
        let after = parts
            .peek()
            .map_or("", |after| after.trim_start_matches(DROPPED));
        is_new |= starts_coded_digit(after) && is_half_of_coded(before);
    }
    is_new
}

/// `text` starts with a hexadecimal digit, or with one written as an escape, or as an escape of one.
fn starts_coded_digit(text: &str) -> bool {
    match text.strip_prefix(['%', '=']) {
        Some(code) => code.starts_with(['2', '3', '4', '6']),
        None => text.starts_with(|c: char| c.is_ascii_hexdigit()),
    }
}

/// `text` starts with a hexadecimal digit, or with an escape that may be one.
fn starts_digit(text: &str) -> bool {
    let is_digit = |c: char| c.is_ascii_hexdigit();
    text.strip_prefix('%').unwrap_or(text).starts_with(is_digit)
}

/// A `=` and a hexadecimal digit start `text`.
fn starts_code(text: &str) -> bool {
    let after = text.strip_prefix('=');
    after.is_some_and(|after| after.starts_with(|c: char| c.is_ascii_hexdigit()))
}

/// What ends a line for who looks for its soft break.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Ends {
    /// As [`line_end`] has it, or the seam of a fold.
    Any,
    /// The same, but a seam only if no escape goes on after it.
    Written,
    /// The same, but a CR alone, or blanks before the end, only after no other `=` and if no escape goes
    /// on after it.
    Lf,
}

/// `text` with a [`SEAM`] for each soft line break: a `=` at the end of a line, with or without blanks
/// after it, and that end, as [`line_end`] has it. In one pass, as [`unfolded`].
fn joined(text: &str, ends: Ends) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    // What is left of the text after the last run of `=` and blanks, and if a digit starts it. Every `=` of
    // the run asks for it, and it is looked for once.
    let mut run: Option<(usize, bool)> = None;
    while let Some((before, after)) = rest.split_once('=') {
        out.push_str(before);
        let end = after.trim_start_matches([' ', '\t', SEAM, LINE_SEAM]);
        // After a `=` with one digit or none, this one is not of the same escape.
        let mut last = out.chars().rev().filter(|c| !DROPPED.contains(c));
        let is_second = last.next().is_some_and(|c| {
            let mut is_half = || c.is_ascii_hexdigit() && last.next() == Some('=');
            c == '=' || (ends == Ends::Written && is_half())
        });
        // The other `=` after it may go too.
        let mut is_escape = || {
            if is_second {
                return false;
            }
            let blanks = [' ', '\t', '\n', '\r', SEAM, LINE_SEAM];
            // The next one has its own escape.
            if starts_code(after.trim_start_matches(blanks)) {
                return false;
            }
            match run {
                Some((left, starts)) if left <= after.len() => starts,
                _ => {
                    let left = after.trim_start_matches(|c| c == '=' || blanks.contains(&c));
                    let starts = starts_digit(left);
                    run = Some((left.len(), starts));
                    starts
                }
            }
        };
        let is_lf = after
            .trim_start_matches([SEAM, LINE_SEAM, '\r'])
            .starts_with('\n');
        let next = match line_end(end) {
            Some(_) if ends == Ends::Lf && !is_lf && (is_second || is_escape()) => None,
            None if ends != Ends::Any && is_escape() => None,
            // The seam of a fold, or the last one of some with blanks between them.
            None => after
                .strip_suffix(end)
                .and_then(|blank| blank.rfind(LINE_SEAM))
                .and_then(|at| after.get(at + LINE_SEAM.len_utf8()..)),
            next => next,
        };
        rest = if let Some(next) = next {
            add_seam(&mut out, LINE_SEAM);
            // For who ends the line at the first CR there is another end, and it may be of a fold.
            let more = next.trim_start_matches(['\n', '\r']);
            let is_fold =
                more.starts_with([' ', '\t']) || (more.starts_with('=') && !starts_code(more));
            // Or it cuts an escape, or is of the `=` before.
            let is_cut = ends == Ends::Written && {
                let before = out.trim_end_matches(LINE_SEAM);
                let digit = |c: char| c.is_ascii_hexdigit();
                before.strip_suffix(digit).unwrap_or(before).ends_with('=')
            };
            if end.starts_with("\r\r") && ends != Ends::Lf && (is_fold || is_cut) {
                out.push('\n');
            }
            next
        } else {
            out.push('=');
            after
        };
    }
    out + rest
}

/// Which folds of a text go.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Folds {
    /// The ones that no escape goes across.
    Closed,
    /// Every one.
    All,
}

/// `text` with a [`SEAM`] for each fold of its lines: the end of one, as [`line_end`] has it, and the
/// space or the tab after it. In one pass: what is left together when one goes is not another, and
/// every other break stays as it is.
fn unfolded(text: &str, folds: Folds) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find(['\n', '\r']) {
        let (line, after) = rest.split_at(at);
        out.push_str(line);
        // Of some CR with no LF, only the last one may be of a fold.
        let after = if line.ends_with('=') {
            after
        } else {
            let seen = after.trim_start_matches('\r');
            let lone = after.len() - seen.len();
            let kept = if seen.starts_with('\n') {
                0
            } else {
                lone.saturating_sub(1)
            };
            let (kept, after) = after.split_at(kept);
            out.push_str(kept);
            after
        };
        let mut next = line_end(after).unwrap_or_default();
        // For who ends the line at the first CR there is an empty one too. After a `=` that only counts
        // if an escape may go on there.
        let seen = after.trim_start_matches([' ', '\t', '\n', '\r', SEAM, LINE_SEAM]);
        let is_code = |c: char| c.is_ascii_hexdigit() || c == '=';
        let is_seen = !line.ends_with('=') || seen.starts_with(is_code);
        let mut empty = usize::from(is_seen && after.starts_with("\r\r"));
        // Who goes past the empty lines has one end, and maybe an escape there.
        while line.ends_with('=')
            && let Some(more) = line_end(next)
        {
            next = more;
            empty += 1;
        }
        let fold = next.trim_start_matches(SEAMS);
        // For who drops the tabs first, the blank of the fold is the space after them.
        let after_tabs = fold.trim_start_matches('\t');
        let after_tabs = after_tabs
            .strip_prefix(' ')
            .filter(|_| fold.starts_with('\t'));
        let fold = after_tabs.or_else(|| fold.strip_prefix([' ', '\t']));
        let fold = fold.filter(|next| match folds {
            Folds::Closed => !is_open(&out, next),
            Folds::All => true,
        });
        rest = if let Some(next) = fold {
            add_seam(&mut out, LINE_SEAM);
            // And who does not go past them may have more folds.
            if next
                .trim_start_matches(['\n', '\r'])
                .starts_with([' ', '\t'])
            {
                out.push_str(&"\n".repeat(empty));
            }
            next
        } else {
            out.push_str(after.strip_suffix(next).unwrap_or(after));
            next
        };
    }
    out + rest
}

/// `text` without the seams that change nothing, so that two readings with the same names are one: only
/// one is left of some in a row, and only where it cuts a name or an escape.
fn tidy(text: &str) -> String {
    let is_kept = |c: char| c.is_alphanumeric() || "%=\\.-_".contains(c) || !c.is_ascii();
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if !SEAMS.contains(&c) {
            out.push(c);
            continue;
        }
        let mut is_line = c == LINE_SEAM;
        while let Some(more) = chars.next_if(|c| SEAMS.contains(c)) {
            is_line |= more == LINE_SEAM;
        }
        let blanks = [' ', '\t', SEAM, LINE_SEAM];
        if is_line && out.trim_end_matches(blanks).ends_with('=') {
            out.push(LINE_SEAM);
        } else if out.ends_with(is_kept) && chars.peek().is_some_and(|c| is_kept(*c)) {
            out.push(SEAM);
        }
    }
    out
}

/// `seam` at the end of `out`, once.
fn add_seam(out: &mut String, seam: char) {
    if !out.ends_with(seam) {
        out.push(seam);
    }
}

/// What comes after the end of a line that starts `text`: a LF, a CR, or some CR and a LF. No reader
/// takes them all, but a [`SEAM`] is there for the others too.
fn line_end(text: &str) -> Option<&str> {
    let visible = text.trim_start_matches('\r');
    let lone = || text.strip_prefix('\r');
    visible.strip_prefix('\n').or_else(lone)
}

/// `text` with each `sign` and two hexadecimal digits read as the byte they say. With `join`, with tabs
/// and line breaks among them too, and between the escapes of one character. A character that had one
/// of them, or a [`SEAM`], has a [`SEAM`] before it.
fn decoded(text: &str, sign: char, join: bool) -> String {
    let bytes = text.as_bytes();
    // The first byte that is not dropped, and where the next one is.
    let visible = |from: usize| {
        let rest = bytes.get(from..).unwrap_or_default();
        let is_dropped =
            |b: &u8| SEAMS.contains(&char::from(*b)) || (join && b"\t\n\r".contains(b));
        let at = rest.iter().position(|b| !is_dropped(b))?;
        Some((*rest.get(at)?, from + at + 1))
    };
    let digit = |from: usize| {
        let (byte, next) = visible(from)?;
        let digit = char::from(byte).to_digit(16)?;
        Some((u8::try_from(digit).ok()?, next))
    };
    // The byte of the escape whose sign is right before `from`.
    let code = |from: usize| {
        let (high, next) = digit(from)?;
        let (low, next) = digit(next)?;
        Some((high << 4 | low, next))
    };
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    // How many bytes the character of the last escapes still needs, and where it starts in `out`,
    // while it has no seam.
    let mut left = 0_u32;
    let mut start = None;
    while let Some(&byte) = bytes.get(at) {
        let next = if left > 0 { visible(at) } else { None };
        let more = next
            .filter(|(byte, _)| char::from(*byte) == sign)
            .and_then(|(_, next)| code(next))
            .filter(|(byte, _)| byte.leading_ones() == 1);
        let is_sign = char::from(byte) == sign;
        let (read, next) = if let Some(more) = more {
            left -= 1;
            more
        } else {
            let first = is_sign.then(|| code(at + 1)).flatten();
            left = first.map_or(0, |(byte, _)| byte.leading_ones().saturating_sub(1));
            start = first.map(|_| out.len());
            first.unwrap_or((byte, at + 1))
        };
        // An escape has three bytes: with more, something was dropped.
        if next - at > 3
            && let Some(start) = start.take()
        {
            out.insert(start, SEAM as u8);
        }
        if SEAMS.contains(&char::from(read)) && next > at + 1 {
            out.extend(SPACE.bytes());
        } else {
            out.push(read);
        }
        at = next;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// A `\uXXXX` is in `text`, with tabs, line breaks and other `\` among its characters too: who decodes
/// it in another order has them there. It is not decoded, because that doubles the readings of a code.
fn has_unit(text: &str) -> bool {
    // Whether a `\` was right before, and how many characters of `u0000` are read.
    let (mut escaped, mut read) = (false, 0);
    for c in text
        .chars()
        .filter(|c| !BREAKS.contains(c) && !SEAMS.contains(c))
    {
        if c == '\\' {
            escaped = true;
            continue;
        }
        read = match read {
            1.. if c.is_ascii_hexdigit() => read + 1,
            _ => u8::from(escaped && c == 'u'),
        };
        escaped = false;
        if read == 5 {
            return true;
        }
    }
    false
}

/// `text` with each `\` and the character after it read as that character; with `breaks`, `\n` as a
/// line break.
fn unescaped(text: &str, breaks: bool) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        add_seam(&mut out, SEAM);
        chars = chars.as_str().trim_start_matches(SEAMS).chars();
        // Who drops the breaks of an address first has the two characters together.
        let visible = chars.as_str().trim_start_matches(DROPPED);
        if let (true, Some(next)) = (breaks, visible.strip_prefix(['n', 'N'])) {
            chars = next.chars();
            out.push('\n');
        } else {
            out.extend(chars.next());
        }
    }
    out
}

#[cfg(test)]
#[path = "net_tests.rs"]
pub(super) mod tests;
