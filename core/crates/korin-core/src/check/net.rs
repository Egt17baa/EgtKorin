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
use super::url::parse_host;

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
            let mut waiting = vec![(*text).to_string()];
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
/// lines of a card. No reading changes a break that it does not drop: a CRLF made a LF, or a `\r` left
/// alone, is another thing for the next reader.
///
/// A browser drops every tab and line break first. Here they are only dropped where one would keep
/// an escape from being read: at the end of a name, the next line would be glued to it. And always in
/// another reading: `phish.test%` and `30` in two lines are `phish.test0` for who drops the break, and
/// `phish.test%` for who cuts the text at the line.
fn readings(text: &str, code: bool) -> Vec<String> {
    let has_breaks = text.contains(BREAKS);
    let mut out = Vec::new();
    if text.contains('%') {
        out.push(decoded(text, '%', false));
        if has_breaks {
            out.push(decoded(text, '%', true));
        }
    }
    if code && text.contains('=') {
        let soft = joined(text);
        out.push(decoded(&soft, '=', false));
        // What is left together may be another: who joins the lines until there is none drops it too.
        if joined(&soft) != soft {
            out.push(soft);
        }
        if has_breaks {
            out.push(decoded(text, '=', false));
            out.push(decoded(text, '=', true));
        }
    }
    if code && text.contains('\\') {
        out.push(unescaped(text, true));
        out.push(unescaped(text, false));
        if has_breaks {
            out.push(with_whole_breaks(text));
        }
    }
    if code && text.contains('\n') {
        out.push(unfolded(text, |line| {
            line.strip_suffix('\r').unwrap_or(line)
        }));
        // Who ends a line with any number of CR drops them all with the fold.
        if text.contains("\r\r\n") {
            out.push(unfolded(text, |line| line.trim_end_matches('\r')));
        }
    }
    out
}

/// `text` without its soft line breaks: a `=` at the end of a line, before a LF, a CRLF or a CRLF with
/// more than one CR. In one pass, as [`unfolded`].
fn joined(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some((line, next)) = rest.split_once('\n') {
        match line.trim_end_matches('\r').strip_suffix('=') {
            Some(line) => out.push_str(line),
            None => out.extend([line, "\n"]),
        }
        rest = next;
    }
    out + rest
}

/// `text` without the folds of its lines: a LF, what `ended` drops before it, and the space or the tab
/// after it. In one pass: what is left together when one goes is not another, and every other break
/// stays as it is.
fn unfolded(text: &str, ended: fn(&str) -> &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some((line, next)) = rest.split_once('\n') {
        if let Some(next) = next.strip_prefix([' ', '\t']) {
            out.push_str(ended(line));
            rest = next;
        } else {
            out.extend([line, "\n"]);
            rest = next;
        }
    }
    out + rest
}

/// `text` with each `sign` and two hexadecimal digits read as the byte they say. With `join`, with tabs
/// and line breaks among them too, and between the escapes of one character.
fn decoded(text: &str, sign: char, join: bool) -> String {
    let bytes = text.as_bytes();
    // The first byte that is not dropped, and where the next one is.
    let visible = |from: usize| {
        let rest = bytes.get(from..).unwrap_or_default();
        let is_dropped = |b: &u8| join && b"\t\n\r".contains(b);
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
    // How many bytes the character of the last escapes still needs.
    let mut left = 0_u32;
    while let Some(&byte) = bytes.get(at) {
        let next = if join && left > 0 { visible(at) } else { None };
        let more = next
            .filter(|(byte, _)| char::from(*byte) == sign)
            .and_then(|(_, next)| code(next))
            .filter(|(byte, _)| byte.leading_ones() == 1);
        if let Some((byte, next)) = more {
            out.push(byte);
            (at, left) = (next, left - 1);
            continue;
        }
        let is_sign = char::from(byte) == sign;
        let first = is_sign.then(|| code(at + 1)).flatten();
        let (read, next) = first.unwrap_or((byte, at + 1));
        out.push(read);
        at = next;
        left = first.map_or(0, |(byte, _)| byte.leading_ones().saturating_sub(1));
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// A `\uXXXX` is in `text`, with tabs, line breaks and other `\` among its characters too: who decodes
/// it in another order has them there. It is not decoded, because that doubles the readings of a code.
fn has_unit(text: &str) -> bool {
    // Whether a `\` was right before, and how many characters of `u0000` are read.
    let (mut escaped, mut read) = (false, 0);
    for c in text.chars().filter(|c| !BREAKS.contains(c)) {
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

/// `text` with each `\n` that has breaks between its two characters in one piece, as who drops the
/// breaks of an address has it.
fn with_whole_breaks(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some((before, after)) = rest.split_once('\\') {
        out.extend([before, "\\"]);
        let visible = after.trim_start_matches(BREAKS);
        rest = if visible.starts_with(['n', 'N']) {
            visible
        } else {
            after
        };
    }
    out + rest
}

/// `text` with each `\` and the character after it read as that character; with `breaks`, `\n` as a
/// line break.
fn unescaped(text: &str, breaks: bool) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        let read = if c == '\\' { chars.next() } else { Some(c) };
        match read {
            Some('n' | 'N') if c == '\\' && breaks => out.push('\n'),
            Some(read) => out.push(read),
            None => {}
        }
    }
    out
}

#[cfg(test)]
#[path = "net_tests.rs"]
mod tests;
