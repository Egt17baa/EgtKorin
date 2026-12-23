// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
//! The forms of a QR code that are never complete. The readers of contacts, of events and of codes take
//! some texts apart in another way than this engine, and another reading for each of them would end
//! nowhere: here the form of the text decides, whatever the readings find in it. It looks at the
//! characters as they came, and shares nothing with `check::qr` nor with `check::net`: not what a line
//! is, nor a fold, nor a head.
//!
//! A text has one of these forms if:
//!
//! - an escape is cut by the end of a line ([`is_cut`]): a `=`, and after some ends of a line, blanks,
//!   `\` and other `=`, two hexadecimal digits or the escape of another end;
//! - `QUOTED-PRINTABLE` is in view: without blanks nor controls, and with the letters that Java takes for
//!   the ones of ASCII;
//! - `BEGIN:V` is in view (it is a card) and the text does not start with a whole line of one that no
//!   fold goes on with; or a head of it is not plain; or it declares a character set that is neither
//!   UTF-8 nor US-ASCII; or an `FN` starts with a `=`; or it declares base64, but for the bytes of a
//!   picture, a sound or a key;
//! - it is a place (`geo:`) with the end of a line in it.

/// The names of properties that start with two hexadecimal digits. After the last `=` of some base64 and
/// the end of its line, they are no escape.
const NAMES_OF_DIGITS: [&str; 10] = [
    "action",
    "adr",
    "bday",
    "begin",
    "caladruri",
    "calscale",
    "caluri",
    "categories",
    "description",
    "fburl",
];
/// The properties whose bytes go to who shows a picture, plays a sound or keeps a key, and are no text.
const BYTES: [&str; 4] = ["photo", "logo", "sound", "key"];
const ENDS: [char; 2] = ['\n', '\r'];
const BLANKS: [char; 2] = [' ', '\t'];

/// `payload`, the whole content of a QR code, has a form that is never complete.
pub(super) fn is_never_complete(payload: &str) -> bool {
    let seen = seen(payload);
    is_cut(payload)
        || seen.contains("quoted-printable")
        || is_place_in_lines(payload, &seen)
        || (seen.contains("begin:v") && is_strange_card(payload, &seen))
}

/// `text` as one word, in lower case: without what is dropped from the ends of a word (up to the space,
/// and the controls after the ASCII ones).
fn seen(text: &str) -> String {
    let kept = text.chars().filter(|c| *c > ' ' && !is_late_control(*c));
    kept.map(|c| match c {
        // `String.equalsIgnoreCase` of Java.
        '\u{130}' | '\u{131}' => 'i',
        '\u{17F}' => 's',
        '\u{212A}' => 'k',
        c => c.to_ascii_lowercase(),
    })
    .collect()
}

fn is_late_control(c: char) -> bool {
    ('\u{7F}'..='\u{9F}').contains(&c)
}

/// How far the search of an escape has gone.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Walk {
    /// One of its two digits was found.
    has_digit: bool,
    /// The end of a line came right after a `=`.
    has_end: bool,
    /// What was found last is a `=`.
    after_sign: bool,
}

impl Walk {
    /// Its place among the eight.
    fn bit(self) -> u8 {
        1 << (u8::from(self.has_digit)
            | u8::from(self.has_end) << 1
            | u8::from(self.after_sign) << 2)
    }
}

/// The end of a line cuts an escape of `text`. The `=` may be written as another escape (`=3D`, `%3D`,
/// `%253D`), and then a fold after it is enough. So may the end of the line, but as `%0A` only beside one
/// that is not.
fn is_cut(text: &str) -> bool {
    let chars: Vec<char> = text.chars().collect();
    // Where each walk went, so that none goes twice over the same characters.
    let mut gone = vec![0u8; chars.len() + 1];
    for start in 0..chars.len() {
        let Some(from) = sign(&chars, start) else {
            continue;
        };
        if from > start + 1 {
            let gap = Gap::of(&chars, from);
            if gap.has_end && gap.ends_in_blank {
                return true;
            }
        }
        let mut at = from;
        let mut walk = Walk {
            has_digit: false,
            has_end: false,
            after_sign: true,
        };
        while let Some(known) = gone.get_mut(at) {
            if *known & walk.bit() != 0 {
                break;
            }
            *known |= walk.bit();
            match step(&chars, at, walk) {
                Step::Cut => return true,
                Step::None => break,
                Step::On(next, after) => (at, walk) = (next, after),
            }
        }
    }
    false
}

enum Step {
    /// The second digit, after the end of a line.
    Cut,
    /// No escape goes on here.
    None,
    On(usize, Walk),
}

/// What comes at `at`: a `=` or a digit, after what may be between them.
fn step(chars: &[char], at: usize, mut walk: Walk) -> Step {
    let gap = Gap::of(chars, at);
    // The escape that goes on may be the one of the end of a line: `=⏎=0A`.
    if (walk.has_end && gap.has_code) || (walk.after_sign && gap.has_code_after_end) {
        return Step::Cut;
    }
    walk.has_end |= walk.after_sign && gap.has_end;
    let rest = chars.get(gap.to..).unwrap_or_default();
    if let Some(next) = sign(chars, gap.to) {
        walk.after_sign = true;
        return Step::On(next, walk);
    }
    if gap.is_only_blank && !walk.after_sign {
        return Step::None;
    }
    let starts_line = gap.to > at && chars.get(gap.to - 1).is_some_and(|c| ENDS.contains(c));
    if !rest.first().is_some_and(char::is_ascii_hexdigit)
        || (starts_line && !walk.has_digit && starts_property(rest))
    {
        return Step::None;
    }
    if walk.has_digit {
        return if walk.has_end { Step::Cut } else { Step::None };
    }
    (walk.has_digit, walk.after_sign) = (true, false);
    Step::On(gap.to + 1, walk)
}

/// Blanks, controls, `\` and the ends of lines, written as escapes too.
struct Gap {
    /// Where it ends.
    to: usize,
    /// It has the end of a line, and not only as `%0A` or `\n`.
    has_end: bool,
    /// It has blanks, and the end of no line however it is written.
    is_only_blank: bool,
    ends_in_blank: bool,
    /// It has a `=0A` or a `=0D`.
    has_code: bool,
    /// It has one after the end of a line that is not written as an escape.
    has_code_after_end: bool,
}

impl Gap {
    fn of(chars: &[char], from: usize) -> Gap {
        let mut gap = Gap {
            to: from,
            has_end: false,
            is_only_blank: false,
            ends_in_blank: false,
            has_code: false,
            has_code_after_end: false,
        };
        let (mut has_blank, mut is_written, mut has_break) = (false, false, false);
        while let Some(&c) = chars.get(gap.to) {
            let next = chars.get(gap.to + 1);
            if let Some(end) = coded(chars, gap.to, |two| matches!(two, ['0', 'a' | 'd'])) {
                gap.to = end;
                gap.has_end |= c == '=';
                gap.has_code |= c == '=';
                gap.has_code_after_end |= c == '=' && has_break;
                (is_written, gap.ends_in_blank) = (true, false);
            } else if c == '\\' && matches!(next, Some('n' | 'N')) {
                gap.to += 2;
                (is_written, gap.ends_in_blank) = (true, false);
            } else if c <= ' ' || c == '\\' || is_late_control(c) {
                gap.to += 1;
                has_break |= ENDS.contains(&c);
                gap.has_end |= has_break;
                gap.ends_in_blank = BLANKS.contains(&c);
                has_blank |= gap.ends_in_blank;
            } else {
                break;
            }
        }
        gap.is_only_blank = has_blank && !gap.has_end && !is_written;
        gap
    }
}

/// Where the `=` that starts at `at` ends, written as another escape or not.
fn sign(chars: &[char], at: usize) -> Option<usize> {
    let written = coded(chars, at, |two| two == ['3', 'd']);
    written.or_else(|| (chars.get(at) == Some(&'=')).then_some(at + 1))
}

/// Where the escape at `at` ends, if `is_code` says that its last two digits are the ones, or the last
/// ones of these after others that are a sign again (`%25` and `3D`).
fn coded(chars: &[char], at: usize, is_code: impl Fn([char; 2]) -> bool) -> Option<usize> {
    if !matches!(chars.get(at), Some('%' | '=')) {
        return None;
    }
    let mut found = None;
    let (codes, _) = chars.get(at + 1..)?.as_chunks::<2>();
    for (n, two) in codes.iter().enumerate() {
        let two = two.map(|c| c.to_ascii_lowercase());
        if is_code(two) {
            found = Some(at + 3 + 2 * n);
        } else if !matches!(two, ['2', '5'] | ['3', 'd']) {
            break;
        }
    }
    found
}

/// The name of a property, and the sign after it, start `chars`.
fn starts_property(chars: &[char]) -> bool {
    let longest = NAMES_OF_DIGITS.iter().map(|name| name.len()).max();
    let line: String = chars.iter().take(longest.unwrap_or(0) + 1).collect();
    let end = line.find([':', ';']);
    let name = end.and_then(|end| line.get(..end)).unwrap_or_default();
    NAMES_OF_DIGITS
        .iter()
        .any(|known| known.eq_ignore_ascii_case(name))
}

/// `text`, that is `seen` as one word, is a place in more than one line.
fn is_place_in_lines(text: &str, seen: &str) -> bool {
    let mut start = seen.chars().filter(|c| *c != '\u{FEFF}');
    "geo:".chars().all(|c| start.next() == Some(c)) && text.trim().contains(ENDS)
}

/// `text`, a card that is `seen` as one word, is not one that every reader takes apart in the same way.
fn is_strange_card(text: &str, seen: &str) -> bool {
    if !starts_card(text) || has_other_charset(seen) {
        return true;
    }
    let folded = lines(text, true);
    let is_odd = folded.iter().enumerate().any(|(n, line)| {
        let Some((head, value)) = line.split_once(':') else {
            return false;
        };
        let is_sign = |c: char| c.is_control() || c == '\\' || c == '^';
        // What is after its `:`, in the next lines if it has nothing.
        let mut after = value
            .chars()
            .chain(folded.iter().skip(n + 1).flat_map(|l| l.chars()));
        head.contains(is_sign)
            || head.matches('"').count() % 2 == 1
            || (name_of(head) == "fn" && after.find(|c| *c > ' ') == Some('='))
    });
    // Who joins no lines has a head in each one.
    is_odd
        || [folded, lines(text, false)]
            .concat()
            .iter()
            .any(|line| has_unread_base64(line))
}

/// The name of the property of `head`, without its group.
fn name_of(head: &str) -> String {
    let name = head.split(';').next().unwrap_or_default();
    let name = name.rsplit('.').next().unwrap_or_default();
    name.trim().to_ascii_lowercase()
}

/// `line` declares base64, and it is not the one of a picture, a sound or a key and nothing else.
fn has_unread_base64(line: &str) -> bool {
    let Some((head, value)) = line.split_once(':') else {
        return false;
    };
    let is_declared = head.split([';', ',']).skip(1).any(|parameter| {
        let parameter = seen(parameter).replace('"', "");
        let value = match parameter.split_once('=') {
            Some(("encoding", value)) => value,
            Some(_) => return false,
            None => &parameter,
        };
        matches!(value, "b" | "base64")
    });
    let is_byte = |c: char| c.is_ascii_alphanumeric() || "+/= \t".contains(c);
    let name = head.split(';').next().unwrap_or_default();
    let name = name.rsplit('.').next().unwrap_or_default();
    let is_bytes = BYTES.iter().any(|known| known.eq_ignore_ascii_case(name));
    is_declared && !(is_bytes && value.chars().all(is_byte))
}

/// The lines of `text` that are not empty. With `folds`, one that starts with a blank goes on with the
/// one before, without that blank; if not, each one is alone, without the blanks that it starts with.
fn lines(text: &str, folds: bool) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for (n, line) in text.split(ENDS).enumerate() {
        if !folds {
            out.push(line.trim_start_matches(BLANKS).to_string());
        } else if let Some(more) = line.strip_prefix(BLANKS) {
            // The first one goes on with nothing, and has no head.
            if let Some(last) = out.last_mut() {
                last.push_str(more);
            } else if n == 0 {
                out.push(String::new());
            }
        } else if !line.is_empty() {
            out.push(line.to_string());
        }
    }
    out
}

/// `text` starts with a card: after a mark and blanks, a whole line, and no fold after it.
fn starts_card(text: &str) -> bool {
    let is_before = |c: char| c.is_whitespace() || c == '\u{FEFF}';
    let text = text.trim_start_matches(is_before);
    let (line, rest) = text.split_at(text.find(ENDS).unwrap_or(text.len()));
    let kind = line
        .split_at_checked("BEGIN:V".len())
        .filter(|(start, _)| start.eq_ignore_ascii_case("BEGIN:V"));
    kind.is_some_and(|(_, kind)| kind.bytes().all(|b| b.is_ascii_alphanumeric()))
        && !rest.trim_start_matches(ENDS).starts_with(BLANKS)
}

/// A character set that is neither UTF-8 nor US-ASCII is declared in `seen`.
fn has_other_charset(seen: &str) -> bool {
    seen.split("charset=").skip(1).any(|after| {
        let name = after.split([':', ';']).next().unwrap_or_default();
        name.len() == after.len() || !matches!(name, "utf-8" | "us-ascii")
    })
}

/// The addresses that `payload`, the whole content of a QR code, declares (`URL:`, `URI:`, `URLTO:`, and
/// the `URL` of a `MEBKM:`, of a `MECARD:` and of a card) and that have the end of a line or a tab inside,
/// as who opens one has it: without them.
pub(super) fn declared_addresses(payload: &str) -> Vec<String> {
    let text = payload.trim().trim_start_matches('\u{FEFF}').trim_start();
    let Some((kind, rest)) = text.split_once(':') else {
        return Vec::new();
    };
    let kind = kind.to_ascii_lowercase();
    let mut out = Vec::new();
    match kind.as_str() {
        "url" | "uri" => out.push(rest.to_string()),
        "urlto" => out.extend(rest.split_once(':').map(|(_, url)| url.to_string())),
        "mebkm" | "mecard" => out.extend(fields(text).iter().filter_map(|field| {
            let at = field.to_ascii_lowercase().find("url:")?;
            field.get(at + "url:".len()..).map(str::to_string)
        })),
        _ => {}
    }
    if seen(payload).contains("begin:v") {
        // For who keeps the blank of a fold, and for who does not.
        for keeps in [true, false] {
            out.extend(card_urls(payload, keeps));
        }
    }
    let breaks = ['\t', '\n', '\r'];
    out.retain(|url| url.trim().contains(breaks));
    for url in &mut out {
        *url = url.trim().replace(|c| breaks.contains(&c) || c == '\\', "");
        let has_scheme = ["http:", "https:"].iter().any(|scheme| {
            let start = url.get(..scheme.len());
            start.is_some_and(|start| start.eq_ignore_ascii_case(scheme))
        });
        if !has_scheme && !url.contains("://") {
            url.insert_str(0, "http://");
        }
    }
    out
}

/// The fields of `text`, each up to a `;` with no `\` before it, without its `\`.
fn fields(text: &str) -> Vec<String> {
    let mut out = vec![String::new()];
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        let c = match c {
            ';' => {
                out.push(String::new());
                continue;
            }
            '\\' => match chars.next() {
                Some('\\') | None => continue,
                Some(c) => c,
            },
            c => c,
        };
        if let Some(field) = out.last_mut() {
            field.push(c);
        }
    }
    out
}

/// The value of each `URL` of `text`, a card, with the ends of its lines. With `keeps`, with the blank
/// after each one too.
fn card_urls(text: &str, keeps: bool) -> Vec<String> {
    let mut out = Vec::new();
    // The line so far; `None` in the first one if it starts with a blank.
    let mut open: Option<String> = None;
    for line in text.split_inclusive(ENDS) {
        if line.trim_end_matches(ENDS).is_empty() {
            if let Some(open) = &mut open {
                open.push_str(line);
            }
        } else if let Some(more) = line.strip_prefix(BLANKS) {
            if let Some(open) = &mut open {
                open.push_str(if keeps { line } else { more });
            }
        } else {
            out.extend(open.replace(line.to_string()));
        }
    }
    out.extend(open);
    out.retain_mut(|line| {
        let Some((head, value)) = line.split_once(':') else {
            return false;
        };
        let is_url = name_of(&head.replace(ENDS, "")) == "url";
        *line = value.to_string();
        is_url
    });
    out
}

#[cfg(test)]
#[path = "form_tests.rs"]
pub(super) mod tests;
