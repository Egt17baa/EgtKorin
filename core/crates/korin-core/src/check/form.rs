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
//!   fold goes on with; or a head of it is not plain, or has no `:` in its line; or it declares a character set that is neither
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
/// The properties that ZXing looks for in a contact and in an event.
const ASKED: [&str; 21] = [
    "adr",
    "attendee",
    "bday",
    "description",
    "dtend",
    "dtstart",
    "duration",
    "email",
    "fn",
    "geo",
    "impp",
    "location",
    "n",
    "nickname",
    "note",
    "org",
    "organizer",
    "summary",
    "tel",
    "title",
    "url",
];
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
        if from > start + 1 && Gap::of(&chars, from).has_fold {
            return true;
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
    // After a cut, a `%` is as a `=`: the end of a line that it writes may be cut too.
    let is_apart = gap.is_only_space && !walk.after_sign;
    let is_percent = walk.has_end && !is_apart && rest.first() == Some(&'%');
    let percent = is_percent.then_some(gap.to + 1);
    if let Some(next) = sign(chars, gap.to).or(percent) {
        walk.after_sign = true;
        return Step::On(next, walk);
    }
    if is_apart {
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
    /// It has spaces, and no more: a tab goes out of an address, and is as nothing there.
    is_only_space: bool,
    /// It has a blank after the end of a line.
    has_fold: bool,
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
            is_only_space: false,
            has_fold: false,
            has_code: false,
            has_code_after_end: false,
        };
        let (mut has_blank, mut has_tab) = (false, false);
        let (mut is_written, mut has_break) = (false, false);
        while let Some(&c) = chars.get(gap.to) {
            let next = chars.get(gap.to + 1);
            if let Some(end) = coded(chars, gap.to, |two| matches!(two, ['0', 'a' | 'd'])) {
                gap.to = end;
                gap.has_end |= c == '=';
                gap.has_code |= c == '=';
                gap.has_code_after_end |= c == '=' && has_break;
                is_written = true;
            } else if let Some(end) = coded(chars, gap.to, |two| two == ['5', 'c']) {
                // A `\` that is written.
                gap.to = end;
                is_written = true;
            } else if c == '\\' && matches!(next, Some('n' | 'N')) {
                gap.to += 2;
                is_written = true;
            } else if c <= ' ' || c == '\\' || is_late_control(c) {
                gap.to += 1;
                has_break |= ENDS.contains(&c);
                gap.has_end |= has_break;
                let is_blank = BLANKS.contains(&c);
                gap.has_fold |= is_blank && gap.has_end;
                has_blank |= is_blank;
                has_tab |= c == '\t';
            } else {
                break;
            }
        }
        gap.is_only_space = has_blank && !has_tab && !gap.has_end && !is_written;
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
        }
        // Only a sign is the start of another escape.
        if !matches!(two, ['2', '5'] | ['3', 'd']) {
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
    if !starts_card(text) || has_other_charset(seen, text.is_ascii()) {
        return true;
    }
    let folded = lines(text, true);
    let is_odd = folded.iter().enumerate().any(|(n, line)| {
        let Some((head, value)) = line.split_once(':') else {
            // ZXing ends this head in another line.
            let mut parts = line.splitn(2, ';');
            let name = parts.next().map(name_of).unwrap_or_default();
            return parts.next().is_some() && ASKED.contains(&name.trim_matches(|c| c <= ' '));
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

/// A character set that is neither UTF-8 nor US-ASCII is declared in `seen`, or this one with other
/// characters if it is not `only_ascii`.
fn has_other_charset(seen: &str, only_ascii: bool) -> bool {
    seen.split("charset=").skip(1).any(|after| {
        let name = after.split([':', ';']).next().unwrap_or_default();
        name.len() == after.len() || !(name == "utf-8" || (only_ascii && name == "us-ascii"))
    })
}

/// An address that a code declares, as a reader of it gives it to who opens it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Declared {
    pub(super) address: String,
    /// In a contact or an event: a word there is what a person wrote, and no reader offers to open it as
    /// it does the one of a code that is an address.
    pub(super) in_card: bool,
    /// In a contact, and with nothing but a user and a host, as a mail.
    pub(super) is_mail: bool,
}

/// The addresses that `payload`, the whole content of a QR code, declares: the ones of `URL:`, `URI:` and
/// `URLTO:`, of each `URL:` of a `MEBKM:` or a `MECARD:`, and of each `URL` of a contact or an event. Each
/// one as every reader of its container has it: only the lines, the `\` and the scheme are read here, and
/// `parse_url` says what a browser opens.
pub(super) fn declared_addresses(payload: &str) -> Vec<Declared> {
    let text = payload.trim().trim_start_matches('\u{FEFF}').trim_start();
    let (kind, rest) = text.split_once(':').unwrap_or_default();
    let kind = kind.to_ascii_lowercase();
    let is_card = seen(payload).contains("begin:v");
    let starts_card = has_start(text, "begin:v");
    let in_contact = kind == "mecard" || has_start(text, "begin:vcard");
    let mut found = Vec::new();
    match kind.as_str() {
        "url" | "uri" => found.push(rest.to_string()),
        "urlto" => found.extend(rest.split_once(':').map(|(_, url)| url.to_string())),
        "mebkm" | "mecard" => {
            let fields = fields_of(text, "URL:");
            let fields = fields.iter().map(|(value, _)| without_slashes(value, Some));
            found.extend(fields);
        }
        // The whole code is an address.
        "http" | "https" if text.bytes().all(is_of_address) => found.push(text.to_string()),
        _ => {}
    }
    if is_card {
        found.extend(urls_across_heads(text));
        let (mut new, old) = (joined_lines(text), lines_ended_once(text));
        new.extend(lines_after_nothing(text));
        let new = new.iter().filter_map(|line| url_of(line));
        found.extend(new.map(|value| without_slashes(value, |c| Some(break_or(c)))));
        let is_sign = |c: char| matches!(c, '\\' | ';' | ':' | ',').then_some(c);
        let values = old.iter().filter_map(|line| url_of(line));
        found.extend(values.clone().map(|value| without_slashes(value, is_sign)));
        // And the calendar, where a `\` is one.
        found.extend(values.map(str::to_string));
    }
    let mut out: Vec<Declared> = Vec::new();
    for value in &found {
        let declared = Declared {
            address: with_scheme(value),
            in_card: in_contact || starts_card,
            is_mail: in_contact && is_mail(value.trim_matches(|c| c <= ' ')),
        };
        if !out.contains(&declared) {
            out.push(declared);
        }
    }
    out
}

/// The address of a `payload` that is an `URL:` or an `URI:` with a blank in it. Its links are read as the ones of
/// a text, up to the blank.
pub(super) fn address_with_a_blank(payload: &str) -> Option<String> {
    let text = payload.trim().trim_start_matches('\u{FEFF}').trim_start();
    let (kind, rest) = text.split_once(':')?;
    let is_url = ["url", "uri"]
        .iter()
        .any(|url| url.eq_ignore_ascii_case(kind));
    let address = with_scheme(rest);
    (is_url && address.contains(char::is_whitespace)).then_some(address)
}

fn has_start(text: &str, start: &str) -> bool {
    text.get(..start.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(start))
}

/// What ZXing takes in an address that is a whole code.
fn is_of_address(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"-._~:/?#[]@!$&'()*+,;=%".contains(&b)
}

fn is_mail(value: &str) -> bool {
    let is_all = |part: &str, signs: &str| {
        let is_sign = |c: char| c.is_alphanumeric() || signs.contains(c);
        part.chars().all(is_sign)
    };
    let parts = value.split_once('@').filter(|(user, _)| !user.is_empty());
    parts.is_some_and(|(user, host)| is_all(user, "._-+") && is_all(host, ".-"))
}

/// `\n` is the end of a line, and any other `\` says nothing.
fn break_or(c: char) -> char {
    if matches!(c, 'n' | 'N') { '\n' } else { c }
}

/// `text` with what `read` has for the character after each `\`; with nothing, both are as they were.
fn without_slashes(text: &str, read: impl Fn(char) -> Option<char>) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        let next = chars.peek().filter(|_| c == '\\').copied();
        if let Some(read) = next.and_then(&read) {
            chars.next();
            out.push(read);
        } else {
            out.push(c);
        }
    }
    out
}

/// What is after each `name` of `text`, up to a `;` that no `\` is for, as ZXing looks for the fields of
/// these codes: anywhere, one after the other. And if there is that `;`: with none, ZXing has no field.
fn fields_of<'a>(text: &'a str, name: &str) -> Vec<(&'a str, bool)> {
    let mut out = Vec::new();
    let mut rest = text;
    while let Some((_, after)) = rest.split_once(name) {
        let mut is_escaped = false;
        let end = after.find(|c| {
            let is_end = c == ';' && !is_escaped;
            is_escaped = c == '\\' && !is_escaped;
            is_end
        });
        let (value, more) = after.split_at(end.unwrap_or(after.len()));
        out.push((value, end.is_some()));
        rest = more;
    }
    out
}

/// `text`, a code with fields, does not start with the name of its kind in capitals, or has not the field that
/// ZXing asks of it: it is shown as it is.
fn is_shown_whole(text: &str) -> bool {
    let asked = [
        ("MECARD:", "N:"),
        ("MEBKM:", "URL:"),
        ("MATMSG:", "TO:"),
        ("WIFI:", "S:"),
    ];
    match asked.iter().find(|(kind, _)| text.starts_with(kind)) {
        Some((_, name)) => !fields_of(text, name).iter().any(|(value, is_ended)| {
            *is_ended && without_slashes(value, Some).contains(|c| c > ' ')
        }),
        None => !text.starts_with("BIZCARD:"),
    }
}

/// The `URL` of each line of `text`, a card, as ZXing looks for them: only a LF ends a line, the head goes
/// up to the first `:` wherever it is, and the value goes on after a LF with a blank.
fn urls_across_heads(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let lines = text.split('\n').scan(0, |at, line| {
        let start = *at;
        *at += line.len() + 1;
        Some(start)
    });
    // The first `:` at or after a place, looked for once.
    let mut colon = 0;
    for start in lines {
        let line = text.get(start..).unwrap_or_default();
        let mut chars = line.chars();
        let is_named = "url".chars().all(|name| {
            let c = chars.next().map(|c| seen(c.encode_utf8(&mut [0; 4])));
            c.is_some_and(|c| c.starts_with(name))
        });
        if !is_named || !matches!(chars.next(), Some(':' | ';')) {
            continue;
        }
        if colon < start {
            colon = start;
        }
        let Some(at) = text.get(colon..).and_then(|rest| rest.find(':')) else {
            break;
        };
        colon += at;
        let (head, value) = (text.get(start..colon), text.get(colon + 1..));
        let (head, value) = (head.unwrap_or_default(), value.unwrap_or_default());
        let breaks = value.match_indices('\n').map(|(at, _)| at);
        let mut ends =
            breaks.filter(|at| !value.get(at + 1..).is_some_and(|v| v.starts_with(BLANKS)));
        let value = value.get(..ends.next().unwrap_or(value.len()));
        let value = value.unwrap_or_default().trim_matches(|c| c <= ' ');
        let value = value.replace("\r\n ", "").replace("\r\n\t", "");
        let value = value.replace("\\n", "\n").replace("\\N", "\n");
        let value = without_slashes(&value, |c| matches!(c, ',' | ';' | '\\').then_some(c));
        let is_uri = |part: &str| part.replace('"', "").eq_ignore_ascii_case("value=uri");
        if head.split(';').any(is_uri) {
            // Who opens it gets only what is after the scheme.
            let (_, after) = value.split_once(':').unwrap_or(("", &value));
            out.push(percent_decoded(after.split('#').next().unwrap_or_default()));
        }
        out.push(value);
    }
    out
}

fn percent_decoded(text: &str) -> String {
    let digit = |b: Option<&u8>| b.and_then(|b| char::from(*b).to_digit(16));
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while let Some(&b) = bytes.get(at) {
        let code = digit(bytes.get(at + 1)).zip(digit(bytes.get(at + 2)));
        let code = code.filter(|_| b == b'%');
        let byte = code.and_then(|(high, low)| u8::try_from(high * 16 + low).ok());
        out.push(byte.unwrap_or(b));
        at += if byte.is_some() { 3 } else { 1 };
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The value of `line` if it is a `URL`, in a group or not.
fn url_of(line: &str) -> Option<&str> {
    let (head, value) = line.split_once(':')?;
    let name = name_of(head);
    (name.trim_matches(|c| c <= ' ') == "url").then_some(value)
}

/// The lines of `text`, a card, for the contacts of Android 3.0 and 4.0: the empty ones are none, and one
/// that starts with a blank goes on with the one before.
fn joined_lines(text: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for line in text.split(ENDS).filter(|line| !line.is_empty()) {
        match (out.last_mut(), line.strip_prefix(BLANKS)) {
            (Some(last), Some(more)) => last.push_str(more),
            _ => out.push(line.to_string()),
        }
    }
    out
}

/// The lines of `text`, a card, that start with a blank and go on with nothing, as after a name with a
/// line that has no `:`: each one alone, and with the next ones if the name ends before it, that is after
/// an empty line or at a `:`.
fn lines_after_nothing(text: &str) -> Vec<String> {
    let text = text.replace("\r\n", "\n");
    let lines: Vec<&str> = text.split(ENDS).collect();
    let mut out: Vec<String> = Vec::new();
    let mut after_empty = true;
    for (n, line) in lines.iter().enumerate() {
        if line.starts_with(BLANKS) {
            out.push((*line).to_string());
            if after_empty || line.contains(':') {
                let next = lines.iter().skip(n).filter(|line| !line.is_empty());
                out.push(next.map_while(|line| line.strip_prefix(BLANKS)).collect());
            }
        }
        after_empty = line.is_empty();
    }
    out
}

/// The lines of `text`, a card, for Android 2.1 and for its calendar: only a space goes on with the line
/// before, that may be empty.
fn lines_ended_once(text: &str) -> Vec<String> {
    let text = text.replace("\r\n", "\n").replace('\r', "\n");
    let joined = text.replace("\n ", "");
    joined.split('\n').map(str::to_string).collect()
}

/// `value` as who opens it has it: without what a browser takes out, and with `http://` before it if it
/// has no scheme, or if what is after its first `:` is a port.
fn with_scheme(value: &str) -> String {
    let value = value.trim_matches(|c| c <= ' ');
    let joined = value.replace(['\t', '\n', '\r'], "");
    let (scheme, rest) = joined.split_once(':').unwrap_or_default();
    // Some programs write `https\://`, and ZXing leaves the `\`.
    let name = scheme.strip_suffix('\\').unwrap_or(scheme);
    if ["http", "https"]
        .iter()
        .any(|web| web.eq_ignore_ascii_case(name))
    {
        return format!("{name}:{rest}");
    }
    let is_sign = |b: u8| b.is_ascii_alphanumeric() || b == b'+' || b == b'-';
    let is_scheme = scheme.starts_with(|c: char| c.is_ascii_alphabetic())
        && scheme.bytes().all(is_sign)
        && value.starts_with(&format!("{scheme}:"));
    let port = rest.split('/').next().unwrap_or_default();
    let is_port = !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit());
    if is_scheme && !is_port {
        joined
    } else {
        format!("http://{joined}")
    }
}

/// The start, up to the end of its host, of each link with `http://` or `https://` that is written in
/// `payload`, the whole content of a QR code, as who shows its text makes a link of it. A card has the
/// lines of each of its readers, with the `\` that some leave; what has fields is shown field by field, or
/// whole if ZXing takes it for a text.
pub(super) fn linked_addresses(payload: &str) -> Vec<String> {
    let start = payload.trim_matches(|c| c <= ' ');
    let has_fields = ["mecard:", "mebkm:", "bizcard:", "matmsg:", "wifi:"];
    let mut texts = if has_fields.iter().any(|kind| has_start(start, kind)) {
        // Any `;` with no `\` ends one.
        let mut is_escaped = false;
        let mut fields = vec![String::new()];
        for c in start.chars() {
            if c == ';' && !is_escaped {
                fields.push(String::new());
            } else if c == '\\' && !is_escaped {
                is_escaped = true;
                continue;
            } else if let Some(field) = fields.last_mut() {
                field.push(c);
            }
            is_escaped = false;
        }
        if is_shown_whole(payload) {
            fields.push(start.to_string());
        }
        fields
    } else if seen(payload).contains("begin:v") {
        let new = joined_lines(payload).join("\n");
        // ZXing goes on only after a CR LF, and leaves the `\` of any other sign.
        let zxing = payload.replace("\r\n ", "").replace("\r\n\t", "");
        let written = zxing.replace("\\n", "\n").replace("\\N", "\n");
        vec![
            without_slashes(&new, |c| Some(break_or(c))),
            new,
            lines_ended_once(payload).join("\n"),
            zxing,
            without_slashes(&written, |c| matches!(c, ',' | ';' | '\\').then_some(c)),
        ]
    } else {
        vec![payload.to_string()]
    };
    // The contact of another kind of phone, that ZXing looks for in any text.
    if payload.contains("MEMORY") && payload.contains("\r\n") {
        texts.push(without_slashes(payload, Some));
    }
    let mut out = Vec::new();
    for link in texts.iter().flat_map(|text| links_of(text)) {
        if !out.contains(&link) {
            out.push(link);
        }
    }
    out
}

fn links_of(text: &str) -> impl Iterator<Item = String> {
    text.match_indices(':').filter_map(|(at, _)| {
        let (before, after) = (text.get(..at)?, text.get(at + 1..)?);
        let before = before.trim_end_matches('\\').as_bytes();
        let name = ["https", "http"].into_iter().find(|name| {
            let start = before.len().checked_sub(name.len());
            start.is_some_and(|start| {
                let (before, end) = before.split_at(start);
                end.eq_ignore_ascii_case(name.as_bytes())
                    && !before.last().is_some_and(u8::is_ascii_alphanumeric)
            })
        })?;
        let slashes = after.find(|c| c != '/' && c != '\\').unwrap_or(after.len());
        let (slashes, rest) = after.split_at(slashes);
        if slashes.matches('/').count() < 2 {
            return None;
        }
        let is_end = |c: char| c.is_whitespace() || c.is_control() || "/\\?#\"<>^`{|}".contains(c);
        let part = rest.split(is_end).next().unwrap_or_default();
        // The user may have any sign, and a host only these.
        let host = part.rfind('@').map_or(0, |at| at + 1);
        let is_other = |c: char| !c.is_alphanumeric() && !".-_:%[]".contains(c);
        let end = part
            .get(host..)?
            .find(is_other)
            .map_or(part.len(), |at| host + at);
        let part = part
            .get(..end)?
            .trim_end_matches(|c| ",.;:!?)']".contains(c));
        // It takes out the one of `[::1]` too, but not before a port.
        let after = part.rsplit('@').next().unwrap_or_default();
        let close = if after.contains('[') && !after.contains(']') {
            "]"
        } else {
            ""
        };
        Some(format!("{name}://{part}{close}"))
    })
}

#[cfg(test)]
#[path = "form_tests.rs"]
pub(super) mod tests;
