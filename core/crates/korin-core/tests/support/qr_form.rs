// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
//! Forms of a QR text that no check may call complete, because a reader takes from it what is not
//! written in it. Each one is a question about the characters of the text as it came: nothing here
//! shares an idea of a line, of a head or of a reading with the engine.

/// `c` is the letter, digit or sign `ascii` for who compares as Java does without letter case
/// (`String.equalsIgnoreCase`): four letters that are not ASCII are the same as one that is.
fn is_same(c: char, ascii: char) -> bool {
    let c = match c {
        '\u{130}' | '\u{131}' => 'i',
        '\u{17F}' => 's',
        '\u{212A}' => 'k',
        c => c,
    };
    c.eq_ignore_ascii_case(&ascii)
}

/// `text` without what a reader may drop from the ends of a word: everything up to the space, and the
/// controls from U+007F to U+009F.
fn in_view(text: &str) -> Vec<char> {
    let is_dropped = |c: &char| *c <= ' ' || ('\u{7F}'..='\u{9F}').contains(c);
    text.chars().filter(|c| !is_dropped(c)).collect()
}

/// Where `word` ends each time that it is in `seen`.
fn ends_of<'a>(seen: &'a [char], word: &'a str) -> impl Iterator<Item = usize> + 'a {
    let len = word.chars().count();
    let is_it = move |part: &[char]| part.iter().zip(word.chars()).all(|(c, w)| is_same(*c, w));
    let all = seen.windows(len).enumerate();
    all.filter(move |(_, part)| is_it(part))
        .map(move |(at, _)| at + len)
}

fn holds(seen: &[char], word: &str) -> bool {
    ends_of(seen, word).next().is_some()
}

/// D1: the word is in view, whatever is around it.
pub fn names_quoted_printable(text: &str) -> bool {
    holds(&in_view(text), "QUOTED-PRINTABLE")
}

/// A contact or a calendar event, for some reader: `BEGIN:VCARD`, `BEGIN:VEVENT`, `BEGIN:VCALENDAR`.
pub fn is_card(text: &str) -> bool {
    holds(&in_view(text), "BEGIN:V")
}

/// A card that declares a character set other than UTF-8 and US-ASCII.
pub fn declares_a_charset(text: &str) -> bool {
    let seen = in_view(text);
    let is_plain = |end: usize| {
        ["UTF-8", "US-ASCII"].iter().any(|name| {
            let after = end + name.len();
            let is_it = seen.get(end..after).is_some_and(|part| holds(part, name));
            is_it && matches!(seen.get(after), Some(':' | ';'))
        })
    };
    is_card(text) && ends_of(&seen, "CHARSET=").any(|end| !is_plain(end))
}

/// The heads of a card and what is after each one: from the start of a line to its first `:`. A break
/// with a space or a tab after it is a fold, and goes with it.
fn heads(text: &str) -> Vec<(String, &str)> {
    let mut out = Vec::new();
    let is_end = |c: char| c == '\n' || c == '\r';
    let starts = text.char_indices().filter(|(at, _)| {
        let is_first = *at == 0 || text[..*at].ends_with(is_end);
        is_first && !text[*at..].starts_with([' ', '\t', '\n', '\r'])
    });
    for (start, _) in starts {
        let mut head = String::new();
        let mut rest = &text[start..];
        while let Some(c) = rest.chars().next() {
            if c == ':' {
                out.push((head, &rest[1..]));
                break;
            }
            if is_end(c) {
                let after = rest.trim_start_matches(is_end);
                let Some(more) = after.strip_prefix([' ', '\t']) else {
                    break;
                };
                rest = more;
                continue;
            }
            head.push(c);
            rest = &rest[c.len_utf8()..];
        }
    }
    out
}

/// D2: a card with a head that is not plain. A plain one has only characters that are no control, no `\`
/// and no `^`, and its `"` are in pairs before its first `:`.
pub fn has_a_strange_head(text: &str) -> bool {
    let is_plain = |head: &str| {
        let is_sign = |c: char| !c.is_control() && c != '\\' && c != '^';
        head.chars().all(is_sign) && head.matches('"').count().is_multiple_of(2)
    };
    is_card(text) && heads(text).iter().any(|(head, _)| !is_plain(head))
}

/// D3: a card with an `FN` whose value starts with a `=`, after the spaces and the controls.
pub fn has_an_escaped_name(text: &str) -> bool {
    let is_name = |head: &str| {
        let name = head.split(';').next().unwrap_or_default();
        let name = name.rsplit('.').next().unwrap_or_default();
        name.trim().eq_ignore_ascii_case("FN")
    };
    let is_escaped = |value: &str| value.trim_start_matches(|c| c <= ' ').starts_with('=');
    let mut all = heads(text).into_iter();
    is_card(text) && all.any(|(head, value)| is_name(&head) && is_escaped(value))
}

/// The names of the properties of a card or of an event that start with two hexadecimal digits.
const NAMES_OF_DIGITS: [&str; 10] = [
    "ACTION",
    "ADR",
    "BDAY",
    "BEGIN",
    "CALADRURI",
    "CALSCALE",
    "CALURI",
    "CATEGORIES",
    "DESCRIPTION",
    "FBURL",
];

/// A: the end of a line comes after a `=`, and what is after it goes on with an escape. Between them, and
/// between the two digits, there may be more `=`, more ends, blanks, controls and `\`. A `=` may be written
/// as an escape, or as an escape of one, and then a fold after it is enough. So may the end of a line,
/// but one that is only written as `%0A` does not count alone: many links have it.
pub fn cuts_an_escape(text: &str) -> bool {
    let chars: Vec<char> = text.chars().collect();
    (0..chars.len()).any(|at| match sign_end(&chars, at) {
        Some(from) => is_cut_after(&chars, from, from > at + 1),
        None => false,
    })
}

/// Where the escape that starts at `at` ends, if it says `code`, or is one of one: `=3D`, `%3D`, `%253D`…
fn escape_end(chars: &[char], at: usize, codes: &[[char; 2]]) -> Option<usize> {
    let starts = |at: usize, two: &[char; 2]| {
        let part = chars.get(at..at + 2);
        part.is_some_and(|part| part[0] == two[0] && part[1].eq_ignore_ascii_case(&two[1]))
    };
    let mut end = chars
        .get(at)
        .filter(|c| "%=".contains(**c))
        .map(|_| at + 1)?;
    let mut found = None;
    loop {
        if codes.iter().any(|two| starts(end, two)) {
            found = Some(end + 2);
        } else if !starts(end, &['2', '5']) && !starts(end, &['3', 'D']) {
            return found;
        }
        end += 2;
    }
}

/// Where the `=` that starts at `at` ends, as it is or written.
fn sign_end(chars: &[char], at: usize) -> Option<usize> {
    let written = escape_end(chars, at, &[['3', 'D']]);
    written.or_else(|| (chars.get(at) == Some(&'=')).then_some(at + 1))
}

/// The end of a line written as `=0A` or `=0D` in what there may be before an escape goes on.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Written {
    None,
    Alone,
    /// After one that is not written.
    AfterAnEnd,
}

/// What there may be from `at` on that is no `=` and no digit: where it ends, if there is the end of a line
/// in it that counts alone, if there are blanks and no end, if a blank is after that end, and the escapes.
fn gap_after(chars: &[char], mut at: usize) -> (usize, bool, bool, bool, Written) {
    let (mut counts, mut any, mut has_blank, mut is_fold) = (false, false, false, false);
    let (mut has_end, mut written) = (false, Written::None);
    while let Some(c) = chars.get(at) {
        if let Some(end) = escape_end(chars, at, &[['0', 'A'], ['0', 'D']]) {
            if *c == '=' && has_end {
                written = Written::AfterAnEnd;
            } else if *c == '=' && written == Written::None {
                written = Written::Alone;
            }
            (counts, any) = (counts || *c == '=', true);
            at = end;
            continue;
        }
        if *c == '\\' && matches!(chars.get(at + 1), Some('n' | 'N')) {
            any = true;
            at += 2;
            continue;
        }
        if !(*c <= ' ' || ('\u{7F}'..='\u{9F}').contains(c) || *c == '\\') {
            break;
        }
        let is_end = *c == '\n' || *c == '\r';
        let is_blank = *c == ' ' || *c == '\t';
        (counts, any) = (counts || is_end, any || is_end);
        is_fold |= is_blank && counts;
        has_blank |= is_blank;
        has_end |= is_end;
        at += 1;
    }
    (at, counts, has_blank && !any, is_fold, written)
}

fn is_cut_after(chars: &[char], from: usize, is_written: bool) -> bool {
    let (mut at, mut digits, mut is_cut, mut after_sign) = (from, 0, false, true);
    while digits < 2 {
        let (end, counts, only_blank, is_fold, written) = gap_after(chars, at);
        if at == from && is_written && is_fold {
            return true;
        }
        // `=⏎=0A` is as `=⏎=70`: the escape that goes on is the one of the end of a line.
        let is_after = after_sign && written == Written::AfterAnEnd;
        if is_after || (is_cut && written != Written::None) {
            return true;
        }
        is_cut |= after_sign && counts;
        if only_blank && !after_sign && sign_end(chars, end).is_none() {
            return false;
        }
        let is_line = end > at && matches!(chars[end - 1], '\n' | '\r');
        at = end;
        if let Some(end) = sign_end(chars, at) {
            (at, after_sign) = (end, true);
            continue;
        }
        let is_name = digits == 0 && is_line && starts_a_property(&chars[at..]);
        if is_name || !chars.get(at).is_some_and(char::is_ascii_hexdigit) {
            return false;
        }
        (at, digits, after_sign) = (at + 1, digits + 1, false);
    }
    is_cut
}

/// The name of a property and the sign after it.
fn starts_a_property(chars: &[char]) -> bool {
    NAMES_OF_DIGITS.iter().any(|name| {
        let is_it = |(c, n): (&char, char)| c.eq_ignore_ascii_case(&n);
        let len = name.len();
        chars.len() > len
            && chars.iter().zip(name.chars()).all(is_it)
            && matches!(chars[len], ':' | ';')
    })
}

/// E1: `BEGIN:V` is in view and the text does not start with a whole line of one, after a byte order mark
/// and blanks, or that line goes on in a fold.
pub fn has_a_card_that_does_not_start_it(text: &str) -> bool {
    let body = text.trim_start_matches(|c: char| c.is_whitespace() || c == '\u{FEFF}');
    let line = body.split(['\n', '\r']).next().unwrap_or_default();
    let is_start = line
        .get(..7)
        .is_some_and(|b| b.eq_ignore_ascii_case("BEGIN:V"))
        && line[7..].chars().all(|c| c.is_ascii_alphanumeric());
    let after = body[line.len()..].trim_start_matches(['\r', '\n']);
    is_card(text) && !(is_start && !after.starts_with([' ', '\t']))
}

/// E2: a place (`geo:`) with more than one line.
pub fn is_a_place_in_lines(text: &str) -> bool {
    let seen: String = in_view(text)
        .into_iter()
        .filter(|c| *c != '\u{FEFF}')
        .collect();
    let is_place = seen
        .get(..4)
        .is_some_and(|start| start.eq_ignore_ascii_case("geo:"));
    is_place && text.trim().contains(['\n', '\r'])
}

/// A card that declares the base64 of something that is no picture, sound or key, or of one with a head or
/// a value that is not only that.
pub fn declares_base64(text: &str) -> bool {
    let is_word = |word: &str, name: &str| {
        let word: Vec<char> = in_view(word).into_iter().filter(|c| *c != '"').collect();
        word.len() == name.len() && holds(&word, name)
    };
    let is_declared = |head: &str| {
        head.split([';', ',']).skip(1).any(|parameter| {
            let (key, value) = parameter.split_once('=').unwrap_or(("ENCODING", parameter));
            is_word(key, "ENCODING") && (is_word(value, "B") || is_word(value, "BASE64"))
        })
    };
    let is_bytes = |head: &str, value: &str| {
        let name = head.split(';').next().unwrap_or_default();
        let name = name.rsplit('.').next().unwrap_or_default();
        let is_kept = ["PHOTO", "LOGO", "SOUND", "KEY"]
            .iter()
            .any(|n| name.eq_ignore_ascii_case(n));
        let is_sign = |c: char| c.is_ascii_alphanumeric() || "+/= \t".contains(c);
        is_kept && whole_value(value).chars().all(is_sign)
    };
    // For who joins no lines, one that starts with a blank has a head too.
    let alone = |line: &str| format!("{}\n", line.trim_start_matches([' ', '\t']));
    let lines: String = text.split(['\n', '\r']).map(alone).collect();
    let of = |text: &str| {
        let mut all = heads(text).into_iter();
        all.any(|(head, value)| is_declared(&head) && !is_bytes(&head, value))
    };
    is_card(text) && (of(text) || of(&lines))
}

/// Where the value that starts `rest` ends: before the end of a line with no space nor tab after it.
fn value_end(rest: &str) -> usize {
    let mut end = 0;
    loop {
        let Some(at) = rest[end..].find(['\n', '\r']) else {
            return rest.len();
        };
        let after = rest[end + at..].trim_start_matches(['\n', '\r']);
        if !after.starts_with([' ', '\t']) {
            return end + at;
        }
        end = rest.len() - after.len();
    }
}

/// The value that starts `rest`, without its folds.
fn whole_value(rest: &str) -> String {
    let mut lines = rest[..value_end(rest)].split(['\n', '\r']);
    let first = lines.next().unwrap_or_default().to_string();
    lines.fold(first, |out, line| {
        out + line.strip_prefix([' ', '\t']).unwrap_or(line)
    })
}

/// C(a): the addresses that the text declares (`URL:`, `URI:`, `URLTO:`, and the `URL` of a `MEBKM:`, a
/// `MECARD:` or a card) with the end of a line or a tab in them, as a browser has them: without any.
pub fn declared_addresses(text: &str) -> Vec<String> {
    let body = text.trim().trim_start_matches('\u{FEFF}').trim_start();
    let starts = |word: &str| {
        let start = body.get(..word.len());
        start.is_some_and(|start| start.eq_ignore_ascii_case(word))
    };
    let breaks = ['\t', '\n', '\r'];
    let is_cut = |written: &str| written.trim().contains(breaks);
    let mut values: Vec<String> = Vec::new();
    if starts("URL:") || starts("URI:") {
        values.push(body[4..].to_string());
    } else if starts("URLTO:") {
        values.extend(body[6..].split_once(':').map(|(_, url)| url.to_string()));
    } else if starts("MEBKM:") || starts("MECARD:") {
        // Its fields end in a `;` with no `\` before it.
        let whole = body.replace("\\\\", "");
        let mut fields = vec![String::new()];
        for part in whole.split(';') {
            let last = fields.last_mut().expect("never empty");
            if let Some(before) = last.strip_suffix('\\') {
                *last = format!("{before};{part}");
            } else {
                fields.push(part.to_string());
            }
        }
        let fields = fields.into_iter().filter_map(|field| {
            let at = field.to_ascii_uppercase().find("URL:")?;
            Some(field[at + 4..].to_string())
        });
        values.extend(fields);
    }
    values.retain(|value| is_cut(value));
    for (head, value) in if is_card(text) {
        heads(text)
    } else {
        Vec::new()
    } {
        let name = head.split(';').next().unwrap_or_default();
        let name = name.rsplit('.').next().unwrap_or_default().trim();
        let written = &value[..value_end(value)];
        if name.eq_ignore_ascii_case("URL") && is_cut(written) {
            // For who keeps the blank of a fold, and for who does not.
            values.extend([written.to_string(), whole_value(value)]);
        }
    }
    let read = |value: String| {
        let one = value.trim().replace(breaks, "").replace('\\', "");
        let is_web = ["http:", "https:"].iter().any(|scheme| {
            let start = one.get(..scheme.len());
            start.is_some_and(|start| start.eq_ignore_ascii_case(scheme))
        });
        if is_web || one.contains("://") {
            one
        } else {
            format!("http://{one}")
        }
    };
    values.into_iter().map(read).collect()
}
