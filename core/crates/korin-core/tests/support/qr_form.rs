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
