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

/// A card that declares a character set other than UTF-8 and US-ASCII, or this one with other characters.
pub fn declares_a_charset(text: &str) -> bool {
    let seen = in_view(text);
    let names: &[&str] = if text.is_ascii() {
        &["UTF-8", "US-ASCII"]
    } else {
        &["UTF-8"]
    };
    let is_plain = |end: usize| {
        names.iter().any(|name| {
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
    is_card(text) && (heads(text).iter().any(|(head, _)| !is_plain(head)) || has_an_open_head(text))
}

/// The properties that ZXing looks for in a contact or in an event.
const NAMES_OF_ZXING: [&str; 21] = [
    "ADR",
    "ATTENDEE",
    "BDAY",
    "DESCRIPTION",
    "DTEND",
    "DTSTART",
    "DURATION",
    "EMAIL",
    "FN",
    "GEO",
    "IMPP",
    "LOCATION",
    "N",
    "NICKNAME",
    "NOTE",
    "ORG",
    "ORGANIZER",
    "SUMMARY",
    "TEL",
    "TITLE",
    "URL",
];

/// A line with one of those names, a `;` and no `:`, whatever goes on with it after a break: for ZXing its
/// head ends in the next line that has one.
fn has_an_open_head(text: &str) -> bool {
    let mut lines: Vec<String> = Vec::new();
    for line in text.split(['\n', '\r']).filter(|line| !line.is_empty()) {
        match lines.last_mut().zip(line.strip_prefix([' ', '\t'])) {
            Some((last, more)) => last.push_str(more),
            None => lines.push(line.to_string()),
        }
    }
    lines.iter().any(|line| {
        let name = line.split_once(';').filter(|_| !line.contains(':'));
        let name = name.map(|(name, _)| trimmed(name.rsplit('.').next().unwrap_or_default()));
        name.is_some_and(|name| {
            NAMES_OF_ZXING
                .iter()
                .any(|known| name.eq_ignore_ascii_case(known))
        })
    })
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
        }
        // Only a sign is the start of another escape.
        if !starts(end, &['2', '5']) && !starts(end, &['3', 'D']) {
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
/// in it that counts alone, if there are only spaces, if a blank is after that end, and the escapes.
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
        // A `\` that is written: `%5C`.
        if let Some(end) = escape_end(chars, at, &[['5', 'C']]) {
            (any, at) = (true, end);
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
        // A tab goes out of an address, and is as nothing there.
        any |= *c == '\t';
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
        // The end of a line that is written may be cut too: `=⏎%=0D⏎0A70`.
        if is_cut && chars.get(at) == Some(&'%') {
            (at, after_sign) = (at + 1, true);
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

/// `text` without what Java trims.
fn trimmed(text: &str) -> &str {
    text.trim_matches(|c: char| c <= ' ')
}

/// `text` without its `\`: each one says that the character after it is itself, but for the ones that
/// `read` gives something else, and stays before the ones that it does not know.
fn unescaped(text: &str, read: impl Fn(char) -> Option<char>) -> String {
    let mut out = String::new();
    let mut rest = text.chars();
    while let Some(c) = rest.next() {
        let mut after = rest.clone();
        match after.next().filter(|_| c == '\\').and_then(&read) {
            Some(read) => {
                out.push(read);
                rest = after;
            }
            None => out.push(c),
        }
    }
    out
}

/// ZXing, `matchPrefixedField`: what is after each `name` up to a `;` with an even number of `\` before it.
/// The last one may have none: ZXing has no field there.
struct Fields {
    ended: Vec<String>,
    open: Option<String>,
}

fn fields_of_zxing(text: &str, name: &str) -> Fields {
    let mut ended = Vec::new();
    let mut rest = text;
    while let Some(at) = rest.find(name) {
        let value = &rest[at + name.len()..];
        let is_end = |at: &usize| {
            let before = &value[..*at];
            (before.len() - before.trim_end_matches('\\').len()).is_multiple_of(2)
        };
        let mut ends = value.match_indices(';').map(|(at, _)| at);
        let Some(end) = ends.find(is_end) else {
            let open = Some(value.to_string());
            return Fields { ended, open };
        };
        ended.push(value[..end].to_string());
        rest = &value[end..];
    }
    Fields { ended, open: None }
}

/// ZXing gives none of its kinds to `body`, that is a code with fields: it asks for the name of the kind in
/// capitals, with nothing before it, and for one field that is not empty and ends in a `;`.
fn is_a_text_of_zxing(body: &str) -> bool {
    let has = |name| {
        let fields = fields_of_zxing(body, name).ended;
        fields
            .iter()
            .any(|field| !trimmed(&unescaped(field, Some)).is_empty())
    };
    match body.split(':').next() {
        Some("MECARD") => !has("N:"),
        Some("MEBKM") => !has("URL:"),
        Some("MATMSG") => !has("TO:"),
        Some("WIFI") => !has("S:"),
        kind => kind != Some("BIZCARD"),
    }
}

/// ZXing, `matchVCardPrefixedField`: a `URL` that starts a line, that is what a LF ends, and maybe a `;`
/// and anything up to the first `:`; and then up to a LF with no blank after it.
fn urls_of_zxing(card: &str) -> Vec<String> {
    let mut out = Vec::new();
    let starts = std::iter::once(0).chain(card.match_indices('\n').map(|(at, _)| at + 1));
    for start in starts {
        let line = &card[start..];
        let is_url = line
            .get(..3)
            .is_some_and(|n| n.chars().zip("URL".chars()).all(|(c, n)| is_same(c, n)));
        if !is_url || !line[3..].starts_with([':', ';']) {
            continue;
        }
        let Some((head, value)) = line.split_once(':') else {
            continue;
        };
        let mut end = 0;
        while let Some(at) = value[end..].find('\n') {
            end += at;
            if !value[end + 1..].starts_with([' ', '\t']) {
                break;
            }
            end += 2;
        }
        // One that nothing ends is none for ZXing, and is one here.
        let end = if value[end..].starts_with('\n') {
            end
        } else {
            value.len()
        };
        let folded = trimmed(&value[..end])
            .replace("\r\n ", "")
            .replace("\r\n\t", "");
        let lines = folded.replace("\\n", "\n").replace("\\N", "\n");
        let read = unescaped(&lines, |c| ",;\\".contains(c).then_some(c));
        let is_uri = |p: &str| p.replace('"', "").eq_ignore_ascii_case("VALUE=uri");
        if head.split(';').any(is_uri) {
            // It gives what is after the scheme, and no escapes.
            let after = read
                .split_once(':')
                .map_or(read.as_str(), |(_, after)| after);
            let after = after.split('#').next().unwrap_or_default();
            out.push(percent_decoded(after));
        }
        out.push(read);
    }
    out
}

fn percent_decoded(text: &str) -> String {
    let mut out = Vec::new();
    let mut rest = text.as_bytes();
    while let [first, after @ ..] = rest {
        let code = after.get(..2).filter(|_| *first == b'%');
        let code = code.and_then(|two| std::str::from_utf8(two).ok());
        let code = code.filter(|two| two.bytes().all(|b| b.is_ascii_hexdigit()));
        match code.and_then(|two| u8::from_str_radix(two, 16).ok()) {
            Some(byte) => {
                out.push(byte);
                rest = &after[2..];
            }
            None => {
                out.push(*first);
                rest = after;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The `URL` of a card whose lines are `lines`, whatever group it is in.
fn urls_of(lines: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for line in lines {
        let Some((head, value)) = line.split_once(':') else {
            continue;
        };
        let name = head.split(';').next().unwrap_or_default();
        let name = name.rsplit('.').next().unwrap_or_default();
        if trimmed(name).eq_ignore_ascii_case("URL") {
            out.push(value.to_string());
        }
    }
    out
}

/// The contacts of Android. A line ends as Java ends one. In 3.0 and 4.0 no line is empty, one that
/// starts with a blank goes on with the one before without it, `\n` is the end of a line and any other
/// `\` says nothing. In 2.1 only a space does so, and only right after, and `\` is there for four signs.
/// After a name or an address with a line that has no `:`, a blank goes on with nothing.
fn urls_of_android(card: &str) -> Vec<String> {
    let (mut new, old) = lines_of_android(card);
    let alone = card
        .split(['\n', '\r'])
        .filter(|line| line.starts_with([' ', '\t']));
    new.extend(alone.map(str::to_string));
    // `N` and `ADR` take the next lines up to an empty one, or to one with a `:`, that they leave. The
    // property that is read then has the lines with a blank from there on, and no empty one ends it.
    let card = card.replace("\r\n", "\n").replace('\r', "\n");
    let lines: Vec<&str> = card.split('\n').collect();
    for (at, line) in lines.iter().enumerate() {
        if line.is_empty() || line.contains(':') {
            let mut property = String::new();
            for line in lines[at..].iter().filter(|line| !line.is_empty()) {
                let Some(more) = line.strip_prefix([' ', '\t']) else {
                    break;
                };
                property.push_str(more);
            }
            new.push(property);
        }
    }
    let new = urls_of(&new).into_iter().map(|value| unescaped_new(&value));
    let old = urls_of(&old).into_iter();
    new.chain(old.map(|value| unescaped(&value, |c| "\\;:,".contains(c).then_some(c))))
        .collect()
}

fn unescaped_new(value: &str) -> String {
    unescaped(value, |c| {
        Some(if matches!(c, 'n' | 'N') { '\n' } else { c })
    })
}

/// The lines of 3.0 and 4.0, and the ones of 2.1.
fn lines_of_android(card: &str) -> (Vec<String>, Vec<String>) {
    let card = card.replace("\r\n", "\n").replace('\r', "\n");
    let (mut new, mut old): (Vec<String>, Vec<String>) = (Vec::new(), Vec::new());
    for line in card.split('\n') {
        match (old.last_mut(), line.strip_prefix(' ')) {
            (Some(last), Some(more)) => last.push_str(more),
            _ => old.push(line.to_string()),
        }
        match (new.last_mut(), line.strip_prefix([' ', '\t'])) {
            _ if line.is_empty() => {}
            (Some(last), Some(more)) => last.push_str(more),
            _ => new.push(line.to_string()),
        }
    }
    (new, old)
}

/// The calendar of Android: a line that starts with a space goes on with the one before, and a `\` is one.
fn urls_of_the_calendar(event: &str) -> Vec<String> {
    let text = event
        .replace("\r\n", "\n")
        .replace('\r', "\n")
        .replace("\n ", "");
    urls_of(&text.split('\n').map(str::to_string).collect::<Vec<_>>())
}

/// An address that the text declares, as one of its readers gives it to who opens it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Declared {
    pub address: String,
    /// It is in a contact (a `MECARD:` or a vCard) or in an event, where a person may write any word as a
    /// web, and not in a code whose reader offers to open it.
    pub in_card: bool,
    /// It is in a contact, and is only what is before an `@` and the host after it, as a mail is.
    pub is_mail: bool,
}

/// C(a): the addresses that the text declares (`URL:`, `URI:`, `URLTO:`, and the `URL` of a `MEBKM:`, a
/// `MECARD:`, a card or an event), as each reader of it gives them to who opens them. Of each one, the host
/// is the one of a card of the report, and the user, if it has one, is said there; but not a host
/// with no dot that is no IP in a card, nor the user of a mail that does not read as a site in a contact.
pub fn declared_addresses(text: &str) -> Vec<Declared> {
    let body = text.trim().trim_start_matches('\u{FEFF}').trim_start();
    let starts = |word: &str| {
        let start = body.get(..word.len());
        start.is_some_and(|start| start.eq_ignore_ascii_case(word))
    };
    let mut values: Vec<String> = Vec::new();
    if starts("URL:") || starts("URI:") {
        values.push(body[4..].to_string());
    } else if starts("URLTO:") {
        values.extend(body[6..].split_once(':').map(|(_, url)| url.to_string()));
    } else if starts("MEBKM:") || starts("MECARD:") {
        let Fields { ended, open } = fields_of_zxing(body, "URL:");
        let fields = ended.iter().chain(&open);
        values.extend(fields.map(|field| unescaped(field, Some)));
    }
    // A code that is only an address: what ZXing takes for one.
    let is_sign = |c: char| c.is_ascii_alphanumeric() || "-._~:/?#[]@!$&'()*+,;=%".contains(c);
    if (starts("http:") || starts("https:")) && body.chars().all(is_sign) {
        values.push(body.to_string());
    }
    if is_card(text) {
        values.extend(urls_of_zxing(body));
        values.extend(urls_of_android(body));
        values.extend(urls_of_the_calendar(body));
    }
    let in_contact = starts("MECARD:") || starts("BEGIN:VCARD");
    let in_card = in_contact || starts("BEGIN:V");
    let mut out: Vec<Declared> = values
        .iter()
        .map(|value| Declared {
            address: with_a_scheme(value),
            in_card,
            is_mail: in_contact && is_mail(trimmed(value)),
        })
        .collect();
    out.sort();
    out.dedup();
    out
}

/// `value` is some letters, digits and signs of a mail, an `@`, and a host with nothing after it.
fn is_mail(value: &str) -> bool {
    let Some((user, host)) = value.split_once('@') else {
        return false;
    };
    !user.is_empty()
        && user
            .chars()
            .all(|c| c.is_alphanumeric() || "._-+".contains(c))
        && host
            .chars()
            .all(|c| c.is_alphanumeric() || ".-".contains(c))
}

/// `value` as who opens it has it: with `http://` before it if it has no scheme.
fn with_a_scheme(value: &str) -> String {
    let written = trimmed(value);
    let value = written.replace(['\t', '\n', '\r'], "");
    let Some((scheme, after)) = value.split_once(':') else {
        return format!("http://{value}");
    };
    let is_cut = !written.starts_with(&format!("{scheme}:"));
    // The `:` of `https\://`, as some programs write it, is one that ZXing leaves so.
    let is_web = |name: &str| {
        ["http", "https"]
            .iter()
            .any(|web| web.eq_ignore_ascii_case(name))
    };
    if let Some(name) = scheme.strip_suffix('\\').filter(|name| is_web(name)) {
        return format!("{name}:{after}");
    }
    let port = after.split('/').next().unwrap_or_default();
    let is_port = !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit());
    let is_sign = |c: char| c.is_ascii_alphanumeric() || c == '+' || c == '-';
    let is_scheme =
        scheme.starts_with(|c: char| c.is_ascii_alphabetic()) && scheme.chars().all(is_sign);
    if is_scheme && (is_web(scheme) || !(is_port || is_cut)) {
        value
    } else {
        format!("http://{value}")
    }
}

/// C(t): where each link of the text goes, `http://` or `https://` and up to the end of its host, as who
/// shows the text and makes a link of it has it. In a card, its lines are the ones of its readers, with the
/// `\` that some of them leave and without it.
pub fn linked_addresses(text: &str) -> Vec<String> {
    let mut texts = vec![text.to_string()];
    if is_card(text) {
        let (new, old) = lines_of_android(text);
        texts = vec![new.join("\n"), old.join("\n")];
        texts.push(unescaped_new(&texts[0]));
        // ZXing goes on only after a CR LF.
        texts.push(text.replace("\r\n ", "").replace("\r\n\t", ""));
        // It takes out the ends of a line that are written, and then the `\` of only three signs.
        let ended = texts[3].replace("\\n", "\n").replace("\\N", "\n");
        texts.push(unescaped(&ended, |c| ",;\\".contains(c).then_some(c)));
    }
    // Who shows one of these has it field by field.
    let marks = ["MECARD:", "MEBKM:", "BIZCARD:", "MATMSG:", "WIFI:"];
    let body = trimmed(text);
    let starts = |mark: &&str| {
        body.get(..mark.len())
            .is_some_and(|it| it.eq_ignore_ascii_case(mark))
    };
    if marks.iter().any(&starts) {
        texts = pieces_of(body);
        if is_a_text_of_zxing(text) {
            texts.push(body.to_string());
        }
    }
    // The contacts of some phones, that ZXing looks for in any text: up to the end of the line.
    if text.contains("MEMORY") && text.contains("\r\n") {
        texts.push(unescaped(text, Some));
    }
    let mut out: Vec<String> = texts.iter().flat_map(|text| links_of(text)).collect();
    out.sort();
    out.dedup();
    out
}

/// The pieces between the `;` with no `\` before, without their `\`.
fn pieces_of(body: &str) -> Vec<String> {
    let mut out = vec![String::new()];
    let mut signs = body.chars();
    while let Some(sign) = signs.next() {
        match sign {
            ';' => out.push(String::new()),
            '\\' => out.last_mut().unwrap().extend(signs.next()),
            _ => out.last_mut().unwrap().push(sign),
        }
    }
    out
}

fn links_of(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for (at, _) in text.match_indices(':') {
        // The `:` may have a `\`.
        let before = text[..at].trim_end_matches('\\');
        let is_scheme = |name: &&&str| {
            let start = before
                .len()
                .checked_sub(name.len())
                .and_then(|at| before.split_at_checked(at));
            start.is_some_and(|(start, end)| {
                end.eq_ignore_ascii_case(name)
                    && !start.ends_with(|c: char| c.is_ascii_alphanumeric())
            })
        };
        let after = &text[at + 1..];
        let host = after.trim_start_matches(['/', '\\']);
        let slashes = after[..after.len() - host.len()].matches('/').count();
        let Some(scheme) = ["http", "https"].iter().find(is_scheme) else {
            continue;
        };
        if slashes < 2 {
            continue;
        }
        let is_end = |c: char| c.is_whitespace() || c.is_control() || "/\\?#\"<>^`{|}".contains(c);
        let host = &host[..host.find(is_end).unwrap_or(host.len())];
        // After the user, a host has letters, digits and few signs.
        let name = host.rfind('@').map_or(0, |at| at + 1);
        let is_other = |c: char| !c.is_alphanumeric() && !".-_:%[]".contains(c);
        let end = host[name..]
            .find(is_other)
            .map_or(host.len(), |at| name + at);
        let host = host[..end].trim_end_matches(|c| ",.;:!?)']".contains(c));
        // `[::1]` keeps its last sign, that is not there before a port.
        let after = host.rfind('@').map_or(host, |at| &host[at + 1..]);
        let is_open = after.contains('[') && !after.contains(']');
        let closes = if is_open { "]" } else { "" };
        out.push(format!("{scheme}://{host}{closes}"));
    }
    out
}
