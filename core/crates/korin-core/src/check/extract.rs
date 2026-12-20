// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
//! Links, bare domains and e-mail domains in a text (spec 5c §2.2, plan 5c Task 5). One pass over
//! the text, no regular expressions; the work is linear in the text.
//!
//! Fixed rules:
//! - A **link** starts at `http:` or `https:` followed by any number of `/` or `\` (any letter
//!   case; inside a word only with at least one slash), or, after a character that cannot be part of
//!   a name, at `www.` (taken as `http://www.…`) or at one of the dangerous schemes `javascript:`,
//!   `data:`, `intent:`, `file:` (any letter case). It ends at Unicode white space, at one of
//!   `<>"'«»“”`, at a `]` followed by `(` and a link prefix (a Markdown link whose label is itself
//!   a link, so the target behind it is not swallowed), at a character of a script written without
//!   spaces right after a letter or digit of another script (see below), or at the end of the text.
//!   Then `.,;:!?` and the full stops `。．｡` are removed from its end, and so is a `)`, `]` or `}`
//!   with no partner inside the link, until neither applies. A link with nothing after its prefix
//!   is not an item, except a dangerous scheme whose body starts with an end character: it runs to
//!   the next white space instead.
//! - When an end character other than white space cuts an `http`/`www.` link inside its authority
//!   (no `/`, `?`, `#` or `\` yet) and the next character is `@`, what follows the `@` up to the
//!   next end character is the host a browser may open: it is a link item too, written with the
//!   link's scheme, with or without a PSL.
//! - An **e-mail** `local@domain` gives its domain ([`ItemSource::Email`]), up to two or more dots
//!   in a row. The local part is never a domain of its own. With a PSL, the domain needs a known
//!   suffix, or a last label that looks like a top-level domain (letters only, at least two, not a
//!   common file extension), so that a TLD newer than the PSL is still reported.
//! - A **bare domain** ([`ItemSource::Domain`]) is `label(.label)+` whose last labels form a suffix
//!   that [`PublicSuffixes::is_known_suffix`] knows, with at least one label before it. Without a
//!   PSL they are not searched, and [`Extracted::bare_domains_searched`] says so: an empty result
//!   then never means «no domains».
//! - **Scripts written without spaces** (Han, Hiragana, Katakana, Hangul, Bopomofo, Thai, Lao,
//!   Khmer, Myanmar): such a character is a boundary before `www.` and the dangerous schemes, and a
//!   name ends where it touches a letter or digit of another script directly or across `。`/`｡`.
//!   Across `.` or `．` the two stay one name (`例子.com`). So `访问www.evil.example登录` gives
//!   `http://www.evil.example`, and `请点击evil.example查看` gives `evil.example`; a bare name that
//!   mixes such a script and another one without a dot between them is split.
//! - The full stops `。．｡` count as `.`; in a domain or e-mail item they are written as `.`. A
//!   link is kept as written: [`crate::check::parse_url`] maps them.
//! - Two equal items count once. The first [`CheckLimits::items`] distinct items are kept in text
//!   order; the distinct items after them are counted in [`Extracted::more`], never dropped
//!   silently.
//!
//! An item is not checked here against [`CheckLimits::link_bytes`] or the name limits: a longer
//! link is kept whole and [`crate::check::parse_url`] refuses it as
//! [`crate::check::UrlError::TooLong`], and so does [`parse_host`] for a name over its input limit.

use std::borrow::Cow;
use std::collections::HashSet;

use crate::check::limits::{CheckLimits, MAX_NAME_BYTES};
use crate::check::psl::PublicSuffixes;
use crate::check::url::{HostKind, parse_host};

/// Where an item was found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ItemSource {
    /// A link with a scheme, or starting at `www.` (its text then starts with `http://`).
    Link,
    /// A bare domain name.
    Domain,
    /// The domain of an e-mail address.
    Email,
}

/// One link or domain found in the text, as written (see the module documentation).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawItem {
    pub text: String,
    pub source: ItemSource,
}

/// What [`extract`] found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Extracted {
    /// At most [`CheckLimits::items`] items, distinct, in text order.
    pub items: Vec<RawItem>,
    /// Distinct items found after the kept ones and left out. Not zero means the check is
    /// incomplete.
    pub more: usize,
    /// Bare domains were searched (a PSL was given). `false` means the text may hold domains that
    /// are not among the items.
    pub bare_domains_searched: bool,
}

const HTTP_SCHEMES: [&str; 2] = ["http:", "https:"];
const WORD_PREFIXES: [&str; 4] = ["javascript:", "data:", "intent:", "file:"];
/// Last labels that are file extensions far more often than top-level domains (an e-mail-shaped
/// `icon@2x.png` is a file name). A real TLD among them is still kept when the PSL knows it.
const FILE_EXTENSIONS: [&str; 36] = [
    "apk", "avi", "bmp", "css", "csv", "doc", "docx", "exe", "gif", "gz", "heic", "htm", "html",
    "ico", "jpeg", "jpg", "js", "json", "mov", "mp3", "mp4", "odt", "pdf", "png", "ppt", "pptx",
    "rar", "svg", "tar", "txt", "wav", "webp", "xls", "xlsx", "xml", "zip",
];

/// Finds the links, bare domains and e-mail domains of `text` (see the module documentation).
#[must_use]
pub fn extract(text: &str, psl: Option<&PublicSuffixes>, limits: &CheckLimits) -> Extracted {
    let mut out = Collector {
        items: Vec::new(),
        seen: HashSet::new(),
        more: 0,
        limit: limits.items,
    };
    let mut i = 0usize;
    let mut prev: Option<char> = None;
    while let Some(rest) = text.get(i..) {
        let Some(c) = rest.chars().next() else { break };
        if let Some(prefix) = link_prefix(rest, prev) {
            let (end, last) = take_link(text, i, &prefix, &mut out);
            prev = last;
            i = end;
        } else if is_label_char(c) {
            let end = i + run_len(rest);
            let run = text.get(i..end).unwrap_or_default();
            // A run before an e-mail's `@` is a local part, never a domain.
            let local_part = text.get(end..).is_some_and(starts_email_domain);
            if let (Some(psl), false) = (psl, local_part) {
                for part in normalize_dots(run).split("..") {
                    push_bare_domain(part, psl, &mut out);
                }
            }
            prev = run.chars().next_back();
            i = end;
        } else if prev.is_some_and(is_local_char) && starts_email_domain(rest) {
            let start = i + 1;
            let end = start + text.get(start..).map_or(0, run_len);
            let run = text.get(start..end).unwrap_or_default();
            push_email_domain(run, psl, &mut out);
            prev = run.chars().next_back();
            i = end;
        } else {
            prev = Some(c);
            i += c.len_utf8();
        }
    }
    Extracted {
        items: out.items,
        more: out.more,
        bare_domains_searched: psl.is_some(),
    }
}

/// Distinct items, the first `limit` kept.
struct Collector {
    items: Vec<RawItem>,
    seen: HashSet<String>,
    more: usize,
    limit: usize,
}

impl Collector {
    fn push(&mut self, text: Cow<'_, str>, source: ItemSource) {
        if self.seen.contains(text.as_ref()) {
            return;
        }
        let text = text.into_owned();
        if self.items.len() < self.limit {
            self.seen.insert(text.clone());
            self.items.push(RawItem { text, source });
        } else {
            self.seen.insert(text);
            self.more += 1;
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PrefixKind {
    /// `http:` or `https:` and its slashes.
    Http,
    /// `www.`: the item is written with `http://` before it.
    Www,
    /// A dangerous scheme.
    Word,
}

struct Prefix {
    /// Bytes of the prefix, which a link must go beyond.
    len: usize,
    kind: PrefixKind,
}

/// Takes the link that starts at `text[start..]` (it starts with `prefix`), and the host after a
/// cut authority (see the module documentation). Returns where the scan goes on and the character
/// before that point.
fn take_link(
    text: &str,
    start: usize,
    prefix: &Prefix,
    out: &mut Collector,
) -> (usize, Option<char>) {
    let rest = text.get(start..).unwrap_or_default();
    let mut len = link_len(rest);
    let mut link = trim_link(rest.get(..len).unwrap_or_default(), prefix.len);
    let next = rest.get(len..).and_then(|r| r.chars().next());
    let cut_by = next.filter(|&c| is_end_char(c) && !c.is_whitespace());
    if link.is_none() && prefix.kind == PrefixKind::Word && cut_by.is_some() {
        // `javascript:'';…`: the scheme is the signal, so the body runs to the next white space.
        len = rest.find(char::is_whitespace).unwrap_or(rest.len());
        link = trim_link(rest.get(..len).unwrap_or_default(), prefix.len);
    }
    let raw = rest.get(..len).unwrap_or_default();
    let scheme = match prefix.kind {
        PrefixKind::Www => "http://",
        _ => raw.get(..prefix.len).unwrap_or_default(),
    };
    if let Some(link) = link {
        let link = match prefix.kind {
            PrefixKind::Www => Cow::Owned(format!("{scheme}{link}")),
            _ => Cow::Borrowed(link),
        };
        out.push(link, ItemSource::Link);
    }
    let mut end = start + len;
    let mut last = raw.chars().next_back();
    let authority = raw.get(prefix.len..).unwrap_or_default();
    if let Some(cut) = cut_by
        && prefix.kind != PrefixKind::Word
        && !authority.contains(['/', '?', '#', '\\'])
        && rest
            .get(len + cut.len_utf8()..)
            .is_some_and(|r| r.starts_with('@'))
    {
        // `https://paypal.com"@evil.example/`: a browser given the whole text opens `evil.example`.
        let host_start = end + cut.len_utf8() + 1;
        let after = text.get(host_start..).unwrap_or_default();
        let host_raw = after.get(..link_len(after)).unwrap_or_default();
        if let Some(body) = trim_link(host_raw, 0) {
            out.push(Cow::Owned(format!("{scheme}{body}")), ItemSource::Link);
        }
        if !host_raw.is_empty() {
            end = host_start + host_raw.len();
            last = host_raw.chars().next_back();
        }
    }
    (end, last)
}

/// The link prefix that starts `rest`, if any. `prev` is the character before `rest`.
fn link_prefix(rest: &str, prev: Option<char>) -> Option<Prefix> {
    let boundary =
        prev.is_none_or(|p| !((is_label_char(p) && !is_spaceless(p)) || matches!(p, '.' | '．')));
    if let Some(len) = http_prefix_len(rest, boundary) {
        return Some(Prefix {
            len,
            kind: PrefixKind::Http,
        });
    }
    if !boundary {
        return None;
    }
    if starts_with_ignore_case(rest, "www.") {
        return Some(Prefix {
            len: 4,
            kind: PrefixKind::Www,
        });
    }
    WORD_PREFIXES
        .iter()
        .find(|p| starts_with_ignore_case(rest, p))
        .map(|p| Prefix {
            len: p.len(),
            kind: PrefixKind::Word,
        })
}

/// Bytes of the `http:` or `https:` (any letter case) and the `/` or `\` after it that start
/// `rest`, if they do. Without a slash, only when `bare` (at a word boundary).
fn http_prefix_len(rest: &str, bare: bool) -> Option<usize> {
    let scheme = HTTP_SCHEMES
        .iter()
        .find(|p| starts_with_ignore_case(rest, p))?;
    let slashes = rest
        .bytes()
        .skip(scheme.len())
        .take_while(|&b| b == b'/' || b == b'\\')
        .count();
    (slashes > 0 || bare).then_some(scheme.len() + slashes)
}

fn starts_with_ignore_case(rest: &str, prefix: &str) -> bool {
    rest.as_bytes()
        .get(..prefix.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix.as_bytes()))
}

/// An end character of a link: Unicode white space or one of `<>"'«»“”`.
fn is_end_char(c: char) -> bool {
    c.is_whitespace() || matches!(c, '<' | '>' | '"' | '\'' | '«' | '»' | '“' | '”')
}

/// Bytes of the link that starts `rest`, before trimming.
fn link_len(rest: &str) -> usize {
    // The last character was a letter or digit of a script written with spaces (or `。` after one).
    let mut spaced_tail = false;
    for (at, c) in rest.char_indices() {
        let markdown = c == ']'
            && rest
                .get(at + 1..)
                .and_then(|r| r.strip_prefix('('))
                .is_some_and(|r| link_prefix(r, Some('(')).is_some());
        if is_end_char(c) || markdown || (spaced_tail && is_spaceless(c)) {
            return at;
        }
        if !is_ideographic_stop(c) {
            spaced_tail = is_label_char(c) && !is_spaceless(c);
        }
    }
    rest.len()
}

/// `raw` without its trailing punctuation and unpaired closing brackets; `None` if nothing is left
/// after its first `prefix_len` bytes. Linear: the bracket counts are taken once.
fn trim_link(raw: &str, prefix_len: usize) -> Option<&str> {
    let mut counts = [0usize; 6];
    for c in raw.chars() {
        if let Some(k) = "()[]{}".find(c) {
            counts[k] += 1;
        }
    }
    let mut link = raw;
    while link.len() > prefix_len {
        let Some(c) = link.chars().next_back() else {
            break;
        };
        let strip = if matches!(c, '.' | ',' | ';' | ':' | '!' | '?') || is_dot(c) {
            true
        } else if let Some(k) = ")]}".find(c).map(|k| 2 * k + 1) {
            let unpaired = counts[k] > counts[k - 1];
            if unpaired {
                counts[k] -= 1;
            }
            unpaired
        } else {
            false
        };
        if !strip {
            break;
        }
        link = link.get(..link.len() - c.len_utf8())?;
    }
    (link.len() > prefix_len).then_some(link)
}

/// Bytes of the run of label characters and dots that starts `rest`. It stops before an `http:`
/// or `https:` and a slash inside it, which starts a link, and where a script written without
/// spaces touches another one directly or across `。`/`｡`.
fn run_len(rest: &str) -> usize {
    let mut last_spaceless: Option<bool> = None;
    let mut dot = false;
    let mut stop = false;
    for (at, c) in rest.char_indices() {
        if is_dot(c) {
            dot = true;
            stop |= is_ideographic_stop(c);
            continue;
        }
        if !is_label_char(c) {
            return at;
        }
        if at > 0
            && matches!(c, 'h' | 'H')
            && rest
                .get(at..)
                .and_then(|r| http_prefix_len(r, false))
                .is_some()
        {
            return at;
        }
        let spaceless = is_spaceless(c);
        if last_spaceless.is_some_and(|last| last != spaceless) && (!dot || stop) {
            return at;
        }
        last_spaceless = Some(spaceless);
        dot = false;
        stop = false;
    }
    rest.len()
}

/// Pushes one part of a run (between two or more dots) as a bare domain, without its outer dots,
/// if it has a known suffix.
fn push_bare_domain(part: &str, psl: &PublicSuffixes, out: &mut Collector) {
    let name = part.trim_matches('.');
    if name.contains('.') && has_known_suffix(name, psl) {
        out.push(Cow::Owned(name.to_string()), ItemSource::Domain);
    }
}

/// Pushes the domain of an e-mail, from the run after its `@`: its part before two or more dots,
/// without its trailing dots, with at least two labels, and with a PSL a known suffix or a last
/// label that looks like a TLD. With a PSL, the parts after it are bare domain candidates.
fn push_email_domain(run: &str, psl: Option<&PublicSuffixes>, out: &mut Collector) {
    let run = normalize_dots(run);
    let mut parts = run.split("..");
    let name = parts.next().unwrap_or_default().trim_end_matches('.');
    let valid = name.contains('.')
        && psl.is_none_or(|psl| {
            has_known_suffix(name, psl) || name.rsplit('.').next().is_some_and(looks_like_tld)
        });
    if valid {
        out.push(Cow::Owned(name.to_string()), ItemSource::Email);
    }
    if let Some(psl) = psl {
        for part in parts {
            push_bare_domain(part, psl, out);
        }
    }
}

/// A last label that may be a top-level domain the PSL does not know yet: letters only, at least
/// two, and not one of [`FILE_EXTENSIONS`].
fn looks_like_tld(label: &str) -> bool {
    label.chars().nth(1).is_some()
        && label.chars().all(char::is_alphabetic)
        && !FILE_EXTENSIONS.contains(&label.to_ascii_lowercase().as_str())
}

/// `name` (labels separated by `.`, none empty) ends in a suffix the PSL knows, with at least one
/// label before it. Each label is converted to ASCII once (UTS-46 only for a non-ASCII label), and
/// the search stops once the suffix is longer than a name can be, so the work is linear in `name`.
fn has_known_suffix(name: &str, psl: &PublicSuffixes) -> bool {
    let mut labels = name.rsplit('.').peekable();
    let mut suffix = String::new();
    while let Some(label) = labels.next() {
        if labels.peek().is_none() {
            break;
        }
        let Some(ascii) = label_ascii(label) else {
            return false;
        };
        suffix = if suffix.is_empty() {
            ascii.into_owned()
        } else {
            format!("{ascii}.{suffix}")
        };
        if suffix.len() > MAX_NAME_BYTES {
            return false;
        }
        if psl.is_known_suffix(&suffix) {
            return true;
        }
    }
    false
}

/// A label as the PSL writes it: ASCII lower case, or punycode for a non-ASCII label. `None` if it
/// is not a domain label.
fn label_ascii(label: &str) -> Option<Cow<'_, str>> {
    if label.is_ascii() {
        if label.bytes().any(|b| b.is_ascii_uppercase()) {
            return Some(Cow::Owned(label.to_ascii_lowercase()));
        }
        return Some(Cow::Borrowed(label));
    }
    match parse_host(label) {
        Ok(host) if host.kind == HostKind::Domain && !host.ascii.contains('.') => {
            Some(Cow::Owned(host.ascii))
        }
        _ => None,
    }
}

fn normalize_dots(run: &str) -> Cow<'_, str> {
    if run.chars().any(|c| c != '.' && is_dot(c)) {
        Cow::Owned(
            run.chars()
                .map(|c| if is_dot(c) { '.' } else { c })
                .collect(),
        )
    } else {
        Cow::Borrowed(run)
    }
}

/// `.` and the full stops UTS-46 maps to it: `。` U+3002, `．` U+FF0E, `｡` U+FF61.
fn is_dot(c: char) -> bool {
    matches!(c, '.' | '\u{3002}' | '\u{FF0E}' | '\u{FF61}')
}

/// A character of a domain label as typed: a letter or digit of any script, `-`, `_`, a combining
/// mark of the common blocks (so a Devanagari virama does not split a label), or a code point that
/// UTS-46 ignores (soft hyphen, zero-width characters, variation selectors), so that an invisible
/// character inside a name does not hide the name a browser would open.
fn is_label_char(c: char) -> bool {
    if c.is_ascii() {
        return c.is_ascii_alphanumeric() || c == '-' || c == '_';
    }
    c.is_alphanumeric() || is_mark(c) || is_ignored(c)
}

fn is_mark(c: char) -> bool {
    matches!(c,
        '\u{0300}'..='\u{036F}'
        | '\u{0483}'..='\u{0489}'
        | '\u{0591}'..='\u{05BD}'
        | '\u{05BF}'
        | '\u{05C1}'..='\u{05C2}'
        | '\u{05C4}'..='\u{05C5}'
        | '\u{05C7}'
        | '\u{0610}'..='\u{061A}'
        | '\u{064B}'..='\u{065F}'
        | '\u{0670}'
        | '\u{06D6}'..='\u{06DC}'
        | '\u{06DF}'..='\u{06E4}'
        | '\u{06E7}'..='\u{06E8}'
        | '\u{06EA}'..='\u{06ED}'
        | '\u{0E31}'
        | '\u{0E34}'..='\u{0E3A}'
        | '\u{0E47}'..='\u{0E4E}'
        | '\u{0EB1}'
        | '\u{0EB4}'..='\u{0EBC}'
        | '\u{0EC8}'..='\u{0ECE}'
        | '\u{1AB0}'..='\u{1AFF}'
        | '\u{1DC0}'..='\u{1DFF}'
        | '\u{20D0}'..='\u{20FF}'
        | '\u{3099}'..='\u{309A}'
        | '\u{FE20}'..='\u{FE2F}')
        // Indic blocks: their non-alphanumeric code points are marks and signs, except the dandas.
        || (matches!(c, '\u{0900}'..='\u{0DFF}') && !matches!(c, '\u{0964}' | '\u{0965}'))
}

fn is_ignored(c: char) -> bool {
    matches!(c,
        '\u{00AD}'
        | '\u{034F}'
        | '\u{180B}'..='\u{180F}'
        | '\u{200B}'..='\u{200D}'
        | '\u{2060}'
        | '\u{FE00}'..='\u{FE0F}'
        | '\u{FEFF}')
}

/// `rest` is an `@` followed by a label character.
fn starts_email_domain(rest: &str) -> bool {
    rest.strip_prefix('@')
        .and_then(|r| r.chars().next())
        .is_some_and(is_label_char)
}

/// A character that can end the local part of an e-mail address.
fn is_local_char(c: char) -> bool {
    is_label_char(c) || "!#$%&*+-/=?^_`{|}~.".contains(c)
}

/// `。` U+3002 and `｡` U+FF61: sentence full stops of scripts written without spaces.
fn is_ideographic_stop(c: char) -> bool {
    matches!(c, '\u{3002}' | '\u{FF61}')
}

/// A character of a script written without spaces between words: Han, Hiragana, Katakana,
/// Hangul, Bopomofo, Thai, Lao, Khmer, Myanmar (their blocks, marks included).
fn is_spaceless(c: char) -> bool {
    matches!(c,
        '\u{0E00}'..='\u{0EFF}'          // Thai, Lao
        | '\u{1000}'..='\u{109F}'        // Myanmar
        | '\u{1100}'..='\u{11FF}'        // Hangul Jamo
        | '\u{1780}'..='\u{17FF}'        // Khmer
        | '\u{19E0}'..='\u{19FF}'        // Khmer symbols
        | '\u{2E80}'..='\u{2FDF}'        // CJK radicals
        | '\u{3005}'..='\u{3007}'
        | '\u{3021}'..='\u{3029}'
        | '\u{3031}'..='\u{3035}'
        | '\u{3038}'..='\u{303C}'
        | '\u{3040}'..='\u{30FF}'        // Hiragana, Katakana
        | '\u{3100}'..='\u{312F}'        // Bopomofo
        | '\u{3130}'..='\u{318F}'        // Hangul compatibility Jamo
        | '\u{31A0}'..='\u{31BF}'        // Bopomofo extended
        | '\u{31F0}'..='\u{31FF}'        // Katakana extensions
        | '\u{3400}'..='\u{4DBF}'        // CJK extension A
        | '\u{4E00}'..='\u{9FFF}'        // CJK unified ideographs
        | '\u{A960}'..='\u{A97F}'        // Hangul Jamo extended A
        | '\u{A9E0}'..='\u{A9FF}'        // Myanmar extended B
        | '\u{AA60}'..='\u{AA7F}'        // Myanmar extended A
        | '\u{AC00}'..='\u{D7FF}'        // Hangul syllables, Jamo extended B
        | '\u{F900}'..='\u{FAFF}'        // CJK compatibility ideographs
        | '\u{FF66}'..='\u{FFDC}'        // half-width Katakana and Hangul
        | '\u{1B000}'..='\u{1B16F}'      // Kana supplement and extended
        | '\u{20000}'..='\u{3FFFF}') // CJK extensions B and later
}
