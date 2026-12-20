// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
//! Links, bare domains and e-mail domains in a text (spec 5c §2.2, plan 5c Task 5). One pass over
//! the text, no regular expressions; the work is linear in the text.
//!
//! Fixed rules:
//! - A **link** starts at `http://` or `https://` (any letter case, also inside a word), or, after
//!   a character that cannot be part of a name, at `www.` (taken as `http://www.…`) or at one of the
//!   dangerous schemes `javascript:`, `data:`, `intent:`, `file:` (any letter case). It ends at
//!   Unicode white space, at one of `<>"'«»“”`, at a `]` followed by `(` (a Markdown link whose label
//!   is itself a link, so the target behind it is not swallowed), or at the end of the text. Then
//!   `.,;:!?` and the full stops `。．｡` are removed from its end, and so is a `)`, `]` or `}` with
//!   no partner inside the link, until neither applies. A link with nothing after its prefix is not
//!   an item.
//! - An **e-mail** `local@domain` gives its domain ([`ItemSource::Email`]). The local part is never
//!   a domain of its own.
//! - A **bare domain** ([`ItemSource::Domain`]) is `label(.label)+` whose last labels form a suffix
//!   that [`PublicSuffixes::is_known_suffix`] knows, with at least one label before it. Without a
//!   PSL they are not searched, and [`Extracted::bare_domains_searched`] says so: an empty result
//!   then never means «no domains». With a PSL, an e-mail's domain needs a known suffix too.
//! - The full stops `。．｡` count as `.`; in a domain or e-mail item they are written as `.`. A
//!   link is kept as written: [`crate::check::parse_url`] maps them.
//! - Two equal items count once. The first [`CheckLimits::items`] distinct items are kept in text
//!   order; the distinct items after them are counted in [`Extracted::more`], never dropped
//!   silently.
//!
//! An item is not checked here against [`CheckLimits::link_bytes`]: a longer link is kept whole
//! and [`crate::check::parse_url`] refuses it as [`crate::check::UrlError::TooLong`].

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

const HTTP_PREFIXES: [&str; 2] = ["http://", "https://"];
const WORD_PREFIXES: [&str; 4] = ["javascript:", "data:", "intent:", "file:"];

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
            let end = i + link_len(rest);
            let raw = text.get(i..end).unwrap_or_default();
            if let Some(link) = trim_link(raw, prefix.len) {
                let link = if prefix.www {
                    Cow::Owned(format!("http://{link}"))
                } else {
                    Cow::Borrowed(link)
                };
                out.push(link, ItemSource::Link);
            }
            prev = raw.chars().next_back();
            i = end;
        } else if is_label_char(c) {
            let end = i + run_len(rest);
            let run = text.get(i..end).unwrap_or_default();
            // A run before an e-mail's `@` is a local part, never a domain.
            let local_part = text.get(end..).is_some_and(starts_email_domain);
            if let (Some(psl), false) = (psl, local_part) {
                bare_domains(run, psl, &mut out);
            }
            prev = run.chars().next_back();
            i = end;
        } else if prev.is_some_and(is_local_char) && starts_email_domain(rest) {
            let start = i + 1;
            let end = start + text.get(start..).map_or(0, run_len);
            let run = text.get(start..end).unwrap_or_default();
            if let Some(name) = email_domain(run, psl) {
                out.push(Cow::Owned(name), ItemSource::Email);
            }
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

struct Prefix {
    /// Bytes of the prefix, which a link must go beyond.
    len: usize,
    /// `www.`: the item is written with `http://` before it.
    www: bool,
}

/// The link prefix that starts `rest`, if any. `prev` is the character before `rest`.
fn link_prefix(rest: &str, prev: Option<char>) -> Option<Prefix> {
    if let Some(len) = http_prefix_len(rest) {
        return Some(Prefix { len, www: false });
    }
    if prev.is_some_and(|p| is_label_char(p) || is_dot(p)) {
        return None;
    }
    if starts_with_ignore_case(rest, "www.") {
        return Some(Prefix { len: 4, www: true });
    }
    WORD_PREFIXES
        .iter()
        .find(|p| starts_with_ignore_case(rest, p))
        .map(|p| Prefix {
            len: p.len(),
            www: false,
        })
}

/// Bytes of the `http://` or `https://` (any letter case) that starts `rest`, if one does.
fn http_prefix_len(rest: &str) -> Option<usize> {
    HTTP_PREFIXES
        .iter()
        .find(|p| starts_with_ignore_case(rest, p))
        .map(|p| p.len())
}

fn starts_with_ignore_case(rest: &str, prefix: &str) -> bool {
    rest.as_bytes()
        .get(..prefix.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix.as_bytes()))
}

/// Bytes of the link that starts `rest`, before trimming.
fn link_len(rest: &str) -> usize {
    let mut chars = rest.char_indices().peekable();
    while let Some((at, c)) = chars.next() {
        let markdown = c == ']' && chars.peek().is_some_and(|&(_, n)| n == '(');
        if c.is_whitespace()
            || matches!(c, '<' | '>' | '"' | '\'' | '«' | '»' | '“' | '”')
            || markdown
        {
            return at;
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

/// Bytes of the run of label characters and dots that starts `rest`. It stops before an
/// `http://` or `https://` inside it, which starts a link.
fn run_len(rest: &str) -> usize {
    for (at, c) in rest.char_indices() {
        if !(is_label_char(c) || is_dot(c)) {
            return at;
        }
        if at > 0 && matches!(c, 'h' | 'H') && rest.get(at..).and_then(http_prefix_len).is_some() {
            return at;
        }
    }
    rest.len()
}

/// Pushes the bare domains of a run: its parts between two or more dots, without their outer
/// dots, that have a known suffix.
fn bare_domains(run: &str, psl: &PublicSuffixes, out: &mut Collector) {
    let run = normalize_dots(run);
    for part in run.split("..") {
        let name = part.trim_matches('.');
        if name.contains('.') && has_known_suffix(name, psl) {
            out.push(Cow::Borrowed(name), ItemSource::Domain);
        }
    }
}

/// The domain of an e-mail, from the run after its `@`: without its trailing dots, with at least
/// two labels, none empty, and with a PSL a known suffix.
fn email_domain(run: &str, psl: Option<&PublicSuffixes>) -> Option<String> {
    let run = normalize_dots(run);
    let name = run.trim_end_matches('.');
    let valid = name.contains('.')
        && !name.contains("..")
        && !name.starts_with('.')
        && psl.is_none_or(|psl| has_known_suffix(name, psl));
    valid.then(|| name.to_string())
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
