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
//!   `<>"'«»“”`, at Chinese and Japanese punctuation (not the full stops `。．｡`), at a `]` followed
//!   by `(` and a link prefix (a Markdown link whose label is itself
//!   a link, so the target behind it is not swallowed), at a character of a script written without
//!   spaces right after a letter or digit of another script (see below), or at the end of the text.
//!   Then `.,;:!?` and the full stops `。．｡` are removed from its end, and so is a `)`, `]` or `}`
//!   with no partner inside the link, until neither applies. A link with nothing after its prefix
//!   is not an item, except a dangerous scheme whose body starts with an end character: it runs to
//!   the next white space instead.
//! - The **host part** of an `http`/`www.` link runs from its prefix to the first `/`, `?`, `#` or
//!   `\`, and its **leading name** is the run of label characters and dots that starts it (up to an
//!   `http:` or `https:` and a slash, which starts a link of its own). When something other than a
//!   port follows the leading name inside the host part (`https://paypal.com@evil.example/`,
//!   `www.evil.example,a@b.example`, `https://a.example;x`), the link has more than one reading and
//!   each is an item: the link as the rules above end it (a browser opens the host after its last
//!   `@`); the link up to the end of its leading name, if the name has a dot (a reader that knows
//!   no userinfo, or stops at the comma, opens that); and what follows the leading name is read
//!   again as text, so a link, a domain or an e-mail in the rest of the host part is an item too.
//!   A link that starts inside the host part of such a link is not written whole a second time:
//!   its leading name, the host after the last `@` of its host part (written with `http://` or
//!   `https://`) and what follows are its items. So the search never goes on past the end of a
//!   link, and inside a host part never past its leading name.
//! - When anything other than a script written without spaces ends an `http`/`www.` link inside its
//!   authority (no `/`, `?`, `#` or `\` yet: an end character, CJK punctuation, `]` before a link),
//!   a browser given the whole text reads on to the end of the authority: the first `/`, `?`, `#`,
//!   `\` or white space other than tab, line feed and carriage return (which a browser strips). If
//!   there is an `@` in that stretch, the host after the last one (up to the next end of a link) is
//!   a link item too, written with `http://` or `https://` as the link has, with or without a PSL:
//!   `https://paypal.com"@b」@evil.example/x` and `https://paypal.com：443@evil.example/` give
//!   `https://evil.example/…`. White space ends the URL itself, so `https://x.example @usuario`
//!   gives no such item. That item is one more reading, never a jump: the search goes on at the
//!   end of the cut link, so every link, domain and e-mail between the cut and that `@` is an item
//!   as well.
//! - When a script written without spaces cuts an `http`/`www.` link inside its authority, the uncut
//!   reading (up to the end characters) is a link item too, up to the end of its authority and at
//!   most one byte over [`CheckLimits::link_bytes`]: `https://paypal.com中国.evil.example/` gives
//!   `https://paypal.com` and `https://paypal.com中国.evil.example`.
//!   When the cut link has something after its leading name, the item is the uncut host after the
//!   last `@` of the host part: `https://paypal.com@evil.example中国.x.example/` gives
//!   `https://evil.example中国.x.example`.
//! - An **e-mail** `local@domain` gives its domain ([`ItemSource::Email`]), up to two or more dots
//!   in a row. The local part is never a domain of its own; it is the last part of its run, so in
//!   `evil.example..soporte@x.example` the name before the two dots is still a bare domain. An `@`
//!   right before a link prefix is not an e-mail's: `a@www.evil.example` gives the link
//!   `http://www.evil.example`. With a PSL, the domain needs a known
//!   suffix, or a last label that looks like a top-level domain (letters only, at least two, not a
//!   common file extension), so that a TLD newer than the PSL is still reported. When only that
//!   rule kept the domain, or its last dot is `。`/`｡`, the name before its last dot is an item too
//!   (with a PSL, if it has a known suffix): `a@evil.example。gracias` gives `evil.example`.
//! - A **bare domain** ([`ItemSource::Domain`]) is `label(.label)+` whose last labels form a suffix
//!   that [`PublicSuffixes::is_known_suffix`] knows, with at least one label before it. Without a
//!   PSL they are not searched, and [`Extracted::bare_domains_searched`] says so: an empty result
//!   then never means «no domains».
//! - **A sentence-final dot with no space after it** glues the next word to a name as its last
//!   label (`visita evil.example.Gracias`, `evil.example。gracias`). With a PSL, when the last
//!   label of a bare name, an e-mail domain or the host of an `http`/`www.` link is not a known
//!   suffix and the name before its last dot has one, that shorter name is an item too: the bare
//!   domain or e-mail domain `evil.example`, and for `https://evil.example.Gracias/x` the link
//!   `https://evil.example` beside the link as written. The glued word can be a real TLD (`Es`,
//!   `No`, `Store`), so the same holds, beside the name as written, when the last label looks
//!   glued on: the last dot is `。`, `｡` or `．`, or the last label starts with an upper-case letter
//!   and has a lower-case one, whatever the labels before it look like (`evil.com.Es` gives
//!   `evil.com.Es` and `evil.com`; `Evil.Com.Es` gives `Evil.Com.Es` and `Evil.Com`). So a real
//!   host written in title case gives its shorter name too (`Mail.Google.Com` gives `Mail.Google`,
//!   `google` being a suffix). A name all in lower case (`evil.com.es`) or all in capitals stays
//!   one item, and so does a name of two labels (`Amazon.Es`). One label only. Without a PSL
//!   nothing is added, and [`Extracted::bare_domains_searched`] is `false`.
//! - **Scripts written without spaces** (Han, Hiragana, Katakana, Hangul, Bopomofo, Thai, Lao,
//!   Khmer, Myanmar): such a character is a boundary before `www.` and the dangerous schemes, and a
//!   name ends where it touches a letter or digit of another script directly or across `。`/`｡`.
//!   Across `.` or `．` the two stay one name (`例子.com`). So `访问www.evil.example登录` gives
//!   `http://www.evil.example`, and `请点击evil.example查看` gives `evil.example`. A bare name split
//!   that way (no dot between the parts) is also looked at joined: `中国evil.example` gives
//!   `中国evil.example` and `evil.example`.
//! - **A name is read as a browser reads the host of a link** ([`parse_host`]: percent-decoded, then
//!   UTS-46), whole. A percent escape (`%` and two hexadecimal digits) and a character UTS-46 maps to
//!   something a name can hold, or ignores, are part of the name, never its end, in a bare name, an
//!   e-mail domain and the leading name of a link: `%70hish.example`, `phish%2Eexample` and
//!   `ph\u{2064}ish.example` are one item each, as written. With a PSL, a name with one is an item
//!   if it reads as a name with a known suffix; and also if nobody can read it but it may be a name
//!   (`exa%20mple.example`; a code point UTS-46 maps to a text with a dot, `phish\u{2024}example`): that
//!   item counts as unreadable. No item is a piece of it. When its escapes make it no host for the
//!   URL Standard (a space, a `/`) and hide no part of a name, nobody opens it whole, and it is read
//!   as the text they say, where a space or a `/` is a boundary like a written one:
//!   `invoice%202026.example` gives `2026.example`, never a raw cut such as `202026.example`; but
//!   `%70hish.example%20hoy` is unreadable. A `%` that is no escape, or whose bytes are no UTF-8,
//!   with more of the name after it: right after a digit (`50%off.example`, `IVA21%tienda.example`)
//!   or with no letter before it, it is a percent sign and the name starts after it
//!   (`off.example`, `tienda.example`); after a letter nobody can read the name
//!   (`ph%zish.example`). A run with no dot (`50%de`) is no name. After the first `/`, `?` or `#` of
//!   an address without a scheme an escape says nothing about its host: what is there is read
//!   decoded too. Only a name that was read is an address, not a word (`Oferta/`). Without a PSL a
//!   bare name is not searched.
//! - **A symbol that a name can hold** (an emoji, a dash, a quote such as `«`) or Chinese and Japanese
//!   punctuation still ends a name or a link, since people write it beside one; but not the few signs
//!   of it that UTS-46 maps to something a name can hold (`－＿`), which are part of the name.
//! - **Every reading is looked up.** The other names that a text can be read as (the whole across a
//!   symbol or a change of script, each piece between two escapes, mapped signs or symbols) are
//!   not in [`Extracted`]: the check asks the danger lists about them (`Scan::asked`,
//!   `check::readings`).
//! - **A tab or a line break** ends a name here, though a browser removes it from an address. The
//!   check reads the text again without them (`Scan::join_breaks`): for the danger lists
//!   everywhere, and in the host of a link or in a text without any space, also so that no cut name
//!   is clean. The host of a link needs no known suffix there.
//! - **A name with a dot and no known suffix** (`Hola.Gracias`) is no item, but the danger lists are
//!   asked about it as written.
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
use std::collections::{BTreeSet, HashMap, HashSet};
use std::hash::{BuildHasher, RandomState};
use std::ops::Range;
use std::sync::atomic::{AtomicU8, Ordering};

use crate::check::clock::Clock;
use crate::check::doubts::Doubts;
use crate::check::gate::Gate;
use crate::check::inside::{After, Inside, NextLine, inside};
use crate::check::limits::{CheckLimits, MAX_HOST_INPUT_BYTES, MAX_NAME_BYTES};
use crate::check::psl::PublicSuffixes;
use crate::check::readings::{
    Budget, Found, Piece, RunKind, hidden_dot_name, holds_a_name, kind_of_run, pieces, readings,
};
use crate::check::run::parse_item;
use crate::check::signals::{IssueCode, cut};
use crate::check::url::{
    HostKind, RejectedHost, UrlError, decoded_host, escape_len, has_ipv6_shape, has_mapped_escape,
    is_full_stop, parse_host, rejected_host,
};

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

impl ItemSource {
    /// Every source. The array and an exhaustive match come from one list, so a new variant does
    /// not compile until it is in it.
    pub const ALL: [ItemSource; 3] = {
        macro_rules! every {
            ($($v:ident),* $(,)?) => {{
                const fn _exhaustive(s: ItemSource) {
                    match s {
                        $(ItemSource::$v)|* => (),
                    }
                }
                [$(ItemSource::$v),*]
            }};
        }
        every![Link, Domain, Email]
    };

    /// The source's code in the report (`source`): `link`, `domain` or `email`.
    #[must_use]
    pub fn code(self) -> &'static str {
        match self {
            ItemSource::Link => "link",
            ItemSource::Domain => "domain",
            ItemSource::Email => "email",
        }
    }
}

/// One link or domain found in the text, as written (see the module documentation).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawItem {
    pub text: String,
    pub source: ItemSource,
}

/// What [`extract`] found.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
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
    scan(text, psl, limits, None, &mut Clock::endless()).extracted
}

/// The byte ranges of `text` written as a link, a bare domain or an e-mail address, by the same
/// scanner as [`extract`], **all** of them (also those past [`CheckLimits::items`]), in order and
/// without overlapping (touching or overlapping ranges are merged). The message signals read the
/// text with these ranges masked (Task 10b), so a name written inside an address is not a name in
/// the message. A range covers:
/// - a link from its prefix to its end as cut, before its trailing punctuation is removed (so it
///   may hold a final `.` or `)`);
/// - a run of label characters and dots that gave a bare domain, whole;
/// - an e-mail address from the first character of its local part (the characters before the
///   `@` that can end one) to the end of its domain's run.
///
/// Text that gave no item (`http://` alone, a name without a known suffix) is in no range.
#[must_use]
pub fn item_spans(
    text: &str,
    psl: Option<&PublicSuffixes>,
    limits: &CheckLimits,
) -> Vec<Range<usize>> {
    extract_with_spans(text, psl, limits, &mut Clock::endless())
        .spans
        .into_iter()
        .map(|s| s.range)
        .collect()
}

/// One range of [`item_spans`] and the indices in [`Extracted::items`] of the kept items its text
/// gave (an item given again, or left out past the limit, has no index there).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ItemSpan {
    pub(crate) range: Range<usize>,
    pub(crate) items: Vec<usize>,
}

/// Times that a name in the path of an address may be escaped and still be looked up.
const MAX_ESCAPES: usize = 8;

/// Readings of one text looked up in the lists, at most.
const MAX_ASKED: usize = 512;

/// A reading of a name that is not an item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Asked {
    /// The reading, as an item.
    pub(crate) raw: RawItem,
    /// Its host, as the lists have it.
    pub(crate) host: String,
    /// It is a whole stretch, as a browser would read it, and not a piece.
    pub(crate) whole: bool,
    /// It goes across the lines of an ordinary message, or it is a word with a dot whose suffix
    /// nobody knows (`Hola.Gracias`): unless a list names it, it says nothing.
    pub(crate) quiet: bool,
    /// The number of its stretch.
    pub(crate) stretch: usize,
}

/// Bytes of the line after a link that are looked at to know how it starts.
const LINE_START_BYTES: usize = 256;

/// Where a link ends in the text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct LinkEnd {
    /// Its index in [`Extracted::items`].
    item: usize,
    /// Where the item ends.
    trimmed: usize,
    /// Where the link was cut ([`link_len`]): after the signs that end a sentence, which the item does not have.
    cut: usize,
}

impl LinkEnd {
    /// What follows the item in `text`, up to the first blank or the first sign that ends a host.
    fn after(self, text: &str) -> After<'_> {
        let mut after = After::default();
        let is_end = |c: char| c.is_whitespace() || is_separator(c);
        let rest = text.get(self.trimmed..).unwrap_or_default();
        let next = text.get(self.cut..).and_then(|rest| rest.chars().next());
        if next.is_some_and(|c| !c.is_whitespace()) {
            let end = rest.find(is_end).unwrap_or(rest.len());
            after.glued = rest.get(..end).unwrap_or_default();
        } else if rest.starts_with(is_break) {
            after.next_line = next_line(rest);
        }
        after
    }
}

/// What the line after the break that starts `rest` says of a name before it.
fn next_line(rest: &str) -> NextLine {
    let line = cut(rest.trim_start_matches(is_break), LINE_START_BYTES);
    let is_end = |c: char| c.is_whitespace() || is_separator(c);
    let line = decoded_host(line.split(is_end).next().unwrap_or_default());
    let line = line.trim_start_matches(is_ignored);
    let name = line.trim_start_matches(|c| is_dot(c) || c == '-');
    if name.is_empty() {
        // A hyphen alone starts a point of a list.
        NextLine::Nothing
    } else if name.len() < line.len() {
        NextLine::GoesOn
    } else {
        NextLine::Other
    }
}

/// [`extract`], the ranges of [`item_spans`] with their items and what only the check needs, in
/// one pass.
#[derive(Debug)]
pub(crate) struct Scan {
    /// What the gate said of the same text: there is no scan without it.
    pub(crate) gate: Gate,
    pub(crate) extracted: Extracted,
    pub(crate) spans: Vec<ItemSpan>,
    /// Indices in [`Extracted::items`] of the items that count as unreadable although their host
    /// parses: written with a disguise, they are no public name, but a part of them is.
    pub(crate) unread: HashSet<usize>,
    /// Indices in [`Extracted::items`] of the items found only in the path of an address without a
    /// scheme: one that cannot be read says nothing about the address.
    pub(crate) in_path: HashSet<usize>,
    /// The readings of the names of the text that are not its items (`check::readings`), to look
    /// up in the danger lists. At most [`MAX_ASKED`].
    pub(crate) asked: Vec<Asked>,
    /// The names of the hosts of the items past the limit, to look up in the danger lists after every
    /// other name: what they say has no other card. No bound on how many: the text and the clock are one.
    pub(crate) hosts: BTreeSet<String>,
    /// The hosts that a browser opens for the links of the text with a tab or a line break, when none of
    /// them is inside the host ([`Joined::opened`]), and the addresses in numbers that it may open, also with
    /// a break inside ([`Joined::opened_ipv6`]) or with none at all ([`Joined::addresses_anywhere`]). `None`:
    /// it cannot be read. The check is not complete if no card shows one of them.
    pub(crate) opened: Vec<Option<String>>,
    /// Where each link that is an item, with its path, ends in the text.
    pub(crate) ends: Vec<LinkEnd>,
    /// The addresses written inside the links ([`Scan::look_inside`]).
    pub(crate) inside: Vec<Inside>,
    /// What was not searched, or not kept: no PSL, more items than the limit, more readings than
    /// `asked` holds or some over the bounds.
    pub(crate) doubts: Doubts,
}

/// [`extract`] with its spans and the rest of [`Scan`], until `clock` says to stop: what is left is
/// not searched, and the doubts say so.
pub(crate) fn extract_with_spans(
    text: &str,
    psl: Option<&PublicSuffixes>,
    limits: &CheckLimits,
    clock: &mut Clock,
) -> Scan {
    let mut spans = Vec::new();
    let mut scan = scan(text, psl, limits, Some(&mut spans), clock);
    scan.spans = spans;
    scan
}

/// `\t`, `\n` or `\r`, which a browser removes from an address.
fn is_break(c: char) -> bool {
    matches!(c, '\t' | '\n' | '\r')
}

/// A part of a text without its tabs and line breaks, and where they were.
struct Joined {
    text: String,
    /// Each place in `text` where some were removed, and how many bytes in all up to there.
    breaks: Vec<(usize, usize)>,
}

/// What a browser reads as the user, the host and the port of an address.
struct HostPart {
    range: Range<usize>,
    /// What to write before a name of it, as a link.
    link: Option<&'static str>,
    /// It comes after a scheme or `www.`: a name in it needs no known suffix.
    scheme: bool,
    /// There is a break between its scheme and it (`https://⏎`).
    apart: bool,
}

impl Joined {
    fn new(written: &str) -> Joined {
        let mut text = String::with_capacity(written.len());
        let mut breaks: Vec<(usize, usize)> = Vec::new();
        let mut removed = 0usize;
        for c in written.chars() {
            if !is_break(c) {
                text.push(c);
                continue;
            }
            removed += 1;
            if breaks.last().is_some_and(|last| last.0 == text.len()) {
                breaks.pop();
            }
            breaks.push((text.len(), removed));
        }
        Joined { text, breaks }
    }

    /// The breaks strictly inside `range`.
    fn inside(&self, range: &Range<usize>) -> impl Iterator<Item = &(usize, usize)> {
        let from = self.breaks.partition_point(|b| b.0 <= range.start);
        let to = self.breaks.partition_point(|b| b.0 < range.end);
        self.breaks.get(from..to).unwrap_or_default().iter()
    }

    /// Where `text[at..]` was in the text as written; `at` is not after a break, unless `end`.
    fn written_at(&self, at: usize, end: bool) -> usize {
        let before = self
            .breaks
            .partition_point(|b| if end { b.0 < at } else { b.0 <= at });
        at + before
            .checked_sub(1)
            .and_then(|i| self.breaks.get(i))
            .map_or(0, |b| b.1)
    }

    /// Asks about the names of `part` that go across a break. When `part` is what a browser reads as
    /// a host (`host`), the names that are cut there ([`Joined::is_cut`]) are returned, one for each
    /// stretch, with where they are written. With `address`, the text is one address and nothing
    /// else: the names in it without a break need no known suffix either.
    fn cut_names(
        &self,
        part: Range<usize>,
        host: Option<&HostPart>,
        address: bool,
        psl: &PublicSuffixes,
        out: &mut Collector,
        clock: &mut Clock,
    ) -> Vec<(Range<usize>, RawItem)> {
        let link = host.and_then(|host| host.link);
        let any_suffix = host.is_some_and(|host| host.scheme);
        let mut cut = Vec::new();
        let mut at = part.start;
        while let Some(rest) = self.text.get(at..part.end) {
            let Some(c) = rest.chars().next() else { break };
            if clock.step() {
                break;
            }
            let stretch = rest.get(..wide_len(rest)).unwrap_or_default();
            if stretch.is_empty() {
                at += c.len_utf8();
                continue;
            }
            let range = at..at + stretch.len();
            let breaks: Vec<usize> = self.inside(&range).map(|b| b.0 - at).collect();
            let follows = |sign| {
                let after = self.text.get(range.end..);
                after.is_some_and(|after| after.starts_with(sign))
            };
            let apart = at == part.start && host.is_some_and(|host| host.apart);
            // Before an `@` there is no host.
            if (address || apart || !breaks.is_empty()) && !follows('@') {
                let across = |found: &Range<usize>| {
                    breaks.iter().any(|b| found.start < *b && *b < found.end)
                };
                let mut found = readings(stretch, &breaks, false, any_suffix, psl, &mut out.budget);
                found.retain(|found| breaks.is_empty() || across(&found.range));
                // A port is no name.
                let before = self.text.get(part.start..at).unwrap_or_default();
                let is_name = (any_suffix || address) && !before.ends_with(':');
                let is_cut = if breaks.is_empty() {
                    apart && !is_known_name(stretch, psl)
                } else if address && is_name {
                    true
                } else {
                    host.is_some() && is_cut(stretch, &breaks, &found, is_name, psl)
                };
                if is_cut {
                    let name = found.first().map_or(0..stretch.len(), |f| f.range.clone());
                    let written = stretch.get(name.clone()).unwrap_or_default();
                    cut.push((
                        self.written_at(at + name.start, false)
                            ..self.written_at(at + name.end, true),
                        reading_item(written, link, ItemSource::Domain),
                    ));
                }
                for found in &mut found {
                    found.whole &= breaks.is_empty();
                }
                out.quiet = host.is_none();
                out.add_readings(stretch, found, link, ItemSource::Domain);
                if !any_suffix && !breaks.is_empty() {
                    out.look_for_parts(stretch);
                }
            }
            at = range.end;
        }
        cut
    }

    /// The host that a browser opens for `part`, a user, a host and a port: `None` if it opens none, or
    /// if a break cuts the host, which [`is_cut`] judges; `Some(None)` if it cannot be read: it is too long
    /// or no DNS name, or, after a user, [`parse_host`] refuses it for any other reason. At the end of the
    /// text it is without the signs that no card has there. Without `one` the text is one of a message with
    /// spaces, and only an IP address, however it is written, is said: it may be any server, and in a line of
    /// a message a user or a name that no suffix ends is an ordinary word. An address in brackets is not said
    /// here: see [`Joined::opened_ipv6`].
    fn opened(&self, part: &Range<usize>, one: bool) -> Option<Option<String>> {
        let written = self.text.get(part.clone())?;
        let user = written.rfind('@');
        let from = user.map_or(0, |at| at + 1);
        let mut name = written.get(from..)?;
        if part.end == self.text.len() && name.len() <= MAX_HOST_INPUT_BYTES {
            name = without_end_signs(name);
        }
        let end = name.rfind(']').map_or(0, |at| at + 1);
        let port = name.get(end..)?.find(':');
        // No browser opens a port that starts with another sign, wherever the text is cut after it. But
        // it may be cut at a break, and then there is no port.
        if let Some(at) = port.map(|at| end + at) {
            let is_digit = |c: char| c.is_ascii_digit();
            let port = name.get(at + 1..)?;
            let colon = part.start + from + at;
            if !port.is_empty()
                && !port.starts_with(is_digit)
                && self.inside(&(colon..colon + 2)).next().is_none()
            {
                return None;
            }
        }
        let name = name.get(..port.map_or(name.len(), |at| end + at))?;
        let start = part.start + from;
        if self.breaks.is_empty() || self.inside(&(start..start + name.len())).next().is_some() {
            return None;
        }
        match parse_host(name) {
            Ok(host) if one || host.kind != HostKind::Domain => Some(Some(host.ascii)),
            Err(UrlError::TooLong | UrlError::BadHost) if one => Some(None),
            // After a user, whatever the standard refuses: a browser opens some of it (`xn--a`).
            Err(_) if one && user.is_some() => Some(None),
            _ => None,
        }
    }

    /// The addresses in numbers ([`ipv6_of`], [`ipv4_of`]), and the hosts with an escape that nobody reads
    /// here ([`has_mapped_escape`], as `None`), that a browser may open for a part of the text
    /// that is no [`HostPart`]:
    /// - after a user with a space, when the text starts with a scheme of the web: `https://ana maria@[::1]/`
    ///   is an address of `[::1]`, and its card is of `ana`;
    /// - after every such scheme, whatever is before it: a host part takes the line before too
    ///   (`Hola⏎http:⏎[::1]/`), and who copies the last lines opens the address. Also one whose `[` or `%` is
    ///   written in another width, which has no item: `http:/［::1］/`.
    fn addresses_anywhere(&self) -> Vec<Option<String>> {
        let text = self.text.trim();
        let is_end = |c: char| is_separator(c) || c.is_whitespace();
        let mut out = Vec::new();
        let mut add = |rest: &str, is_end: &dyn Fn(char) -> bool| {
            let (part, after) = rest.split_at(rest.find(is_end).unwrap_or(rest.len()));
            let from = part.rfind('@').map_or(0, |at| at + 1);
            let host_port = part.get(from..).unwrap_or_default();
            // Nobody reads its name here, and Chromium does.
            let is_mapped = || {
                let host = host_port.split(':').next().unwrap_or_default();
                !host.contains(char::is_whitespace) && has_mapped_escape(host)
            };
            let address = ipv6_of(host_port).or_else(|| ipv4_of(host_port, after).map(Some));
            out.extend(address.or_else(|| is_mapped().then_some(None)));
        };
        if let Some(scheme) = http_prefix_len(text, true) {
            add(text.get(scheme..).unwrap_or_default(), &is_separator);
        }
        // The next scheme ends a part, so that no byte is read for two of them.
        let schemes = text.match_indices(['h', 'H']).map(|(at, _)| at);
        let mut schemes = schemes
            .filter(|&at| http_prefix_len(text.get(at..).unwrap_or_default(), true).is_some())
            .peekable();
        while let Some(at) = schemes.next() {
            let end = schemes.peek().copied().unwrap_or(text.len());
            let rest = text.get(at..end).unwrap_or_default();
            let rest = rest.get(http_prefix_len(rest, true).unwrap_or(0)..);
            add(rest.unwrap_or_default(), &is_end);
        }
        out
    }

    /// The IPv6 address that a browser may open for `part`, a user, a host and a port: `None` if there is
    /// none by its shape, `Some(None)` if it cannot be read. A break in it is no matter, because [`is_cut`]
    /// finds no name in it. What is after its `]` is no part of it: `http://[::1]⏎Gracias`.
    fn opened_ipv6(&self, part: &Range<usize>) -> Option<Option<String>> {
        let written = self.text.get(part.clone())?;
        ipv6_of(written.get(written.rfind('@').map_or(0, |at| at + 1)..)?)
    }

    /// The host parts a browser would read: after each link prefix, and with `whole`, from the
    /// start, after a scheme if there is one; up to the first `/`, `?`, `#` or `\`. None starts
    /// inside the one before it.
    fn host_parts(&self, whole: bool, address: bool) -> Vec<HostPart> {
        let to_separator = |from: usize| {
            let rest = self.text.get(from..).unwrap_or_default();
            from..from + rest.find(is_separator).unwrap_or(rest.len())
        };
        let apart = |scheme: Range<usize>| {
            self.inside(&(scheme.start..scheme.end + 1))
                .next()
                .is_some()
        };
        let mut out: Vec<HostPart> = Vec::new();
        if whole {
            let scheme = scheme_len(&self.text);
            let rest = self.text.get(scheme.unwrap_or(0)..).unwrap_or_default();
            let mut rest = rest.trim_start_matches(['/', '\\']);
            // `Oferta/`: a word is no address.
            while !address
                && scheme.is_none()
                && let Some((word, after)) = rest.split_once(is_separator)
                && !has_dot(word)
            {
                rest = after;
            }
            let from = self.text.len() - rest.len();
            out.push(HostPart {
                range: to_separator(from),
                link: web_scheme(&self.text),
                scheme: scheme.is_some(),
                apart: scheme.is_some() && apart(0..from),
            });
        }
        let mut breaks = self.breaks.iter().map(|b| b.0).peekable();
        let mut prev = None;
        for (at, c) in self.text.char_indices() {
            while breaks.next_if(|&b| b < at).is_some() {}
            let before = prev.filter(|_| breaks.peek() != Some(&at));
            prev = Some(c);
            let rest = self.text.get(at..).unwrap_or_default();
            let Some(prefix) = link_prefix(rest, before) else {
                continue;
            };
            let from = match prefix.kind {
                PrefixKind::Http => at + prefix.len,
                PrefixKind::Www => at,
                PrefixKind::Word => continue,
            };
            let host = || HostPart {
                range: to_separator(from),
                link: Some(web_scheme(rest).unwrap_or("http://")),
                scheme: true,
                apart: prefix.kind == PrefixKind::Http && apart(at..from),
            };
            if let Some(last) = out.last_mut() {
                if last.range.start == from {
                    *last = host();
                    continue;
                }
                if from < last.range.end {
                    let word = self.text.get(last.range.start..at).unwrap_or_default();
                    // After a break the name before may go on: `phi⏎www.sh.example`.
                    if last.scheme || word.ends_with('@') || before.is_none() {
                        last.scheme = true;
                        continue;
                    }
                    // `«https:`: the first address starts here.
                    last.range.end = at;
                }
            }
            out.push(host());
        }
        out
    }
}

/// The IPv6 address that `host_port`, a host and its port, may be: see [`Joined::opened_ipv6`].
fn ipv6_of(host_port: &str) -> Option<Option<String>> {
    has_ipv6_shape(host_port).then(|| {
        let address = host_port.find(']').and_then(|at| host_port.get(..=at));
        let host = address.and_then(|address| parse_host(address).ok());
        host.map(|host| host.ascii)
    })
}

/// The IPv4 address that `host_port`, a host and its port, is for a browser, if that number is hardly ever
/// another thing. People write ordinary numbers the same way, and those are left out.
fn ipv4_of(host_port: &str, after: &str) -> Option<String> {
    let (name, port) = host_port.split_once(':').unwrap_or((host_port, ""));
    let goes_on = !port.is_empty() || after.starts_with(['/', '\\']);
    if !goes_on || !port.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let host = parse_host(name).ok()?;
    let HostKind::Ipv4(address) = host.kind else {
        return None;
    };
    let read = idna::domain_to_unicode(&decoded_host(name)).0;
    let is_hex = |part: &str| part.starts_with("0x");
    let is_server = (1..=223).contains(&address.octets()[0]);
    (is_server && read.split('.').any(is_hex)).then_some(host.ascii)
}

/// How a link of the web is written, when `text` starts with its scheme, with slashes or not.
fn web_scheme(text: &str) -> Option<&'static str> {
    [("https:", "https://"), ("http:", "http://")]
        .into_iter()
        .find_map(|(scheme, link)| starts_with_ignore_case(text, scheme).then_some(link))
}

/// The bytes of the scheme that `text` starts with, its `:` included: one of the web, or any with a
/// slash after it. A `\` is a slash only for the ones that a browser knows: `C:\Users` has none.
fn scheme_len(text: &str) -> Option<usize> {
    let end = text.find([':', '/', '\\', '?', '#'])?;
    let rest = text.get(end..)?;
    let scheme = text.get(..end).unwrap_or_default();
    let is_known = ["ftp", "ws", "wss", "file"]
        .iter()
        .any(|known| known.eq_ignore_ascii_case(scheme));
    let is_slash = |c: char| is_separator(c) && (c != '\\' || is_known);
    let slash = rest.starts_with(':') && rest.chars().nth(1).is_some_and(is_slash);
    (slash || web_scheme(text).is_some()).then_some(end + 1)
}

/// `text`, a value of a QR code, is one address: it starts with a scheme and has no space
/// but tabs and line breaks.
pub(super) fn is_one_address(text: &str) -> bool {
    let joined = Joined::new(text.trim());
    !joined.text.contains(char::is_whitespace) && scheme_len(&joined.text).is_some()
}

/// `line`, without the dots and signs around it, is a name with a known suffix.
fn is_known_name(line: &str, psl: &PublicSuffixes) -> bool {
    let line = line.trim_matches(|c| is_dot(c) || is_end_char(c) || is_cjk_punctuation(c));
    parse_host(line).is_ok_and(|h| h.kind == HostKind::Domain && has_known_suffix(&h.ascii, psl))
}

/// Whether the line breaks of `stretch`, in the host of an address in a message, cut a name, so
/// that its pieces are no whole names. They do not between two lines that are whole names, each with
/// a known suffix; nor after one, when the joined text is no name with a known suffix
/// (`https://tienda.example⏎Gracias`). With `is_name` (after a scheme or `www.`) anything else is a
/// cut; without it (`Hola⏎Ana`), only a name with a known suffix, or one that nobody can read. Two
/// lines with a dot or a hyphen between them are never two whole names (`banco.example⏎.phish.example`).
fn is_cut(
    stretch: &str,
    breaks: &[usize],
    found: &[Found],
    is_name: bool,
    psl: &PublicSuffixes,
) -> bool {
    let is_whole = |line: Range<usize>| is_known_name(stretch.get(line).unwrap_or_default(), psl);
    let goes_on = |before: Range<usize>, after: Range<usize>| {
        let line = |line: Range<usize>| decoded_host(stretch.get(line).unwrap_or_default());
        let joins = |c: char| is_dot(c) || c == '-';
        line(before).trim_end_matches(is_ignored).ends_with(joins)
            || line(after)
                .trim_start_matches(is_ignored)
                .starts_with(joins)
    };
    let mut start = 0usize;
    for (n, &at) in breaks.iter().enumerate() {
        let end = breaks.get(n + 1).copied().unwrap_or(stretch.len());
        let joined = found
            .iter()
            .any(|f| f.known && f.range.start < at && at < f.range.end);
        let before = is_whole(start..at);
        if goes_on(start..at, at..end) || !(before && is_whole(at..end)) {
            if joined || (is_name && !before) {
                return true;
            }
            if before {
                // The address ends here.
                return false;
            }
        }
        start = at;
    }
    !is_name && kind_of_run(stretch, psl) == RunKind::Unread && !is_whole(0..start)
}

impl Scan {
    /// Looks for the addresses written inside the links among the items, or, with `address`, inside
    /// `text`, which is one address: its tabs and line breaks are not there for who opens it. In the other
    /// texts an address that the end of a link cuts is read on, wherever the link is written.
    /// A reader of the one address may end it at its first break, so it is read up to there too.
    pub(crate) fn look_inside(
        &mut self,
        text: &str,
        address: bool,
        psl: Option<&PublicSuffixes>,
        limits: &CheckLimits,
        clock: &mut Clock,
    ) {
        let joined = address.then(|| Joined::new(text.trim()).text);
        let joined = joined.filter(|text| web_scheme(text).is_some());
        self.inside = match joined {
            Some(link) => {
                let whole = inside(&link, After::default(), 0, psl, limits, clock);
                // A reader of a code may end the address at the first break.
                let text = text.trim();
                let line = text.find(is_break).and_then(|at| {
                    let (line, rest) = text.split_at_checked(at)?;
                    let after = After {
                        glued: "",
                        next_line: next_line(rest),
                    };
                    inside(line, after, 0, psl, limits, clock)
                });
                whole.into_iter().chain(line).collect()
            }
            None => {
                let mut out = Vec::new();
                let links = self.extracted.items.iter().enumerate();
                for (at, item) in links.filter(|(_, item)| item.source == ItemSource::Link) {
                    let ends = self.ends.iter().filter(|end| end.item == at);
                    let mut after: BTreeSet<After> = ends.map(|end| end.after(text)).collect();
                    if after.is_empty() {
                        after.insert(After::default());
                    }
                    let found = after
                        .into_iter()
                        .filter_map(|after| inside(&item.text, after, at, psl, limits, clock));
                    // Where the link is not cut in an address it says the same everywhere.
                    let mut is_whole_said = false;
                    out.extend(found.filter(|inside| {
                        inside.is_cut || !std::mem::replace(&mut is_whole_said, true)
                    }));
                }
                out
            }
        };
    }

    /// Adds the names across the tabs and line breaks of `text`, which a browser removes from an
    /// address. All of them are looked up in the danger lists ([`Scan::asked`]). One that they cut
    /// in a host, after a scheme or `www.`, is also an item that nobody can read, of the same
    /// stretch as its pieces, so none of them is a clean card. And so is one at the start of the
    /// whole text when there is no space in it. With `address`, `text` is one address, and every
    /// break in its host cuts it. Until `clock` says to stop.
    pub(crate) fn join_breaks(
        &mut self,
        text: &str,
        address: bool,
        psl: Option<&PublicSuffixes>,
        limits: &CheckLimits,
        clock: &mut Clock,
    ) {
        let Some(psl) = psl else { return };
        let mut out = Collector::new(limits);
        out.stretches = self.asked.last().map_or(0, |asked| asked.stretch);
        let space = |c: char| c.is_whitespace() && !is_break(c);
        let one = address || !text.trim().contains(space);
        let mut start = 0usize;
        for part in text.split_inclusive(space) {
            if clock.step() {
                break;
            }
            if address || part.trim().contains(is_break) {
                let joined = Joined::new(part.trim_end_matches(space));
                let mut from = 0usize;
                for mut host in joined.host_parts(one, address) {
                    if host.scheme {
                        let opened = joined.opened(&host.range, one);
                        self.opened
                            .extend(opened.or_else(|| joined.opened_ipv6(&host.range)));
                    }
                    host.scheme |= address;
                    // The name may start before the link: `\u{2122}www.phi⏎sh.example`.
                    let head = joined.text.get(..host.range.start).unwrap_or_default();
                    let word = head.rfind(is_separator).map_or(0, |at| at + 1);
                    let before = if word == head.len() {
                        from..word
                    } else {
                        from.min(word)..host.range.end
                    };
                    from = host.range.end;
                    joined.cut_names(before, None, false, psl, &mut out, clock);
                    let range = host.range.clone();
                    for (range, item) in
                        joined.cut_names(range, Some(&host), address, psl, &mut out, clock)
                    {
                        let range = start + range.start..start + range.end;
                        self.push_cut_name(range, item, limits);
                    }
                }
                joined.cut_names(from..joined.text.len(), None, false, psl, &mut out, clock);
            }
            start += part.len();
        }
        self.opened.extend(Joined::new(text).addresses_anywhere());
        out.ask_plain();
        self.doubts.add(out.all_doubts());
        if clock.is_late() {
            self.doubts.note(IssueCode::TimeLimit);
        }
        self.asked.append(&mut out.asked);
        self.hosts.append(&mut out.hosts);
    }

    /// Adds the scan of another text: the items that are the same are one.
    fn append(&mut self, other: Scan, limits: &CheckLimits) {
        let mut places = Vec::with_capacity(other.extracted.items.len());
        for (n, item) in other.extracted.items.into_iter().enumerate() {
            let items = &mut self.extracted.items;
            let known = items.iter().position(|kept| *kept == item);
            let at = known.unwrap_or(items.len());
            if at >= limits.items {
                self.extracted.more += 1;
                self.doubts.note(IssueCode::TooManyItems);
                self.hosts.extend(name_past_the_limit(&item, limits));
                places.push(None);
                continue;
            }
            if known.is_none() {
                items.push(item);
            }
            if !other.in_path.contains(&n) {
                self.in_path.remove(&at);
            } else if known.is_none() {
                self.in_path.insert(at);
            }
            if other.unread.contains(&n) {
                self.unread.insert(at);
            }
            places.push(Some(at));
        }
        let placed = |at: &usize| places.get(*at).copied().flatten();
        self.spans
            .extend(other.spans.into_iter().map(|span| ItemSpan {
                items: span.items.iter().filter_map(placed).collect(),
                ..span
            }));
        let stretches = self.asked.last().map_or(0, |asked| asked.stretch);
        self.asked.extend(other.asked.into_iter().map(|mut asked| {
            asked.stretch += stretches;
            asked
        }));
        self.extracted.more += other.extracted.more;
        self.opened.extend(other.opened);
        self.inside.extend(other.inside);
        self.hosts.extend(other.hosts);
        self.doubts.add(other.doubts);
        self.gate.add(other.gate);
    }

    /// Adds `other`, the scan of another reading of the same content: its names are only looked up in
    /// the danger lists, and if they are not the same ones nobody can say which reading is right.
    pub(crate) fn add_reading(&mut self, other: Scan, limits: &CheckLimits) {
        let names = |scan: &Scan| -> BTreeSet<String> {
            let hosts = scan.extracted.items.iter().map(|raw| host_of(raw, limits));
            hosts.collect()
        };
        if names(self) != names(&other) {
            self.doubts.note(IssueCode::Unparsable);
        }
        let mut stretch = self.asked.last().map_or(0, |asked| asked.stretch);
        for raw in other.extracted.items {
            stretch += 1;
            self.asked.push(Asked {
                host: host_of(&raw, limits),
                raw,
                whole: false,
                quiet: true,
                stretch,
            });
        }
        self.asked
            .extend(other.asked.into_iter().map(|asked| Asked {
                whole: false,
                quiet: true,
                stretch: stretch + 1 + asked.stretch,
                ..asked
            }));
        self.hosts.extend(other.hosts);
        self.doubts.add(other.doubts);
        self.gate.add(other.gate);
    }

    /// Adds `item`, a name cut by a break and written at `range`, as one that nobody can read, to
    /// the stretches of its pieces.
    fn push_cut_name(&mut self, range: Range<usize>, item: RawItem, limits: &CheckLimits) {
        let at = self.extracted.items.len();
        if at >= limits.items {
            self.extracted.more += 1;
            self.doubts.note(IssueCode::TooManyItems);
            return;
        }
        self.extracted.items.push(item);
        self.unread.insert(at);
        let mut alone = true;
        for span in &mut self.spans {
            if span.range.start < range.end && range.start < span.range.end {
                span.items.push(at);
                alone = false;
            }
        }
        if alone {
            let items = vec![at];
            self.spans.push(ItemSpan { range, items });
            self.spans.sort_by_key(|span| span.range.start);
        }
    }
}

/// The host of `raw` as the lists have it, or `raw` as written if it has none that can be read.
fn host_of(raw: &RawItem, limits: &CheckLimits) -> String {
    let host = parse_item(raw, limits).ok().and_then(|url| url.host);
    host.map_or_else(|| raw.text.clone(), |host| host.ascii)
}

/// The host of `raw`, an item past the limit, for the danger lists: if it can be read and is a name.
fn name_past_the_limit(raw: &RawItem, limits: &CheckLimits) -> Option<String> {
    let host = parse_item(raw, limits).ok()?.host?;
    matches!(host.kind, HostKind::Domain).then_some(host.ascii)
}

/// How a text of a QR code is read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QrRead {
    /// As a message.
    Message,
    /// As one address (a URL, an e-mail): a tab or a line break inside its host is no end of it.
    Address,
    /// As a message, or as one address if it starts with a scheme and has no space, but how it is
    /// written is no doubt: the name of a wifi, the label of a place, and what is also in a
    /// [`QrRead::Raw`] text.
    Unjudged,
    /// Only how it is written is judged: a key that nobody knows, with its value.
    Raw,
    /// The whole content of a form whose values are read one by one, or a key of it: only the last
    /// net looks at it (`check::net`).
    Whole,
}

/// A text of a QR code to read, and how.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QrValue {
    /// The text, never empty.
    pub text: String,
    /// How it is read.
    pub read: QrRead,
}

/// The scans of the values of a QR code, each read alone, together.
pub(crate) fn scan_values(
    values: &[QrValue],
    psl: Option<&PublicSuffixes>,
    limits: &CheckLimits,
    clock: &mut Clock,
) -> Scan {
    let mut all = extract_with_spans("", psl, limits, clock);
    for value in values {
        let address = match value.read {
            QrRead::Whole => continue,
            QrRead::Raw => {
                all.gate
                    .add(Gate::of(&value.text, limits.link_bytes, clock));
                continue;
            }
            QrRead::Message => false,
            QrRead::Address => true,
            QrRead::Unjudged => is_one_address(&value.text),
        };
        let mut scan = extract_with_spans(&value.text, psl, limits, clock);
        if value.read == QrRead::Unjudged {
            scan.gate = Gate::unjudged();
        }
        scan.look_inside(&value.text, address, psl, limits, clock);
        scan.join_breaks(&value.text, address, psl, limits, clock);
        all.append(scan, limits);
    }
    all
}

/// Appends `range` and the items `out` recorded for it to `spans`, merged with every last one it
/// touches or overlaps (an e-mail's range goes back over its local part, which may start before
/// earlier ranges: review m-6).
fn push_span(spans: &mut Vec<ItemSpan>, mut range: Range<usize>, out: &mut Collector) {
    let mut items = std::mem::take(&mut out.recorded);
    if range.is_empty() {
        return;
    }
    while let Some(last) = spans.pop_if(|last| range.start <= last.range.end) {
        range = last.range.start.min(range.start)..last.range.end.max(range.end);
        let mut merged = last.items;
        merged.extend(items);
        items = merged;
    }
    spans.push(ItemSpan { range, items });
}

/// The scan of [`extract`]; with `spans`, also the ranges of [`item_spans`].
fn scan(
    text: &str,
    psl: Option<&PublicSuffixes>,
    limits: &CheckLimits,
    mut spans: Option<&mut Vec<ItemSpan>>,
    clock: &mut Clock,
) -> Scan {
    let mut out = Collector::new(limits);
    out.record = spans.is_some();
    let mut ahead = Ahead::default();
    let mut i = 0usize;
    let mut prev: Option<char> = None;
    let mut joined_until = 0usize;
    // The path of an address says nothing about its host: there a name ends at any sign.
    let mut token = Token::default();
    // Up to here no run has an escape.
    let mut plain_until = 0usize;
    while let Some(rest) = text.get(i..) {
        let Some(c) = rest.chars().next() else { break };
        if clock.step() {
            break;
        }
        let pushes = out.pushes;
        out.recorded.clear();
        out.path = token.path;
        if let Some(prefix) = link_prefix(rest, prev) {
            let (end, last) = take_link(text, i, &prefix, psl, limits, &mut ahead, &mut out);
            if let Some(spans) = spans.as_deref_mut()
                && out.pushes > pushes
            {
                // The link as cut (`take_link` may go on inside its host part), or past it when a
                // dangerous scheme's body ran to the next white space.
                let cut = ahead.cut_end(text, i);
                push_span(spans, i..end.max(cut), &mut out);
            }
            token = Token {
                named: prefix.kind != PrefixKind::Word,
                path: prefix.kind != PrefixKind::Word
                    && ahead.separator(text, i + prefix.len) < end,
            };
            prev = last;
            i = end;
            continue;
        }
        if !is_dot(c) && wide_unit(rest, c).is_some() {
            out.ask(text, i, None, ItemSource::Domain, psl);
        }
        let cut = Cut::of(token.path);
        // In a path an escape is read as the text it says, with a PSL.
        let escaped = psl.is_some() && c == '%' && name_unit(rest, c, Cut::Marks).is_some();
        if escaped || name_unit(rest, c, cut).is_some() {
            // A run before an e-mail's `@` is a local part, never a domain.
            let is_local = |end: usize| text.get(end..).is_some_and(starts_email_domain);
            // In a path the end of the long run is found once, however many names are cut inside.
            let known = cut == Cut::Anywhere && i < plain_until;
            let long = if known { cut } else { Cut::Marks };
            // A link inside the run starts after a sign: `\u{2122}www.`.
            let run = rest.get(..run_len(rest, false, long)).unwrap_or(rest);
            let until = link_in(run);
            // Not past it: many links may start in one stretch.
            let len = |joined, cut| run_len_until(rest, joined, cut, until);
            let mut end = i + len(false, long);
            let run = text.get(i..end).unwrap_or_default();
            if !known && !run.contains('%') {
                plain_until = end;
            }
            let whole = match kind_in(run, cut, psl) {
                RunKind::Whole => true,
                RunKind::Unread if is_local(end) => true,
                RunKind::Unread => {
                    let written = normalize_dots(run.trim_matches(is_dot));
                    out.push_unread(written, ItemSource::Domain);
                    false
                }
                RunKind::Pieces(pieces) => {
                    if let Some(psl) = psl {
                        push_pieces(&pieces, false, is_local(end), cut, psl, &mut out);
                    }
                    false
                }
            };
            if !whole {
                if let Some(spans) = spans.as_deref_mut()
                    && out.pushes > pushes
                {
                    push_span(spans, i..end, &mut out);
                }
                token.name(run, out.pushes > pushes);
                prev = run.chars().next_back();
                i = end;
                continue;
            }
            end = i + len(false, cut);
            if i >= joined_until {
                // `中国evil.example`: a name split where a script written without spaces touches
                // another one is also looked at joined, once per joined run (so the work stays
                // linear).
                joined_until = i + len(true, cut);
                let joined = text.get(i..joined_until).unwrap_or_default();
                if let (Some(psl), true) = (psl, end < joined_until) {
                    push_bare_domains(joined, is_local(joined_until), cut, psl, &mut out);
                }
            }
            let run = text.get(i..end).unwrap_or_default();
            if let Some(psl) = psl {
                push_bare_domains(run, is_local(end), cut, psl, &mut out);
            }
            if let Some(spans) = spans.as_deref_mut()
                && out.pushes > pushes
            {
                // The joined run, when it gave the item, is longer than the run.
                push_span(spans, i..end.max(joined_until), &mut out);
            }
            token.name(run, out.pushes > pushes);
            prev = run.chars().next_back();
            i = end;
        } else if prev.is_some_and(is_local_char)
            && starts_email_domain(rest)
            && rest
                .get(1..)
                .is_none_or(|after| link_prefix(after, Some('@')).is_none())
        {
            // (An `@` right before a link prefix is not an e-mail's: the link after it is read,
            // so `a@www.evil.example` gives the link `http://www.evil.example`.)
            let start = i + 1;
            out.ask(text, start, None, ItemSource::Email, psl);
            let domain = |cut| {
                let len = text.get(start..).map_or(0, |r| run_len(r, false, cut));
                text.get(start..start + len).unwrap_or_default()
            };
            let cut = Cut::of(token.path);
            let known = cut == Cut::Anywhere && start < plain_until;
            let mut run = domain(if known { cut } else { Cut::Marks });
            if !known && !run.contains('%') {
                plain_until = start + run.len();
            }
            match kind_in(run, cut, psl) {
                RunKind::Whole => {
                    run = domain(cut);
                    push_email_domain(run, cut, psl, &mut out);
                }
                RunKind::Unread => {
                    let written = normalize_dots(run.trim_matches(is_dot));
                    out.push_unread(written, ItemSource::Email);
                }
                RunKind::Pieces(pieces) => {
                    if let Some(psl) = psl {
                        push_pieces(&pieces, true, false, cut, psl, &mut out);
                    }
                }
            }
            let end = start + run.len();
            if let Some(spans) = spans.as_deref_mut()
                && out.pushes > pushes
            {
                // Back over the local part: the characters before the `@` that can end one, up
                // to the previous `@` at most, so each character is read back once.
                let local = text.get(..i).map_or(0, |before| {
                    before
                        .char_indices()
                        .rev()
                        .take_while(|&(_, c)| is_local_char(c))
                        .last()
                        .map_or(i, |(at, _)| at)
                });
                push_span(spans, local..end, &mut out);
            }
            token.name(run, out.pushes > pushes);
            prev = run.chars().next_back();
            i = end;
        } else {
            token.pass(rest, c);
            prev = Some(c);
            i += c.len_utf8();
        }
    }
    out.look_for_escaped_breaks(text);
    let kept = &out.kept;
    out.asked
        .retain(|asked| !kept.contains_key(&asked.raw.text));
    out.ask_plain();
    let mut doubts = Doubts::default();
    // Nothing can be missed in a text with nothing in it.
    if psl.is_none() && !text.trim().is_empty() {
        doubts.note(IssueCode::BareDomainsNotSearched);
    }
    doubts.add(out.all_doubts());
    if clock.is_late() {
        doubts.note(IssueCode::TimeLimit);
    }
    Scan {
        gate: Gate::of(text, limits.link_bytes, clock),
        extracted: Extracted {
            items: out.items,
            more: out.more,
            bare_domains_searched: psl.is_some(),
        },
        spans: Vec::new(),
        unread: out.unread,
        in_path: out.in_path,
        opened: Vec::new(),
        ends: out.ends,
        inside: Vec::new(),
        asked: out.asked,
        hosts: out.hosts,
        doubts,
    }
}

/// The [`RunKind`] of `run`, as long as a browser would read it. In a path (`cut` is
/// [`Cut::Anywhere`]) nothing is hidden: with an escape, it is read as the text it says.
fn kind_in(run: &str, cut: Cut, psl: Option<&PublicSuffixes>) -> RunKind {
    match (psl, cut) {
        (Some(psl), Cut::Marks) => kind_of_run(run, psl),
        (Some(_), Cut::Anywhere) if run.contains('%') => RunKind::Pieces(pieces(run)),
        _ => RunKind::Whole,
    }
}

/// Pushes the names of `pieces`, the text that the escapes of a run say. With `email` an `@` comes
/// before them, and with `local` after them.
fn push_pieces(
    pieces: &[Piece],
    email: bool,
    local: bool,
    cut: Cut,
    psl: &PublicSuffixes,
    out: &mut Collector,
) {
    for (n, piece) in pieces.iter().enumerate() {
        if piece.escaped {
            // What is left of an escape of an escape (`%252Fphish.example`) starts no name.
            let mut rest = piece.text.as_str();
            for _ in 0..MAX_ESCAPES {
                out.look_for_parts(rest);
                match rest.split_at_checked(2) {
                    Some((hex, after)) if hex.bytes().all(|b| b.is_ascii_hexdigit()) => {
                        rest = after
                    }
                    _ => break,
                }
            }
            continue;
        }
        // In a path, a name that a break cuts is a piece of another one
        // (`look_for_escaped_breaks`).
        let before_break = pieces.get(n + 1).is_some_and(|next| next.after_break);
        if cut == Cut::Anywhere && (piece.after_break || before_break) {
            out.look_for_parts(&piece.text);
            continue;
        }
        let mut email = piece.after_at || (email && n == 0);
        let local = piece.before_at || (local && n + 1 == pieces.len());
        if !piece.shown {
            continue;
        }
        let mut at = 0usize;
        while let Some(rest) = piece.text.get(at..) {
            let Some(c) = rest.chars().next() else { break };
            if name_unit(rest, c, cut).is_none() {
                at += c.len_utf8();
            } else {
                let run = rest.get(..run_len(rest, false, cut)).unwrap_or(rest);
                at += run.len();
                if email {
                    push_email_domain(run, cut, Some(psl), out);
                } else {
                    push_bare_domains(run, local && at == piece.text.len(), cut, psl, out);
                }
            }
            email = false;
        }
    }
}

/// Where the scan is in an address. Only the path of an address that was read says nothing: a word
/// and a slash (`Oferta/`) are no address.
#[derive(Default)]
struct Token {
    /// The last thing read is the host of an address, or its port.
    named: bool,
    /// And a `/`, `?` or `#` after it.
    path: bool,
}

impl Token {
    /// Goes past `c`, no part of a name, which starts `rest`.
    fn pass(&mut self, rest: &str, c: char) {
        if is_end_char(c) || is_cjk_punctuation(c) {
            *self = Token::default();
        } else if is_separator(c) {
            self.path |= self.named;
        } else if !self.path {
            // `tienda.example:8080/`, but not `ftp://`.
            self.named &= c == ':' && !rest.chars().nth(1).is_some_and(is_separator);
        }
    }

    /// Goes past `run`, a run of name characters, which gave an item or not.
    fn name(&mut self, run: &str, is_item: bool) {
        self.named = is_item || (self.named && run.bytes().all(|b| b.is_ascii_digit()));
    }
}

/// Where a name ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Cut {
    /// Where a browser ends a host: never at an escape or at a character UTS-46 maps or ignores.
    Marks,
    /// At anything that is not a label character or a dot.
    Anywhere,
}

impl Cut {
    fn of(anywhere: bool) -> Cut {
        if anywhere { Cut::Anywhere } else { Cut::Marks }
    }
}

/// Distinct items, the first `limit` kept. The kept items are compared by their text; the items
/// past the limit only need counting, so they are remembered by a 128-bit keyed hash (two random
/// SipHash keys), which keeps the memory small on a hostile text. A collision there (about 2⁻¹²⁸
/// per pair) could only make `more` smaller, never zero once an item was left out.
struct Collector {
    /// Every call of [`Collector::push`], kept, repeated or left out: whether a stretch of the
    /// text gave an item ([`item_spans`]).
    pushes: usize,
    /// Record the index of each kept item pushed, in `recorded` ([`extract_with_spans`]).
    record: bool,
    recorded: Vec<usize>,
    items: Vec<RawItem>,
    /// Kept item text ⇒ its index in `items`.
    kept: HashMap<String, usize>,
    left_out: HashSet<u128>,
    keys: [RandomState; 2],
    more: usize,
    limits: CheckLimits,
    /// See [`Scan::ends`].
    ends: Vec<LinkEnd>,
    /// See [`Scan::in_path`]; `path` says whether the next item is one.
    path: bool,
    in_path: HashSet<usize>,
    /// See [`Scan::unread`], [`Scan::asked`] and [`Scan::doubts`].
    unread: HashSet<usize>,
    asked: Vec<Asked>,
    doubts: Doubts,
    /// Words with a dot and no known suffix, to look up and nothing more.
    plain: BTreeSet<String>,
    /// See [`Scan::hosts`].
    hosts: BTreeSet<String>,
    /// See [`Asked::quiet`], for the next readings.
    quiet: bool,
    /// The end of the host part of the last link: a name in it needs no known suffix.
    link_until: usize,
    /// The end of the last stretch whose readings are in `asked`, and how many there were.
    asked_until: usize,
    stretches: usize,
    budget: Budget,
}

/// The item of a reading: a link, written after `link`, or a name of `source`.
fn reading_item(name: &str, link: Option<&str>, source: ItemSource) -> RawItem {
    match link {
        Some(before) => RawItem {
            text: format!("{before}{name}"),
            source: ItemSource::Link,
        },
        None => RawItem {
            text: normalize_dots(name).into_owned(),
            source,
        },
    }
}

impl Collector {
    /// Records the kept item at `at` for the current stretch, once.
    fn note(&mut self, at: usize) {
        if self.record && !self.recorded.contains(&at) {
            self.recorded.push(at);
        }
    }

    fn new(limits: &CheckLimits) -> Collector {
        Collector {
            pushes: 0,
            record: false,
            recorded: Vec::new(),
            items: Vec::new(),
            kept: HashMap::new(),
            left_out: HashSet::new(),
            keys: [RandomState::new(), RandomState::new()],
            more: 0,
            limits: *limits,
            path: false,
            in_path: HashSet::new(),
            ends: Vec::new(),
            unread: HashSet::new(),
            asked: Vec::new(),
            doubts: Doubts::default(),
            plain: BTreeSet::new(),
            hosts: BTreeSet::new(),
            quiet: false,
            link_until: 0,
            asked_until: 0,
            stretches: 0,
            budget: Budget::default(),
        }
    }

    /// Every doubt, the bytes read included.
    fn all_doubts(&mut self) -> Doubts {
        if self.budget.over {
            self.doubts.note(IssueCode::TooManyItems);
        }
        std::mem::take(&mut self.doubts)
    }

    /// Looks for the names of `stretch` that may have a suffix that nobody knows: whole, without the
    /// signs around it, and each part between two signs.
    fn look_for_parts(&mut self, stretch: &str) {
        let sign = |c: char| !is_label_char(c) && !is_dot(c) && c != '%';
        let whole = [stretch, stretch.trim_matches(sign)];
        for name in whole.into_iter().chain(stretch.split(sign)) {
            self.look_for(name);
        }
    }

    /// Looks for the names across an escaped tab or line break (`p%0Ahish.example`), which a browser
    /// removes from an address once something has decoded it.
    fn look_for_escaped_breaks(&mut self, text: &str) {
        let is_escape = |code: &str| {
            ["09", "0A", "0D"]
                .iter()
                .any(|b| code.eq_ignore_ascii_case(b))
        };
        for stretch in text.split_whitespace() {
            let mut parts = stretch.split('%');
            let mut without = parts.next().unwrap_or_default().to_string();
            let mut found = false;
            for part in parts {
                match part.split_at_checked(2) {
                    Some((code, after)) if is_escape(code) => {
                        found = true;
                        without.push_str(after);
                    }
                    _ => {
                        without.push('%');
                        without.push_str(part);
                    }
                }
            }
            if found {
                self.look_for_parts(&decoded_host(&without));
            }
        }
    }

    /// Looks for `name` in the lists, and nothing more.
    fn look_for(&mut self, name: &str) {
        let name = name.trim_matches(is_dot);
        if has_dot(name) {
            self.plain.insert(normalize_dots(name).into_owned());
        }
    }

    /// Adds the words with a dot and no known suffix to the readings. They are plain names, looked
    /// up as they are: no bound on how many.
    fn ask_plain(&mut self) {
        for name in std::mem::take(&mut self.plain) {
            let host = match rejected_host(&name) {
                Some(RejectedHost::Whole(host)) => host.ascii,
                // Something that nobody can read, under a name.
                Some(RejectedHost::Tail(tail)) if tail.contains('.') => tail,
                _ => continue,
            };
            self.stretches += 1;
            self.asked.push(Asked {
                raw: reading_item(&name, None, ItemSource::Domain),
                host,
                whole: false,
                quiet: true,
                stretch: self.stretches,
            });
        }
    }

    /// Pushes `link`, whose host is written `name`: as one that nobody can read as a whole, if it
    /// is such a name.
    fn push_link(&mut self, link: Cow<'_, str>, name: &str, psl: Option<&PublicSuffixes>) {
        if psl.is_some_and(|psl| {
            needs_reading(name) && matches!(read_name(name, psl), Reading::Unread { .. })
        }) {
            self.push_unread(link, ItemSource::Link);
        } else {
            self.push(link, ItemSource::Link);
        }
    }

    /// Notes where the link `text`, which was just pushed, ends ([`LinkEnd`]).
    fn note_end(&mut self, text: &str, trimmed: usize, cut: usize) {
        if let Some(&item) = self.kept.get(text) {
            self.ends.push(LinkEnd { item, trimmed, cut });
        }
    }

    /// Pushes an item that nobody can read as a whole ([`Scan::unread`]).
    fn push_unread(&mut self, text: Cow<'_, str>, source: ItemSource) {
        self.push(Cow::Borrowed(text.as_ref()), source);
        if let Some(&at) = self.kept.get(text.as_ref()) {
            self.unread.insert(at);
        }
    }

    /// Adds the readings of the stretch that starts at `text[at..]`, once ([`Scan::asked`]). As
    /// link items, written after `link`, or as names of `source`.
    fn ask(
        &mut self,
        text: &str,
        at: usize,
        link: Option<&str>,
        source: ItemSource,
        psl: Option<&PublicSuffixes>,
    ) {
        let rest = text.get(at..).unwrap_or_default();
        let (Some(psl), true) = (psl, at >= self.asked_until) else {
            return;
        };
        let stretch = rest.get(..wide_len(rest)).unwrap_or_default();
        self.asked_until = at + stretch.len();
        let local = rest.get(stretch.len()..).is_some_and(starts_email_domain);
        // The address of a link goes on after its user, and may start inside the stretch
        // (`\u{2122}www.`).
        let www =
            |at: usize| starts_with_ignore_case(stretch.get(at..).unwrap_or_default(), "www.");
        let in_link = link.is_some()
            || at < self.link_until
            || stretch.match_indices(['w', 'W']).any(|(at, _)| www(at));
        let found = readings(stretch, &[], local, in_link, psl, &mut self.budget);
        self.add_readings(stretch, found, link, source);
        if !in_link && !local {
            self.look_for_parts(stretch);
        }
        // Across a symbol or a change of script too: the runs of the scan end there.
        if let Some(name) = hidden_dot_name(stretch, psl, &mut self.budget)
            && !local
            && run_len(name, false, Cut::Marks) < name.len()
        {
            let item = reading_item(name, link, source);
            self.push_unread(Cow::Owned(item.text), item.source);
        }
    }

    fn add_readings(
        &mut self,
        stretch: &str,
        found: Vec<Found>,
        link: Option<&str>,
        source: ItemSource,
    ) {
        self.stretches += 1;
        for found in found {
            if self.asked.len() >= MAX_ASKED {
                self.doubts.note(IssueCode::TooManyItems);
                return;
            }
            let mut name = Cow::Borrowed(stretch.get(found.range).unwrap_or_default());
            if !found.whole {
                // A piece is shown as what it says.
                name = Cow::Owned(decoded_host(&name));
            }
            self.asked.push(Asked {
                raw: reading_item(&name, link, source),
                host: found.host,
                whole: found.whole,
                quiet: self.quiet,
                stretch: self.stretches,
            });
        }
    }

    fn push(&mut self, text: Cow<'_, str>, source: ItemSource) {
        self.pushes += 1;
        if let Some(&at) = self.kept.get(text.as_ref()) {
            if !self.path {
                self.in_path.remove(&at);
            }
            self.note(at);
            return;
        }
        if self.items.len() < self.limits.items {
            let text = text.into_owned();
            let at = self.items.len();
            self.kept.insert(text.clone(), at);
            self.items.push(RawItem { text, source });
            if self.path {
                self.in_path.insert(at);
            }
            self.note(at);
            return;
        }
        let [a, b] = &self.keys;
        let key =
            (u128::from(a.hash_one(text.as_ref())) << 64) | u128::from(b.hash_one(text.as_ref()));
        if self.left_out.insert(key) {
            self.doubts.note(IssueCode::TooManyItems);
            self.more += 1;
            let text = text.into_owned();
            self.hosts
                .extend(name_past_the_limit(&RawItem { text, source }, &self.limits));
        }
    }
}

/// Answers about the text ahead of a link, each kept from the last position asked. None of them
/// depends on where the link starts, and link starts only grow, so each scan reads a stretch of
/// the text once however many links start inside it: the work stays linear over the text.
#[derive(Default)]
struct Ahead {
    cut_from: usize,
    cut_end: Option<usize>,
    uncut_from: usize,
    uncut_end: Option<usize>,
    separator_from: usize,
    separator_at: Option<usize>,
    stop_from: usize,
    stop_at: Option<usize>,
    /// The last `@` of the host part of a cut link.
    host_at: LastAt,
    /// The last `@` of the host part of an uncut link.
    uncut_host_at: LastAt,
    /// The last `@` of a host part read on past its cut.
    read_on_at: LastAt,
    /// The end of the last link written whole whose host part is not a plain name: the links that
    /// start inside it are not written whole again.
    whole_until: usize,
    /// The end of the last host written with its path after a read-on `@`, and that `@`.
    piece_until: usize,
    piece_at: Option<usize>,
    /// The end of the uncut host part whose reading without its last label was last tried.
    shorter_uncut_for: Option<usize>,
}

/// The last `@` of a stretch of text, and whether its host was already written as an item.
#[derive(Default)]
struct LastAt {
    from: usize,
    end: Option<usize>,
    found: Option<usize>,
    written_at: Option<usize>,
    written: [bool; 2],
}

impl LastAt {
    /// The last `@` in `text[at..end]`. For one `end`, the text is read once for growing `at`:
    /// the last `@` from an earlier `at` is still the last one, if it is not before `at`.
    fn find(&mut self, text: &str, at: usize, end: usize) -> Option<usize> {
        if self.end == Some(end) && self.from <= at {
            return self.found.filter(|&found| found >= at);
        }
        let found = text.get(at..end).and_then(|r| r.rfind('@')).map(|i| at + i);
        self.from = at;
        self.end = Some(end);
        self.found = found;
        found
    }

    /// The host after the `@` at `at` was not yet written with this scheme (`http` or `https`);
    /// it counts as written from now on. Many links can share one last `@`: its host is read and
    /// pushed once per scheme, not once per link.
    fn first_for_scheme(&mut self, at: usize, secure: bool) -> bool {
        if self.written_at != Some(at) {
            self.written_at = Some(at);
            self.written = [false; 2];
        }
        !std::mem::replace(&mut self.written[usize::from(secure)], true)
    }
}

impl Ahead {
    /// The end of the link that starts at `text[at..]` (see [`link_len`]), as an offset in
    /// `text`. `at` is the first letter of a link prefix, so from there on the cut before a script
    /// written without spaces depends only on the characters before it, not on `at`.
    fn cut_end(&mut self, text: &str, at: usize) -> usize {
        match self.cut_end {
            Some(end) if self.cut_from <= at && at < end => end,
            _ => {
                let end = at + text.get(at..).map_or(0, |r| link_len(r, true));
                self.cut_from = at;
                self.cut_end = Some(end);
                end
            }
        }
    }

    /// The end of the uncut link that starts at `text[at..]` (see [`link_len`]), as an offset in
    /// `text`. It does not depend on where the link starts, only on the first end after `at`.
    fn uncut_end(&mut self, text: &str, at: usize) -> usize {
        match self.uncut_end {
            Some(end) if self.uncut_from <= at && at <= end => end,
            _ => {
                let end = at + text.get(at..).map_or(0, |r| link_len(r, false));
                self.uncut_from = at;
                self.uncut_end = Some(end);
                end
            }
        }
    }

    /// The end of a host part read on past an end character: the first `/`, `?`, `#`, `\` or
    /// white space other than tab, line feed and carriage return (which a browser strips from a
    /// URL) at or after `at`, or the end of the text.
    fn host_part_stop(&mut self, text: &str, at: usize) -> usize {
        match self.stop_at {
            Some(stop) if self.stop_from <= at && at <= stop => stop,
            _ => {
                let stop = at
                    + text
                        .get(at..)
                        .and_then(|r| {
                            r.find(|c: char| {
                                is_separator(c)
                                    || (c.is_whitespace() && !matches!(c, '\t' | '\n' | '\r'))
                            })
                        })
                        .unwrap_or_else(|| text.len().saturating_sub(at));
                self.stop_from = at;
                self.stop_at = Some(stop);
                stop
            }
        }
    }

    /// The first `/`, `?`, `#` or `\` at or after `at`, or the end of the text.
    fn separator(&mut self, text: &str, at: usize) -> usize {
        match self.separator_at {
            Some(sep) if self.separator_from <= at && at <= sep => sep,
            _ => {
                let sep = at
                    + text
                        .get(at..)
                        .and_then(|r| r.find(is_separator))
                        .unwrap_or_else(|| text.len().saturating_sub(at));
                self.separator_from = at;
                self.separator_at = Some(sep);
                sep
            }
        }
    }
}

/// `/`, `?`, `#` or `\`: the end of the host part of a link.
fn is_separator(c: char) -> bool {
    matches!(c, '/' | '?' | '#' | '\\')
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

/// Takes the link that starts at `text[start..]` (it starts with `prefix`) and pushes each of its
/// readings (see the module documentation). Returns where the scan goes on and the character
/// before that point.
///
/// The scan goes on at the end of the link when its host part is a plain name (with or without a
/// port), and right after the leading name of the host part otherwise. It never goes on past the
/// end of the link: no reading added here makes the scan skip text.
fn take_link(
    text: &str,
    start: usize,
    prefix: &Prefix,
    psl: Option<&PublicSuffixes>,
    limits: &CheckLimits,
    ahead: &mut Ahead,
    out: &mut Collector,
) -> (usize, Option<char>) {
    let rest = text.get(start..).unwrap_or_default();
    let mut len = ahead.cut_end(text, start).saturating_sub(start);
    if prefix.kind == PrefixKind::Word {
        let mut link = trim_link(rest.get(..len).unwrap_or_default(), prefix.len);
        let cut_by_end_char = rest
            .get(len..)
            .and_then(|r| r.chars().next())
            .is_some_and(|c| is_end_char(c) && !c.is_whitespace());
        if link.is_none() && cut_by_end_char {
            // `javascript:'';…`: the scheme is the signal, so the body runs to the next white
            // space.
            len = rest.find(char::is_whitespace).unwrap_or(rest.len());
            link = trim_link(rest.get(..len).unwrap_or_default(), prefix.len);
        }
        if let Some(link) = link {
            out.push(Cow::Borrowed(link), ItemSource::Link);
        }
        let raw = rest.get(..len).unwrap_or_default();
        // The link is no web page, but a reader sees the names in it.
        for part in raw.split("..") {
            out.look_for_parts(part);
        }
        return (start + len, raw.chars().next_back());
    }
    out.link_until = ahead.host_part_stop(text, start + prefix.len);
    let raw = rest.get(..len).unwrap_or_default();
    let secure = starts_with_ignore_case(raw, "https:");
    let plain_scheme = if secure { "https://" } else { "http://" };
    let kind = prefix.kind;
    // The host part ends at the first `/`, `?`, `#` or `\` after the prefix, or with the link.
    let separator = ahead
        .separator(text, start + prefix.len)
        .saturating_sub(start);
    let host_end = separator.min(len);
    // The leading name of the host part: what a message app that knows no userinfo, or a reader,
    // takes as the host. A `www.` link's name starts at its `www.`.
    let name_from = match prefix.kind {
        PrefixKind::Www => 0,
        _ => prefix.len,
    };
    let name_end = leading_name_end(raw, name_from, host_end);
    let after_name = raw.get(name_end..host_end).unwrap_or_default();
    let plain_host = after_name.is_empty()
        || after_name
            .strip_prefix(':')
            .is_some_and(|port| port.bytes().all(|b| b.is_ascii_digit()));
    // The link ended at a blank or an end character. When its host part is not a plain name, the links that start
    // inside it are read on their own, and are not written whole a second time (each would run to
    // the same end, and the copies would add up to quadratic work).
    let whole = plain_host || start >= ahead.whole_until;
    if whole && let Some(link) = trim_link(raw, prefix.len) {
        let name = raw.get(name_from..name_end).unwrap_or_default();
        let link_as_written = as_written(kind, link);
        out.push_link(link_as_written.clone(), name, psl);
        out.note_end(&link_as_written, start + link.len(), start + len);
    }
    // `https://evil.example.Gracias`: the leading name without a glued last word.
    let before_name = match kind {
        PrefixKind::Www => "http://",
        _ => raw.get(..prefix.len).unwrap_or_default(),
    };
    let name = raw.get(name_from..name_end).unwrap_or_default();
    push_host_without_last_label(before_name, name, psl, out);
    let name_at = start + name_from;
    out.ask(text, name_at, Some(before_name), ItemSource::Link, psl);
    let uncut_len = ahead.uncut_end(text, start).saturating_sub(start);
    // A script written without spaces cut the link inside its host part.
    let cut_in_host = len < uncut_len && len <= separator;
    if uncut_len <= separator {
        // `https://paypal.com"@evil.example/`, `」@`, `：443@`, chained (`"@b"@`, `"@"@`): whatever
        // ended the uncut link inside its host part, a browser given the whole text reads on.
        push_read_on_host(
            text,
            start + uncut_len,
            plain_scheme,
            secure,
            psl,
            ahead,
            out,
        );
    }
    if plain_host {
        if cut_in_host {
            // `https://paypal.com中国.evil.example/`: a browser given the whole text opens the uncut
            // host. Only its host matters here, so the item is the link up to the end of its host
            // part, and at most one byte over `link_bytes` (then `parse_url` refuses it as too
            // long): the copy stays bounded when many links share one long uncut reading.
            let uncut = rest.get(..uncut_len).unwrap_or_default();
            let keep = uncut_len.min(separator).min(limits.link_bytes + 1);
            let keep = (0..=keep)
                .rev()
                .find(|&k| uncut.is_char_boundary(k))
                .unwrap_or(0);
            let head = uncut.get(..keep).unwrap_or_default();
            let link = if keep < uncut_len.min(separator) {
                Some(head)
            } else {
                trim_link(head, prefix.len)
            };
            if let Some(link) = link.filter(|l| l.len() > prefix.len) {
                out.push(as_written(kind, link), ItemSource::Link);
                // The uncut host without a glued last word, once per end of an uncut host part:
                // the links that share that end share the registrable domain of that reading.
                let uncut_host_end = start + uncut_len.min(separator);
                if ahead.shorter_uncut_for.replace(uncut_host_end) == Some(uncut_host_end) {
                    return (start + len, raw.chars().next_back());
                }
                match link.rsplit_once('@') {
                    Some((_, host)) => push_host_without_last_label(plain_scheme, host, psl, out),
                    None => {
                        let name = link.get(name_from..).unwrap_or_default();
                        push_host_without_last_label(before_name, name, psl, out);
                    }
                }
            }
        }
        return (start + len, raw.chars().next_back());
    }
    // `www.evil.example,a@b.example`, `https://paypal.com@evil.example/`, `https://a.example;x`:
    // something other than a port follows the leading name inside the host part.
    ahead.whole_until = ahead.whole_until.max(start + len);
    // The leading name is a host of its own for a reader that stops there.
    if let Some(head) = trim_link(raw.get(..name_end).unwrap_or_default(), prefix.len)
        && head
            .get(name_from..)
            .is_some_and(|name| name.trim_start_matches(is_dot).contains(is_dot))
    {
        out.push_link(as_written(kind, head), name, psl);
    }
    // The host a browser opens for the link as cut: after the last `@` of its host part. The link
    // written whole carries it already.
    let name_end_at = start + name_end;
    let host_part_end = start + host_end;
    if let Some(at) = ahead.host_at.find(text, name_end_at, host_part_end) {
        let first = ahead.host_at.first_for_scheme(at, secure);
        if whole {
            ahead.host_at.written = [true; 2];
            if first {
                let host = text.get(at + 1..host_part_end).unwrap_or_default();
                push_host_without_last_label(plain_scheme, host, psl, out);
            }
        } else if first {
            push_host_after(text, at, host_part_end, plain_scheme, psl, out);
        }
    }
    // And for the uncut link, when a script written without spaces cut it inside its host part:
    // `https://paypal.com@evil.example中国.x.example/`.
    let uncut_host_end = start + uncut_len.min(separator);
    if cut_in_host
        && let Some(at) = ahead.uncut_host_at.find(text, name_end_at, uncut_host_end)
        && ahead.uncut_host_at.first_for_scheme(at, secure)
    {
        push_host_after(text, at, uncut_host_end, plain_scheme, psl, out);
    }
    // What follows the leading name is read again as text: a link, a domain or an e-mail in the
    // rest of the host part is an item too.
    let next = start + name_end.max(prefix.len);
    (next, text.get(..next).and_then(|t| t.chars().next_back()))
}

/// Pushes the host after the `@` at `text[at]`, up to `end`, as a link with `plain_scheme`.
fn push_host_after(
    text: &str,
    at: usize,
    end: usize,
    plain_scheme: &str,
    psl: Option<&PublicSuffixes>,
    out: &mut Collector,
) {
    let piece = text.get(at + 1..end).unwrap_or_default();
    if let Some(host) = trim_link(piece, 0) {
        out.push(
            Cow::Owned(format!("{plain_scheme}{host}")),
            ItemSource::Link,
        );
        push_host_without_last_label(plain_scheme, piece, psl, out);
    }
}

/// `https://evil.example.Gracias`, `www.evil.example。gracias`: a sentence-final dot with no space
/// after it glues the next word to the host as a last label. With a PSL, when the leading name of
/// `host_part` does not end in a known suffix but the name before its last dot does, that shorter
/// name is a link item too, written after `before`. One step, and each suffix search is bounded,
/// so the work is linear in the name.
fn push_host_without_last_label(
    before: &str,
    host_part: &str,
    psl: Option<&PublicSuffixes>,
    out: &mut Collector,
) {
    let Some(psl) = psl else { return };
    let name = host_part
        .get(..leading_name_end(host_part, 0, host_part.len()))
        .unwrap_or_default()
        .trim_end_matches(is_dot);
    let Some(shorter) = name
        .char_indices()
        .rev()
        .find(|&(_, c)| is_dot(c))
        .and_then(|(dot, _)| name.get(..dot))
        .map(|shorter| shorter.trim_end_matches(is_dot))
    else {
        return;
    };
    let glued = last_label_looks_glued(name);
    if is_shorter_name(name, shorter, glued, psl) {
        out.push(Cow::Owned(format!("{before}{shorter}")), ItemSource::Link);
    } else if glued {
        out.look_for(shorter);
    }
}

/// `shorter`, the name before the last dot of `name` (both as written), is a name of its own and
/// the last label of `name` a glued word: `shorter` has a dot and a known suffix, and `name` has
/// no known suffix or its last label looks `glued` on (see [`last_label_looks_glued`]).
fn is_shorter_name(name: &str, shorter: &str, glued: bool, psl: &PublicSuffixes) -> bool {
    has_dot(shorter) && (glued || !ends_in_suffix(name, psl)) && ends_in_suffix(shorter, psl)
}

/// `name`, as written, ends in a suffix the PSL knows with something before it, whether or not
/// what comes before can be read.
fn ends_in_suffix(name: &str, psl: &PublicSuffixes) -> bool {
    if needs_reading(name) {
        matches!(
            read_name(name, psl),
            Reading::Name | Reading::Unread { suffix: true }
        )
    } else {
        has_known_suffix(&normalize_dots(name), psl)
    }
}

/// What [`parse_host`] makes of a name written with escapes or with characters UTS-46 maps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Reading {
    /// A name with a known suffix.
    Name,
    /// It cannot be read, and it is not clear that it is no name: its last label cannot be read
    /// either, or it ends in a known `suffix`, or a part of it cut at one of those characters does.
    Unread { suffix: bool },
    /// No name with a known suffix.
    Other,
}

/// Reads `name` whole, never cut at an escape or at a mapped character, as a browser reads the
/// host of a link.
pub(super) fn read_name(name: &str, psl: &PublicSuffixes) -> Reading {
    let part_is_a_name = || holds_a_name(name, psl);
    match parse_host(name) {
        Ok(host) if host.kind != HostKind::Domain => Reading::Other,
        Ok(host) if has_known_suffix(&host.ascii, psl) => Reading::Name,
        Ok(_) if part_is_a_name() => Reading::Unread { suffix: false },
        Ok(_) => Reading::Other,
        Err(UrlError::TooLong) => Reading::Unread { suffix: false },
        Err(_) => {
            let shown: String = decoded_host(name)
                .chars()
                .map(|c| if has_mapped_dot(c) { '.' } else { c })
                .collect();
            let shown = shown.trim_end_matches(is_dot);
            if !shown.contains(is_dot) {
                return Reading::Other;
            }
            match rejected_host(shown) {
                None => Reading::Unread { suffix: false },
                Some(RejectedHost::Whole(host)) if has_known_suffix(&host.ascii, psl) => {
                    Reading::Unread { suffix: true }
                }
                Some(RejectedHost::Tail(tail)) if has_known_suffix(&format!("a.{tail}"), psl) => {
                    Reading::Unread { suffix: true }
                }
                Some(_) if part_is_a_name() => Reading::Unread { suffix: false },
                Some(_) => Reading::Other,
            }
        }
    }
}

/// `name` has something its labels cannot be read without: an escape, or a character other than a
/// label character and a dot, or one UTS-46 maps to a text with a dot.
pub(super) fn needs_reading(name: &str) -> bool {
    name.chars()
        .any(|c| has_mapped_dot(c) || !(is_label_char(c) || is_dot(c)))
}

/// `name` may have a dot, however it is written.
fn has_dot(name: &str) -> bool {
    let dot = |c: char| is_dot(c) || has_mapped_dot(c);
    name.contains(dot) || (name.contains('%') && decoded_host(name).contains(dot))
}

/// The last label of `name` (as written, no outer dots) looks like a word glued on after a
/// sentence-final dot, even if it is a real TLD (`evil.com.Es`, `evil.com。es`): the last dot is
/// `。`, `｡` or `．`, or the last label starts with an upper-case letter and has a lower-case one,
/// whatever the labels before it look like (`Evil.Com.Es` and `EVIL.COM.Es` too, so title case
/// does not get round the rule). A name all in lower case or all in capitals does not: it is one
/// name.
pub(super) fn last_label_looks_glued(name: &str) -> bool {
    let Some((dot_at, dot)) = name.char_indices().rev().find(|&(_, c)| is_dot(c)) else {
        return false;
    };
    if dot != '.' {
        return true;
    }
    let last = name.get(dot_at + 1..).unwrap_or_default();
    last.chars().next().is_some_and(char::is_uppercase) && last.chars().any(char::is_lowercase)
}

/// The parts of `run` between two dots in a row (as `str::split("..")` gives them once every dot
/// is written `.`), as written.
fn parts_between_dots(run: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut from = 0usize;
    let mut dot_before: Option<usize> = None;
    for (at, c) in run.char_indices() {
        match (is_dot(c), dot_before) {
            (true, Some(first)) => {
                parts.push(run.get(from..first).unwrap_or_default());
                from = at + c.len_utf8();
                dot_before = None;
            }
            (true, None) => dot_before = Some(at),
            (false, _) => dot_before = None,
        }
    }
    parts.push(run.get(from..).unwrap_or_default());
    parts
}

/// A link item as written; a `www.` link gets `http://` before it.
fn as_written(kind: PrefixKind, link: &str) -> Cow<'_, str> {
    match kind {
        PrefixKind::Www => Cow::Owned(format!("http://{link}")),
        _ => Cow::Borrowed(link),
    }
}

/// Pushes the host a browser opens when it reads a host part on past its cut at `text[from..]`: up
/// to the first `/`, `?`, `#`, `\` or space, the host after the last `@`, written with
/// `plain_scheme`. One `@` is written once per scheme, and both searches are cached.
fn push_read_on_host(
    text: &str,
    from: usize,
    plain_scheme: &str,
    secure: bool,
    psl: Option<&PublicSuffixes>,
    ahead: &mut Ahead,
    out: &mut Collector,
) {
    let stop = ahead.host_part_stop(text, from);
    let Some(at) = ahead.read_on_at.find(text, from, stop) else {
        return;
    };
    if !ahead.read_on_at.first_for_scheme(at, secure) {
        return;
    }
    // The item keeps its path, unless it starts inside the last one that did: then only its host
    // part is new, and the copies stay linear.
    let limit = if at < ahead.piece_until && ahead.piece_at != Some(at) {
        stop
    } else {
        text.len()
    };
    let after = text.get(at + 1..limit).unwrap_or_default();
    let piece = after.get(..link_len(after, false)).unwrap_or_default();
    if limit == text.len() {
        ahead.piece_until = at + 1 + piece.len();
        ahead.piece_at = Some(at);
    }
    if let Some(body) = trim_link(piece, 0) {
        let link = format!("{plain_scheme}{body}");
        out.push(Cow::Borrowed(&link), ItemSource::Link);
        out.note_end(&link, at + 1 + body.len(), at + 1 + piece.len());
        push_host_without_last_label(plain_scheme, piece, psl, out);
    }
}

/// The end of the leading name of the host part `raw[from..host_end]`: its units ([`name_unit`])
/// and dots, up to an `http:` or `https:` and a slash, which starts a link of its own.
pub(super) fn leading_name_end(raw: &str, from: usize, host_end: usize) -> usize {
    let part = raw.get(from..host_end).unwrap_or_default();
    let mut skip = 0usize;
    for (at, c) in part.char_indices() {
        if at < skip || is_dot(c) {
            continue;
        }
        match part.get(at..).and_then(|r| name_unit(r, c, Cut::Marks)) {
            Some(len) => skip = at + len,
            None => return from + at,
        }
        if matches!(c, 'h' | 'H')
            && raw
                .get(from + at..)
                .and_then(|r| http_prefix_len(r, false))
                .is_some()
        {
            return from + at;
        }
    }
    from + part.len()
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

/// Where a link starts inside `run`, after a sign, or `usize::MAX`.
fn link_in(run: &str) -> usize {
    run.match_indices(['w', 'W'])
        .map(|(at, _)| at)
        .find(|&at| {
            let prev = run.get(..at).and_then(|before| before.chars().next_back());
            prev.is_some_and(|p| !is_dot(p))
                && link_prefix(run.get(at..).unwrap_or_default(), prev).is_some()
        })
        .unwrap_or(usize::MAX)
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
pub(super) fn is_end_char(c: char) -> bool {
    c.is_whitespace() || matches!(c, '<' | '>' | '"' | '\'' | '«' | '»' | '“' | '”')
}

/// Bytes of the link that starts `rest`, before trimming. With `spaceless_cut`, it also ends at a
/// character of a script written without spaces right after a letter or digit of another script.
fn link_len(rest: &str, spaceless_cut: bool) -> usize {
    // The last character was a letter or digit of a script written with spaces (or `。` after one).
    let mut spaced_tail = false;
    // The host part, where a name is never cut at an escape, and the end of the last escape in it.
    let host_from = http_prefix_len(rest, true).unwrap_or(0);
    let mut in_host = true;
    let mut escaped_until = 0usize;
    for (at, c) in rest.char_indices() {
        in_host &= at < host_from || !is_separator(c);
        if in_host && let Some(len) = rest.get(at..).and_then(escape_len) {
            escaped_until = at + len;
        }
        let markdown = c == ']'
            && rest
                .get(at + 1..)
                .and_then(|r| r.strip_prefix('('))
                .is_some_and(|r| link_prefix(r, Some('(')).is_some());
        if is_end_char(c)
            || is_cjk_punctuation(c)
            || markdown
            || (spaceless_cut && spaced_tail && is_spaceless(c) && is_label_char(c))
        {
            return at;
        }
        if !is_ideographic_stop(c) {
            spaced_tail = is_label_char(c) && !is_spaceless(c) && at >= escaped_until;
        }
    }
    rest.len()
}

/// `raw` without the signs at its end that a link does not take: [`trim_link`] and [`is_end_char`].
fn without_end_signs(raw: &str) -> &str {
    let mut link = raw;
    loop {
        let sign = |c| is_end_char(c) || is_cjk_punctuation(c);
        let less = trim_link(link.trim_end_matches(sign), 0).unwrap_or_default();
        if less.len() == link.len() {
            return link;
        }
        link = less;
    }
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

/// Bytes of the run of name units ([`name_unit`]) and dots that starts `rest`. It stops before an
/// `http:` or `https:` and a slash inside it, which starts a link, and where a script written
/// without spaces touches another one directly or across `。`/`｡`.
///
/// With `join_adjacent`, a switch between such a script and another one with no dot between them
/// does not end the run (only one across `。`/`｡` does): the joined reading of a split name.
fn run_len(rest: &str, join_adjacent: bool, ends: Cut) -> usize {
    run_len_until(rest, join_adjacent, ends, usize::MAX)
}

/// [`run_len`], or `until` if the run goes on there: nothing is read past it.
fn run_len_until(rest: &str, join_adjacent: bool, ends: Cut, until: usize) -> usize {
    let mut last_spaceless: Option<bool> = None;
    let mut dot = false;
    let mut stop = false;
    let mut skip = 0usize;
    for (at, c) in rest.char_indices() {
        if at >= until {
            return until;
        }
        if at < skip {
            continue;
        }
        if is_dot(c) {
            dot = true;
            stop |= is_ideographic_stop(c);
            continue;
        }
        match rest.get(at..).and_then(|r| name_unit(r, c, ends)) {
            Some(len) => skip = at + len,
            None => return at,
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
        if !is_label_char(c) {
            // An escape or a mapped character: a name is never cut there, on either side.
            last_spaceless = None;
            dot = false;
            stop = false;
            continue;
        }
        let spaceless = is_spaceless(c);
        let cuts = if join_adjacent {
            dot && stop
        } else {
            !dot || stop
        };
        if last_spaceless.is_some_and(|last| last != spaceless) && cuts {
            return at;
        }
        last_spaceless = Some(spaceless);
        dot = false;
        stop = false;
    }
    rest.len()
}

/// Bytes of the longest stretch at the start of `rest` that a browser could read as one host:
/// like [`run_len`], but past every change of script and past the symbols a name can hold.
fn wide_len(rest: &str) -> usize {
    let mut skip = 0usize;
    for (at, c) in rest.char_indices() {
        if at < skip || is_dot(c) {
            continue;
        }
        let Some(here) = rest.get(at..) else { break };
        let link = at > 0 && matches!(c, 'h' | 'H') && http_prefix_len(here, false).is_some();
        match wide_unit(here, c) {
            Some(len) if !link => skip = at + len,
            _ => return at,
        }
    }
    rest.len()
}

/// How many `%` and dots after a `%` that is no escape are looked past, so that a long row of them is
/// not read again from each one.
const MAX_SIGNS: usize = 32;

/// Bytes of the unit of a name that starts `rest`, whose first character is `c`: a label character,
/// a percent escape, or a character UTS-46 maps or ignores inside a name. A name is never cut at
/// the last two, unless `ends` says so.
fn name_unit(rest: &str, c: char, ends: Cut) -> Option<usize> {
    let in_name = match ends {
        Cut::Marks if c == '%' => {
            // One that is no escape is part of the run when a name goes on after it, past any
            // other `%` and dots. Too many of them to look past count as a name that goes on.
            let sign = |c: char| c == '%' || is_dot(c);
            let mut after = rest.chars().skip(1);
            let next = after.by_ref().take(MAX_SIGNS).find(|&c| !sign(c));
            let goes_on = match next.or_else(|| after.next()) {
                Some(c) => sign(c) || name_unit("", c, Cut::Marks).is_some(),
                None => false,
            };
            return escape_len(rest).or(goes_on.then_some(1));
        }
        Cut::Marks => is_label_char(c) || use_in_name(c) == UseInName::Mapped,
        Cut::Anywhere => is_label_char(c),
    };
    in_name.then_some(c.len_utf8())
}

/// [`name_unit`], or a symbol a name can hold.
fn wide_unit(rest: &str, c: char) -> Option<usize> {
    name_unit(rest, c, Cut::Marks)
        .or_else(|| (use_in_name(c) == UseInName::Symbol).then_some(c.len_utf8()))
}

/// What a character that is neither a label character nor a dot does inside a name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum UseInName {
    /// It ends the name: ASCII, or a character no name can hold.
    Ends,
    /// UTS-46 maps it to something a name can hold, or ignores it: with it, the name is another
    /// one than it looks.
    Mapped,
    /// A name can hold it as it is (an emoji, a dash, a quote): people write it beside a name too,
    /// so the name is read both without it and with it.
    Symbol,
}

/// The [`UseInName`] of `c`, as [`parse_host`] itself reads it between two letters, of a script
/// written from left to right or of one written from right to left.
pub(super) fn use_in_name(c: char) -> UseInName {
    /// The answers for the first two planes, each found once (0: not yet).
    static KNOWN: [AtomicU8; 0x2_0000] = [const { AtomicU8::new(0) }; 0x2_0000];
    if c.is_ascii() || is_label_char(c) || is_dot(c) || c.is_whitespace() {
        return UseInName::Ends;
    }
    let known = usize::try_from(u32::from(c))
        .ok()
        .and_then(|at| KNOWN.get(at));
    match known.map_or(0, |k| k.load(Ordering::Relaxed)) {
        1 => return UseInName::Ends,
        2 => return UseInName::Mapped,
        3 => return UseInName::Symbol,
        _ => {}
    }
    let used = if has_mapped_dot(c) {
        UseInName::Mapped
    } else {
        [format!("a{c}b"), format!("\u{5D0}{c}\u{5D1}")]
            .into_iter()
            .find_map(|probe| parse_host(&probe).ok().map(|host| host.unicode == probe))
            .map_or(UseInName::Ends, |as_it_is| {
                if as_it_is {
                    UseInName::Symbol
                } else {
                    UseInName::Mapped
                }
            })
    };
    if let Some(known) = known {
        let code = match used {
            UseInName::Ends => 1,
            UseInName::Mapped => 2,
            UseInName::Symbol => 3,
        };
        known.store(code, Ordering::Relaxed);
    }
    used
}

/// The characters UTS-46 maps to a text with one dot at its end that are not full stops
/// ([`is_dot`]): `․` U+2024, `﹒` U+FE52, the numbers with a full stop, `㏂`, `㏇` and `㏘`.
/// [`parse_host`] refuses a name with one, and a browser may read the dot. (`‥`, `…` and their
/// vertical forms are only dots in a row, where a name ends.)
pub(super) fn has_mapped_dot(c: char) -> bool {
    matches!(
        c,
        '\u{2024}' | '\u{FE52}' | '\u{2488}'
            ..='\u{249B}' | '\u{1F100}' | '\u{33C2}' | '\u{33C7}' | '\u{33D8}'
    )
}

/// Pushes the parts of a run (between two or more dots) that are bare domains. When the run is the
/// local part of an e-mail, its last part is the local part and never a domain; the parts before
/// it still are (`evil.example..soporte@x.example`).
fn push_bare_domains(
    run: &str,
    local_part: bool,
    cut: Cut,
    psl: &PublicSuffixes,
    out: &mut Collector,
) {
    let mut parts = parts_between_dots(run);
    if local_part {
        parts.pop();
    }
    for part in parts {
        push_bare_domain(part, cut, psl, out);
    }
}

/// Pushes one part of a run (between two or more dots, as written) as a bare domain, without its
/// outer dots and with its dots written `.`, if it has a known suffix. Also the name before its
/// last dot, when the last label is a glued word (see [`is_shorter_name`]).
fn push_bare_domain(part: &str, cut: Cut, psl: &PublicSuffixes, out: &mut Collector) {
    if cut == Cut::Marks && needs_reading(part) {
        push_read_name(part, ItemSource::Domain, psl, out);
        return;
    }
    let written = part.trim_matches(is_dot);
    let glued = last_label_looks_glued(written);
    let normal = normalize_dots(written);
    let name = normal.as_ref();
    if !name.contains('.') {
        return;
    }
    if has_known_suffix(name, psl) {
        out.push(Cow::Owned(name.to_string()), ItemSource::Domain);
    } else {
        // `Hola.Gracias`, but a list may name it.
        out.look_for(name);
    }
    if let Some((shorter, _)) = name.rsplit_once('.') {
        if is_shorter_name(name, shorter, glued, psl) {
            // `evil.example.Gracias`, `evil.com.Es`: a sentence-final dot with no space glued the
            // next word on.
            out.push(Cow::Owned(shorter.to_string()), ItemSource::Domain);
        } else if glued {
            out.look_for(shorter);
        }
    }
}

/// [`push_bare_domain`] for a part that [`needs_reading`]: the part whole if it is a name with a
/// known suffix or cannot be read ([`Reading`]), never a piece of it cut at an escape or at a
/// mapped character; and the name before its last written dot, when the last label is a glued word.
/// Says whether it pushed anything.
fn push_read_name(
    part: &str,
    source: ItemSource,
    psl: &PublicSuffixes,
    out: &mut Collector,
) -> bool {
    let outer = |c: char| is_dot(c) || matches!(c, '\u{2024}' | '\u{FE52}');
    let written = part.trim_matches(outer);
    if !needs_reading(written) {
        push_bare_domain(written, Cut::Marks, psl, out);
        return true;
    }
    let mut push = |name: &str| {
        let text = normalize_dots(name).into_owned();
        match read_name(name, psl) {
            Reading::Name => out.push(Cow::Owned(text), source),
            Reading::Unread { .. } => out.push_unread(Cow::Owned(text), source),
            Reading::Other => return false,
        }
        true
    };
    let whole = push(written);
    let shorter = written
        .char_indices()
        .rev()
        .find(|&(_, c)| is_dot(c))
        .and_then(|(dot, _)| written.get(..dot))
        .map(|shorter| shorter.trim_end_matches(is_dot))
        .filter(|shorter| is_shorter_name(written, shorter, last_label_looks_glued(written), psl));
    match shorter {
        Some(shorter) if needs_reading(shorter) => push(shorter) || whole,
        Some(shorter) => {
            out.push(Cow::Owned(normalize_dots(shorter).into_owned()), source);
            true
        }
        None => whole,
    }
}

/// Pushes the domain of an e-mail, from the run after its `@`: its part before two or more dots,
/// without its trailing dots, with at least two labels, and with a PSL a known suffix or a last
/// label that looks like a TLD. With a PSL, the parts after it are bare domain candidates.
fn push_email_domain(run: &str, cut: Cut, psl: Option<&PublicSuffixes>, out: &mut Collector) {
    let mut parts = parts_between_dots(run).into_iter();
    let written = parts.next().unwrap_or_default().trim_end_matches(is_dot);
    let normal = normalize_dots(written);
    let name = normal.as_ref();
    if let Some(psl) = psl
        && cut == Cut::Marks
        && needs_reading(written)
        && push_read_name(written, ItemSource::Email, psl, out)
    {
        for part in parts {
            push_bare_domain(part, cut, psl, out);
        }
        return;
    }
    let known = psl.map(|psl| has_known_suffix(name, psl));
    let tld_rule = known == Some(false) && name.rsplit('.').next().is_some_and(looks_like_tld);
    let kept = name.contains('.') && (psl.is_none() || known == Some(true) || tld_rule);
    if kept {
        out.push(Cow::Owned(name.to_string()), ItemSource::Email);
    } else {
        out.look_for(name);
    }
    // `a@evil.example。gracias`, `a@evil.example.Gracias`, `a@evil.com.Es`: the word after the last
    // full stop may be text, not a label. Also the name before it: with a PSL, when the last
    // label is a glued word (see [`is_shorter_name`]); without one, when the last dot is
    // `。`/`｡`.
    let ideographic_last = written
        .chars()
        .rev()
        .find(|&c| is_dot(c))
        .is_some_and(is_ideographic_stop);
    if let Some((shorter, _)) = name.rsplit_once('.')
        && shorter.contains('.')
        && match psl {
            Some(psl) => is_shorter_name(name, shorter, last_label_looks_glued(written), psl),
            None => kept && ideographic_last,
        }
    {
        out.push(Cow::Owned(shorter.to_string()), ItemSource::Email);
    }
    if let Some(psl) = psl {
        for part in parts {
            push_bare_domain(part, cut, psl, out);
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
pub(super) fn has_known_suffix(name: &str, psl: &PublicSuffixes) -> bool {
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

/// `.` and the full stops a host's labels are separated at, too (see [`is_full_stop`]).
pub(super) fn is_dot(c: char) -> bool {
    is_full_stop(c)
}

/// A character of a domain label as typed: a letter or digit of any script, `-`, `_`, a combining
/// mark of the common blocks (so a Devanagari virama does not split a label), or a code point that
/// UTS-46 ignores (soft hyphen, zero-width characters, variation selectors), so that an invisible
/// character inside a name does not hide the name a browser would open. Not the Hangul fillers:
/// letters for Unicode, but blank, and UTS-46 ignores them.
pub(super) fn is_label_char(c: char) -> bool {
    if c.is_ascii() {
        return c.is_ascii_alphanumeric() || c == '-' || c == '_';
    }
    (c.is_alphanumeric() && !super::fold::is_hangul_filler(c)) || is_mark(c) || is_ignored(c)
}

pub(super) fn is_mark(c: char) -> bool {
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

/// A character that does not show, ignored inside a link: the list of
/// [`is_zero_width`](super::fold::is_zero_width), shared with the message matcher (review m1 of
/// the reader change).
pub(super) fn is_ignored(c: char) -> bool {
    super::fold::is_zero_width(c)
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

/// Chinese and Japanese punctuation, which ends a link: CJK Symbols and Punctuation U+3000–U+303F
/// and the full-width punctuation U+FF01–U+FF0F, U+FF1A–U+FF20, U+FF3B–U+FF40, U+FF5B–U+FF65.
/// Not the full stops `。` U+3002, `．` U+FF0E and `｡` U+FF61, which count as dots, nor the
/// letter-like marks of that block that [`is_spaceless`] counts as Han (`々〆〇`, the Hangzhou
/// numerals, the kana repeat marks and the like).
pub(super) fn is_cjk_punctuation(c: char) -> bool {
    matches!(c,
        '\u{3000}'..='\u{303F}'
        | '\u{FF01}'..='\u{FF0F}'
        | '\u{FF1A}'..='\u{FF20}'
        | '\u{FF3B}'..='\u{FF40}'
        | '\u{FF5B}'..='\u{FF65}')
        && !is_dot(c)
        && !is_spaceless(c)
        && use_in_name(c) != UseInName::Mapped
}

/// A letter or digit past ASCII that UTS-46 maps to something else than its own lower case (`①`,
/// `ﬁ`, `ｐ`): a sign to some readers, a letter to others.
pub(super) fn is_changed_letter(c: char) -> bool {
    if c.is_ascii() || is_spaceless(c) || is_mark(c) || is_ignored(c) {
        return false;
    }
    /// The answers for the first two planes, each found once (0: not yet).
    static KNOWN: [AtomicU8; 0x2_0000] = [const { AtomicU8::new(0) }; 0x2_0000];
    let find = || {
        let lower = c.to_lowercase();
        parse_host(&format!("a{c}b")).is_ok_and(|host| host.unicode != format!("a{lower}b"))
    };
    let known = usize::try_from(u32::from(c))
        .ok()
        .and_then(|at| KNOWN.get(at));
    let Some(known) = known else { return find() };
    match known.load(Ordering::Relaxed) {
        0 => {
            let changed = find();
            known.store(1 + u8::from(changed), Ordering::Relaxed);
            changed
        }
        answer => answer == 2,
    }
}

/// `。` U+3002 and `｡` U+FF61: sentence full stops of scripts written without spaces.
pub(super) fn is_ideographic_stop(c: char) -> bool {
    matches!(c, '\u{3002}' | '\u{FF61}')
}

/// A character of a script written without spaces between words: Han, Hiragana, Katakana,
/// Hangul, Bopomofo, Thai, Lao, Khmer, Myanmar (their blocks, marks included).
pub(super) fn is_spaceless(c: char) -> bool {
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
