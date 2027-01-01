// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
//! The addresses written inside a link (`https://a.example/r?u=https%3A%2F%2Fb.example%2F`): the site
//! that a share button, a login or a mail tracker may take the person to.
//!
//! - **Where.** After the first `/`, `?`, `#` or `\` of an `http` or `https` link, in any place: with its `%XX`
//!   read up to [`MAX_READ`] times, `http://` or `https://` starts an address, and so does `//` right after a
//!   `=`. With one slash or none after the scheme it is one if it has a name under a known suffix. In a query, or
//!   after a `=` or a `&`, it ends at the next `&` or `#`. The blanks before it do not count, however
//!   many and however they are written (the `+` of a query is one); nor do the tabs and line breaks in it,
//!   and `\` is a `/`, as for a browser.
//! - **What is said of it: only its scheme and its host.** Where its path ends nobody can tell.
//! - **A sign after the name** (`https://b.example,x.c.example`) is a part of the host for a browser, and
//!   where the text around the address starts for who reads it (`https://b.example hola`). So both hosts are
//!   looked at: the one that a browser opens, if it may be a site ([`is_site`]), and the one that ends
//!   before the sign ([`up_to_a_sign`]). The address is read also up to its first blank ([`first_word`]), as who
//!   makes links of a text does.
//! - **Escaped more times** it is not read, and has no card: that there is one is a doubt ([`is_escaped_more`]).
//! - **It is a doubt** if those two are not the same; if the host changes with the times that the value is
//!   read (`https://b.example%2F@a.example`), since nobody knows how many times a site reads its own; if
//!   nobody can read the host that a browser would open; and if it has an escape that is still there after
//!   the last time. The site of a mail or of a mention in the text after the address
//!   (`https://b.example Pedidos: ana@c.example`) has its card and is no doubt ([`is_around`]). All the hosts
//!   found are given. One that the standard refuses is nothing, unless some browser may open it ([`may_open`]).
//! - **In a text**, where a link ends at a change of script and at some signs, an address that goes up to that
//!   end is read on up to the first blank, as who opens the whole text reads it
//!   (`…?u=https%3A%2F%2Fb.example中.a.example`). If that gives another host that may be a site, or one under a
//!   known suffix that nobody can read, it is a doubt, and the host that was cut has no clean card
//!   ([`Inside::cut`]). If not (`…b.example请看`), what follows is the text around the link, however long it is.
//! - **A tab or a line break** ends the link too, and a browser goes on over it. A mail, a telephone or a word is
//!   written in the next line like the rest of a name, so this is no doubt. But an address that goes up to the
//!   break has no clean card if the next line starts with a dot or a hyphen (`…b.example⏎.a.example`), or if its
//!   host is no whole name (`…b.exam⏎ple`).
//! - **Many of them.** The four worst ones are shown, and the level counts all. After the first [`MAX_VALUES`] of each
//!   kind the others are a doubt, and have a card if a danger list has the host that their start says ([`Inside::late`]).

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};

use super::clock::Clock;
use super::extract::{has_known_suffix, is_dot, is_ignored, is_mark, leading_name_end};
use super::limits::{CheckLimits, MAX_HOST_INPUT_BYTES};
use super::psl::PublicSuffixes;
use super::signals::cut;
use super::url::{
    Host, HostKind, ParsedUrl, RejectedHost, UrlError, decoded_host, escape_len, has_ipv6_shape,
    has_mapped_escape, parse_host, parse_url, rejected_host, with_mapped_escapes,
};

/// Times that the `%XX` of a value are read.
const MAX_READ: usize = 3;
/// Values of one link that are read whole, at most: the ones with two slashes after a sign of the link, and as many
/// of the others. More is a doubt, and then only a listed host counts ([`Inside::late`]).
const MAX_VALUES: usize = 32;
/// Bytes of a value that are looked at to know if it starts as an address: `https://` with every
/// character escaped three times is 216.
const START_BYTES: usize = 256;
/// Bytes that are enough to see that a value is no address, all its `%XX` read.
const DEEP_START_BYTES: usize = 32;

/// More bytes than an escape read up to [`MAX_READ`] times has before its last one is there: `%2%3%3`.
const ESCAPE_BYTES: usize = 8;

/// The addresses inside one link, cut to their hosts.
#[derive(Debug)]
pub(crate) struct Inside {
    /// The link itself, if it can be read.
    pub(crate) link: Option<ParsedUrl>,
    /// Its index among the items of a message.
    pub(crate) item: usize,
    /// The addresses, with their user and their port, in the order of the link. The same host and port
    /// once, unless only one has a user.
    pub(crate) found: Vec<ParsedUrl>,
    /// The addresses whose host the end of the link cuts in the text: they are a piece of another one, or may be
    /// one, so nothing good is said of them.
    pub(crate) cut: Vec<ParsedUrl>,
    /// The hosts that the start of each address after the first [`MAX_VALUES`] says: only a listed one counts.
    pub(crate) late: Vec<ParsedUrl>,
    /// The end of the link cuts one of its addresses.
    pub(crate) is_cut: bool,
    /// Something in it could not be read, or was not.
    pub(crate) doubt: bool,
}

/// What follows a link in its text.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct After<'a> {
    /// Up to the first blank, or up to a sign that ends a host however many times the value is read. Nothing if
    /// a blank ends the link.
    pub(crate) glued: &'a str,
    /// The line after it.
    pub(crate) next_line: NextLine,
}

/// The line right after a link that a tab or a line break ends.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum NextLine {
    /// There is none, or it starts with a blank.
    #[default]
    Nothing,
    /// It starts with a dot or a hyphen, so the name before may go on in it.
    GoesOn,
    /// It starts with anything else.
    Other,
}

/// What is inside `link`, the item `item`: `None` if there is nothing. `after` is what follows it in the text.
pub(crate) fn inside(
    link: &str,
    after: After,
    item: usize,
    psl: Option<&PublicSuffixes>,
    limits: &CheckLimits,
    clock: &mut Clock,
) -> Option<Inside> {
    let secure = is_scheme(link, "https:");
    if !secure && !is_scheme(link, "http:") {
        return None;
    }
    let parsed = parse_url(link, limits);
    let mut out = Inside {
        doubt: parsed == Err(UrlError::TooLong),
        link: parsed.ok(),
        item,
        found: Vec::new(),
        cut: Vec::new(),
        late: Vec::new(),
        is_cut: false,
    };
    let reader = Reader {
        psl,
        limits: *limits,
        is_glued: false,
        is_start: false,
        is_late: false,
    };
    let read_on = (!after.glued.is_empty()).then(|| format!("{link}{}", after.glued));
    if !out.doubt {
        // The ones with two slashes after a sign of the link, and the others.
        let (mut signs, mut others) = (0, 0);
        let mut late = HashSet::new();
        // Where the last address starts: it is there once.
        let mut last = None;
        // Where the last blanks end: an escape of one of them starts the same value again.
        let mut after_blanks = 0;
        // The values of the link start at the same places in the longer one, in the same order.
        let mut read_on = read_on.iter().flat_map(|link| values_of(link));
        for Value {
            text: value,
            at,
            after_equals,
            in_query,
            is_in_text,
        } in values_of(link)
        {
            let longer = read_on.next();
            if clock.step() {
                break;
            }
            if at < after_blanks {
                continue;
            }
            let longer = longer.map(|longer| without_blanks(longer.text));
            let base = after_equals.then_some(if secure { "https" } else { "http" });
            let at = at + value.len();
            let value = without_blanks(value);
            let at = at - value.len();
            after_blanks = at;
            let start = cut(value, START_BYTES);
            if last == Some(at) || !may_start(value) {
                continue;
            }
            // Whether it is a short one each time that it is an address.
            let mut is_short = None;
            for text in readings(start) {
                if let Some(address) = address_of(&text, base) {
                    is_short = Some(address.is_short);
                }
                if is_short == Some(false) {
                    break;
                }
            }
            let Some(is_short) = is_short else {
                out.doubt |= !out.doubt && is_escaped_more(value, base, &reader);
                continue;
            };
            last = Some(at);
            let longer = longer.filter(|longer| longer.len() > value.len());
            let values = if is_in_text || is_short {
                &mut others
            } else {
                &mut signs
            };
            *values += 1;
            if *values > MAX_VALUES {
                out.doubt = true;
                // The start of both is the same one if it does not get to the end of the link.
                let longer = longer.filter(|_| start.len() == value.len());
                let longer = longer.map(|longer| (longer, reader.glued()));
                let is_late = true;
                for (text, reader) in [(value, reader)].into_iter().chain(longer) {
                    let start = cut(text, START_BYTES);
                    let is_start = start.len() < text.len();
                    let sites = sites_of(
                        start,
                        base,
                        in_query,
                        &Reader {
                            is_start,
                            is_late,
                            ..reader
                        },
                    );
                    let found = sites.found.into_iter().chain(sites.around);
                    out.late.extend(found.filter(|url| {
                        late.insert(url.host.as_ref().map(|host| host.ascii.clone()))
                    }));
                }
                continue;
            }
            let sites = sites_of(value, base, in_query, &reader);
            match longer.map(|longer| sites_of(longer, base, in_query, &reader.glued())) {
                Some(longer) if longer.are_of_another(&sites, psl) => out.add_cut(sites, longer),
                _ if after.next_line != NextLine::Nothing && is_open(link, value, base) => {
                    out.add_up_to_a_break(sites, after.next_line, psl);
                }
                _ => out.add(sites),
            }
        }
    }
    (out.doubt || !out.found.is_empty() || !out.cut.is_empty()).then_some(out)
}

impl Inside {
    fn add(&mut self, sites: Sites) {
        self.doubt |= sites.doubt || sites.found.len() > 1;
        let around = sites.around.into_iter().map(|url| ParsedUrl {
            userinfo: false,
            ..url
        });
        for url in sites.found.into_iter().chain(around) {
            let is_said =
                |other: &ParsedUrl| is_same_place(other, &url) && (other.userinfo || !url.userinfo);
            if !self.found.iter().any(is_said) {
                self.found.push(url);
            }
        }
    }

    /// Adds `longer`, what a value says with the text after the link, which is not what it says without it
    /// (`sites`).
    fn add_cut(&mut self, sites: Sites, longer: Sites) {
        self.doubt = true;
        self.is_cut = true;
        let pieces = sites.found.into_iter().chain(sites.around);
        self.cut
            .extend(pieces.filter(|url| !longer.has_host_of(url)));
        self.add(longer);
    }

    /// Adds `sites`, of an address that goes up to a break of the text, with `next` after it. A piece of a name is
    /// no doubt there, and nothing good is said of it.
    fn add_up_to_a_break(
        &mut self,
        mut sites: Sites,
        next: NextLine,
        psl: Option<&PublicSuffixes>,
    ) {
        self.doubt |= sites.found.len() > 1;
        // Nobody knows if the name around the address ends here.
        self.doubt |= next == NextLine::GoesOn && !sites.around.is_empty();
        let is_piece = |url: &mut ParsedUrl| next == NextLine::GoesOn || !is_site(url, psl);
        let mut pieces: Vec<ParsedUrl> = sites.found.extract_if(.., is_piece).collect();
        pieces.extend(sites.around.extract_if(.., is_piece));
        self.is_cut |= !pieces.is_empty();
        self.cut.extend(pieces);
        self.add(sites);
    }
}

/// The host of the address that `value` is goes up to the end of `link`, all the times that it is read.
fn is_open(link: &str, value: &str, base: Option<&str>) -> bool {
    let ends_there = |text: String| {
        let longer = format!("{text}x");
        let len = |text| address_of(text, base).map(|address| address.authority.len());
        len(&text) < len(&longer) || len(&text).is_none()
    };
    link.ends_with(value) && readings(value).all(ends_there)
}

/// How an address is read.
#[derive(Clone, Copy)]
struct Reader<'a> {
    psl: Option<&'a PublicSuffixes>,
    limits: CheckLimits,
    /// It goes on with what is glued to the link in a text, which may be any text, and long.
    is_glued: bool,
    /// Only the start of it is there, so a host that goes up to the end of the text may be a piece of another one.
    is_start: bool,
    /// Only its hosts are looked at, and not its doubts ([`Inside::late`]).
    is_late: bool,
}

impl Reader<'_> {
    /// The same one for an address that goes on after the link. A long text around it is no long address:
    /// only its host has a limit.
    fn glued(&self) -> Self {
        Reader {
            limits: CheckLimits {
                link_bytes: usize::MAX,
                ..self.limits
            },
            is_glued: true,
            ..*self
        }
    }

    /// A site may be at `name`, the end of a host that nobody can read, or under it. In what is glued to a
    /// link two words with a full stop are no name.
    fn is_end_of_a_site(&self, name: &str) -> bool {
        !self.is_glued
            || self
                .psl
                .is_none_or(|psl| has_known_suffix(&format!("a.{name}"), psl))
    }
}

/// What one value says, all the times it is read.
#[derive(Default)]
struct Sites {
    /// One address of each host and port.
    found: Vec<ParsedUrl>,
    /// The ones of the text around the address, each time that they are read: who opens the value goes there, and
    /// nobody hides it ([`is_around`]).
    around: Vec<ParsedUrl>,
    /// Something in it could not be read.
    doubt: bool,
}

impl Sites {
    /// Adds `url`. Of two of the same place the one with no user stays: the other one was read with the
    /// text around the address (`https://b.example%20hola@b.example`).
    fn push(&mut self, url: ParsedUrl) {
        match self
            .found
            .iter_mut()
            .find(|other| is_same_place(other, &url))
        {
            Some(other) if other.userinfo => *other = url,
            Some(_) => {}
            None => self.found.push(url),
        }
    }

    /// One of them has the host of `url`.
    fn has_host_of(&self, url: &ParsedUrl) -> bool {
        let mut all = self.found.iter().chain(&self.around);
        all.any(|other| other.host == url.host)
    }

    /// They have a host that may be a site and is not in `sites`, or a doubt that is not there.
    fn are_of_another(&self, sites: &Sites, psl: Option<&PublicSuffixes>) -> bool {
        let mut found = self.found.iter().chain(&self.around);
        (self.doubt && !sites.doubt)
            || found.any(|url| is_site(url, psl) && !sites.has_host_of(url))
    }

    /// Adds the host that a browser opens for `authority`, and the one that ends at the first sign that no
    /// host has. `is_text`: it has escapes that may be of the text around it, and it will be read again
    /// without them. `is_around`: the address that a start of `authority` is, is of the text ([`is_around`]).
    fn read(
        &mut self,
        scheme: &str,
        authority: &str,
        is_text: bool,
        is_around: impl Fn(&str) -> bool,
        reader: &Reader,
    ) {
        let psl = reader.psl;
        let parse = |authority: &str| parse_url(&format!("{scheme}://{authority}"), &reader.limits);
        let short = up_to_a_sign(authority);
        let has_sign = short.len() < authority.len();
        let mut rejected = None;
        let opened = match parse(authority) {
            // `tienda` is a host in `https://tienda`, and may be none in `https://b.example @tienda` or in
            // `https://b.example%20@tienda`.
            Ok(url) => Some(url).filter(|url| is_site(url, psl) || !(has_sign || is_text)),
            Err(error) => {
                rejected = Some(error);
                None
            }
        };
        // If a browser opens no site, this name is the only one, and its suffix may be newer than the list.
        let known = if opened.is_some() { psl } else { None };
        let mut written = None;
        if has_sign {
            // An emoji ends a name, or is a part of it: `https://i❤.example hola`.
            let texts = [short, up_to_a_blank(authority)];
            let read = texts.map(|text| (text, parse(text)));
            written = read.iter().find_map(|(text, url)| {
                let url = url.as_ref().ok().filter(|url| is_site(url, known))?;
                Some((*text, url.clone()))
            });
            // The text says a name, and nobody can read it: `https://xn--a.example hola`.
            self.doubt |= written.is_none()
                && read.iter().any(|(text, url)| {
                    let error = url.as_ref().err();
                    error.is_some_and(|error| may_open(text, *error, false, reader))
                });
        }
        // `https://[::1]:80)` is told by its card, and `https://[::1] @[::01.2.3.4]` is not.
        let is_told = written.as_ref().is_some_and(|(text, url)| {
            let host = url.host.as_ref();
            let after = authority.get(text.len()..).unwrap_or_default();
            host.is_some_and(|host| matches!(host.kind, HostKind::Ipv6(_))) && !after.contains('@')
        });
        self.doubt |= !is_told
            && rejected.is_some_and(|error| may_open(authority, error, written.is_some(), reader));
        let is_same = |url: &ParsedUrl| {
            let written = written.as_ref();
            written.is_some_and(|(_, w)| is_same_place(w, url))
        };
        let opened = opened.filter(|url| !is_same(url));
        let opened = opened.map(|url| (authority, url));
        for (text, url) in opened.into_iter().chain(written) {
            if is_around(text) {
                self.around.push(url);
            } else {
                self.push(url);
            }
        }
    }

    /// The ones around that are not found in another way too, once.
    fn settle(&mut self) {
        let mut around: Vec<ParsedUrl> = Vec::new();
        for url in self.around.drain(..) {
            let mut said = self.found.iter().chain(&around);
            if !said.any(|other| is_same_place(other, &url)) {
                around.push(url);
            }
        }
        self.around = around;
    }
}

/// The host after the last `@` of `text` is of the text around another address
/// (`https://b.example Pedidos: ana@c.example`), and what is before it hides nothing: it starts with a site, and
/// then come a blank and a word. That host is a name under a known suffix, with no port: blanks at its end and one
/// colon before them are of the text. `read` gives what is before the `@` with its escapes read.
fn is_around(text: &str, read: impl Fn(&str) -> String, reader: &Reader) -> bool {
    let Some((user, name)) = text.rsplit_once('@') else {
        return false;
    };
    // A blank or a colon may end it before a sign: `ana@c.example #ofertas`, `ana@c.example:`.
    let name = name.replace(is_break, "");
    let name = name.trim_end();
    let name = name.strip_suffix(':').unwrap_or(name);
    let is_name = !name.contains(':')
        && parse_host(name).is_ok_and(|host| {
            let is_known = |psl| has_known_suffix(&host.ascii, psl);
            host.kind == HostKind::Domain && reader.psl.is_some_and(is_known)
        });
    if !is_name {
        return false;
    }
    let user = read(user);
    let address = user.split(is_end).next().unwrap_or_default();
    let mut texts = [up_to_a_sign(address), up_to_a_blank(address)].into_iter();
    let is_a_site = |text: &&str| {
        let url = parse_url(&format!("https://{text}"), &reader.limits);
        url.is_ok_and(|url| is_site(&url, reader.psl))
    };
    let after = |text: &str| user.get(text.len()..)?.split_once(char::is_whitespace);
    let words = texts.find(is_a_site).and_then(after);
    words.is_some_and(|(_, words)| words.contains(char::is_alphanumeric))
}

/// `text`, with a blank for each `+` if it is in a query.
fn in_blanks(text: &str, in_query: bool) -> Cow<'_, str> {
    if in_query {
        text.replace('+', " ").into()
    } else {
        text.into()
    }
}

/// `text` with its escapes read `times` times. In a query each `+` that is there before one of them is a blank.
fn read_with_blanks(text: &str, times: usize, in_query: bool) -> String {
    let read = |text: &String| {
        let is_escaped = text.contains('%');
        is_escaped.then(|| decoded_host(&in_blanks(text, in_query)))
    };
    let all = std::iter::successors(Some(text.to_string()), read);
    all.take(times + 1).last().unwrap_or_default()
}

/// The sites that `value` says, each time it is read.
fn sites_of(value: &str, base: Option<&str>, in_query: bool, reader: &Reader) -> Sites {
    let mut sites = Sites::default();
    let mut texts: Vec<String> = readings(value).collect();
    if reader.is_late {
        // With nothing more to read it says the same hosts again.
        texts.dedup();
    }
    for (times, text) in texts.into_iter().enumerate() {
        let Some(Address {
            scheme,
            authority,
            is_short,
            is_open,
        }) = address_of(&text, base)
        else {
            continue;
        };
        // A host that the cut ends is none, unless it ends before, at a blank of the text.
        let authority = if reader.is_start && is_open {
            let short = up_to_a_blank(authority);
            if short.len() == authority.len() {
                continue;
            }
            short
        } else {
            authority
        };
        if is_short && !has_a_known_name(scheme, authority, reader) {
            // Somebody may go on reading it, and find the name.
            let (more, _) = read_to_the_end(authority, START_BYTES);
            let is_more = times == MAX_READ && more != authority;
            sites.doubt |= is_more && has_a_known_name(scheme, &more, reader);
            continue;
        }
        // A host that is too long is no doubt there, and one that a browser makes short is.
        let is_long = reader.is_glued && authority.len() > MAX_HOST_INPUT_BYTES;
        let short = is_long.then(|| without_dropped(authority));
        let authority = short.as_deref().unwrap_or(authority);
        // `authority` with its blanks, so of the same length.
        let with_blanks = |in_query: bool| {
            let text = read_with_blanks(&in_blanks(value, in_query), times, in_query);
            let address = address_of(text.trim_start_matches(is_blank), base);
            let blanks = address.map_or("", |address| address.authority);
            if is_long {
                without_dropped(blanks)
            } else {
                blanks.to_string()
            }
        };
        // The blanks at its end are no part of the host, and a `+` may be one also in a fragment, if a page reads it as
        // a query: `https://b.example @c.example+`. With no `@` it is read with them, and below also without them.
        let authority = if authority.contains('@') {
            authority.trim_end_matches(is_blank)
        } else {
            authority
        };
        let mut signs = authority.match_indices('%');
        let is_escaped =
            signs.any(|(at, _)| escape_len(authority.get(at..).unwrap_or("")).is_some());
        sites.doubt |= is_escaped && times == MAX_READ;
        // An escaped `/` before the `@` is no text around an address: `https://b.example%2F@c.example`. After a
        // blank it is: `https://b.example%20%23hola%20@tienda`.
        let read = decoded_host(authority);
        let user = read.rsplit_once('@').map_or("", |(user, _)| user);
        let is_text = is_escaped
            && (user.contains(char::is_whitespace) || !read.contains(['/', '\\', '?', '#']));
        let blanks = authority.contains('@').then(|| with_blanks(in_query));
        let read_user = |user: &str| {
            let user = blanks.as_deref().and_then(|text| text.get(..user.len()));
            read_with_blanks(user.unwrap_or_default(), MAX_READ - times, in_query)
        };
        let is_around = |text: &str| is_around(text, read_user, reader);
        sites.read(scheme, authority, is_text, is_around, reader);
        if !authority.contains('@')
            && authority.ends_with(is_blank)
            && let Some(short) = without_end_blanks(scheme, authority, &with_blanks(true), reader)
        {
            sites.read(scheme, short, is_text, |_| false, reader);
        }
        // Who makes links of a text ends one at the first blank, and leaves out the signs after the name:
        // `https://b.example👟.c.example! hola`.
        let first = first_word(authority);
        if first.len() < authority.len() && may_open_a_site(scheme, first, reader) {
            sites.read(scheme, first, is_text, is_around, reader);
        }
    }
    sites.settle();
    sites
}

/// The same host and the same port.
fn is_same_place(one: &ParsedUrl, other: &ParsedUrl) -> bool {
    one.host == other.host && one.port == other.port
}

/// `url` may be of a site: its host is an IP address or a name under a known suffix. With no list, a name
/// with a dot.
fn is_site(url: &ParsedUrl, psl: Option<&PublicSuffixes>) -> bool {
    url.host
        .as_ref()
        .is_some_and(|host| is_site_host(host, psl))
}

/// [`is_site`] for the host.
fn is_site_host(host: &Host, psl: Option<&PublicSuffixes>) -> bool {
    host.kind != HostKind::Domain
        || psl.map_or(host.ascii.contains('.'), |psl| {
            has_known_suffix(&host.ascii, psl)
        })
}

/// A browser may open a site for `authority`, which [`parse_url`] rejects with `error`. `has_name`: it is
/// known that a name is written in it.
fn may_open(authority: &str, error: UrlError, has_name: bool, reader: &Reader) -> bool {
    if error == UrlError::TooLong {
        return !reader.is_glued;
    }
    let host_port = authority.rsplit('@').next().unwrap_or_default();
    let host_port = host_port.replace(is_break, "");
    if has_ipv6_shape(&host_port) {
        return true;
    }
    let written = host_port.split(':').next().unwrap_or_default();
    let written = written.trim_end_matches(|c| c <= ' ');
    let host = decoded_host(written);
    let is_refused = error == UrlError::Unparsable;
    // Another name for Chromium. A blank stays in its host, and nobody can have that one.
    if is_refused && !host.contains(char::is_whitespace) && has_mapped_escape(written) {
        // `…全场50％30日`: what is glued has to end as a site too.
        let read = with_mapped_escapes(&host).map(|read| decoded_host(&read));
        let read = read.unwrap_or_default();
        return !reader.is_glued
            || parse_host(&read).is_ok_and(|host| is_site_host(&host, reader.psl))
            || name_at_the_end(&read).is_some_and(|name| reader.is_end_of_a_site(&name));
    }
    if is_refused && !is_refused_name(&host) {
        return false;
    }
    let is_marked = is_refused && has_marked_sign(&host);
    // An address or nothing, whatever letters are before it: `https://b.example+mañana+12.09.2026`.
    if !is_marked && ends_in_a_number(&host) {
        return false;
    }
    let whole = host.strip_suffix(is_dot).unwrap_or(&host);
    // Nobody can have a name with a sign right under a suffix: `https://b.example+a+las+8+p.m.`.
    name_at_the_end(&host).is_some_and(|name| {
        let is_name = is_marked || (is_refused && up_to_a_sign(&host) == whole);
        reader.is_end_of_a_site(&name) && (!has_name || name.contains('.') || is_name)
    })
}

/// The labels at the end of `host`, which is no name, that can be read. A character that says nothing after
/// them does not count: a browser drops it.
fn name_at_the_end(host: &str) -> Option<String> {
    match rejected_host(host.trim_end_matches(is_dropped))? {
        RejectedHost::Whole(host) => Some(host.ascii),
        RejectedHost::Tail(name) => Some(name),
    }
}

/// A browser drops `c` from a host.
fn is_dropped(c: char) -> bool {
    !is_dot(c) && parse_host(&format!("a{c}")).is_ok_and(|host| host.ascii == "a")
}

/// `authority` without the characters that a browser drops from a host.
fn without_dropped(authority: &str) -> String {
    let mut known = HashMap::new();
    let mut is_dropped =
        |c: char| !c.is_ascii() && *known.entry(c).or_insert_with(|| is_dropped(c));
    authority.chars().filter(|c| !is_dropped(*c)).collect()
}

/// The standard refuses `host` for its letters, and not for a sign that no host has. Some browsers open it:
/// one that does not look into an `xn--` label opens `xn--a.b.example`.
fn is_refused_name(host: &str) -> bool {
    if host.is_ascii() && !host.to_ascii_lowercase().contains("xn--") {
        return false;
    }
    let is_sign = |c: char| c.is_whitespace() || c.is_control() || "%#/<>?@[\\]^|".contains(c);
    if signs_of(host).any(|(c, is_marked)| is_sign(c) && !is_marked) {
        return false;
    }
    parse_host(host).is_err()
}

/// Each character of `host` that a browser does not drop, and whether it may be another sign, under a
/// combining mark: `a|\u{301}b.example`.
fn signs_of(host: &str) -> impl Iterator<Item = (char, bool)> {
    let mut chars = host.chars().filter(|c| !is_ignored(*c)).peekable();
    std::iter::from_fn(move || {
        let c = chars.next()?;
        let is_marked =
            matches!(c, '|' | '^' | '<' | '>') && chars.peek().is_some_and(|c| is_mark(*c));
        Some((c, is_marked))
    })
}

/// `host` has a sign under a combining mark. Nobody writes that.
fn has_marked_sign(host: &str) -> bool {
    signs_of(host).any(|(_, is_marked)| is_marked)
}

/// The last label of `host`, without one dot after it, is a number as the standard has it: digits, or `0x`
/// and hexadecimal ones.
fn ends_in_a_number(host: &str) -> bool {
    let host = host.strip_suffix(is_dot).unwrap_or(host);
    let last = host.rsplit(is_dot).next().unwrap_or_default();
    let code = last.strip_prefix("0x").or_else(|| last.strip_prefix("0X"));
    let is_digits = !last.is_empty() && last.chars().all(|c| c.is_ascii_digit());
    is_digits || code.is_some_and(|code| code.chars().all(|c| c.is_ascii_hexdigit()))
}

/// `link` starts with `scheme`, in any letter case.
fn is_scheme(link: &str, scheme: &str) -> bool {
    let start = link.get(..scheme.len());
    start.is_some_and(|start| start.eq_ignore_ascii_case(scheme))
}

fn is_slash(c: char) -> bool {
    matches!(c, '/' | '\\')
}

/// What ends the host of an address.
fn is_end(c: char) -> bool {
    is_slash(c) || matches!(c, '?' | '#')
}

/// What may be an address in a link.
struct Value<'a> {
    text: &'a str,
    /// Where it starts, after the host of the link.
    at: usize,
    /// It is right after a `=`.
    after_equals: bool,
    /// It starts in the query, where a `+` is a blank.
    in_query: bool,
    /// It starts where a scheme may be, and not after a sign of the link.
    is_in_text: bool,
}

/// The values of `link` that may be an address: what is after a sign of the link, and each place where the `h` of a
/// scheme may be, as it is or escaped. In the order of the link, and what is in the same place goes together.
fn values_of(link: &str) -> impl Iterator<Item = Value<'_>> {
    let after_scheme = link.split_once(':').map_or("", |(_, rest)| rest);
    let host = after_scheme.trim_start_matches(is_slash);
    let rest = host.find(is_end).and_then(|at| host.get(at..));
    let rest = rest.unwrap_or_default();
    let fragment = rest.find('#').unwrap_or(rest.len());
    let query = rest.find('?').filter(|at| *at < fragment);
    // Where the value after the last `=` ends: looked for once for all that is before it.
    let mut end = 0;
    let mut end_after = move |at: usize| {
        if end <= at {
            let after = rest.get(at + 1..).unwrap_or_default();
            end = after
                .find(['&', '#'])
                .map_or(rest.len(), |len| at + 1 + len);
        }
        end
    };
    // The path, the query or the fragment has a `=` or a `&` before.
    let mut is_in_pairs = false;
    rest.char_indices().filter_map(move |(at, c)| {
        let in_query = at < fragment && query.is_some_and(|query| query <= at);
        let value = rest.get(at + c.len_utf8()..)?;
        is_in_pairs = match c {
            '=' | '&' => true,
            '?' | '#' => false,
            _ => is_in_pairs,
        };
        let mut start = at + c.len_utf8();
        let (text, after_equals) = match c {
            '=' => (rest.get(at + 1..end_after(at))?, true),
            'h' | 'H' | '%' => {
                start = at;
                let end = if in_query || is_in_pairs {
                    end_after(at)
                } else {
                    rest.len()
                };
                (rest.get(at..end)?, false)
            }
            '/' | '\\' => (value, false),
            '?' if query == Some(at) => (value, false),
            '#' if fragment == at => (value, false),
            _ => return None,
        };
        Some(Value {
            text,
            at: start,
            after_equals,
            in_query,
            is_in_text: start == at,
        })
    })
}

/// A blank at the start of a value, or at the end of its host. The `+` of a query is one.
fn is_blank(c: char) -> bool {
    c <= ' ' || c == '+'
}

/// What a browser drops from an address.
fn is_break(c: char) -> bool {
    matches!(c, '\t' | '\n' | '\r')
}

/// `authority`, which has no user, without the blanks at its end, if a site may open there. With another blank in the
/// host nobody opens it: it is all the text of who shares. Nor if it can be read and is no site: `https://tienda+`.
/// `blanks` is `authority` with a blank for each `+` that may be one, and not for a `%2B` that has been read.
fn without_end_blanks<'a>(
    scheme: &str,
    authority: &'a str,
    blanks: &str,
    reader: &Reader,
) -> Option<&'a str> {
    let short = authority.trim_end_matches(is_blank);
    let host = blanks.get(..short.len()).unwrap_or_default();
    let is_of_the_text = host.contains(|c| c <= ' ' && !is_break(c));
    (!is_of_the_text && may_open_a_site(scheme, short, reader)).then_some(short)
}

/// `authority` up to its first blank, without the signs at its end that no name has there.
fn first_word(authority: &str) -> &str {
    let end = authority.find(|c: char| c.is_whitespace() || c == '+');
    let word = end.map_or(authority, |end| authority.get(..end).unwrap_or(authority));
    let is_sign = |c: char| c.is_ascii_punctuation() && !matches!(c, '.' | '-' | '_' | ']');
    word.trim_end_matches(is_sign)
}

/// `authority` says a site, or cannot be read.
fn may_open_a_site(scheme: &str, authority: &str, reader: &Reader) -> bool {
    let url = parse_url(&format!("{scheme}://{authority}"), &reader.limits);
    url.map_or(true, |url| is_site(&url, reader.psl))
}

/// `value` without the blanks before it, however many, escaped up to [`MAX_READ`] times.
fn without_blanks(value: &str) -> &str {
    let mut rest = value;
    while let Some(after) = after_blank(rest) {
        rest = after;
    }
    rest
}

/// What comes after the blank that starts `text`, if one does: as it is, or as `%20`, `%2520`…
fn after_blank(text: &str) -> Option<&str> {
    if let Some(after) = text.strip_prefix(is_blank) {
        return Some(after);
    }
    let mut code = text.strip_prefix('%')?;
    for _ in 1..MAX_READ {
        code = code.strip_prefix("25").unwrap_or(code);
    }
    let (digits, after) = code.split_at_checked(2)?;
    // One that is no escape is still a `%`.
    let read = decoded_host(&format!("%{digits}"));
    read.starts_with(is_blank).then_some(after)
}

/// `text`, and what it says each time its `%XX` are read, without the blanks before it.
fn readings(text: &str) -> impl Iterator<Item = String> {
    let read = |text: &String| text.contains('%').then(|| decoded_host(text));
    let all = std::iter::successors(Some(text.to_string()), read).take(MAX_READ + 1);
    all.map(|text| text.trim_start_matches(is_blank).to_string())
}

/// `value` may start as an address, all its `%XX` read. Most are none from their first letters.
fn may_start(value: &str) -> bool {
    let (text, _) = read_to_the_end(value, DEEP_START_BYTES);
    // Where it is cut, an escape may have only a piece there.
    let is_cut = text.len() >= DEEP_START_BYTES;
    let text = cut(&text, text.len() - if is_cut { ESCAPE_BYTES } else { 0 });
    let mut text = text.chars().filter(|c| !is_break(*c)).peekable();
    text.peek().is_some_and(|c| is_slash(*c))
        || text
            .zip("http".chars())
            .all(|(c, sign)| c.eq_ignore_ascii_case(&sign))
}

/// `value`, which is no address in the times that it is read ([`MAX_READ`]), is one if somebody goes on.
fn is_escaped_more(value: &str, base: Option<&str>, reader: &Reader) -> bool {
    let is_address = |len: usize| {
        let (text, has_blanks) = read_to_the_end(value, len);
        // One with its own scheme has its own place in the link, after the blanks.
        let base = base.filter(|_| !has_blanks || text.starts_with(is_slash));
        if has_blanks && base.is_none() {
            return None;
        }
        address_of(&text, base).map(|address| {
            let name = address.authority;
            let is_one = !address.is_short || has_a_known_name(address.scheme, name, reader);
            !name.is_empty() && is_one
        })
    };
    // Most values are none from their first letters.
    is_address(DEEP_START_BYTES).is_some() && is_address(START_BYTES) == Some(true)
}

/// The first `len` bytes, about, of `text` with its `%XX` read as many times as there are, without the blanks before
/// them, and whether there is one. One pass: an escape may give the sign or a digit of another one.
fn read_to_the_end(text: &str, len: usize) -> (String, bool) {
    let mut has_blanks = false;
    let mut out: Vec<u8> = Vec::new();
    for byte in text.bytes() {
        out.push(byte);
        while let Some((rest, [b'%', high, low])) = out.split_last_chunk() {
            let digit = |byte: u8| char::from(byte).to_digit(16);
            let Some((high, low)) = digit(*high).zip(digit(*low)) else {
                break;
            };
            let Ok(read) = u8::try_from(high * 16 + low) else {
                break;
            };
            let rest = rest.len();
            out.truncate(rest);
            out.push(read);
        }
        if matches!(out.as_slice(), [first] if is_blank(char::from(*first))) {
            out.clear();
            has_blanks = true;
        }
        if out.len() >= len {
            break;
        }
    }
    (String::from_utf8_lossy(&out).into_owned(), has_blanks)
}

/// The start of an address.
struct Address<'a> {
    scheme: &'a str,
    /// The tabs and line breaks of it are still there.
    authority: &'a str,
    /// It has one slash or none after its scheme. A browser reads it the same, and a text may have it.
    is_short: bool,
    /// Nothing ends the authority.
    is_open: bool,
}

/// What `text` is if it is an address: with its own scheme, or with `base` when it starts with two slashes.
fn address_of<'a>(text: &'a str, base: Option<&'a str>) -> Option<Address<'a>> {
    let own = ["https", "http"].into_iter().find_map(|scheme| {
        let rest = after_start(after_start(text, scheme)?, ":")?;
        Some((scheme, rest))
    });
    let (scheme, rest) = own.or_else(|| Some((base?, text)))?;
    let after = after_start(rest, "//");
    let is_short = after.is_none();
    let after = after.or_else(|| own.map(|(_, rest)| rest))?;
    let authority = after.trim_start_matches(|c| is_slash(c) || is_break(c));
    let end = authority.find(is_end);
    Some(Address {
        scheme,
        authority: end.map_or(authority, |end| authority.get(..end).unwrap_or(authority)),
        is_short,
        is_open: end.is_none(),
    })
}

/// `authority` has a name under a known suffix, for a browser or for who reads the text.
fn has_a_known_name(scheme: &str, authority: &str, reader: &Reader) -> bool {
    let authority = authority.trim_end_matches(is_blank);
    let texts = [authority, up_to_a_sign(authority), first_word(authority)];
    texts.into_iter().any(|text| {
        let url = parse_url(&format!("{scheme}://{text}"), &reader.limits);
        let is_name = |host: &Host| host.kind == HostKind::Domain;
        url.is_ok_and(|url| url.host.as_ref().is_some_and(is_name) && is_site(&url, reader.psl))
    })
}

/// What comes after `start` in `text`, if it starts with it for a browser: in any letter case, with `\` as
/// `/`, and with tabs and line breaks anywhere.
fn after_start<'a>(text: &'a str, start: &str) -> Option<&'a str> {
    start.chars().try_fold(text, |text, sign| {
        let mut rest = text.trim_start_matches(is_break).chars();
        let c = rest.next()?;
        let is_sign = c.eq_ignore_ascii_case(&sign) || (sign == '/' && is_slash(c));
        is_sign.then_some(rest.as_str())
    })
}

/// `authority` up to the first blank, or to the first of the signs that end a value.
fn up_to_a_blank(authority: &str) -> &str {
    let is_end = |c: char| matches!(c, '&' | ';' | ',' | '+') || c.is_whitespace();
    let end = authority.find(is_end).unwrap_or(authority.len());
    authority.get(..end).unwrap_or(authority)
}

/// `authority` up to the first sign that no host has: its user, its name and its port, without the signs
/// that end a sentence or a word (`b.example.`, `b.example_`). An `@` after a blank, or after one of the
/// signs that end a value, is of the text.
fn up_to_a_sign(authority: &str) -> &str {
    let before = up_to_a_blank(authority);
    let host = before.rfind('@').map_or(0, |at| at + 1);
    let rest = before.get(host..).unwrap_or_default();
    let name = match rest.find(']').filter(|_| rest.starts_with('[')) {
        Some(at) => at + 1,
        None => leading_name_end(before, host, before.len()).saturating_sub(host),
    };
    let after = rest.get(name..).unwrap_or_default();
    let port = after.strip_prefix(':').map_or(0, |port| {
        let rest = port.trim_start_matches(|c: char| c.is_ascii_digit());
        // An hour or an offer is no port: `https://b.example:13:30`, `https://b.example:2x1`.
        let glued = rest.strip_prefix(':').unwrap_or(rest);
        if glued.starts_with(char::is_alphanumeric) {
            0
        } else {
            port.len() - rest.len()
        }
    });
    if port > 0 {
        return before.get(..host + name + 1 + port).unwrap_or(before);
    }
    let short = before.get(..host + name).unwrap_or(before);
    short.trim_end_matches(|c| is_dot(c) || matches!(c, '-' | '_'))
}

#[cfg(test)]
#[path = "inside_tests.rs"]
mod tests;
