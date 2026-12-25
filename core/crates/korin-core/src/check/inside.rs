// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
//! The addresses written inside a link (`https://a.example/r?u=https%3A%2F%2Fb.example%2F`): the site
//! that a share button, a login or a mail tracker may take the person to.
//!
//! - **Where.** After the first `/`, `?`, `#` or `\` of an `http` or `https` link, a value is what comes
//!   right after a `=`, up to the next `&` or `#`; what comes after a `/` or a `\`; the whole query; or
//!   the whole fragment. It is an address if, with its `%XX` read up to [`MAX_READ`] times, it starts with
//!   `http://` or `https://`, or, right after a `=`, with `//`. The blanks before it do not count, however
//!   many and however they are written (the `+` of a query is one); nor do the tabs and line breaks in it,
//!   and `\` is a `/`, as for a browser.
//! - **What is said of it: only its scheme and its host.** Where its path ends nobody can tell.
//! - **A sign after the name** (`https://b.example,x.c.example`, `https://b.example hola`) is a part of the
//!   host for a browser, and where the text around the address starts for who reads it. So both hosts are
//!   looked at: the one that a browser opens, if it may be a site ([`is_site`]), and the one that ends
//!   before the sign ([`up_to_a_sign`]).
//! - **It is a doubt** if those two are not the same; if the host changes with the times that the value is
//!   read (`https://b.example%2F@a.example`), since nobody knows how many times a site reads its own; if
//!   nobody can read the host that a browser would open; and if it has an escape that is still there after
//!   the last time. All the hosts found are given. One that no browser opens is nothing.
//! - A bare name (`?u=b.example`) is no address here, nor is one inside another that is itself encoded.

use super::clock::Clock;
use super::extract::{has_known_suffix, is_dot, leading_name_end};
use super::limits::CheckLimits;
use super::psl::PublicSuffixes;
use super::signals::cut;
use super::url::{
    HostKind, ParsedUrl, UrlError, decoded_host, escape_len, parse_host, parse_url, rejected_host,
};

/// Times that the `%XX` of a value are read.
const MAX_READ: usize = 3;
/// Values of one link that are read whole, at most: more is a doubt.
const MAX_VALUES: usize = 32;
/// Bytes of a value that are looked at to know if it starts as an address: `https://` with every
/// character escaped three times is 216.
const START_BYTES: usize = 256;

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
    /// Something in it could not be read, or was not.
    pub(crate) doubt: bool,
}

/// What is inside `link`, the item `item`: `None` if there is nothing.
pub(crate) fn inside(
    link: &str,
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
    };
    if !out.doubt {
        let mut values = 0;
        for (value, after_equals) in values_of(link) {
            if clock.step() {
                break;
            }
            let base = after_equals.then_some(if secure { "https" } else { "http" });
            let value = without_blanks(value);
            let start = cut(value, START_BYTES);
            if !readings(start).any(|text| address_of(&text, base).is_some()) {
                continue;
            }
            values += 1;
            if values > MAX_VALUES {
                out.doubt = true;
                break;
            }
            out.add(sites_of(value, base, psl, limits));
        }
    }
    (out.doubt || !out.found.is_empty()).then_some(out)
}

impl Inside {
    fn add(&mut self, sites: Sites) {
        self.doubt |= sites.doubt || sites.found.len() > 1;
        for url in sites.found {
            let is_said =
                |other: &ParsedUrl| is_same_place(other, &url) && (other.userinfo || !url.userinfo);
            if !self.found.iter().any(is_said) {
                self.found.push(url);
            }
        }
    }
}

/// What one value says, all the times it is read.
#[derive(Default)]
struct Sites {
    /// One address of each host and port.
    found: Vec<ParsedUrl>,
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

    /// Adds the host that a browser opens for `authority`, and the one that ends at the first sign that no
    /// host has. `is_escaped`: it has escapes, and it will be read again without them.
    fn read(
        &mut self,
        scheme: &str,
        authority: &str,
        is_escaped: bool,
        psl: Option<&PublicSuffixes>,
        limits: &CheckLimits,
    ) {
        let short = up_to_a_sign(authority);
        let has_sign = short.len() < authority.len();
        let whole = format!("{scheme}://{authority}");
        let opened = match parse_url(&whole, limits) {
            // `tienda` is a host in `https://tienda`, and may be none in `https://b.example @tienda` or in
            // `https://b.example%20@tienda`.
            Ok(url) => Some(url).filter(|url| is_site(url, psl) || !(has_sign || is_escaped)),
            // Signs that no name has, but it ends as a name: `https://b.example,x.c.example`.
            Err(UrlError::BadHost) => {
                self.doubt |= ends_as_a_name(authority);
                None
            }
            Err(UrlError::TooLong) => {
                self.doubt = true;
                None
            }
            Err(UrlError::Unparsable) => None,
        };
        // If a browser opens no site, this name is the only one, and its suffix may be newer than the list.
        let known = if opened.is_some() { psl } else { None };
        let written = has_sign.then(|| parse_url(&format!("{scheme}://{short}"), limits).ok());
        let written = written.flatten().filter(|url| is_site(url, known));
        let is_same = |url: &ParsedUrl| written.as_ref().is_some_and(|w| is_same_place(w, url));
        let opened = opened.filter(|url| !is_same(url));
        for url in opened.into_iter().chain(written) {
            self.push(url);
        }
    }
}

/// The sites that `value` says, each time it is read.
fn sites_of(
    value: &str,
    base: Option<&str>,
    psl: Option<&PublicSuffixes>,
    limits: &CheckLimits,
) -> Sites {
    let mut sites = Sites::default();
    for (times, text) in readings(value).enumerate() {
        let Some((scheme, authority)) = address_of(&text, base) else {
            continue;
        };
        let mut signs = authority.match_indices('%');
        let is_escaped =
            signs.any(|(at, _)| escape_len(authority.get(at..).unwrap_or("")).is_some());
        sites.doubt |= is_escaped && times == MAX_READ;
        sites.read(scheme, authority, is_escaped, psl, limits);
    }
    sites
}

/// The same host and the same port.
fn is_same_place(one: &ParsedUrl, other: &ParsedUrl) -> bool {
    one.host == other.host && one.port == other.port
}

/// `url` may be of a site: its host is an IP address or a name under a known suffix. With no list, a name
/// with a dot.
fn is_site(url: &ParsedUrl, psl: Option<&PublicSuffixes>) -> bool {
    url.host.as_ref().is_some_and(|host| {
        host.kind != HostKind::Domain
            || psl.map_or(host.ascii.contains('.'), |psl| {
                has_known_suffix(&host.ascii, psl)
            })
    })
}

/// The host of `authority`, which is no name, ends with a label that can be read: a browser may open it.
/// What a browser drops after it, a blank or a character that says nothing, does not count.
fn ends_as_a_name(authority: &str) -> bool {
    let host = authority.rsplit('@').next().unwrap_or_default();
    let host = host.split(':').next().unwrap_or_default();
    let host = host.trim_end_matches(|c| c <= ' ').replace(is_break, "");
    let host = decoded_host(&host);
    let is_dropped =
        |c: char| !is_dot(c) && parse_host(&format!("a{c}")).is_ok_and(|host| host.ascii == "a");
    rejected_host(host.trim_end_matches(is_dropped)).is_some()
}

/// `link` starts with `scheme`, in any letter case.
fn is_scheme(link: &str, scheme: &str) -> bool {
    let start = link.get(..scheme.len());
    start.is_some_and(|start| start.eq_ignore_ascii_case(scheme))
}

fn is_slash(c: char) -> bool {
    matches!(c, '/' | '\\')
}

/// The values of `link` that may be an address, and whether each is right after a `=`.
fn values_of(link: &str) -> impl Iterator<Item = (&str, bool)> {
    let after_scheme = link.split_once(':').map_or("", |(_, rest)| rest);
    let host = after_scheme.trim_start_matches(is_slash);
    let is_end = |c: char| is_slash(c) || matches!(c, '?' | '#');
    let rest = host.find(is_end).and_then(|at| host.get(at..));
    let rest = rest.unwrap_or_default();
    let fragment = rest.find('#').unwrap_or(rest.len());
    let query = rest.find('?').filter(|at| *at < fragment);
    // Where the value after the last `=` ends: looked for once for all the `=` before it.
    let mut end = 0;
    rest.char_indices().filter_map(move |(at, c)| {
        let value = rest.get(at + c.len_utf8()..)?;
        match c {
            '=' => {
                if end <= at {
                    end = value
                        .find(['&', '#'])
                        .map_or(rest.len(), |len| at + 1 + len);
                }
                Some((rest.get(at + 1..end)?, true))
            }
            '/' | '\\' => Some((value, false)),
            '?' if query == Some(at) => Some((value, false)),
            '#' if fragment == at => Some((value, false)),
            _ => None,
        }
    })
}

/// A blank at the start of a value. The `+` of a query is one.
fn is_blank(c: char) -> bool {
    c <= ' ' || c == '+'
}

/// What a browser drops from an address.
fn is_break(c: char) -> bool {
    matches!(c, '\t' | '\n' | '\r')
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

/// The scheme and the authority of `text` if it is an address: with its own scheme, or with `base` when
/// it starts with two slashes. The tabs and line breaks of the authority are still in it.
fn address_of<'a>(text: &'a str, base: Option<&'a str>) -> Option<(&'a str, &'a str)> {
    let own = ["https", "http"].into_iter().find_map(|scheme| {
        let rest = after_start(after_start(text, scheme)?, ":")?;
        Some((scheme, rest))
    });
    let (scheme, rest) = own.or_else(|| Some((base?, text)))?;
    let after = after_start(rest, "//")?;
    let authority = after.trim_start_matches(|c| is_slash(c) || is_break(c));
    let end = |c: char| is_slash(c) || matches!(c, '?' | '#');
    Some((scheme, authority.split(end).next().unwrap_or_default()))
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

/// `authority` up to the first sign that no host has: its user, its name and its port, without the signs
/// that end a sentence or a word (`b.example.`, `b.example_`). An `@` after a blank, or after one of the
/// signs that end a value, is of the text.
fn up_to_a_sign(authority: &str) -> &str {
    let is_end = |c: char| matches!(c, '&' | ';' | ',' | '+') || c.is_whitespace();
    let end = authority.find(is_end).unwrap_or(authority.len());
    let before = authority.get(..end).unwrap_or(authority);
    let host = before.rfind('@').map_or(0, |at| at + 1);
    let rest = before.get(host..).unwrap_or_default();
    let name = match rest.find(']').filter(|_| rest.starts_with('[')) {
        Some(at) => at + 1,
        None => leading_name_end(before, host, before.len()).saturating_sub(host),
    };
    let after = rest.get(name..).unwrap_or_default();
    let port = after.strip_prefix(':').map_or(0, |port| {
        port.find(|c: char| !c.is_ascii_digit())
            .unwrap_or(port.len())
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
