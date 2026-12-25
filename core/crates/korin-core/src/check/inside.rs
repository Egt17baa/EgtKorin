// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
//! The addresses written inside a link (`https://a.example/r?u=https%3A%2F%2Fb.example%2F`): the site
//! that a share button, a login or a mail tracker may take the person to.
//!
//! - **Where.** After the first `/`, `?`, `#` or `\` of an `http` or `https` link, a value is what comes
//!   right after a `=`, up to the next `&` or `#`; what comes after a `/` or a `\`; the whole query; or
//!   the whole fragment. It is an address if, with its `%XX` read up to [`MAX_READ`] times, it starts with
//!   `http://` or `https://`, or, right after a `=`, with `//`. Tabs, line breaks and the blanks before it
//!   do not count, and `\` is a `/`, as for a browser.
//! - **What is said of it: only its scheme and its host.** Where its path ends nobody can tell. The host
//!   ends at the sign that ends the value for who wrote the link (`&`, `;`, `,`, `+` or a blank), which no
//!   name has.
//! - **Each time it is read may say another host** (`https://b.example%2F@a.example`), and nobody knows how
//!   many times a site reads its own: all of them are given, and it is a doubt. So is a host that is no
//!   name, or one with an escape that is still there after the last time. One that no browser opens is
//!   nothing.
//! - A bare name (`?u=b.example`) is no address here, nor is one inside another that is itself encoded.

use super::clock::Clock;
use super::limits::CheckLimits;
use super::signals::cut;
use super::url::{ParsedUrl, UrlError, decoded_host, escape_len, parse_url};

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
    /// The addresses, with their user and their port, in the order of the link. The same host once,
    /// unless only one has a user.
    pub(crate) found: Vec<ParsedUrl>,
    /// Something in it could not be read, or was not.
    pub(crate) doubt: bool,
}

/// What is inside `link`, the item `item`: `None` if there is nothing.
pub(crate) fn inside(
    link: &str,
    item: usize,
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
            let start = cut(value, START_BYTES);
            if !readings(start).any(|text| address_of(&text, base).is_some()) {
                continue;
            }
            values += 1;
            if values > MAX_VALUES {
                out.doubt = true;
                break;
            }
            out.read(value, base, limits);
        }
    }
    (out.doubt || !out.found.is_empty()).then_some(out)
}

impl Inside {
    /// Adds the hosts that `value` has each time it is read.
    fn read(&mut self, value: &str, base: Option<&str>, limits: &CheckLimits) {
        let mut hosts: Vec<String> = Vec::new();
        let mut is_bad = false;
        let mut has_escape = false;
        for (times, text) in readings(value).enumerate() {
            let Some((scheme, authority)) = address_of(&text, base) else {
                continue;
            };
            let mut escapes = authority.match_indices('%');
            has_escape = times == MAX_READ
                && escapes.any(|(at, _)| escape_len(authority.get(at..).unwrap_or("")).is_some());
            match parse_url(&format!("{scheme}://{}", without_rest(authority)), limits) {
                Ok(url) => {
                    let host = url.host.as_ref().map(|host| host.ascii.clone());
                    let host = host.unwrap_or_default();
                    if !hosts.contains(&host) {
                        hosts.push(host);
                    }
                    let is_same = |found: &ParsedUrl| {
                        found.host == url.host && (found.userinfo || !url.userinfo)
                    };
                    if !self.found.iter().any(is_same) {
                        self.found.push(url);
                    }
                }
                Err(UrlError::Unparsable) => {}
                Err(UrlError::TooLong | UrlError::BadHost) => is_bad = true,
            }
        }
        self.doubt |= has_escape || hosts.len() > 1 || (is_bad && hosts.is_empty());
    }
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
    rest.char_indices().filter_map(move |(at, c)| {
        let value = rest.get(at + c.len_utf8()..)?;
        match c {
            '=' => Some((value.split(['&', '#']).next()?, true)),
            '/' | '\\' => Some((value, false)),
            '?' if query == Some(at) => Some((value, false)),
            '#' if fragment == at => Some((value, false)),
            _ => None,
        }
    })
}

/// `text`, and what it says each time its `%XX` are read, without what a browser drops.
fn readings(text: &str) -> impl Iterator<Item = String> {
    let read = |text: &String| text.contains('%').then(|| decoded_host(text));
    let all = std::iter::successors(Some(text.to_string()), read).take(MAX_READ + 1);
    all.map(|text| {
        let kept = |c: &char| !matches!(c, '\t' | '\n' | '\r');
        let text = text.trim_start_matches(|c: char| c <= ' ');
        text.chars().filter(kept).collect()
    })
}

/// The scheme and the authority of `text` if it is an address: with its own scheme, or with `base` when
/// it starts with two slashes.
fn address_of<'a>(text: &'a str, base: Option<&'a str>) -> Option<(&'a str, &'a str)> {
    let own = ["https", "http"].into_iter().find_map(|scheme| {
        let rest = text.get(scheme.len()..)?.strip_prefix(':')?;
        is_scheme(text, scheme).then_some((scheme, rest))
    });
    let (scheme, rest) = own.or_else(|| Some((base?, text)))?;
    let after = rest.strip_prefix(is_slash)?.strip_prefix(is_slash)?;
    let authority = after.trim_start_matches(is_slash);
    let end = |c: char| is_slash(c) || matches!(c, '?' | '#');
    Some((scheme, authority.split(end).next().unwrap_or_default()))
}

/// `authority` up to the sign after its host that is of the link, or of the text around it.
fn without_rest(authority: &str) -> &str {
    let host = authority.rfind('@').map_or(0, |at| at + 1);
    let is_end = |c: char| matches!(c, '&' | ';' | ',' | '+') || c.is_whitespace();
    let rest = authority.get(host..).unwrap_or_default();
    let end = rest.find(is_end).map_or(authority.len(), |at| host + at);
    authority.get(..end).unwrap_or(authority)
}

#[cfg(test)]
#[path = "inside_tests.rs"]
mod tests;
