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
//! - **A sign after the name** (`https://b.example,x.c.example`) is a part of the host for a browser, and
//!   where the text around the address starts for who reads it (`https://b.example hola`). So both hosts are
//!   looked at: the one that a browser opens, if it may be a site ([`is_site`]), and the one that ends
//!   before the sign ([`up_to_a_sign`]).
//! - **It is a doubt** if those two are not the same; if the host changes with the times that the value is
//!   read (`https://b.example%2F@a.example`), since nobody knows how many times a site reads its own; if
//!   nobody can read the host that a browser would open; and if it has an escape that is still there after
//!   the last time. All the hosts found are given. One that the standard refuses is nothing, unless some
//!   browser may open it ([`may_open`]).
//! - A bare name (`?u=b.example`) is no address here, nor is one inside another that is itself encoded.

use super::clock::Clock;
use super::extract::{has_known_suffix, is_dot, is_ignored, is_mark, leading_name_end};
use super::limits::CheckLimits;
use super::psl::PublicSuffixes;
use super::signals::cut;
use super::url::{
    HostKind, ParsedUrl, RejectedHost, UrlError, decoded_host, escape_len, has_ipv6_shape,
    has_mapped_escape, parse_host, parse_url, rejected_host,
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
    /// host has. `is_text`: it has escapes that may be of the text around it, and it will be read again
    /// without them.
    fn read(
        &mut self,
        scheme: &str,
        authority: &str,
        is_text: bool,
        psl: Option<&PublicSuffixes>,
        limits: &CheckLimits,
    ) {
        let parse = |authority: &str| parse_url(&format!("{scheme}://{authority}"), limits);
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
                    error.is_some_and(|error| may_open(text, *error, false))
                });
        }
        // `https://[::1]:80)` is told by its card, and `https://[::1] @[::01.2.3.4]` is not.
        let is_told = written.as_ref().is_some_and(|(text, url)| {
            let host = url.host.as_ref();
            let after = authority.get(text.len()..).unwrap_or_default();
            host.is_some_and(|host| matches!(host.kind, HostKind::Ipv6(_))) && !after.contains('@')
        });
        self.doubt |=
            !is_told && rejected.is_some_and(|error| may_open(authority, error, written.is_some()));
        let written = written.map(|(_, url)| url);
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
        // An escaped `/` before the `@` is no text around an address: `https://b.example%2F@c.example`. After a
        // blank it is: `https://b.example%20%23hola%20@tienda`.
        let read = decoded_host(authority);
        let user = read.rsplit_once('@').map_or("", |(user, _)| user);
        let is_text = is_escaped
            && (user.contains(char::is_whitespace) || !read.contains(['/', '\\', '?', '#']));
        sites.read(scheme, authority, is_text, psl, limits);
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

/// A browser may open a site for `authority`, which [`parse_url`] rejects with `error`. `has_name`: it is
/// known that a name is written in it.
fn may_open(authority: &str, error: UrlError, has_name: bool) -> bool {
    if error == UrlError::TooLong {
        return true;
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
        return true;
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
        !has_name || name.contains('.') || is_name
    })
}

/// The labels at the end of `host`, which is no name, that can be read. A character that says nothing after
/// them does not count: a browser drops it.
fn name_at_the_end(host: &str) -> Option<String> {
    let is_dropped =
        |c: char| !is_dot(c) && parse_host(&format!("a{c}")).is_ok_and(|host| host.ascii == "a");
    match rejected_host(host.trim_end_matches(is_dropped))? {
        RejectedHost::Whole(host) => Some(host.ascii),
        RejectedHost::Tail(name) => Some(name),
    }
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
