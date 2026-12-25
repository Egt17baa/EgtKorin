// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
//! A bounded URL parser that finds the host a WHATWG-conforming browser would open
//! (<https://url.spec.whatwg.org/>), so that the domain shown to the user and the one looked up in
//! the lists are that host and not the one read at a glance (`https://paypal.com\@x.test`,
//! `https://paypal.com@x.test`, `http://0x7f.1/`, `http://%70aypal.example/`).
//!
//! It follows the URL Standard for everything that decides the host, without a base URL:
//!
//! - leading and trailing C0 controls and spaces are trimmed, and every ASCII tab or newline is
//!   removed;
//! - the scheme is ASCII-lowercased; in a special scheme (`http`, `https`, `ftp`, `ws`, `wss`) any
//!   run of `/` and `\` after it is skipped and `\` ends the authority like `/`;
//! - userinfo is what comes before the **last** `@` of the authority;
//! - the host is percent-decoded and goes through UTS-46 in the URL flavour
//!   ([`idna::domain_to_ascii_cow`] with [`idna::AsciiDenyList::URL`]); a name that ends in a number
//!   is an IPv4 address (1 to 4 parts, decimal, `0x` hex or octal with a leading `0`); an IPv6
//!   address goes between brackets;
//! - the port is ASCII digits up to 65535; the scheme's default port is no port.
//!
//! What the URL Standard rejects is [`UrlError::Unparsable`]. A name it accepts that is not a DNS
//! name (a label over 63 bytes, a name over 253, an empty label, a character outside
//! `[a-z0-9-_.]`) is [`UrlError::BadHost`]. The `file` scheme and the opaque hosts of non-special
//! schemes are not parsed: they have no host here.
//!
//! Some inputs a browser may open are refused here, and so end up unchecked, never clean. One
//! example is a label that breaks the UTS-46 CheckBidi rule (RFC 5893 rule 1, which WHATWG requires).
//! A lone U+0661 ARABIC-INDIC DIGIT ONE is `Unparsable`, even though some engines (ada, used by
//! Node) accept it. Another is a name the URL Standard accepts that is not a DNS name (`a!b.example`,
//! an empty label), which is `BadHost`.
//!
//! Every input is bounded before any work ([`CheckLimits::link_bytes`],
//! [`MAX_HOST_INPUT_BYTES`]), and so is the work: the parser's own steps are linear. Punycode
//! encoding and decoding inside `idna` is quadratic per label, but idna caps label lengths and
//! the input is at most 4096 bytes. Nothing indexes or unwraps data derived from the input.
use std::borrow::Cow;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::ops::Range;

use super::limits::{
    CheckLimits, MAX_HOST_INPUT_BYTES, MAX_LABEL_BYTES, MAX_NAME_BYTES, MAX_SCHEME_BYTES,
};

/// A scheme that runs code, embeds content or reaches local files instead of naming a site.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DangerousScheme {
    /// `javascript:`
    Javascript,
    /// `data:`
    Data,
    /// `intent:` (Android)
    Intent,
    /// `file:`
    File,
}

/// The scheme of a link, ASCII-lowercased.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Scheme {
    /// `http:`
    Http,
    /// `https:`
    Https,
    /// One of the [`DangerousScheme`]s. Such a link has no host.
    Dangerous(DangerousScheme),
    /// Any other scheme, lowercase, at most [`MAX_SCHEME_BYTES`] bytes. This covers two cases
    /// (review M-1):
    /// - the special schemes `ftp`, `ws` and `wss`, parsed like `http`: [`ParsedUrl::host`] is
    ///   `Some`, and the default ports 21, 80 and 443 are no port;
    /// - every non-special scheme (`mailto`, `tel`, `foo`…): the URL Standard gives these an opaque
    ///   host, which is not parsed here. [`ParsedUrl::host`] is `None`, `userinfo` is `false` and
    ///   `port` is `None`; only the query is filled in.
    ///
    /// Whether a link has a host can only be read from [`ParsedUrl::host`], never from the scheme.
    /// A link without one has not been checked against any list.
    Other(String),
}

/// What a host is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostKind {
    /// A domain name.
    Domain,
    /// An IPv4 address, in any of the forms a browser accepts (`0x7f.1` is `127.0.0.1`).
    Ipv4(Ipv4Addr),
    /// An IPv6 address, written between brackets.
    Ipv6(Ipv6Addr),
}

/// A host as a browser would open it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Host {
    /// The name looked up in the lists: lowercase, punycode, without a trailing dot. A domain
    /// satisfies [`crate::domain::normalize`]; an IPv4 address is dotted decimal; an IPv6 address
    /// is its URL Standard serialization between brackets.
    pub ascii: String,
    /// The name shown to the user: `ascii` with each punycode label decoded (UTS-46 ToUnicode).
    /// Equal to `ascii` for an address.
    pub unicode: String,
    /// Domain or address.
    pub kind: HostKind,
    /// A label was typed as `xn--…`, as opposed to typed in Unicode and converted by IDNA. The check
    /// looks at the label after UTS-46 mapping, so it covers any letter case, percent-encoding,
    /// full-width or circled letters, other hyphen forms, and ignored code points within the
    /// prefix.
    pub typed_xn: bool,
}

/// A parsed link.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedUrl {
    /// The scheme.
    pub scheme: Scheme,
    /// The authority had userinfo: an `@` before the host (even with nothing before it).
    pub userinfo: bool,
    /// The host, for `http`, `https`, `ftp`, `ws` and `wss`; `None` for every other scheme.
    pub host: Option<Host>,
    /// An explicit port that is not the scheme's default one.
    pub port: Option<u16>,
    /// The query, without its `?`, as a byte range in [`ParsedUrl::input`]; `Some` of an empty range
    /// for a bare `?`.
    pub query: Option<Range<usize>>,
    /// The link after trimming and removing tabs and newlines; the ranges above point into it.
    pub input: String,
}

impl ParsedUrl {
    /// The path of a link with a host, as written in [`ParsedUrl::input`]: from the end of the
    /// authority (the first `/`, `\`, `?` or `#` after the scheme's slashes) to the first `?` or
    /// `#`. Empty for a link without a host, and for a domain item (its input has no scheme).
    #[must_use]
    pub fn path(&self) -> &str {
        if self.host.is_none() {
            return "";
        }
        let Some(colon) = scheme_end(&self.input) else {
            return "";
        };
        let tail = self.input.get(colon + 1..).unwrap_or_default();
        let auth = tail.trim_start_matches(['/', '\\']);
        let rest = auth
            .find(['/', '\\', '?', '#'])
            .map_or("", |i| auth.get(i..).unwrap_or_default());
        rest.find(['?', '#'])
            .map_or(rest, |i| rest.get(..i).unwrap_or_default())
    }
}

/// Why a link or host was not parsed. The messages never include the input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum UrlError {
    /// Longer than the limit; nothing was parsed.
    #[error("link longer than the limit")]
    TooLong,
    /// The URL Standard rejects it: a browser would not open it, except some IPv6 addresses that Chromium
    /// opens ([`has_ipv6_shape`]).
    #[error("not a link a browser would open")]
    Unparsable,
    /// The URL Standard accepts the host but it is not a valid DNS name.
    #[error("host is not a valid domain name")]
    BadHost,
}

/// Parses `input` as an absolute URL, finding the host a WHATWG-conforming browser would open.
///
/// `input` longer than `limits.link_bytes` bytes is [`UrlError::TooLong`], before any other work.
pub fn parse_url(input: &str, limits: &CheckLimits) -> Result<ParsedUrl, UrlError> {
    if input.len() > limits.link_bytes {
        return Err(UrlError::TooLong);
    }
    let input = clean(input);
    let colon = scheme_end(&input).ok_or(UrlError::Unparsable)?;
    let scheme_text = input
        .get(..colon)
        .ok_or(UrlError::Unparsable)?
        .to_ascii_lowercase();
    let after_scheme = colon + 1;
    let (scheme, default_port) = classify(scheme_text);

    let mut userinfo = false;
    let mut host = None;
    let mut port = None;
    // Where the path, query and fragment start.
    let mut rest_start = after_scheme;
    if let Some(default_port) = default_port {
        let authority = authority(&input, after_scheme).ok_or(UrlError::Unparsable)?;
        rest_start = authority.end;
        userinfo = authority.userinfo;
        let (host_text, port_text) = split_port(authority.host_port);
        if host_text.is_empty() {
            return Err(UrlError::Unparsable);
        }
        host = Some(parse_host(host_text)?);
        if let Some(text) = port_text {
            port = parse_port(text)?.filter(|p| *p != default_port);
        }
    }

    let query = query_range(&input, rest_start);
    Ok(ParsedUrl {
        scheme,
        userinfo,
        host,
        port,
        query,
        input,
    })
}

/// Parses `raw` as the host of a special URL (`https://<raw>/`): percent-decoding, UTS-46 in the URL
/// flavour, IPv4 in any form a browser accepts, IPv6 between brackets; then the DNS limits.
///
/// `raw` longer than [`MAX_HOST_INPUT_BYTES`] bytes is [`UrlError::TooLong`]. An empty `raw`, or
/// one with a character a host cannot have (`/`, `:`, `@`, a space…), is [`UrlError::Unparsable`].
pub fn parse_host(raw: &str) -> Result<Host, UrlError> {
    if raw.len() > MAX_HOST_INPUT_BYTES {
        return Err(UrlError::TooLong);
    }
    if let Some(inner) = raw.strip_prefix('[') {
        let inner = inner.strip_suffix(']').ok_or(UrlError::Unparsable)?;
        let addr = parse_ipv6(inner.as_bytes()).ok_or(UrlError::Unparsable)?;
        let text = serialize_ipv6(&addr);
        return Ok(Host {
            ascii: text.clone(),
            unicode: text,
            kind: HostKind::Ipv6(Ipv6Addr::from(addr)),
            typed_xn: false,
        });
    }
    let decoded = percent_decode(raw.as_bytes());
    let ascii = idna::domain_to_ascii_cow(&decoded, idna::AsciiDenyList::URL)
        .map_err(|_| UrlError::Unparsable)?;
    if ascii.is_empty() {
        return Err(UrlError::Unparsable);
    }
    if ends_in_number(&ascii) {
        let addr = parse_ipv4(&ascii).ok_or(UrlError::Unparsable)?;
        let text = addr.to_string();
        return Ok(Host {
            ascii: text.clone(),
            unicode: text,
            kind: HostKind::Ipv4(addr),
            typed_xn: false,
        });
    }
    let name = ascii.strip_suffix('.').unwrap_or(&ascii);
    if !is_dns_name(name) {
        return Err(UrlError::BadHost);
    }
    // ToUnicode of a name ToASCII produced does not fail; if it ever did, its output would carry
    // U+FFFD, so the user is shown the ASCII name instead.
    let unicode = match idna::domain_to_unicode(name) {
        (unicode, Ok(())) => unicode,
        (_, Err(_)) => name.to_string(),
    };
    Ok(Host {
        ascii: name.to_string(),
        unicode,
        kind: HostKind::Domain,
        typed_xn: typed_xn(&decoded, name),
    })
}

/// The authority of a special URL.
struct Authority<'a> {
    /// There is an `@` before the host.
    userinfo: bool,
    /// What comes after the last `@`.
    host_port: &'a str,
    /// Where the path, query and fragment start in the input.
    end: usize,
}

/// The authority of `input`, whose scheme's `:` ends at `after_scheme`: after any run of `/` and
/// `\`, up to the next `/`, `\`, `?` or `#`.
fn authority(input: &str, after_scheme: usize) -> Option<Authority<'_>> {
    let tail = input.get(after_scheme..)?;
    let auth_tail = tail.trim_start_matches(['/', '\\']);
    let auth_start = after_scheme + (tail.len() - auth_tail.len());
    let auth_len = auth_tail
        .find(['/', '\\', '?', '#'])
        .unwrap_or(auth_tail.len());
    let authority = auth_tail.get(..auth_len)?;
    let at = authority.rfind('@');
    Some(Authority {
        userinfo: at.is_some(),
        host_port: authority.get(at.map_or(0, |at| at + 1)..)?,
        end: auth_start + auth_len,
    })
}

/// What can still be asked to the lists about a host that [`parse_url`] or [`parse_host`] rejects.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RejectedHost {
    /// The host itself is a whole valid name (only the port is wrong).
    Whole(Host),
    /// The labels that are valid, from the right up to the first one that is not (ASCII, joined by
    /// dots). What comes before them is one label that nobody can read.
    Tail(String),
}

/// The host of a link that [`parse_url`] rejects (not one it finds too long), as far as it can be
/// read. `None` for a link with no host, an address, or a last label that is not valid.
pub(crate) fn rejected_link_host(input: &str, limits: &CheckLimits) -> Option<RejectedHost> {
    if input.len() > limits.link_bytes {
        return None;
    }
    let input = clean(input);
    let colon = scheme_end(&input)?;
    classify(input.get(..colon)?.to_ascii_lowercase()).1?;
    rejected_host(split_port(authority(&input, colon + 1)?.host_port).0)
}

/// A browser may read an IPv6 address in `host_port`, a host and its port: it starts with a `[`, and what
/// goes up to the `]` has `::` or six `:` or more, as every IPv6 address has, and only the signs that one
/// can have. It is read in the order of Chromium's code, which reads the escapes, maps each character (`［`
/// is `[`) and reads the escapes again, for a `％` is a `%` only then; after that it looks for a `[`. It
/// opens some addresses that [`parse_host`] rejects. So one with this shape that has no card is a doubt,
/// whether it parses or not. The port is not looked for: it is after the `]`.
pub(crate) fn has_ipv6_shape(host_port: &str) -> bool {
    // An `x` is of an IPv4 address at its end: `[::0x7f.1]`.
    let is_sign = |c: char| c.is_ascii_hexdigit() || matches!(c, ':' | '.' | 'x' | 'X');
    let decoded = decoded_host(host_port);
    let mut mapped = String::new();
    let mut has_escape = false;
    for c in decoded.chars() {
        let from = mapped.len();
        mapped.push_str(&mapped_char(c));
        let new = mapped.get(from..).unwrap_or_default();
        has_escape |= new.contains('%');
        if new.contains(']') {
            break;
        }
        // Most names end here, before the rest is mapped. After a `%` any sign may be of an escape.
        let is_start = from == 0 && new == "[";
        if !has_escape && !is_start && !new.chars().all(is_sign) {
            return false;
        }
    }
    let read = decoded_host(&mapped);
    let Some(inner) = read.strip_prefix('[') else {
        return false;
    };
    let inner = inner.split(']').next().unwrap_or_default();
    inner.chars().all(is_sign) && (inner.contains("::") || inner.matches(':').count() >= 6)
}

/// `host` has an escape that is only there after the change of UTS-46: with its `%XX` read once and each
/// character mapped, as in [`has_ipv6_shape`]. [`parse_host`] refuses it, and Chromium reads that escape:
/// `corto\u{FF05}2Etest` is `corto.test`. Only one that gives a dot or a sign that [`parse_host`] takes inside a
/// name counts: `50\u{FF05}de descuento` without its space is no host.
pub(crate) fn has_mapped_escape(host: &str) -> bool {
    let Some((text, mapped)) = mapped_escapes(&decoded_host(host)) else {
        return false;
    };
    let mut at = 0;
    while let Some(rest) = text.get(at..).filter(|rest| !rest.is_empty()) {
        // The escapes that follow one another, which may be one character together.
        let escapes = std::iter::successors(Some(0), |from| Some(from + 3));
        let escapes = escapes.take_while(|from| rest.get(*from..).and_then(escape_len).is_some());
        let len = 3 * escapes.count();
        let bytes = percent_decode(rest.get(..len).unwrap_or_default().as_bytes());
        let mut from = at;
        for chunk in bytes.utf8_chunks() {
            for c in chunk.valid().chars() {
                let end = from + 3 * c.len_utf8();
                let is_mapped =
                    mapped.partition_point(|m| *m < from) < mapped.partition_point(|m| *m < end);
                if is_mapped && is_taken_in_a_name(c) {
                    return true;
                }
                from = end;
            }
            from += 3 * chunk.invalid().len();
        }
        at += len;
        // Up to the next escape.
        let rest = text.get(at..).unwrap_or_default();
        at += rest
            .char_indices()
            .skip(1)
            .find(|(_, c)| *c == '%')
            .map_or(rest.len(), |(at, _)| at);
    }
    false
}

/// `c` is a dot, or [`parse_host`] takes it between two letters of a script written from left to right or of
/// one written from right to left, also if it drops it or changes it.
fn is_taken_in_a_name(c: char) -> bool {
    let is_taken = |probe: String| parse_host(&probe).is_ok();
    is_full_stop(c) || is_taken(format!("a{c}b")) || is_taken(format!("\u{5D0}{c}\u{5D1}"))
}

/// `text` with the signs of each escape that is only there after the change of UTS-46 in ASCII: a `%` and
/// two hexadecimal digits, at least one of the three written with another character (`\u{FF05}73`,
/// `\u{FE6A}73`). `None` if there is none. What a reader may drop among them stays; what the change drops
/// goes. Linear: what is looked at after a `%` ends at the next one.
pub(crate) fn with_mapped_escapes(text: &str) -> Option<String> {
    mapped_escapes(text).map(|(text, _)| text)
}

/// [`with_mapped_escapes`], and where each of those escapes is in it.
fn mapped_escapes(text: &str) -> Option<(String, Vec<usize>)> {
    if text.is_ascii() {
        return None;
    }
    let mut out = String::new();
    let mut places = Vec::new();
    let mut done = 0;
    let mut chars = text.char_indices();
    while let Some((at, c)) = chars.next() {
        if !is_percent(c) {
            continue;
        }
        let mut escape = String::from('%');
        let mut digits = 0;
        let mut is_mapped = c != '%';
        for (next, c) in chars.clone() {
            if c.is_ascii_control() {
                escape.push(c);
                continue;
            }
            if is_percent(c) {
                break;
            }
            let mapped = mapped_char(c);
            digits += mapped.chars().take_while(char::is_ascii_hexdigit).count();
            is_mapped |= !c.is_ascii() && !mapped.is_empty();
            escape.push_str(&mapped);
            if digits >= 2 {
                if is_mapped {
                    out.push_str(text.get(done..at).unwrap_or_default());
                    places.push(out.len());
                    out.push_str(&escape);
                    done = next + c.len_utf8();
                }
                break;
            }
            if !mapped.chars().all(|c| c.is_ascii_hexdigit()) {
                break;
            }
        }
    }
    (done > 0).then(|| (out + text.get(done..).unwrap_or_default(), places))
}

/// The characters that UTS-46 reads as a `%`, and itself.
fn is_percent(c: char) -> bool {
    matches!(c, '%' | '\u{FF05}' | '\u{FE6A}')
}

/// `c` as UTS-46 maps it alone.
fn mapped_char(c: char) -> String {
    if c.is_ascii() {
        return c.to_string();
    }
    idna::domain_to_unicode(c.encode_utf8(&mut [0; 4])).0
}

/// [`has_ipv6_shape`] for the host of a link.
pub(crate) fn link_has_ipv6_shape(input: &str) -> bool {
    let input = clean(input);
    let host_port = scheme_end(&input).and_then(|colon| {
        classify(input.get(..colon)?.to_ascii_lowercase()).1?;
        Some(authority(&input, colon + 1)?.host_port)
    });
    host_port.is_some_and(has_ipv6_shape)
}

/// [`rejected_link_host`] for a host on its own.
pub(crate) fn rejected_host(raw: &str) -> Option<RejectedHost> {
    if raw.len() > MAX_HOST_INPUT_BYTES || raw.starts_with('[') {
        return None;
    }
    if let Ok(host) = parse_host(raw) {
        return matches!(host.kind, HostKind::Domain).then_some(RejectedHost::Whole(host));
    }
    let decoded = percent_decode(raw.as_bytes());
    let decoded = String::from_utf8_lossy(&decoded);
    let name = decoded.strip_suffix(is_full_stop).unwrap_or(&decoded);
    let mut tail = String::new();
    for label in name.rsplit(is_full_stop) {
        let Some(ascii) = idna::domain_to_ascii_cow(label.as_bytes(), idna::AsciiDenyList::URL)
            .ok()
            .filter(|ascii| !ascii.contains('.') && is_dns_name(ascii))
        else {
            break;
        };
        // One label of at least one byte is still to come before the tail.
        if tail.len() + ascii.len() + 3 > MAX_NAME_BYTES {
            break;
        }
        tail = if tail.is_empty() {
            ascii.into_owned()
        } else {
            format!("{ascii}.{tail}")
        };
    }
    (!tail.is_empty()).then_some(RejectedHost::Tail(tail))
}

/// `.` and the full stops that separate labels like it: `。` U+3002, `．` U+FF0E, `｡` U+FF61.
pub(crate) fn is_full_stop(c: char) -> bool {
    matches!(c, '.' | '\u{3002}' | '\u{FF0E}' | '\u{FF61}')
}

/// The bytes of the percent escape (`%` and two hex digits) that starts `rest`, if one does.
pub(crate) fn escape_len(rest: &str) -> Option<usize> {
    let hex = |i: usize| rest.as_bytes().get(i).is_some_and(u8::is_ascii_hexdigit);
    (rest.starts_with('%') && hex(1) && hex(2)).then_some(3)
}

/// `raw` percent-decoded as [`parse_host`] decodes it; what is not UTF-8 is U+FFFD.
pub(crate) fn decoded_host(raw: &str) -> String {
    String::from_utf8_lossy(&percent_decode(raw.as_bytes())).into_owned()
}

/// Trims leading and trailing C0 controls and spaces and removes every ASCII tab and newline.
fn clean(input: &str) -> String {
    input
        .trim_matches(|c: char| c <= '\u{20}')
        .chars()
        .filter(|c| !matches!(c, '\t' | '\n' | '\r'))
        .collect()
}

/// The byte index of the `:` that ends a valid scheme (an ASCII letter, then ASCII letters, digits,
/// `+`, `-` or `.`, at most [`MAX_SCHEME_BYTES`] bytes), or `None`.
fn scheme_end(input: &str) -> Option<usize> {
    let bytes = input.as_bytes();
    if !bytes.first()?.is_ascii_alphabetic() {
        return None;
    }
    let len = bytes
        .iter()
        .position(|b| !(b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.')))?;
    (bytes.get(len) == Some(&b':') && len <= MAX_SCHEME_BYTES).then_some(len)
}

/// The scheme and, for a special scheme with a host, its default port.
fn classify(scheme: String) -> (Scheme, Option<u16>) {
    match scheme.as_str() {
        "http" => (Scheme::Http, Some(80)),
        "https" => (Scheme::Https, Some(443)),
        "ftp" => (Scheme::Other(scheme), Some(21)),
        "ws" => (Scheme::Other(scheme), Some(80)),
        "wss" => (Scheme::Other(scheme), Some(443)),
        "javascript" => (Scheme::Dangerous(DangerousScheme::Javascript), None),
        "data" => (Scheme::Dangerous(DangerousScheme::Data), None),
        "intent" => (Scheme::Dangerous(DangerousScheme::Intent), None),
        "file" => (Scheme::Dangerous(DangerousScheme::File), None),
        _ => (Scheme::Other(scheme), None),
    }
}

/// Splits `host[:port]` at the first `:` outside brackets.
fn split_port(host_port: &str) -> (&str, Option<&str>) {
    let mut in_brackets = false;
    for (i, c) in host_port.char_indices() {
        match c {
            '[' => in_brackets = true,
            ']' => in_brackets = false,
            ':' if !in_brackets => {
                return (
                    host_port.get(..i).unwrap_or_default(),
                    host_port.get(i + 1..),
                );
            }
            _ => {}
        }
    }
    (host_port, None)
}

/// ASCII digits up to 65535 (leading zeros allowed); empty is no port.
fn parse_port(text: &str) -> Result<Option<u16>, UrlError> {
    if text.is_empty() {
        return Ok(None);
    }
    let mut value: u32 = 0;
    for b in text.bytes() {
        if !b.is_ascii_digit() {
            return Err(UrlError::Unparsable);
        }
        value = value * 10 + u32::from(b - b'0');
        if value > u32::from(u16::MAX) {
            return Err(UrlError::Unparsable);
        }
    }
    u16::try_from(value)
        .map(Some)
        .map_err(|_| UrlError::Unparsable)
}

/// The query of `input` (without its `?`), looking from `from`: from the first `?` before any `#`
/// up to the next `#` or the end.
fn query_range(input: &str, from: usize) -> Option<Range<usize>> {
    let tail = input.get(from..)?;
    let mark = tail.find(['?', '#'])?;
    if tail.as_bytes().get(mark) != Some(&b'?') {
        return None;
    }
    let start = from + mark + 1;
    let end = input
        .get(start..)?
        .find('#')
        .map_or(input.len(), |i| start + i);
    Some(start..end)
}

/// The URL Standard's percent-decode: `%XX` with two hex digits is the byte; any other `%` stays.
pub(super) fn percent_decode(input: &[u8]) -> Cow<'_, [u8]> {
    if !input.contains(&b'%') {
        return Cow::Borrowed(input);
    }
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0;
    while let Some(&b) = input.get(i) {
        if b == b'%' {
            let hi = input.get(i + 1).and_then(|c| hex_value(*c));
            let lo = input.get(i + 2).and_then(|c| hex_value(*c));
            if let (Some(hi), Some(lo)) = (hi, lo) {
                out.push(hi << 4 | lo);
                i += 3;
                continue;
            }
        }
        out.push(b);
        i += 1;
    }
    Cow::Owned(out)
}

fn hex_value(c: u8) -> Option<u8> {
    char::from(c)
        .to_digit(16)
        .and_then(|d| u8::try_from(d).ok())
}

/// A domain name within the DNS limits, in the alphabet of [`crate::domain::normalize`]: labels of
/// 1 to [`MAX_LABEL_BYTES`] bytes of `[a-z0-9-_]`, at most [`MAX_NAME_BYTES`] in all.
fn is_dns_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_NAME_BYTES
        && name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= MAX_LABEL_BYTES
                && label
                    .bytes()
                    .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_'))
        })
}

/// A label of the percent-decoded host was typed as `xn--`: its UTS-46 mapping starts with `xn--`.
/// The check runs after the mapping, so full-width or circled letters, small or full-width
/// hyphens, and ignored code points (soft hyphen, ZWSP, variation selectors) in the prefix count
/// as the `xn--` they turn into (review I-1).
///
/// Each label `L` (split at the separators UTS-46 maps to `.`) is mapped as `"a" + L`: the `a`
/// keeps the mapped label from being an ACE label that IDNA would decode, so a label whose mapping
/// is `xn--…` comes out as `axn--…`, and a Unicode label comes out as `xn--…` punycode instead.
/// Only reached when `ascii` has an `xn--` label (a typed one always leaves one there); one IDNA
/// call per label of an input bounded by [`MAX_HOST_INPUT_BYTES`].
fn typed_xn(decoded: &[u8], ascii: &str) -> bool {
    if !ascii.split('.').any(|label| label.starts_with("xn--")) {
        return false;
    }
    String::from_utf8_lossy(decoded)
        .split(is_full_stop)
        .any(|label| {
            let mut probe = Vec::with_capacity(label.len() + 1);
            probe.push(b'a');
            probe.extend_from_slice(label.as_bytes());
            idna::domain_to_ascii_cow(&probe, idna::AsciiDenyList::URL)
                .is_ok_and(|mapped| mapped.starts_with("axn--"))
        })
}

/// The URL Standard's "ends in a number": the last label (ignoring one trailing empty one) is all
/// ASCII digits or a valid IPv4 number (`0x…`).
fn ends_in_number(name: &str) -> bool {
    let trimmed = match name.strip_suffix('.') {
        Some("") | None => name,
        Some(t) => t,
    };
    let last = trimmed.rsplit('.').next().unwrap_or_default();
    (!last.is_empty() && last.bytes().all(|b| b.is_ascii_digit())) || ipv4_number(last).is_some()
}

/// The URL Standard's IPv4 number parser. A value too large for `u64` saturates: it is over the
/// IPv4 range either way, as in the Standard's unbounded arithmetic.
fn ipv4_number(part: &str) -> Option<u64> {
    if part.is_empty() {
        return None;
    }
    let (digits, radix) =
        if let Some(hex) = part.strip_prefix("0x").or_else(|| part.strip_prefix("0X")) {
            (hex, 16)
        } else if part.len() > 1
            && let Some(oct) = part.strip_prefix('0')
        {
            (oct, 8)
        } else {
            (part, 10)
        };
    let mut value: u64 = 0;
    for c in digits.chars() {
        let d = c.to_digit(radix)?;
        value = value
            .saturating_mul(u64::from(radix))
            .saturating_add(u64::from(d));
    }
    Some(value)
}

/// The URL Standard's IPv4 parser, for a name that ends in a number.
fn parse_ipv4(name: &str) -> Option<Ipv4Addr> {
    let trimmed = match name.strip_suffix('.') {
        Some("") | None => name,
        Some(t) => t,
    };
    let mut numbers = [0u64; 4];
    let mut count = 0;
    for part in trimmed.split('.') {
        *numbers.get_mut(count)? = ipv4_number(part)?;
        count += 1;
    }
    let (last, init) = numbers.get(..count)?.split_last()?;
    if init.iter().any(|n| *n > 255) {
        return None;
    }
    // The last number fills the remaining 5 - count bytes.
    let last_bits = 8 * u32::try_from(5 - count).ok()?;
    if *last >= 1u64 << last_bits {
        return None;
    }
    let mut value = *last;
    for (i, n) in init.iter().enumerate() {
        value += n << (8 * (3 - i));
    }
    u32::try_from(value).ok().map(Ipv4Addr::from)
}

/// The URL Standard's IPv6 parser, for the text between the brackets.
fn parse_ipv6(input: &[u8]) -> Option<[u16; 8]> {
    let mut address = [0u16; 8];
    let mut piece: usize = 0;
    let mut compress: Option<usize> = None;
    let mut p: usize = 0;
    let at = |i: usize| input.get(i).copied();

    if at(p) == Some(b':') {
        if at(p + 1) != Some(b':') {
            return None;
        }
        p += 2;
        piece += 1;
        compress = Some(piece);
    }
    while let Some(c) = at(p) {
        if piece == 8 {
            return None;
        }
        if c == b':' {
            if compress.is_some() {
                return None;
            }
            p += 1;
            piece += 1;
            compress = Some(piece);
            continue;
        }
        let mut value: u16 = 0;
        let mut length = 0;
        while length < 4
            && let Some(d) = at(p).and_then(hex_value)
        {
            value = value * 0x10 + u16::from(d);
            p += 1;
            length += 1;
        }
        match at(p) {
            Some(b'.') => {
                if length == 0 || piece > 6 {
                    return None;
                }
                p -= length;
                let mut numbers_seen = 0;
                while let Some(c) = at(p) {
                    if numbers_seen > 0 {
                        if c == b'.' && numbers_seen < 4 {
                            p += 1;
                        } else {
                            return None;
                        }
                    }
                    if !at(p).is_some_and(|d| d.is_ascii_digit()) {
                        return None;
                    }
                    let mut v4: Option<u16> = None;
                    while let Some(d) = at(p).filter(u8::is_ascii_digit) {
                        let n = u16::from(d - b'0');
                        v4 = match v4 {
                            None => Some(n),
                            Some(0) => return None,
                            Some(v) => Some(v * 10 + n),
                        };
                        if v4? > 255 {
                            return None;
                        }
                        p += 1;
                    }
                    let slot = address.get_mut(piece)?;
                    *slot = *slot * 0x100 + v4?;
                    numbers_seen += 1;
                    if numbers_seen == 2 || numbers_seen == 4 {
                        piece += 1;
                    }
                }
                if numbers_seen != 4 {
                    return None;
                }
                break;
            }
            Some(b':') => {
                p += 1;
                at(p)?;
            }
            Some(_) => return None,
            None => {}
        }
        *address.get_mut(piece)? = value;
        piece += 1;
    }
    if let Some(start) = compress {
        let mut swaps = piece.checked_sub(start)?;
        let mut i = 7;
        while i != 0 && swaps > 0 {
            address.swap(i, start + swaps - 1);
            i -= 1;
            swaps -= 1;
        }
    } else if piece != 8 {
        return None;
    }
    Some(address)
}

/// The URL Standard's IPv6 serializer, between brackets: lowercase hex, the first longest run of
/// two or more zero pieces written `::`.
fn serialize_ipv6(address: &[u16; 8]) -> String {
    let mut best: Option<(usize, usize)> = None;
    let mut i = 0;
    while i < 8 {
        let len = address[i..].iter().take_while(|p| **p == 0).count();
        if len > 1 && best.is_none_or(|(_, l)| len > l) {
            best = Some((i, len));
        }
        i += len.max(1);
    }
    let mut out = String::from("[");
    let mut i = 0;
    while i < 8 {
        if let Some((start, len)) = best
            && i == start
        {
            out.push_str(if i == 0 { "::" } else { ":" });
            i += len;
            continue;
        }
        out.push_str(&format!("{:x}", address[i]));
        if i != 7 {
            out.push(':');
        }
        i += 1;
    }
    out.push(']');
    out
}
