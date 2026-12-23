// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
//! The gate of plain writing. It says which addresses are written plainly, and a check of a text
//! with one that is not can never be complete ([`Complete`]). It lists what is plain, never what is
//! doubtful, and it shares nothing with the extractor, so a sign that the extractor takes for a
//! letter does not pass here too.
//!
//! The text is cut at white space only. A stretch is examined if it holds `://` or a dot between
//! two other characters ([`TEXT_WITH_A_DOT`], [`ONLY_DOTS`]), written as it is or with `%XX`. Each
//! examined stretch must be, whole:
//!
//! ```text
//! stretch = OPEN* piece (run piece)* CLOSE*     run = two or more dots, or "…"
//! piece   = [letters ":"] (word | number | address) | figure | ordinal, the last one only at the end
//! address = [scheme] [user "@"] host [":" port] [("/" | "?" | "#") anything without "://"]
//! host    = label ("." label)*, the last one only letters or starting with "xn--"
//!         | four decimal numbers up to 255, only after a scheme
//! label   = letters, digits and hyphens, with no hyphen at its ends
//! number  = digits ("." digits | "," digits)*, with no scheme and no path
//! word    = [OPEN*] label [CLOSE*], with no dot, no scheme and no path
//! figure  = ASCII letters and digits and ".,+-/:()$%€ºª", with no "://", no `%XX`, a digit right
//!           after every dot, and no "/" nor ":" right after four parts with dots between them
//! ordinal = label "." ("º" | "ª")
//! ```
//!
//! A name ends in a top-level domain, which starts with a letter after a dot and has more than one:
//! no name can start in a figure, nor end in an ordinal. Four numbers alone may be a version. With a
//! user, a port or a path they are an address that nobody looked at.
//!
//! Without a scheme the host has a dot. After a scheme or `www.` a run of dots is no boundary. The
//! letters are the ASCII ones and [`LETTERS`]. A stretch longer than the limit of a link is not
//! plain. What comes after the first `/`, `?` or `#` of an address is not judged.
//!
//! What a reader could take for the name of a stretch that is not plain is looked up in the danger
//! lists ([`Gate::names`]), but not what is written before an `@`, nor a path. Those, and whatever is
//! not judged, are for the last net (`check::net`), and no check is complete without it.
//!
//! Of a QR code it judges the form of the whole content too (`check::form`).

use std::borrow::Cow;

use super::clock::Clock;
use super::doubts::Doubts;
use super::form;
use super::net::Net;
use super::signals::IssueCode;

/// What may be written right before an address. Each sign is here only because the extractor starts
/// a name after it (a test tries them all).
pub(super) const OPEN: &str = "([{<\"'«“‘„¿¡*~•—–.…";
/// What may be written right after an address.
pub(super) const CLOSE: &str = ")]}>\"'»”’*~,;:.!?…—–€";
/// The letters of Spanish and its neighbour languages that are not ASCII. The Standard reads each as
/// itself or as its one lower-case letter (a test looks at its table).
pub(super) const LETTERS: &str = "áàâãäåæçéèêëíìîïñóòôõöøœúùûüýÿÁÀÂÃÄÅÆÇÉÈÊËÍÌÎÏÑÓÒÔÕÖØŒÚÙÛÜÝŸ";
/// The code points that the Standard or NFKC turns into dots and nothing else.
pub(super) const ONLY_DOTS: &str =
    ".\u{2024}\u{2025}\u{2026}\u{3002}\u{FE12}\u{FE19}\u{FE30}\u{FE52}\u{FF0E}\u{FF61}";
/// The ones that they turn into a text with a dot: `⒈` to `⒛`, `㏂`, `㏇`, `㏘` and `🄀`.
pub(super) const TEXT_WITH_A_DOT: &str = "⒈⒉⒊⒋⒌⒍⒎⒏⒐⒑⒒⒓⒔⒕⒖⒗⒘⒙⒚⒛㏂㏇㏘🄀";
const SCHEMES: [&str; 2] = ["https://", "http://"];

/// What the gate says of the texts of one check. The only way to have one is to give it a text, or
/// to say that a text is not judged.
#[derive(Debug)]
pub(crate) struct Gate {
    /// The stretches that are not plain.
    odd: Vec<String>,
    /// The deadline passed before every stretch was judged.
    late: bool,
    /// The text of a QR code has a form that is never complete (`check::form`).
    strange: bool,
}

impl Gate {
    /// Judges `text`, whose links have at most `link_bytes` bytes, until `clock` says to stop.
    pub(crate) fn of(text: &str, link_bytes: usize, clock: &mut Clock) -> Gate {
        let mut gate = Gate::unjudged();
        for stretch in text.split_whitespace() {
            if clock.step() {
                gate.late = true;
                break;
            }
            if !is_plain(stretch, link_bytes) {
                gate.odd.push(stretch.to_string());
            }
        }
        gate
    }

    /// Adds what the gate said of another text of the same check.
    pub(crate) fn add(&mut self, other: Gate) {
        self.odd.extend(other.odd);
        self.late |= other.late;
        self.strange |= other.strange;
    }

    /// Judges the form of `payload`, the whole content of a QR code, and nothing else of it.
    pub(crate) fn of_code(payload: &str) -> Gate {
        Gate {
            strange: form::is_never_complete(payload),
            ..Gate::unjudged()
        }
    }

    /// The gate of a text that is not judged: only the net looks at it.
    pub(crate) fn unjudged() -> Gate {
        Gate {
            odd: Vec::new(),
            late: false,
            strange: false,
        }
    }

    /// For each stretch that is not plain, the pieces of it that a reader could take for its name.
    pub(crate) fn names(&self) -> impl Iterator<Item = impl Iterator<Item = &str>> {
        self.odd.iter().map(|stretch| names_in(stretch))
    }
}

/// Whether a check is complete. It is made only here, from what the gate and the last net
/// (`check::net`) said of the texts and from the doubts of the check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Complete(bool);

impl Complete {
    /// Notes in `doubts`, as doubts of the whole check, that a text was not plain, or not judged
    /// whole, or that a listed name is in view; the check is complete if there is no doubt.
    pub(crate) fn of(gate: &Gate, net: &Net, doubts: &mut Doubts) -> Complete {
        if gate.late || net.late() {
            doubts.note(IssueCode::TimeLimit);
        }
        if net.is_unread() {
            doubts.note(IssueCode::TextTooLong);
        }
        if net.in_hidden() {
            doubts.note(IssueCode::WifiPasswordHoldsAddress);
        }
        // A name in a password is said already, and better.
        if net.hit() && !doubts.has(IssueCode::WifiPasswordHoldsAddress) {
            doubts.note(IssueCode::Unparsable);
        }
        // Past the bounds of the net nobody reads the rest of the text, nor ever a `\uXXXX`.
        if net.over() || net.has_units() || !gate.odd.is_empty() || gate.strange {
            doubts.note(IssueCode::Unparsable);
        }
        Complete(doubts.is_empty())
    }

    pub(crate) fn get(self) -> bool {
        self.0
    }
}

/// `stretch`, without white space, is written plainly, or holds nothing to examine.
fn is_plain(stretch: &str, link_bytes: usize) -> bool {
    let body = stretch
        .trim_start_matches(|c| OPEN.contains(c))
        .trim_end_matches(|c| CLOSE.contains(c));
    let mut pieces = body.split('…').flat_map(|part| part.split(".."));
    if !pieces.any(is_examined) {
        return true;
    }
    stretch.len() <= link_bytes && are_pieces(body)
}

/// `piece` holds `://` or a dot that is not at one of its ends.
fn is_examined(piece: &str) -> bool {
    let has_inner_dot = |text: &str| {
        let inner = text.trim_matches(|c| ONLY_DOTS.contains(c));
        let is_dot = |c| ONLY_DOTS.contains(c) || TEXT_WITH_A_DOT.contains(c);
        inner.contains(is_dot) && inner.chars().nth(1).is_some()
    };
    piece.contains("://") || has_inner_dot(piece) || has_inner_dot(&unescaped(piece))
}

/// `body` is one piece, or some with a run of dots between them.
fn are_pieces(body: &str) -> bool {
    let mut rest = body;
    loop {
        if is_figure(rest) || is_ordinal(rest) {
            return true;
        }
        rest = without_word(rest);
        let scheme = SCHEMES.iter().find(|s| {
            rest.get(..s.len())
                .is_some_and(|r| r.eq_ignore_ascii_case(s))
        });
        let after = rest
            .get(scheme.map_or(0, |s| s.len())..)
            .unwrap_or_default();
        let www = after
            .get(..4)
            .is_some_and(|r| r.eq_ignore_ascii_case("www."));
        let path = after.find(['/', '?', '#']).unwrap_or(after.len());
        let (head, path) = after.split_at(path);
        let run = [head.find(".."), head.find('…')]
            .into_iter()
            .flatten()
            .min();
        let Some(run) = run else {
            return !path.contains("://") && is_piece(head, scheme.is_some(), !path.is_empty());
        };
        let (head, next) = after.split_at(run);
        if scheme.is_some() || www || !(is_piece(head, false, false) || is_figure(head)) {
            return false;
        }
        rest = next.trim_start_matches(['.', '…']);
    }
}

/// `head`, what comes after the scheme and before the path, is a word, a number or an address.
fn is_piece(head: &str, scheme: bool, path: bool) -> bool {
    if !scheme && !path && head.split(['.', ',']).all(is_digits) {
        return true;
    }
    if !scheme && !head.contains('.') {
        let word = head
            .trim_start_matches(|c| OPEN.contains(c))
            .trim_end_matches(|c| CLOSE.contains(c));
        return !path && (word.is_empty() || is_label(word));
    }
    let (user, host) = match head.rsplit_once('@') {
        Some((user, host)) => (Some(user), host),
        None => (None, head),
    };
    let (host, port) = host.split_once(':').unwrap_or((host, "0"));
    user.is_none_or(|user| !user.is_empty() && user.chars().all(is_user))
        && is_digits(port)
        && port.parse::<u16>().is_ok()
        && (is_name(host) && (scheme || host.contains('.')) || scheme && is_ipv4(host))
}

/// `text` without the word and the colon it starts with (`Web:`), if it does and it is no scheme.
fn without_word(text: &str) -> &str {
    let is_letter = |c: char| c.is_ascii_alphabetic() || LETTERS.contains(c);
    match text.split_once(':') {
        Some((word, rest)) if !word.is_empty() && word.chars().all(is_letter) => {
            if rest.starts_with("//") { text } else { rest }
        }
        _ => text,
    }
}

/// `text` is written with letters and figures, and a digit after every dot (`12.50€/kg`).
fn is_figure(text: &str) -> bool {
    let is_sign = |c: char| c.is_ascii_alphanumeric() || ".,+-/:()$%€ºª".contains(c);
    let mut parts = text.split('.');
    let _before = parts.next();
    text.chars().all(is_sign)
        && !text.contains("://")
        && parts.all(|part| part.starts_with(|c: char| c.is_ascii_digit()))
        && !holds_ipv4_address(text)
        && unescaped(text) == text
}

/// A `/` or a `:` comes right after four parts with dots between them (`0xb9.0x0a.0x14.0x1e/a`): it
/// may be the path or the port of an IPv4 address.
fn holds_ipv4_address(text: &str) -> bool {
    text.match_indices(['/', ':']).any(|(at, _)| {
        let before = text.get(..at).unwrap_or_default();
        let parts = before.rsplit(|c: char| !(c.is_ascii_alphanumeric() || c == '.'));
        parts.take(1).any(|parts| parts.split('.').count() > 3)
    })
}

/// `text` is an ordinal (`3.º`).
fn is_ordinal(text: &str) -> bool {
    let label = text.strip_suffix(['º', 'ª']);
    label
        .and_then(|t| t.strip_suffix('.'))
        .is_some_and(is_label)
}

fn is_digits(text: &str) -> bool {
    !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit())
}

fn is_ipv4(host: &str) -> bool {
    let is_part =
        |part: &str| is_digits(part) && part.parse::<u8>().is_ok_and(|n| n.to_string() == part);
    host.split('.').count() == 4 && host.split('.').all(is_part)
}

fn is_name(host: &str) -> bool {
    let last = host.rsplit('.').next().unwrap_or_default();
    host.split('.').all(is_label)
        && (last.starts_with("xn--") || !last.contains(|c: char| c.is_ascii_digit() || c == '-'))
}

fn is_label(label: &str) -> bool {
    let is_inside = |c| is_name_char(c) || c == '-';
    !label.is_empty()
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label.chars().all(is_inside)
}

/// A letter or a digit of a plain name.
fn is_name_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || LETTERS.contains(c)
}

/// The parts of `stretch` where the name of an address may be: not its path, nor what is written
/// before its `@`.
fn hosts_in(stretch: &str) -> impl Iterator<Item = &str> {
    stretch.split("://").enumerate().flat_map(|(n, part)| {
        let part = part.trim_start_matches('/');
        // With no scheme, a word before a slash is no address (`Info/tienda.test`).
        let host = if n > 0 { Some(0) } else { part.find('.') };
        let after = host.and_then(|at| part.get(at..)).unwrap_or_default();
        let path = after.find(['/', '?', '#']).map_or(0, |at| after.len() - at);
        let part = part.get(..part.len() - path).unwrap_or_default();
        let (users, host) = part.rsplit_once('@').unwrap_or(("", part));
        let users = users.split('@').map(|user| user.trim_end_matches(is_user));
        users.chain([host])
    })
}

/// A character of what a plain address has before its `@`.
fn is_user(c: char) -> bool {
    c.is_ascii_alphanumeric() || "._+-".contains(c)
}

/// The runs of [`hosts_in`] that look like a name with a dot: letters, digits, dots, hyphens and
/// underscores, without the ones of the last three at its ends; and each also without what follows
/// the first hyphen of its last label.
fn names_in(stretch: &str) -> impl Iterator<Item = &str> {
    let is_end = |c: char| ".-_".contains(c);
    hosts_in(stretch)
        .flat_map(move |host| host.split(move |c| !(is_name_char(c) || is_end(c))))
        .flat_map(|run| run.split(".."))
        .flat_map(move |run| {
            let run = run.trim_matches(is_end);
            let last = run.rfind('.').map_or(0, |dot| dot + 1);
            let label = run.get(last..).unwrap_or_default();
            let short = label.find('-').and_then(|at| run.get(..last + at));
            [Some(run), short]
        })
        .flatten()
        .filter(|name| name.contains('.'))
}

/// `text` with each `%XX` read as the byte it says.
fn unescaped(text: &str) -> Cow<'_, str> {
    if !text.contains('%') {
        return Cow::Borrowed(text);
    }
    let digit = |b: Option<&u8>| b.and_then(|b| char::from(*b).to_digit(16));
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while let Some(&byte) = bytes.get(at) {
        let code = match (byte, digit(bytes.get(at + 1)), digit(bytes.get(at + 2))) {
            (b'%', Some(high), Some(low)) => u8::try_from(high * 16 + low).ok(),
            _ => None,
        };
        out.push(code.unwrap_or(byte));
        at += if code.is_some() { 3 } else { 1 };
    }
    Cow::Owned(String::from_utf8_lossy(&out).into_owned())
}

#[cfg(test)]
#[path = "gate_tests.rs"]
pub(super) mod tests;
