// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
//! Tracking parameter removal (spec 5c §13.4, point 1): the link without its `utm_*`, `fbclid` and
//! similar parameters, for «Copiar enlace limpio». Cleaning is not a security result: it reads no
//! list but the parameter list, adds no signal and no issue, and never changes the level (spec 5c
//! §4). The report carries it apart, next to the level.
//!
//! The query is split at `&`, and each segment's name is what comes before its first `=` (the whole
//! segment if it has none), as in `application/x-www-form-urlencoded`. A segment goes, with one
//! `&`, when its name, percent-decoded to compare, matches [`TrackingParams::matches`]. Everything
//! else stays byte for byte: the scheme, the authority as written, the path, the segments that stay
//! (their percent-encoding, `+`, empty segments) and the fragment. When no segment with something in
//! it stays, the `?` goes too.
//!
//! Anything that cannot be split without ambiguity is [`CleanOutcome::NotCleaned`], never a guess:
//! a `;` in the query (some servers split there too); a `%` in a name not followed by two hex
//! digits; a name that decodes to `&`, `=` or `;` (it splits one way when split first and another
//! when decoded first); a result a browser would trim (a space or control character left at its
//! end); and a [`ParsedUrl`] that is not what [`parse_url`] gives for its own input (its fields are
//! public). A `+` in a name needs no rule: `+` and the space a form reads it as are both outside the
//! list's alphabet, so a name matches the same either way. A decoded byte outside ASCII never
//! matches a byte of the list, and what comes before it still counts for a prefix, whether or not
//! the name is valid UTF-8.
//!
//! The work is linear in the link, which [`CheckLimits::link_bytes`] bounds: one pass over the query
//! and two parses.
use super::data::TrackingParams;
use super::limits::CheckLimits;
use super::url::{ParsedUrl, Scheme, parse_url};

/// What cleaning did to a link.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CleanOutcome {
    /// Tracking parameters were removed.
    Cleaned {
        /// The link without them. It parses to the same scheme, host, port and userinfo.
        url: String,
        /// The name of each removed segment as written in the link (not decoded), in link order,
        /// once per segment.
        removed: Vec<String>,
    },
    /// The link has no tracking parameter.
    Unchanged,
    /// «No se ha podido limpiar»: no parameter list, or a query that cannot be split without
    /// ambiguity. Not an issue of the check (cleaning is not a security result).
    NotCleaned,
    /// Not an `http` or `https` link with a host.
    NotApplicable,
}

impl CleanOutcome {
    /// The outcome's code in the report (`docs/formats.md`, «Limpieza del enlace»).
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            CleanOutcome::Cleaned { .. } => "cleaned",
            CleanOutcome::Unchanged => "unchanged",
            CleanOutcome::NotCleaned => "not_cleaned",
            CleanOutcome::NotApplicable => "not_applicable",
        }
    }
}

/// Removes from `url` the query parameters whose name is in `params` (see the [module](self)).
///
/// Only `http` and `https` links with a host are cleaned; any other is
/// [`CleanOutcome::NotApplicable`]. Without `params` the link is [`CleanOutcome::NotCleaned`].
/// `limits` bounds the link ([`CheckLimits::link_bytes`]).
#[must_use]
pub fn clean_url(
    url: &ParsedUrl,
    params: Option<&TrackingParams>,
    limits: &CheckLimits,
) -> CleanOutcome {
    if !matches!(url.scheme, Scheme::Http | Scheme::Https) || url.host.is_none() {
        return CleanOutcome::NotApplicable;
    }
    let Some(params) = params else {
        return CleanOutcome::NotCleaned;
    };
    // The fields are public: only cut what the parser itself would find, so that a wrong range
    // never cuts the path or the authority.
    if parse_url(&url.input, limits).as_ref() != Ok(url) {
        return CleanOutcome::NotCleaned;
    }
    let Some(range) = url.query.clone() else {
        return CleanOutcome::Unchanged;
    };
    let input = url.input.as_str();
    let (Some(head), Some(query), Some(tail)) = (
        input.get(..range.start),
        input.get(range.clone()),
        input.get(range.end..),
    ) else {
        return CleanOutcome::NotCleaned;
    };
    if query.contains(';') {
        return CleanOutcome::NotCleaned;
    }

    let mut kept = Vec::new();
    let mut removed = Vec::new();
    for segment in query.split('&') {
        let name = segment.split_once('=').map_or(segment, |(name, _)| name);
        let Some(decoded) = decode_name(name) else {
            return CleanOutcome::NotCleaned;
        };
        if decoded.iter().any(|b| matches!(b, b'&' | b'=' | b';')) {
            return CleanOutcome::NotCleaned;
        }
        // Lossy decoding only replaces bytes outside ASCII, which never match the list's, and keeps
        // every ASCII byte where it was.
        if params.matches(&String::from_utf8_lossy(&decoded)) {
            removed.push(name.to_string());
        } else {
            kept.push(segment);
        }
    }
    if removed.is_empty() {
        return CleanOutcome::Unchanged;
    }

    let mut out = String::with_capacity(input.len());
    if kept.iter().all(|segment| segment.is_empty()) {
        let Some(before_mark) = head.strip_suffix('?') else {
            return CleanOutcome::NotCleaned;
        };
        out.push_str(before_mark);
    } else {
        out.push_str(head);
        out.push_str(&kept.join("&"));
    }
    out.push_str(tail);

    // A browser must read the result as written (nothing trimmed) and open the same place.
    match parse_url(&out, limits) {
        Ok(again)
            if again.input == out
                && again.scheme == url.scheme
                && again.host == url.host
                && again.port == url.port
                && again.userinfo == url.userinfo =>
        {
            CleanOutcome::Cleaned { url: out, removed }
        }
        _ => CleanOutcome::NotCleaned,
    }
}

/// The percent-decoded bytes of a parameter name, or `None` if a `%` is not followed by two hex
/// digits. `+` stays `+` (see the [module](self)).
fn decode_name(name: &str) -> Option<Vec<u8>> {
    let bytes = name.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while let Some(&b) = bytes.get(i) {
        if b == b'%' {
            let hi = bytes.get(i + 1).copied().and_then(hex_value)?;
            let lo = bytes.get(i + 2).copied().and_then(hex_value)?;
            out.push(hi << 4 | lo);
            i += 3;
        } else {
            out.push(b);
            i += 1;
        }
    }
    Some(out)
}

fn hex_value(c: u8) -> Option<u8> {
    char::from(c)
        .to_digit(16)
        .and_then(|d| u8::try_from(d).ok())
}
