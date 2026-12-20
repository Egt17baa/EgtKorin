// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
//! The checker's own data files (`docs/formats.md`, «Comprobador: contexto de listas»): the brand
//! list `marcas.json` ([`parse_brands`]) and the tracking parameter list
//! ([`parse_tracking_params`]).
//!
//! **Fail closed.** Either parser accepts a whole file or nothing: one entry outside the rules, a
//! file over its limits or a file without entries is an error, and there is no empty or default
//! value to fall back to. The caller records such a file as unreadable
//! ([`MissingWhy::Unreadable`](crate::check::MissingWhy::Unreadable)), never as an empty list.

use std::collections::HashSet;

use serde::Deserialize;

use super::limits::{
    MAX_BRAND_DOMAINS, MAX_BRAND_ID_BYTES, MAX_BRAND_TOKENS, MAX_BRANDS, MAX_BRANDS_JSON_BYTES,
    MAX_LABEL_BYTES, MAX_PARAM_BYTES, MAX_PARAMS_BYTES, MAX_PARAMS_LINES, MIN_BRAND_TOKEN_CHARS,
};
use crate::domain::normalize;

/// The only version of `marcas.json`.
const BRANDS_VERSION: u32 = 1;

/// Why a data file of the checker was rejected. The messages never include an entry; a brand
/// index or a line number is the only detail (the JSON parser's message may name a field).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CheckDataError {
    /// Over [`MAX_BRANDS_JSON_BYTES`] or [`MAX_PARAMS_BYTES`]; not parsed.
    #[error("data file larger than the limit")]
    TooLarge,
    /// `marcas.json`: not well-formed JSON, or not its documented shape (an unknown, missing or
    /// repeated field, an array in place of an object, a value of the wrong type).
    #[error("invalid brand JSON: {0}")]
    Json(String),
    /// `marcas.json`: a `version` other than 1.
    #[error("unsupported brand file version {0}")]
    UnsupportedVersion(u32),
    /// `marcas.json`: over [`MAX_BRANDS`] brands.
    #[error("more brands than the limit")]
    TooMany,
    /// A file without a single brand or parameter.
    #[error("data file without entries")]
    Empty,
    /// The brand at this index (0-based, in file order) has an id that is not 1 to
    /// [`MAX_BRAND_ID_BYTES`] bytes of `[a-z0-9-]`.
    #[error("bad id in brand {brand}")]
    BadId { brand: usize },
    /// The brand at this index (0-based) repeats the id of an earlier one.
    #[error("repeated id in brand {brand}")]
    DuplicateId { brand: usize },
    /// The brand at this index (0-based) has no token, more than [`MAX_BRAND_TOKENS`], a repeated
    /// one, or a token that is not [`MIN_BRAND_TOKEN_CHARS`] to 63 characters of `[a-z0-9]`.
    #[error("bad token in brand {brand}")]
    BadToken { brand: usize },
    /// The brand at this index (0-based) has no domain, more than [`MAX_BRAND_DOMAINS`], a
    /// repeated one, or a domain that is not normalised or has a single label.
    #[error("bad domain in brand {brand}")]
    BadDomain { brand: usize },
    /// Parameter list: over [`MAX_PARAMS_LINES`] lines.
    #[error("more lines than the limit")]
    TooManyLines,
    /// Parameter list: the line (1-based) is not a comment, a blank line, a name or a `prefix*`.
    #[error("bad tracking parameter on line {line}")]
    BadParam { line: usize },
    /// Parameter list: the line (1-based) repeats an earlier name, or an earlier prefix.
    #[error("repeated tracking parameter on line {line}")]
    DuplicateParam { line: usize },
}

/// One brand of `marcas.json`: the words that name it in a host and its official domains.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Brand {
    /// Identifier, 1 to [`MAX_BRAND_ID_BYTES`] bytes of `[a-z0-9-]`, unique in the file.
    pub id: String,
    /// 1 to [`MAX_BRAND_TOKENS`] distinct tokens, each [`MIN_BRAND_TOKEN_CHARS`] to 63 characters
    /// of `[a-z0-9]`.
    pub tokens: Vec<String>,
    /// 1 to [`MAX_BRAND_DOMAINS`] distinct official domains, each normalised
    /// ([`crate::domain::normalize`] leaves it unchanged) and of at least two labels.
    pub domains: Vec<String>,
}

#[derive(Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
struct RawFile {
    version: u32,
    brands: Vec<RawBrand>,
}

#[derive(Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
struct RawBrand {
    id: String,
    tokens: Vec<String>,
    domains: Vec<String>,
}

// Objects only: not the array of field values a derive also accepts (strict_json).
crate::strict_json!(object RawFile);
crate::strict_json!(object RawBrand);

fn valid_id(id: &str) -> bool {
    (1..=MAX_BRAND_ID_BYTES).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn valid_token(token: &str) -> bool {
    (MIN_BRAND_TOKEN_CHARS..=MAX_LABEL_BYTES).contains(&token.len())
        && token
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
}

fn valid_domain(domain: &str) -> bool {
    domain.contains('.') && normalize(domain).as_deref() == Some(domain)
}

/// 1 to `max` distinct items, each `valid`.
fn valid_list(items: &[String], max: usize, valid: fn(&str) -> bool) -> bool {
    let mut seen = HashSet::with_capacity(items.len());
    (1..=max).contains(&items.len()) && items.iter().all(|i| valid(i) && seen.insert(i.as_str()))
}

/// Parses and validates a `marcas.json`:
/// `{"version":1,"brands":[{"id":"…","tokens":["…"],"domains":["…"]}]}`, no other field, at
/// most [`MAX_BRANDS_JSON_BYTES`] (checked before parsing) and 1 to [`MAX_BRANDS`] brands, each
/// as [`Brand`] documents. Any deviation rejects the whole file (see [`CheckDataError`]).
pub fn parse_brands(json: &str) -> Result<Vec<Brand>, CheckDataError> {
    if json.len() > MAX_BRANDS_JSON_BYTES {
        return Err(CheckDataError::TooLarge);
    }
    let file: RawFile =
        serde_json::from_str(json).map_err(|e| CheckDataError::Json(e.to_string()))?;
    if file.version != BRANDS_VERSION {
        return Err(CheckDataError::UnsupportedVersion(file.version));
    }
    if file.brands.len() > MAX_BRANDS {
        return Err(CheckDataError::TooMany);
    }
    if file.brands.is_empty() {
        return Err(CheckDataError::Empty);
    }
    let mut ids = HashSet::with_capacity(file.brands.len());
    for (brand, b) in file.brands.iter().enumerate() {
        if !valid_id(&b.id) {
            return Err(CheckDataError::BadId { brand });
        }
        if !ids.insert(b.id.as_str()) {
            return Err(CheckDataError::DuplicateId { brand });
        }
        if !valid_list(&b.tokens, MAX_BRAND_TOKENS, valid_token) {
            return Err(CheckDataError::BadToken { brand });
        }
        if !valid_list(&b.domains, MAX_BRAND_DOMAINS, valid_domain) {
            return Err(CheckDataError::BadDomain { brand });
        }
    }
    Ok(file
        .brands
        .into_iter()
        .map(|b| Brand {
            id: b.id,
            tokens: b.tokens,
            domains: b.domains,
        })
        .collect())
}

/// The tracking parameters the link cleaner removes: exact names and name prefixes, all in
/// lowercase. There is no empty value: see the module documentation («Fail closed»).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrackingParams {
    /// Sorted by bytes, unique.
    exact: Box<[Box<str>]>,
    /// In file order, unique.
    prefixes: Box<[Box<str>]>,
}

impl TrackingParams {
    /// Whether the parameter `name` (already percent-decoded by the caller) is one of the exact
    /// names or starts with one of the prefixes, comparing ASCII letters without regard to case.
    /// A name with a byte outside ASCII never matches a byte of the list (every entry is ASCII).
    #[must_use]
    pub fn matches(&self, name: &str) -> bool {
        let lower = || name.bytes().map(|b| b.to_ascii_lowercase());
        let exact = self
            .exact
            .binary_search_by(|e| e.bytes().cmp(lower()))
            .is_ok();
        exact
            || self.prefixes.iter().any(|p| {
                name.as_bytes()
                    .get(..p.len())
                    .is_some_and(|head| head.eq_ignore_ascii_case(p.as_bytes()))
            })
    }
}

fn valid_param(name: &str) -> bool {
    (1..=MAX_PARAM_BYTES).contains(&name.len())
        && name.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'.' | b'-')
        })
}

/// Parses a tracking parameter list: one entry per line, either a name (`fbclid`) or a prefix
/// ended by `*` (`utm_*`), each 1 to [`MAX_PARAM_BYTES`] bytes of `[a-z0-9_.-]` before the `*`.
/// `#` starts a comment that runs to the end of the line; ASCII whitespace around an entry
/// (space, tab, carriage return, form feed) is ignored, and so are blank lines and one byte order mark at the start. At most
/// [`MAX_PARAMS_BYTES`] (checked before reading) and [`MAX_PARAMS_LINES`] lines, all of them
/// counted, with at least one entry. A repeated name or a repeated prefix rejects the file, and so
/// does any other line (see [`CheckDataError`]).
pub fn parse_tracking_params(text: &str) -> Result<TrackingParams, CheckDataError> {
    if text.len() > MAX_PARAMS_BYTES {
        return Err(CheckDataError::TooLarge);
    }
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut exact: Vec<Box<str>> = Vec::new();
    let mut prefixes: Vec<Box<str>> = Vec::new();
    let mut seen_exact = HashSet::new();
    let mut seen_prefix = HashSet::new();
    for (i, raw) in text.lines().enumerate() {
        let line = i + 1;
        if line > MAX_PARAMS_LINES {
            return Err(CheckDataError::TooManyLines);
        }
        let entry = raw.split('#').next().unwrap_or("").trim_ascii();
        if entry.is_empty() {
            continue;
        }
        let (name, is_prefix) = match entry.strip_suffix('*') {
            Some(prefix) => (prefix, true),
            None => (entry, false),
        };
        if !valid_param(name) {
            return Err(CheckDataError::BadParam { line });
        }
        let (seen, out) = if is_prefix {
            (&mut seen_prefix, &mut prefixes)
        } else {
            (&mut seen_exact, &mut exact)
        };
        if !seen.insert(name) {
            return Err(CheckDataError::DuplicateParam { line });
        }
        out.push(name.into());
    }
    if exact.is_empty() && prefixes.is_empty() {
        return Err(CheckDataError::Empty);
    }
    exact.sort_unstable();
    Ok(TrackingParams {
        exact: exact.into_boxed_slice(),
        prefixes: prefixes.into_boxed_slice(),
    })
}
