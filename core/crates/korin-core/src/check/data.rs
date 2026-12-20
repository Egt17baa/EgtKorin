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

use super::fold::fold_for_match;
use super::limits::{
    MAX_BRAND_DOMAINS, MAX_BRAND_ID_BYTES, MAX_BRAND_TOKENS, MAX_BRANDS, MAX_BRANDS_JSON_BYTES,
    MAX_LABEL_BYTES, MAX_PARAM_BYTES, MAX_PARAMS_BYTES, MAX_PARAMS_LINES, MIN_BRAND_TOKEN_CHARS,
};
use crate::domain::normalize;

/// The only version of `marcas.json`.
const BRANDS_VERSION: u32 = 1;

/// Names in [`Brand::names`], and again in [`Brand::names_cased`], at most.
pub const MAX_BRAND_NAMES: usize = 16;
/// Bytes of one brand name, at most.
pub const MAX_BRAND_NAME_BYTES: usize = 64;
/// Words of one brand name, at most.
pub const MAX_BRAND_NAME_WORDS: usize = 4;
/// Letters and digits of one brand name, at least (spaces and punctuation do not count).
pub const MIN_BRAND_NAME_CHARS: usize = 3;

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
    /// The brand at this index (0-based) has more than [`MAX_BRAND_DOMAINS`] homonyms, a repeated
    /// one, one that is not normalised or has a single label, or one that is also one of its
    /// official domains (director §100.3).
    #[error("bad homonym in brand {brand}")]
    BadHomonym { brand: usize },
    /// The brand at this index (0-based) has a name in `names` or `names_cased` outside the rules
    /// of [`Brand::names`] and [`Brand::names_cased`], more than [`MAX_BRAND_NAMES`] in one of the
    /// two lists, or the same name twice (in the two lists together, comparing with
    /// [`fold_for_match`]).
    #[error("bad name in brand {brand}")]
    BadName { brand: usize },
    /// The brand at this index (0-based) has a name that an earlier brand also has, comparing
    /// with [`fold_for_match`]: one message naming it would name both (review M1 of Task 10b).
    #[error("name of brand {brand} shared with an earlier brand")]
    SharedName { brand: usize },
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
    /// Domains of another holder with the same name (a town's site with a bank's name; director
    /// §100.3), empty when the file has none: at most [`MAX_BRAND_DOMAINS`], distinct, each as a
    /// domain of [`Brand::domains`] and none of them one of those. On a host that is one of them
    /// or under one, this brand gives no host signal; a homonym is **never** official (it
    /// silences no other brand and no other signal).
    pub homonyms: Vec<String>,
    /// Names as written in a message, matched in any case. Empty when the file has none; a brand
    /// without `names` or `names_cased` is not recognised in the text of a message (its `tokens`
    /// still serve the host). Each name, in either list: 1 to [`MAX_BRAND_NAME_WORDS`] words
    /// separated by one space, with no space at the start or the end; only letters (Unicode
    /// alphabetic), ASCII digits, space, `-`, `'`, `.` and `&`; at most [`MAX_BRAND_NAME_BYTES`]
    /// bytes and at least [`MIN_BRAND_NAME_CHARS`] letters or digits. At most [`MAX_BRAND_NAMES`]
    /// per list, and no name twice in the brand, in the two lists together, comparing with
    /// [`fold_for_match`]; no name of another brand either (the same comparison). A short name is
    /// welcome here: `Ejem` matches «Ejem: …» (director §100.2 withdraws §96.1.6's rule).
    pub names: Vec<String>,
    /// Names that are also common words or places, matched only as written. Empty when the file
    /// has none. The rules of [`Brand::names`], and each name starts with an uppercase letter. An
    /// entry written all in capitals matches only a word all in capitals (director §100.2).
    pub names_cased: Vec<String>,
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
    #[serde(default)]
    homonyms: Vec<String>,
    #[serde(default)]
    names: Vec<String>,
    #[serde(default)]
    names_cased: Vec<String>,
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

/// A character of a name that counts as a letter or a digit.
pub(crate) fn is_name_alnum(c: char) -> bool {
    c.is_alphabetic() || c.is_ascii_digit()
}

/// The rules every name follows, in `names` or `names_cased` (see [`Brand::names`]).
fn valid_name_shape(name: &str) -> bool {
    name.len() <= MAX_BRAND_NAME_BYTES
        && name.split(' ').count() <= MAX_BRAND_NAME_WORDS
        && name.split(' ').all(|word| !word.is_empty())
        && name
            .chars()
            .all(|c| is_name_alnum(c) || matches!(c, ' ' | '-' | '\'' | '.' | '&'))
        && name.chars().filter(|&c| is_name_alnum(c)).count() >= MIN_BRAND_NAME_CHARS
}

fn valid_name_cased(name: &str) -> bool {
    valid_name_shape(name) && name.chars().next().is_some_and(char::is_uppercase)
}

/// The folded names ([`fold_for_match`]) of one brand's `names` and `names_cased`, or `None` if
/// a list has more than [`MAX_BRAND_NAMES`], a name is not valid for its list, or two names fold
/// the same (review M2 of Task 10b).
fn folded_names(names: &[String], names_cased: &[String]) -> Option<HashSet<String>> {
    if names.len() > MAX_BRAND_NAMES || names_cased.len() > MAX_BRAND_NAMES {
        return None;
    }
    let mut folded = HashSet::with_capacity(names.len() + names_cased.len());
    let all_valid = names
        .iter()
        .all(|n| valid_name_shape(n) && folded.insert(fold_for_match(n)))
        && names_cased
            .iter()
            .all(|n| valid_name_cased(n) && folded.insert(fold_for_match(n)));
    all_valid.then_some(folded)
}

/// 0 to [`MAX_BRAND_DOMAINS`] distinct homonyms, each a valid domain and none of `domains`.
fn valid_homonyms(homonyms: &[String], domains: &[String]) -> bool {
    let mut seen = HashSet::with_capacity(homonyms.len());
    homonyms.len() <= MAX_BRAND_DOMAINS
        && homonyms
            .iter()
            .all(|h| valid_domain(h) && !domains.contains(h) && seen.insert(h.as_str()))
}

/// 1 to `max` distinct items, each `valid`.
fn valid_list(items: &[String], max: usize, valid: fn(&str) -> bool) -> bool {
    let mut seen = HashSet::with_capacity(items.len());
    (1..=max).contains(&items.len()) && items.iter().all(|i| valid(i) && seen.insert(i.as_str()))
}

/// Parses and validates a `marcas.json`:
/// `{"version":1,"brands":[{"id":"…","tokens":["…"],"domains":["…"]}]}`, with the optional
/// `"homonyms":["…"]`, `"names":["…"]` and `"names_cased":["…"]` in a brand (missing is empty),
/// no other field, at most [`MAX_BRANDS_JSON_BYTES`] (checked before parsing) and 1 to
/// [`MAX_BRANDS`] brands, each as [`Brand`] documents. Any deviation rejects the whole file (see [`CheckDataError`]).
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
    // The folded names of the brands read so far (each brand's own are distinct).
    let mut names: HashSet<String> = HashSet::new();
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
        if !valid_homonyms(&b.homonyms, &b.domains) {
            return Err(CheckDataError::BadHomonym { brand });
        }
        let Some(folded) = folded_names(&b.names, &b.names_cased) else {
            return Err(CheckDataError::BadName { brand });
        };
        for name in folded {
            if !names.insert(name) {
                return Err(CheckDataError::SharedName { brand });
            }
        }
    }
    Ok(file
        .brands
        .into_iter()
        .map(|b| Brand {
            id: b.id,
            tokens: b.tokens,
            domains: b.domains,
            homonyms: b.homonyms,
            names: b.names,
            names_cased: b.names_cased,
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
