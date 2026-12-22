// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
//! The Public Suffix List (<https://publicsuffix.org/>) in the KPS1 format (`docs/formats.md`,
//! «KPS1: sufijos públicos»), and the registrable domain (eTLD+1) of a host.
//!
//! KPS1 is the PSL's rules, one per line, already normalized: the header line `KPS1`, then rules of
//! the forms `name`, `*.name` and `!name`, sorted by bytes and unique, each line ended by `\n`.
//! [`kps1_from_psl_dat`] builds it from `public_suffix_list.dat` (used by `korin build`), dropping
//! the comments, which carry people's names and e-mail addresses. The list's content is MPL-2.0;
//! this code is not (MPL-2.0 is per file).
//!
//! **Fail closed.** A [`PublicSuffixes`] only exists if a whole KPS1 file loaded: one bad line, an
//! unsorted or repeated rule, a file without rules, over [`MAX_KPS1_BYTES`] or over
//! [`MAX_PSL_RULES`] rejects the file, and there is no empty or default value to fall back to. A
//! caller without one has no PSL at all, which it must report as a missing list; it can never
//! mistake a list that failed to load for a list in which nothing is a public suffix.
//!
//! Every rule name is exactly what [`parse_host`] produces for it (lowercase, punycode, a DNS name
//! that does not end in a number), so a rule and a host from [`parse_host`] compare byte for byte.
//! Lookups are binary searches over three sorted, packed tables (one allocation each): at most 3 ×
//! 127 searches for the deepest possible name, with no allocation.
use std::cmp::Ordering;
use std::fmt;

use super::limits::{
    MAX_KPS1_BYTES, MAX_LABEL_BYTES, MAX_NAME_BYTES, MAX_PSL_DAT_BYTES, MAX_PSL_RULES,
};
use super::url::{HostKind, parse_host};

/// The first line of a KPS1 file, with its line end.
const MAGIC: &[u8] = b"KPS1\n";
/// Labels in a name of at most [`MAX_NAME_BYTES`] bytes (`a.a.….a`).
const MAX_LABELS: usize = MAX_NAME_BYTES.div_ceil(2);

const ICANN_BEGIN: &str = "// ===BEGIN ICANN DOMAINS===";
const ICANN_END: &str = "// ===END ICANN DOMAINS===";
const PRIVATE_BEGIN: &str = "// ===BEGIN PRIVATE DOMAINS===";
const PRIVATE_END: &str = "// ===END PRIVATE DOMAINS===";

/// Why a KPS1 file or a `public_suffix_list.dat` text was rejected. The messages never include
/// the input; a line number is the only detail.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PslError {
    /// KPS1: the file does not start with the line `KPS1`. PSL text: it lacks its ICANN or
    /// PRIVATE section, leaves one open, or has no rule at all.
    #[error("not a public suffix list")]
    BadMagic,
    /// The line (counted from 1; in KPS1 the header is line 1) is not a valid rule. In KPS1 a file
    /// without any rule is a bad line 2.
    #[error("bad public suffix rule on line {line}")]
    BadRule {
        /// 1-based line number.
        line: usize,
    },
    /// KPS1: a rule is not after the previous one in byte order (a repeated rule included).
    #[error("public suffix rules not sorted or repeated")]
    NotSorted,
    /// Over [`MAX_KPS1_BYTES`] (KPS1, or the KPS1 a PSL text would make) or over
    /// [`MAX_PSL_DAT_BYTES`] (PSL text).
    #[error("public suffix list larger than the limit")]
    TooLarge,
    /// Over [`MAX_PSL_RULES`] rules.
    #[error("more public suffix rules than the limit")]
    TooManyRules,
}

/// Sorted, unique names packed in one string: name `i` is `text[ends[i - 1]..ends[i]]`.
#[derive(Clone, Default)]
struct RuleSet {
    text: Box<str>,
    ends: Box<[u32]>,
}

impl RuleSet {
    fn len(&self) -> usize {
        self.ends.len()
    }

    fn name(&self, i: usize) -> &str {
        let start = match i.checked_sub(1) {
            Some(prev) => self.ends.get(prev).copied().unwrap_or(0),
            None => 0,
        };
        let end = self.ends.get(i).copied().unwrap_or(0);
        self.text.get(start as usize..end as usize).unwrap_or("")
    }

    fn contains(&self, name: &str) -> bool {
        let (mut lo, mut hi) = (0, self.len());
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            match self.name(mid).as_bytes().cmp(name.as_bytes()) {
                Ordering::Less => lo = mid + 1,
                Ordering::Greater => hi = mid,
                Ordering::Equal => return true,
            }
        }
        false
    }
}

#[derive(Default)]
struct RuleSetBuilder {
    text: String,
    ends: Vec<u32>,
}

impl RuleSetBuilder {
    fn push(&mut self, name: &str) {
        self.text.push_str(name);
        // The file is at most MAX_KPS1_BYTES (2 MiB), so every offset fits in a u32.
        self.ends
            .push(u32::try_from(self.text.len()).unwrap_or(u32::MAX));
    }

    fn build(self) -> RuleSet {
        RuleSet {
            text: self.text.into_boxed_str(),
            ends: self.ends.into_boxed_slice(),
        }
    }
}

/// The form of a rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// `name`
    Exact,
    /// `*.name`: any one label under `name`.
    Wildcard,
    /// `!name`: `name` is not a public suffix; its parent is.
    Exception,
}

/// Splits a rule into its form and its name (not yet validated).
fn split_rule(rule: &str) -> (Kind, &str) {
    if let Some(name) = rule.strip_prefix('!') {
        (Kind::Exception, name)
    } else if let Some(name) = rule.strip_prefix("*.") {
        (Kind::Wildcard, name)
    } else {
        (Kind::Exact, rule)
    }
}

/// A rule name in KPS1 is exactly what [`parse_host`] makes of it: a domain (not an address) whose
/// ASCII form is the name itself. An exception names at least two labels, so that dropping its
/// leftmost label leaves a suffix.
///
/// [`label_starts`] already checks the DNS shape, the `[a-z0-9-_.]` alphabet and the IPv4 rule of
/// the URL Standard. On such a name UTS-46 in the URL flavour (no hyphen checks) is the identity
/// unless a label starts with `xn--`, so only those names pay for [`parse_host`]: the real list has
/// a few hundred. The fuzz target `psl_load` checks the equivalence on every rule it loads.
fn valid_rule_name(kind: Kind, name: &str) -> bool {
    let mut starts = [0u8; MAX_LABELS];
    let Some(labels) = label_starts(name, &mut starts) else {
        return false;
    };
    if kind == Kind::Exception && labels < 2 {
        return false;
    }
    if !name.starts_with("xn--") && !name.contains(".xn--") {
        return true;
    }
    matches!(parse_host(name), Ok(h) if h.kind == HostKind::Domain && h.ascii == name)
}

/// The public suffix rules of the PSL, loaded from a KPS1 file. There is no empty value: see the
/// module documentation («Fail closed»).
#[derive(Clone)]
pub struct PublicSuffixes {
    exact: RuleSet,
    wildcard: RuleSet,
    exception: RuleSet,
}

impl fmt::Debug for PublicSuffixes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PublicSuffixes")
            .field("exact", &self.exact.len())
            .field("wildcard", &self.wildcard.len())
            .field("exception", &self.exception.len())
            .finish()
    }
}

/// The result of the PSL algorithm on a valid name.
struct Prevailing {
    /// Byte offset where the name's label `k` from the right starts, for `k` in `1..=labels`
    /// (index `k - 1`).
    starts: [u8; MAX_LABELS],
    /// Labels of the name.
    labels: usize,
    /// Labels of its public suffix (at least 1).
    suffix_labels: usize,
    /// The prevailing rule is a rule of the list, not the default rule `*`.
    explicit: bool,
}

impl PublicSuffixes {
    /// Loads a KPS1 file. Any deviation from the format rejects the whole file (see [`PslError`]).
    ///
    /// The work is linear in the file, plus one UTS-46 check per rule with an `xn--` label (to prove
    /// that every rule is what [`parse_host`] makes of it).
    pub fn from_kps1(bytes: &[u8]) -> Result<PublicSuffixes, PslError> {
        if bytes.len() > MAX_KPS1_BYTES {
            return Err(PslError::TooLarge);
        }
        let mut rest = bytes.strip_prefix(MAGIC).ok_or(PslError::BadMagic)?;
        if rest.is_empty() {
            // A list without rules would make every name's last label its public suffix.
            return Err(PslError::BadRule { line: 2 });
        }
        let mut sets: [RuleSetBuilder; 3] = Default::default();
        let mut previous: &[u8] = &[];
        let mut count = 0usize;
        let mut line = 1usize;
        while !rest.is_empty() {
            line += 1;
            if count == MAX_PSL_RULES {
                return Err(PslError::TooManyRules);
            }
            let bad = PslError::BadRule { line };
            let end = rest.iter().position(|&b| b == b'\n').ok_or(bad)?;
            let (raw, tail) = rest.split_at(end);
            rest = tail.get(1..).unwrap_or(&[]);
            let rule = std::str::from_utf8(raw).map_err(|_| bad)?;
            let (kind, name) = split_rule(rule);
            if !valid_rule_name(kind, name) {
                return Err(bad);
            }
            if count > 0 && raw <= previous {
                return Err(PslError::NotSorted);
            }
            previous = raw;
            count += 1;
            // Lines are sorted, and within one form they share their prefix (`!`, `*.` or none),
            // so each table receives its names in sorted order.
            let set = match kind {
                Kind::Exact => &mut sets[0],
                Kind::Wildcard => &mut sets[1],
                Kind::Exception => &mut sets[2],
            };
            set.push(name);
        }
        let [exact, wildcard, exception] = sets;
        Ok(PublicSuffixes {
            exact: exact.build(),
            wildcard: wildcard.build(),
            exception: exception.build(),
        })
    }

    /// The registrable domain (eTLD+1) of `host_ascii`, as a slice of it: its public suffix plus
    /// one more label, by the algorithm of publicsuffix.org (the prevailing rule is an exception
    /// if one matches, else the matching rule with the most labels, else the default rule `*`).
    ///
    /// Callers pass [`Host::ascii`](crate::check::Host::ascii) of a host whose kind is
    /// [`HostKind::Domain`]: an IP address must be told apart before, by its [`HostKind`].
    ///
    /// `None` if `host_ascii` is itself a public suffix, and also if it is outside the alphabet
    /// or the shape of a domain as [`parse_host`] writes it: empty or over 253 bytes, an empty or
    /// overlong label (so a leading or trailing dot), a byte outside `[a-z0-9-_.]` (so uppercase
    /// and non-ASCII), or a last label that is a number (`127.0.0.1`, `a.0x1f`). It does not
    /// check UTS-46: an `xn--` label that is not valid punycode is taken as it is. So `None` does
    /// not say which of these it is: «is a suffix», «not a domain name» and «an address» look
    /// the same.
    #[must_use]
    pub fn registrable<'a>(&self, host_ascii: &'a str) -> Option<&'a str> {
        let p = self.prevailing(host_ascii)?;
        if p.suffix_labels >= p.labels {
            return None;
        }
        let start = *p.starts.get(p.suffix_labels)?;
        host_ascii.get(usize::from(start)..)
    }

    /// `name` is a public suffix by a rule of the list (not only by the default rule `*`): `uk`
    /// and `co.uk` are; `example.co.uk` is not, nor is a name only a wildcard's exception covers.
    /// `false` for a name outside the alphabet or the shape [`registrable`](Self::registrable)
    /// accepts.
    #[must_use]
    pub fn is_known_suffix(&self, name: &str) -> bool {
        self.prevailing(name)
            .is_some_and(|p| p.explicit && p.suffix_labels == p.labels)
    }

    /// Every name that has a public suffix of the list under it, with repeats: the proper parents
    /// of each rule and, for `*.name`, `name` too. An exception adds none (it names no suffix).
    pub fn suffix_parents(&self) -> impl Iterator<Item = &str> {
        let exact = (0..self.exact.len()).map(|i| (self.exact.name(i), false));
        let wildcard = (0..self.wildcard.len()).map(|i| (self.wildcard.name(i), true));
        exact.chain(wildcard).flat_map(|(name, own)| {
            let above = name
                .match_indices('.')
                .filter_map(|(dot, _)| name.get(dot + 1..));
            own.then_some(name).into_iter().chain(above)
        })
    }

    fn prevailing(&self, name: &str) -> Option<Prevailing> {
        let mut starts = [0u8; MAX_LABELS];
        let labels = label_starts(name, &mut starts)?;
        let mut longest = 0usize;
        let mut exception = 0usize;
        let mut parent = name;
        for k in 1..=labels {
            let suffix = name.get(usize::from(*starts.get(k - 1)?)..)?;
            if self.exact.contains(suffix) {
                longest = k;
            }
            // `*.parent` matches `x.parent`, `parent` being the suffix of one label fewer.
            if k >= 2 && self.wildcard.contains(parent) {
                longest = k;
            }
            if self.exception.contains(suffix) {
                exception = k;
            }
            parent = suffix;
        }
        let (suffix_labels, explicit) = if exception > 0 {
            (exception - 1, true)
        } else if longest > 0 {
            (longest, true)
        } else {
            (1, false)
        };
        Some(Prevailing {
            starts,
            labels,
            suffix_labels,
            explicit,
        })
    }
}

/// Checks that `name` is a domain as [`parse_host`] writes it and fills `starts[k - 1]` with the
/// offset of its suffix of `k` labels. Returns the number of labels.
fn label_starts(name: &str, starts: &mut [u8; MAX_LABELS]) -> Option<usize> {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_NAME_BYTES {
        return None;
    }
    let mut labels = 0usize;
    let mut end = bytes.len();
    loop {
        let start = bytes
            .get(..end)?
            .iter()
            .rposition(|&b| b == b'.')
            .map_or(0, |dot| dot + 1);
        let label = bytes.get(start..end)?;
        if label.is_empty()
            || label.len() > MAX_LABEL_BYTES
            || !label
                .iter()
                .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_'))
            || (labels == 0 && is_number(label))
        {
            return None;
        }
        *starts.get_mut(labels)? = u8::try_from(start).ok()?;
        labels += 1;
        if start == 0 {
            return Some(labels);
        }
        end = start - 1;
    }
}

/// A last label that makes the URL Standard read the host as an IPv4 address: decimal digits, or
/// `0x` and hexadecimal digits (lowercase, as in a normalized host).
fn is_number(label: &[u8]) -> bool {
    match label.strip_prefix(b"0x") {
        Some(hex) => hex.iter().all(u8::is_ascii_hexdigit),
        None => label.iter().all(u8::is_ascii_digit),
    }
}

/// Builds a KPS1 file from the text of `public_suffix_list.dat`.
///
/// Reads the rules of the ICANN and PRIVATE sections, both required, and drops every comment and
/// empty line. As the PSL format says, a rule is read up to its first whitespace. Each rule goes
/// through [`parse_host`] (Unicode becomes punycode, uppercase becomes lowercase); one that does not
/// give a domain, or that carries `%` or ends in a dot (`.`, or the full stop U+3002, U+FF0E or
/// U+FF61 that UTS-46 maps to `.`), is [`PslError::BadRule`] with its line. A
/// rule outside both sections, or a section marker out of place, is also a bad line. Repeated rules
/// (the same name in Unicode and in punycode) become one. The result is checked by loading it with
/// [`PublicSuffixes::from_kps1`].
pub fn kps1_from_psl_dat(text: &str) -> Result<Vec<u8>, PslError> {
    #[derive(PartialEq)]
    enum Section {
        Outside,
        Icann,
        Private,
    }
    if text.len() > MAX_PSL_DAT_BYTES {
        return Err(PslError::TooLarge);
    }
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut section = Section::Outside;
    let (mut icann_done, mut private_done) = (false, false);
    // Each rule with the line of the PSL text it came from.
    let mut rules: Vec<(String, usize)> = Vec::new();
    for (index, raw) in text.split('\n').enumerate() {
        let line = index + 1;
        let bad = PslError::BadRule { line };
        let trimmed = raw.trim();
        match trimmed {
            ICANN_BEGIN if section == Section::Outside && !icann_done => {
                section = Section::Icann;
                continue;
            }
            ICANN_END if section == Section::Icann => {
                section = Section::Outside;
                icann_done = true;
                continue;
            }
            PRIVATE_BEGIN if section == Section::Outside && !private_done => {
                section = Section::Private;
                continue;
            }
            PRIVATE_END if section == Section::Private => {
                section = Section::Outside;
                private_done = true;
                continue;
            }
            ICANN_BEGIN | ICANN_END | PRIVATE_BEGIN | PRIVATE_END => return Err(bad),
            _ => {}
        }
        if trimmed.is_empty() || trimmed.starts_with("//") {
            continue;
        }
        if section == Section::Outside {
            return Err(bad);
        }
        let token = trimmed.split_whitespace().next().ok_or(bad)?;
        rules.push((normalize_rule(token).ok_or(bad)?, line));
        if rules.len() > MAX_PSL_RULES.saturating_mul(4) {
            // Far more than any list after merging repeats: stop before using more memory.
            return Err(PslError::TooManyRules);
        }
    }
    if !icann_done || !private_done || section != Section::Outside || rules.is_empty() {
        return Err(PslError::BadMagic);
    }
    // Sorted by rule, then by line: of repeated rules the first in the text is kept.
    rules.sort_unstable();
    rules.dedup_by(|later, first| later.0 == first.0);
    if rules.len() > MAX_PSL_RULES {
        return Err(PslError::TooManyRules);
    }
    let size = MAGIC.len() + rules.iter().map(|(r, _)| r.len() + 1).sum::<usize>();
    if size > MAX_KPS1_BYTES {
        return Err(PslError::TooLarge);
    }
    let mut out = Vec::with_capacity(size);
    out.extend_from_slice(MAGIC);
    for (rule, _) in &rules {
        out.extend_from_slice(rule.as_bytes());
        out.push(b'\n');
    }
    let origins: Vec<usize> = rules.iter().map(|&(_, line)| line).collect();
    PublicSuffixes::from_kps1(&out).map_err(|err| dat_error(err, &origins))?;
    Ok(out)
}

/// An error of the self-check (loading the KPS1 just built) as an error about the PSL text: a bad
/// KPS1 line `n` is rule `n - 2` of `origins`, the PSL line each rule came from. A KPS1 line that
/// names no rule cannot happen; it would mean the KPS1 is not one, so it is `BadMagic`.
fn dat_error(err: PslError, origins: &[usize]) -> PslError {
    match err {
        PslError::BadRule { line } => line
            .checked_sub(2)
            .and_then(|rule| origins.get(rule))
            .map_or(PslError::BadMagic, |&line| PslError::BadRule { line }),
        other => other,
    }
}

/// The characters UTS-46 reads as a label separator: `.` and the full stops it maps to `.`.
const FULL_STOPS: [char; 4] = ['.', '\u{3002}', '\u{FF0E}', '\u{FF61}'];

/// One PSL rule in KPS1 form, or `None` if it does not normalize.
fn normalize_rule(token: &str) -> Option<String> {
    let (kind, name) = split_rule(token);
    // UTS-46 maps the full stops U+3002, U+FF0E and U+FF61 to `.`, as it does in any host: inside
    // a rule they separate labels; at its end they are a final dot, which `parse_host` would drop.
    if name.is_empty() || name.contains('%') || name.ends_with(FULL_STOPS) {
        return None;
    }
    let host = parse_host(name).ok()?;
    if host.kind != HostKind::Domain || (kind == Kind::Exception && !host.ascii.contains('.')) {
        return None;
    }
    let prefix = match kind {
        Kind::Exact => "",
        Kind::Wildcard => "*.",
        Kind::Exception => "!",
    };
    Some(format!("{prefix}{}", host.ascii))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn self_check_reports_the_line_of_the_psl_text() {
        // KPS1 line 2 is the first rule, whose rule came from line 9 of the PSL text.
        let origins = [9, 4, 12];
        assert_eq!(
            dat_error(PslError::BadRule { line: 2 }, &origins),
            PslError::BadRule { line: 9 }
        );
        assert_eq!(
            dat_error(PslError::BadRule { line: 4 }, &origins),
            PslError::BadRule { line: 12 }
        );
        // A KPS1 line that names no rule (the header, past the end) cannot come from a rule.
        for line in [0, 1, 5] {
            assert_eq!(
                dat_error(PslError::BadRule { line }, &origins),
                PslError::BadMagic
            );
        }
        for err in [
            PslError::BadMagic,
            PslError::NotSorted,
            PslError::TooLarge,
            PslError::TooManyRules,
        ] {
            assert_eq!(dat_error(err, &origins), err);
        }
    }
}
