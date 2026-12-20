// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
//! The source readers of `korin lists build` that `korin-core` does not have (plan 5c Task 12):
//! `echap-websites`, `suricata-et` and `hashes-text`. Each is a fixed line reader, never a general
//! parser (no YAML, no Suricata engine, no regex); the rules are in `docs/formats.md`, «Reglas de
//! las listas de origen». Anything a reader does not take for certain is counted in `skipped`.

use super::fp;
use korin_core::domain::normalize;
use korin_core::filter::MatchKind;
use korin_core::hashset::Sha256;
use korin_core::lists::ParseReport;

/// Lowest and highest `sid` of the ET-authored BSD range a `suricata-et` source may give
/// (ficha `et-open-phishing`, condition (a)).
pub const ET_SID_MIN: u64 = 2_000_000;
pub const ET_SID_MAX: u64 = 2_099_999;
/// A `suricata-et` rule counts only if its `updated_at` is at most this many months before the
/// build date (condition (c)).
pub const ET_MAX_AGE_MONTHS: i64 = 18;
/// The only hosts a `reference:url` of a `suricata-et` rule may point to (condition (b)), the
/// names themselves or any subdomain.
const ET_OWN_REFERENCE_HOSTS: [&str; 2] = ["proofpoint.com", "emergingthreats.net"];
/// Words of a `msg` that attribute the finding to a third party or say the name is not the
/// actor's own (conditions (b) and (d)); compared without case.
const ET_MSG_REFUSED: [&str; 5] = ["observed by", "@", "h/t", "compromised", "legitimate"];
/// Options of a rule that do not change which name it matches; every other option is part of
/// the rule's shape, which must be one of the two of [`et_shape`].
const ET_NEUTRAL_OPTIONS: [&str; 12] = [
    "msg",
    "reference",
    "classtype",
    "sid",
    "rev",
    "gid",
    "metadata",
    "flow",
    "fast_pattern",
    "nocase",
    "target",
    "priority",
];

/// `echap-websites`: the items `- <name>` of every `websites:` key of Echap's `ioc.yaml`, as exact
/// entries. A line reader, not a YAML parser: every other key (`packages`, `certificates`, `c2`,
/// names, free text) is ignored, and the block ends at the first line that is not one of its
/// items. An item that is not a name (a URL, a mapping, text) is skipped. The text of a block
/// scalar (`key: |`, `key: >-`...: every line more indented than its key) is free text, never
/// read (review of Task 12, m-2).
pub fn parse_echap_websites(text: &str) -> ParseReport {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut report = ParseReport::default();
    // Indentation of the `websites:` key whose block is open.
    let mut block: Option<usize> = None;
    // Column of the key (or item) whose block scalar is open.
    let mut scalar: Option<usize> = None;
    for line in text.lines() {
        let content = line.trim_end();
        let trimmed = content.trim_start();
        if trimmed.is_empty() {
            continue;
        }
        let indent = content.len() - trimmed.len();
        if let Some(col) = scalar {
            if indent > col {
                continue;
            }
            scalar = None;
        }
        if trimmed.starts_with('#') {
            continue;
        }
        if let Some(key_indent) = block {
            if indent >= key_indent && (trimmed == "-" || trimmed.starts_with("- ")) {
                let item = strip_yaml_comment(trimmed.get(1..).unwrap_or_default()).trim();
                if block_scalar(item) {
                    scalar = Some(indent);
                }
                match yaml_scalar(item).and_then(normalize) {
                    Some(d) => report.domains.push((d, MatchKind::Exact)),
                    None => report.skipped += 1,
                }
                continue;
            }
            block = None;
        }
        // The key may be the first of a list item (`- websites:`): its column is after the `- `.
        let key = trimmed.strip_prefix("- ").map_or(trimmed, str::trim_start);
        let column = indent + trimmed.len() - key.len();
        if key
            .split_once(':')
            .is_some_and(|(_, v)| block_scalar(strip_yaml_comment(v).trim()))
        {
            scalar = Some(column);
        }
        if let Some(rest) = key.strip_prefix("websites:") {
            if strip_yaml_comment(rest).trim().is_empty() {
                block = Some(column);
            } else {
                // `websites: [a, b]` or a value on the same line: not read, never silent.
                report.skipped += 1;
            }
        }
    }
    report
}

/// A block scalar indicator: `|` or `>`, then only chomping and indentation indicators.
fn block_scalar(v: &str) -> bool {
    v.strip_prefix(['|', '>'])
        .is_some_and(|rest| rest.bytes().all(|b| matches!(b, b'-' | b'+' | b'0'..=b'9')))
}

/// The text before a ` #` comment.
fn strip_yaml_comment(s: &str) -> &str {
    s.find(" #").map_or(s, |i| s.get(..i).unwrap_or_default())
}

/// A plain or quoted YAML scalar that is a single word (no mapping, no flow collection).
fn yaml_scalar(item: &str) -> Option<&str> {
    let unquoted = item
        .strip_prefix('"')
        .and_then(|r| r.strip_suffix('"'))
        .or_else(|| item.strip_prefix('\'').and_then(|r| r.strip_suffix('\'')))
        .unwrap_or(item);
    let plain = !unquoted.is_empty()
        && !unquoted
            .chars()
            .any(|c| c.is_whitespace() || matches!(c, ':' | '"' | '\'' | '[' | ']' | '{' | '}'));
    plain.then_some(unquoted)
}

/// What [`parse_suricata_et`] read: the entries and the lines that are not a well-formed rule
/// (`skipped`, in the source's skipped ratio), and apart the well-formed rules the policy leaves
/// out (`filtered`: `sid`, reference, `msg`, age, action or shape), which never enter the ratio
/// (director's decision §118, I-1 (c)).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FilteredReport {
    pub report: ParseReport,
    pub filtered: usize,
}

/// One option of a rule: `key` or `key:value`.
type RuleOption<'a> = (&'a str, Option<&'a str>);

/// One rule line, judged.
enum EtRule {
    Entry(String, MatchKind),
    /// Well formed, left out by the policy.
    Filtered,
    /// Not a well-formed rule.
    Malformed,
}

/// Longest `max_entry_age_days` a `suricata-et` source may set: the shortest 18 months (546 days,
/// from September to February of a common year), so the field can only shorten the window of
/// condition (c), never lengthen it (director's decision §118, I-2).
pub const ET_MAX_ENTRY_AGE_DAYS: u64 = 546;

/// `suricata-et`: the ET-authored, recent `alert` rules of `emerging-phishing.rules` that match
/// one exact name (`dns.query`/`tls.sni`; `content:"<n>"` and `bsize:<len(n)>`, in either order)
/// or one name and its subdomains (`dotprefix; content:".<n>"; endswith`). `today` is the build
/// date (`YYYY-MM-DD`); `max_age_days` (the source's `max_entry_age_days`) may shorten the window
/// of [`ET_MAX_AGE_MONTHS`] months, never lengthen it. With an invalid `today` no rule is judged
/// and every rule is skipped. Blank lines and `#` lines (disabled rules) are not rules.
pub fn parse_suricata_et(text: &str, today: &str, max_age_days: Option<u64>) -> FilteredReport {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut out = FilteredReport::default();
    let window = recent_window(today, max_age_days);
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        match window.map_or(EtRule::Malformed, |w| et_rule(line, w)) {
            EtRule::Entry(name, kind) => out.report.domains.push((name, kind)),
            EtRule::Filtered => out.filtered += 1,
            EtRule::Malformed => out.report.skipped += 1,
        }
    }
    out
}

/// First and last day (days since the epoch) of the window of recent rules: from the same day
/// [`ET_MAX_AGE_MONTHS`] months before `today` (the month's last day if it has fewer), or from
/// `max_age_days` days before it if that is later, to `today`.
fn recent_window(today: &str, max_age_days: Option<u64>) -> Option<(i64, i64)> {
    let last = fp::date_days(today)?;
    let y: i64 = today.get(0..4)?.parse().ok()?;
    let m: i64 = today.get(5..7)?.parse().ok()?;
    let d: u32 = today.get(8..10)?.parse().ok()?;
    let months = y * 12 + (m - 1) - ET_MAX_AGE_MONTHS;
    let (fy, fm) = (months.div_euclid(12), months.rem_euclid(12) + 1);
    let mut first = (1..=d)
        .rev()
        .find_map(|day| fp::date_days(&format!("{fy:04}-{fm:02}-{day:02}")))?;
    if let Some(days) = max_age_days {
        first = first.max(last - i64::try_from(days).ok()?);
    }
    Some((first, last))
}

/// One rule line: malformed (no `action header (options)`, an unterminated quote, `sid`, `msg`
/// or `metadata` missing or repeated, a `sid` that is not a number, a `msg` not in quotes, a
/// `reference` without a comma, `updated_at` missing, repeated or not a date), filtered by the
/// policy (conditions (a) to (d) of the ficha `et-open-phishing`, and an action other than
/// `alert`), or one entry.
fn et_rule(line: &str, (first, last): (i64, i64)) -> EtRule {
    let Some((head, options)) = rule_parts(line) else {
        return EtRule::Malformed;
    };
    let values = |key: &'static str| {
        options
            .iter()
            .filter(move |(k, _)| *k == key)
            .map(|(_, v)| *v)
    };
    let one = |key: &'static str| {
        let mut it = values(key);
        match (it.next(), it.next()) {
            (Some(v), None) => v,
            _ => None,
        }
    };
    let sid = one("sid").and_then(|v| v.parse::<u64>().ok());
    let msg = one("msg").and_then(quoted).map(str::to_ascii_lowercase);
    let updated = one("metadata").map(updated_at);
    let references: Option<Vec<(&str, &str)>> = values("reference")
        .map(|r| r.and_then(|r| r.split_once(',')))
        .collect();
    let (Some(sid), Some(msg), Some(Some(updated)), Some(references)) =
        (sid, msg, updated, references)
    else {
        return EtRule::Malformed;
    };
    let kept = head.split_whitespace().next() == Some("alert")
        // (a) the ET-authored BSD range.
        && (ET_SID_MIN..=ET_SID_MAX).contains(&sid)
        // (b) only the project's own references, and a msg that names no third party.
        && references
            .iter()
            .all(|(kind, target)| !kind.trim().eq_ignore_ascii_case("url") || own_reference(target.trim()))
        && !ET_MSG_REFUSED.iter().any(|w| msg.contains(w))
        // (c) updated in the window.
        && (first..=last).contains(&updated);
    if !kept {
        return EtRule::Filtered;
    }
    // (d) one of the shapes.
    let shape: Vec<(&str, Option<&str>)> = options
        .iter()
        .filter(|(k, _)| !ET_NEUTRAL_OPTIONS.contains(k))
        .copied()
        .collect();
    match et_shape(&shape) {
        Some((name, kind)) => EtRule::Entry(name, kind),
        None => EtRule::Filtered,
    }
}

/// `action header (options)`: the text before `(` (non-empty) and the options.
fn rule_parts(line: &str) -> Option<(&str, Vec<RuleOption<'_>>)> {
    let open = line.find('(')?;
    let head = line.get(..open)?.trim();
    let body = line.get(open + 1..)?.strip_suffix(')')?;
    (!head.is_empty()).then_some(())?;
    Some((head, split_options(body)?))
}

/// `[buffer, content:"<n>", bsize:<len(n)>]` or `[buffer, bsize:<len(n)>, content:"<n>"]` (the
/// same match: `bsize` is on the whole buffer; director's decision §118, m-1) gives `<n>` exact; `[buffer, dotprefix,
/// content:".<n>", endswith]` gives `<n>` as a suffix (never a single label); the buffer is
/// `dns.query` or `tls.sni`. Any other sequence (no `bsize`, a different length, `startswith`, a
/// second `content`, a negated or hex content, `pcre`...) is a partial match and gives nothing.
fn et_shape(shape: &[(&str, Option<&str>)]) -> Option<(String, MatchKind)> {
    let buffer = |o: &(&str, Option<&str>)| matches!(o, ("dns.query" | "tls.sni", None));
    match shape {
        [b, ("content", Some(c)), ("bsize", Some(len))]
        | [b, ("bsize", Some(len)), ("content", Some(c))]
            if buffer(b) =>
        {
            let n = content_name(c)?;
            (len.trim().parse::<usize>().ok()? == n.len()).then_some(())?;
            Some((normalize(n)?, MatchKind::Exact))
        }
        [
            b,
            ("dotprefix", None),
            ("content", Some(c)),
            ("endswith", None),
        ] if buffer(b) => {
            let n = content_name(c)?.strip_prefix('.')?;
            let d = normalize(n)?;
            d.contains('.').then_some((d, MatchKind::Suffix))
        }
        _ => None,
    }
}

/// The text of a `content` that is a plain name: quoted, with no hex block, escape or quote.
fn content_name(c: &str) -> Option<&str> {
    let n = quoted(c)?;
    (!n.is_empty() && !n.contains(['|', '\\', '"', ';'])).then_some(n)
}

/// A value in double quotes (an escaped quote inside is kept as written).
fn quoted(v: &str) -> Option<&str> {
    v.trim().strip_prefix('"')?.strip_suffix('"')
}

/// The host of a `reference:url` target is `proofpoint.com`, `emergingthreats.net` or a
/// subdomain of one of them.
fn own_reference(target: &str) -> bool {
    let lower = target.to_ascii_lowercase();
    let rest = lower
        .strip_prefix("https://")
        .or_else(|| lower.strip_prefix("http://"))
        .unwrap_or(&lower);
    let host = rest.split(['/', '?', '#', ':']).next().unwrap_or_default();
    ET_OWN_REFERENCE_HOSTS
        .iter()
        .any(|own| host == *own || host.strip_suffix(own).is_some_and(|p| p.ends_with('.')))
}

/// The one `updated_at YYYY_MM_DD` of a `metadata` option, in days since the epoch.
fn updated_at(metadata: &str) -> Option<i64> {
    let mut found = metadata
        .split(',')
        .filter_map(|item| item.trim().strip_prefix("updated_at "));
    let (Some(date), None) = (found.next(), found.next()) else {
        return None;
    };
    let date = date.trim();
    if date.len() != 10
        || date.as_bytes().get(4) != Some(&b'_')
        || date.as_bytes().get(7) != Some(&b'_')
    {
        return None;
    }
    fp::date_days(&date.replace('_', "-"))
}

/// The options of a rule body, `key` or `key:value`, split at the `;` outside double quotes (a
/// `\` escapes the next character). `None` for an unterminated quote or text after the last `;`.
fn split_options(body: &str) -> Option<Vec<(&str, Option<&str>)>> {
    let mut out = Vec::new();
    let (mut start, mut in_quotes, mut escaped) = (0, false, false);
    for (i, c) in body.char_indices() {
        if escaped {
            escaped = false;
        } else if c == '\\' {
            escaped = true;
        } else if c == '"' {
            in_quotes = !in_quotes;
        } else if c == ';' && !in_quotes {
            let opt = body.get(start..i)?.trim();
            if !opt.is_empty() {
                out.push(match opt.split_once(':') {
                    Some((k, v)) => (k.trim(), Some(v.trim())),
                    None => (opt, None),
                });
            }
            start = i + 1;
        }
    }
    (!in_quotes && body.get(start..)?.trim().is_empty()).then_some(out)
}

/// `hashes-text`: a line gives a SHA-256 only if, trimmed, without a leading `- ` or `* ` and
/// without trailing commas, it is exactly one token of 64 hexadecimal digits. A line with `legit`
/// (any case) is dropped. Blank lines and `#` lines are not counted; every other line that gives
/// no hash is counted in `skipped`.
pub fn parse_hashes_text(text: &str) -> (Vec<Sha256>, usize) {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut hashes = Vec::new();
    let mut skipped = 0;
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.to_ascii_lowercase().contains("legit") {
            skipped += 1;
            continue;
        }
        let token = line
            .strip_prefix("- ")
            .or_else(|| line.strip_prefix("* "))
            .unwrap_or(line)
            .trim_end_matches(',')
            .trim();
        match hex64(token) {
            Some(h) => hashes.push(h),
            None => skipped += 1,
        }
    }
    (hashes, skipped)
}

fn hex64(token: &str) -> Option<Sha256> {
    let mut out = [0u8; 32];
    hex::decode_to_slice(token, &mut out).ok()?;
    Some(out)
}

/// Separators of a cosmetic rule (element hiding, CSS, scriptlet, HTML filtering), exceptions
/// included: a well-formed rule a DNS filter cannot honour.
const ADBLOCK_COSMETIC: [&str; 12] = [
    "##", "#@#", "#?#", "#@?#", "#$#", "#@$#", "#$?#", "#@$?#", "#%#", "#@%#", "$$", "$@$",
];

/// One `adblock` line, judged.
enum AdblockRule {
    Entry(String),
    /// Well formed, left out by the policy.
    Filtered,
    /// Not a well-formed rule.
    Malformed,
    /// A comment (`!`, `!#include` too) or the `[Adblock Plus 2.0]` header: not a rule.
    Comment,
}

/// `adblock`: only `||<name>^` (no option), as a suffix entry; the entries are exactly those of
/// `korin-core`'s reader (`parse_list` with `ListFormat::Adblock`, which `korin lists compile` and
/// the subtraction of an excluded source use). Every other line is counted in one of two places
/// (director's decision §123, as §118 for `suricata-et`): `filtered`, a well-formed rule the policy
/// leaves out (any `$` option, `@@`, a path or port, a regex, an IP the reader does not take, a
/// wildcard, a cosmetic rule), never in the skipped ratio; or `skipped`, a line that is not a
/// well-formed rule (whitespace; one of `<>"{}#` or a backquote outside a cosmetic rule or a
/// regex; an empty or invalid name after `||`; an empty `$` option list or a first option that
/// is not a name), the only one in the ratio. Blank lines, `!` comments (`!#include` is never
/// expanded) and the `[...]` header are not counted.
pub fn parse_adblock(text: &str) -> FilteredReport {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut out = FilteredReport::default();
    for line in text.lines() {
        match adblock_rule(line.trim()) {
            AdblockRule::Entry(name) => out.report.domains.push((name, MatchKind::Suffix)),
            AdblockRule::Filtered => out.filtered += 1,
            AdblockRule::Malformed => out.report.skipped += 1,
            AdblockRule::Comment => {}
        }
    }
    out
}

fn adblock_rule(content: &str) -> AdblockRule {
    if content.is_empty()
        || content.starts_with('!')
        || (content.starts_with('[') && content.ends_with(']') && !content.contains("||"))
    {
        return AdblockRule::Comment;
    }
    if is_cosmetic(content) {
        return AdblockRule::Filtered;
    }
    // The entry of korin-core's reader, as it reads it.
    if !content.contains('$')
        && let Some(name) = content
            .strip_prefix("||")
            .and_then(|r| r.strip_suffix('^'))
            .and_then(normalize)
    {
        return AdblockRule::Entry(name);
    }
    let body = content.strip_prefix("@@").unwrap_or(content);
    // A regex `/.../`, whose `$` (an anchor) is not an option separator; its options follow the
    // last `/`. Anything else after it (`/ads/banner.gif$image`) makes it a plain pattern.
    let regex = body
        .strip_prefix('/')
        .and_then(|r| r.rfind('/'))
        .map(|end| body.split_at(end + 2))
        .filter(|(_, rest)| rest.is_empty() || rest.starts_with('$'));
    let (pattern, options) = match regex {
        Some((re, rest)) => (re, rest.strip_prefix('$')),
        None => match body.split_once('$') {
            Some((p, o)) => (p, Some(o)),
            None => (body, None),
        },
    };
    if options.is_some_and(|o| !adblock_options(o)) {
        return AdblockRule::Malformed;
    }
    if pattern.is_empty() {
        // `$popup,domain=...`: options alone match every address.
        return if options.is_some() {
            AdblockRule::Filtered
        } else {
            AdblockRule::Malformed
        };
    }
    let bad = |c: char| {
        c.is_whitespace() || c.is_control() || (regex.is_none() && "<>\"{}`#".contains(c))
    };
    if pattern.chars().any(bad) {
        return AdblockRule::Malformed;
    }
    if let Some(rest) = pattern.strip_prefix("||") {
        // An IPv6 address.
        if rest.starts_with('[') {
            return AdblockRule::Filtered;
        }
        let host = rest
            .find(['^', '/', ':', '?', '|'])
            .map_or(rest, |end| rest.get(..end).unwrap_or_default());
        if host.is_empty() {
            return AdblockRule::Malformed;
        }
        if !host.contains('*') && normalize(host).is_none() && !idn_like(host) {
            return AdblockRule::Malformed;
        }
    }
    AdblockRule::Filtered
}

/// A cosmetic rule: one of [`ADBLOCK_COSMETIC`], with no whitespace in the domains before it and
/// something after it.
fn is_cosmetic(content: &str) -> bool {
    ADBLOCK_COSMETIC.iter().any(|sep| {
        content.split_once(sep).is_some_and(|(domains, rule)| {
            !rule.is_empty() && !domains.chars().any(char::is_whitespace)
        })
    })
}

/// A `$` option list whose first option is a name (`~name`, `name=value`): the rest may hold a
/// value with commas, so it is not judged.
fn adblock_options(options: &str) -> bool {
    let first = options.split(',').next().unwrap_or_default();
    let name = first.split_once('=').map_or(first, |(n, _)| n);
    let name = name.strip_prefix('~').unwrap_or(name);
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

/// A name in Unicode (an IDN the reader does not convert): letters, digits and `-` in non-empty
/// labels, at least one character outside ASCII.
fn idn_like(host: &str) -> bool {
    !host.is_ascii()
        && host
            .split('.')
            .all(|l| !l.is_empty() && l.chars().all(|c| c.is_alphanumeric() || c == '-'))
}

#[cfg(test)]
mod tests {
    use super::*;
    use korin_core::lists::{ListFormat, parse_list};

    const TODAY: &str = "2026-12-20";

    fn rule(sid: u64, msg: &str, detect: &str, extra: &str, updated: &str) -> String {
        format!(
            "alert dns $HOME_NET any -> any any (msg:\"{msg}\"; {detect} {extra}classtype:social-engineering; \
             sid:{sid}; rev:1; metadata:attack_target Client_Endpoint, created_at 2025_01_02, \
             deployment Perimeter, signature_severity Major, updated_at {updated};)"
        )
    }

    const EXACT: &str = "dns.query; content:\"login-ejemplo.test\"; nocase; bsize:18;";

    fn et(sid: u64, msg: &str, detect: &str, extra: &str, updated: &str) -> FilteredReport {
        parse_suricata_et(&rule(sid, msg, detect, extra, updated), TODAY, None)
    }

    /// `(entries, skipped, filtered)`.
    fn counts(r: &FilteredReport) -> (usize, usize, usize) {
        (r.report.domains.len(), r.report.skipped, r.filtered)
    }

    /// A well-formed rule the policy leaves out: filtered, never skipped (§118, I-1 (c)).
    const FILTERED: (usize, usize, usize) = (0, 0, 1);
    /// A line that is not a well-formed rule.
    const MALFORMED: (usize, usize, usize) = (0, 1, 0);

    fn exact(name: &str) -> Vec<(String, MatchKind)> {
        vec![(name.to_owned(), MatchKind::Exact)]
    }

    /// Review of Task 12, m-2: a `websites:` inside a block scalar is free text.
    #[test]
    fn echap_websites_ignores_block_scalars() {
        let yaml = concat!(
            "- name: Ejemplo\n",
            "  description: |\n",
            "    Sells through these\n",
            "    websites:\n",
            "    - texto.example\n",
            "\n",
            "    # not a comment either\n",
            "  notes: >-\n",
            "      websites:\n",
            "      - plegado.example\n",
            "  websites:\n",
            "  - real.example\n",
            "  - |\n",
            "    bloque.example\n",
            "  - tras-bloque.example\n",
            "- description: |2\n",
            "    websites:\n",
            "    - lista.example\n",
            "  websites:\n",
            "  - segundo.example\n",
        );
        let r = parse_echap_websites(yaml);
        assert_eq!(
            r.domains,
            vec![
                ("real.example".to_owned(), MatchKind::Exact),
                ("tras-bloque.example".to_owned(), MatchKind::Exact),
                ("segundo.example".to_owned(), MatchKind::Exact),
            ]
        );
        // The item that is a block scalar.
        assert_eq!(r.skipped, 1);
    }

    #[test]
    fn echap_websites_ignores_packages_and_free_text() {
        let yaml = concat!(
            "\u{feff}# stalkerware indicators\n",
            "- name: Ejemplo Spy\n",
            "  names:\n",
            "  - Ejemplo Spy\n",
            "  type: stalkerware\n",
            "  packages:\n",
            "  - com.ejemplo.spy\n",
            "  certificates:\n",
            "  - 0123456789ABCDEF\n",
            "  websites:\n",
            "  - ejemplo-spy.example\n",
            "  - \"www.ejemplo-spy.example\" # main site\n",
            "  - https://ejemplo-spy.example/buy\n",
            "  distribution:\n",
            "  - descargas.example\n",
            "  c2:\n",
            "    ips:\n",
            "    - 192.0.2.1\n",
            "    domains:\n",
            "    - c2.example\n",
            "  description: The website spy.example sells it, see websites: below\n",
            "- name: Otra\n",
            "  websites:\n",
            "    - otra.example\n",
            "  packages:\n",
            "    - org.otra.example\n",
            "- websites:\n",
            "  - lista.example\n",
            "  - mapa: no.example\n",
            "  websites: [inline.example]\n",
            "- name: Sin sitios\n",
            "  websites:\n",
            "- name: suelto.example\n",
        );
        let r = parse_echap_websites(yaml);
        assert_eq!(
            r.domains,
            vec![
                ("ejemplo-spy.example".to_owned(), MatchKind::Exact),
                ("www.ejemplo-spy.example".to_owned(), MatchKind::Exact),
                ("otra.example".to_owned(), MatchKind::Exact),
                ("lista.example".to_owned(), MatchKind::Exact),
            ]
        );
        // The URL, the mapping and the inline list.
        assert_eq!(r.skipped, 3);
    }

    // The names of the brief say «skipped» for «left out»: since §118 (I-1 (c)) a well-formed rule
    // the policy leaves out is counted in `filtered`, and only a malformed line in `skipped`.

    #[test]
    fn et_rule_out_of_sid_range_is_skipped() {
        for sid in [1_999_999, 2_100_000, 2_100_500, 2_800_001, 100_000_001] {
            let r = et(
                sid,
                "ET PHISHING Observed DNS Query",
                EXACT,
                "",
                "2026_06_01",
            );
            assert_eq!(counts(&r), FILTERED, "{sid}");
        }
        for sid in [ET_SID_MIN, ET_SID_MAX] {
            let r = et(
                sid,
                "ET PHISHING Observed DNS Query",
                EXACT,
                "",
                "2026_06_01",
            );
            assert_eq!(r.report.domains, exact("login-ejemplo.test"), "{sid}");
        }
        // No sid, two, or one that is not a number: not a well-formed rule.
        let no_sid =
            rule(2_050_000, "ET PHISHING", EXACT, "", "2026_06_01").replace("sid:2050000; ", "");
        let two = rule(
            2_050_000,
            "ET PHISHING",
            EXACT,
            "sid:2050001; ",
            "2026_06_01",
        );
        let word = rule(2_050_000, "ET PHISHING", EXACT, "", "2026_06_01")
            .replace("sid:2050000", "sid:x2050000");
        for text in [no_sid, two, word] {
            assert_eq!(
                counts(&parse_suricata_et(&text, TODAY, None)),
                MALFORMED,
                "{text}"
            );
        }
    }

    #[test]
    fn et_third_party_reference_is_skipped() {
        let refused = [
            "reference:url,www.mandiant.com/resources/blog/x; ",
            "reference:url,twitter.com/someone/status/1; ",
            "reference:url,otx.alienvault.com/pulse/1; ",
            "reference:url,www.proofpoint.com/us/blog/x; reference:url,x.com/y; ",
            "reference:url,proofpoint.com.ejemplo.test/x; ",
            "reference:url,notproofpoint.com/x; ",
        ];
        for extra in refused {
            let r = et(
                2_050_000,
                "ET PHISHING DNS Query",
                EXACT,
                extra,
                "2026_06_01",
            );
            assert_eq!(counts(&r), FILTERED, "{extra}");
        }
        for msg in [
            "ET PHISHING Domain (Observed By Someone)",
            "ET PHISHING Domain (h/t @someone)",
            "ET PHISHING Compromised Site",
            "ET PHISHING Legitimate Service Abused",
        ] {
            let r = et(2_050_000, msg, EXACT, "", "2026_06_01");
            assert_eq!(counts(&r), FILTERED, "{msg}");
        }
        let own = [
            "",
            "reference:url,www.proofpoint.com/us/blog/threat-insight/x; ",
            "reference:url,https://community.emergingthreats.net/t/1; reference:md5,abc; ",
            "reference:url,proofpoint.com; ",
        ];
        for extra in own {
            let r = et(
                2_050_000,
                "ET PHISHING TA461 Domain",
                EXACT,
                extra,
                "2026_06_01",
            );
            assert_eq!(r.report.domains, exact("login-ejemplo.test"), "{extra}");
        }
        // A reference without a comma, or a msg not in quotes, is not a well-formed rule.
        let r = et(2_050_000, "ET", EXACT, "reference:url; ", "2026_06_01");
        assert_eq!(counts(&r), MALFORMED);
        let bare = rule(2_050_000, "ET", EXACT, "", "2026_06_01").replace("msg:\"ET\"", "msg:ET");
        assert_eq!(counts(&parse_suricata_et(&bare, TODAY, None)), MALFORMED);
    }

    #[test]
    fn et_rule_older_than_18_months_is_skipped() {
        // 18 months before 2026-12-20 is 2025-06-20; a date after the build date is left out too.
        for (updated, kept) in [
            ("2025_06_20", true),
            ("2025_06_19", false),
            ("2023_01_01", false),
            ("2026_12_20", true),
            ("2026_12_21", false),
        ] {
            let r = et(2_050_000, "ET PHISHING", EXACT, "", updated);
            let want = if kept { (1, 0, 0) } else { FILTERED };
            assert_eq!(counts(&r), want, "{updated}");
        }
        // No updated_at, two, or one that is not a date: not a well-formed rule.
        let base = rule(2_050_000, "ET PHISHING", EXACT, "", "2026_06_01");
        let no_date = base.replace(", updated_at 2026_06_01", "");
        let two = base.replace(
            "updated_at 2026_06_01",
            "updated_at 2026_06_01, updated_at 2026_06_02",
        );
        let no_metadata = base.replace(
            "metadata:attack_target Client_Endpoint, created_at 2025_01_02, deployment Perimeter, \
             signature_severity Major, updated_at 2026_06_01;",
            "",
        );
        assert_ne!(no_metadata, base);
        for text in [
            no_date,
            two,
            no_metadata,
            rule(2_050_000, "ET", EXACT, "", "2026_02_30"),
            rule(2_050_000, "ET", EXACT, "", "2026-06-01"),
        ] {
            assert_eq!(
                counts(&parse_suricata_et(&text, TODAY, None)),
                MALFORMED,
                "{text}"
            );
        }
        // A day that does not exist moves to the month's last one.
        let r = parse_suricata_et(
            &rule(2_050_000, "ET", EXACT, "", "2024_02_29"),
            "2025-08-31",
            None,
        );
        assert_eq!(r.report.domains.len(), 1);
        let r = parse_suricata_et(
            &rule(2_050_000, "ET", EXACT, "", "2024_02_28"),
            "2025-08-31",
            None,
        );
        assert_eq!(counts(&r), FILTERED);
        // An invalid build date judges no rule: every one is skipped, and the build fails closed.
        let r = parse_suricata_et(
            &rule(2_050_000, "ET", EXACT, "", "2026_06_01"),
            "2026-13-01",
            None,
        );
        assert_eq!(counts(&r), MALFORMED);
    }

    /// `max_entry_age_days` (§118, I-2) shortens the window, never lengthens it.
    #[test]
    fn et_max_entry_age_only_shortens_the_window() {
        let at = |updated: &str, days: Option<u64>| {
            counts(&parse_suricata_et(
                &rule(2_050_000, "ET", EXACT, "", updated),
                TODAY,
                days,
            ))
        };
        // 30 days before 2026-12-20 is 2026-11-20.
        assert_eq!(at("2026_11_20", Some(30)), (1, 0, 0));
        assert_eq!(at("2026_11_19", Some(30)), FILTERED);
        assert_eq!(at("2026_11_19", None), (1, 0, 0));
        // The largest value (546 days: 2025-06-22 here) is within the 18 months (548 days here).
        assert_eq!(at("2025_06_22", Some(ET_MAX_ENTRY_AGE_DAYS)), (1, 0, 0));
        assert_eq!(at("2025_06_21", Some(ET_MAX_ENTRY_AGE_DAYS)), FILTERED);
        // A longer value (refused in sources.json) still never passes the 18 months.
        assert_eq!(at("2025_06_20", Some(10_000)), (1, 0, 0));
        assert_eq!(at("2025_06_19", Some(10_000)), FILTERED);
    }

    #[test]
    fn et_bsize_rule_is_exact() {
        let r = et(2_050_000, "ET PHISHING", EXACT, "", "2026_06_01");
        assert_eq!(r.report.domains, exact("login-ejemplo.test"));
        let tls = "alert tls $HOME_NET any -> $EXTERNAL_NET any (msg:\"ET PHISHING TA461 Domain in TLS SNI\"; \
                   flow:established,to_server; tls.sni; content:\"Pago.Ejemplo.test\"; bsize:17; fast_pattern; \
                   reference:url,www.proofpoint.com/x; classtype:social-engineering; sid:2060001; rev:2; \
                   metadata:created_at 2025_09_01, updated_at 2026_11_30;)\n\
                   # alert dns any any -> any any (msg:\"disabled\"; dns.query; content:\"off.test\"; bsize:8; sid:2050002; metadata:updated_at 2026_11_30;)\n";
        let r = parse_suricata_et(tls, TODAY, None);
        assert_eq!(r.report.domains, exact("pago.ejemplo.test"));
        assert_eq!((r.report.skipped, r.filtered), (0, 0));
    }

    /// §118, m-1: `bsize` before `content` is the same match (on the whole buffer): exact only,
    /// with the name's length.
    #[test]
    fn et_bsize_before_content_is_exact() {
        for buffer in ["dns.query", "tls.sni"] {
            let d = format!("{buffer}; bsize:18; content:\"login-ejemplo.test\"; nocase;");
            let r = et(2_050_000, "ET PHISHING", &d, "", "2026_06_01");
            assert_eq!(r.report.domains, exact("login-ejemplo.test"), "{d}");
        }
        for d in [
            "dns.query; bsize:17; content:\"login-ejemplo.test\";",
            "dns.query; bsize:18; content:\"login-ejemplo.test\"; endswith;",
            "dns.query; bsize:19; dotprefix; content:\".login-ejemplo.test\"; endswith;",
            "dns.query; bsize:18; content:!\"login-ejemplo.test\";",
            "dns.query; bsize:18; content:\"login|2d|ejemplo.test\";",
            "dns.query; bsize:18; content:\"login\"; content:\"login-ejemplo.test\";",
        ] {
            let r = et(2_050_000, "ET PHISHING", d, "", "2026_06_01");
            assert_eq!(counts(&r), FILTERED, "{d}");
        }
    }

    #[test]
    fn et_dotprefix_endswith_rule_is_suffix() {
        let dot = "dns.query; dotprefix; content:\".cuenta-ejemplo.test\"; nocase; endswith;";
        let r = et(2_050_000, "ET PHISHING", dot, "", "2026_06_01");
        assert_eq!(
            r.report.domains,
            vec![("cuenta-ejemplo.test".to_owned(), MatchKind::Suffix)]
        );
        let sni = dot.replace("dns.query", "tls.sni");
        let r = et(2_050_000, "ET PHISHING", &sni, "", "2026_06_01");
        assert_eq!(r.report.domains.len(), 1);
        // Never a one-label suffix (a whole TLD).
        let tld = "dns.query; dotprefix; content:\".test\"; endswith;";
        assert_eq!(
            counts(&et(2_050_000, "ET PHISHING", tld, "", "2026_06_01")),
            FILTERED
        );
    }

    #[test]
    fn et_partial_content_is_skipped() {
        let partial = [
            // No bsize: any name that contains the text.
            "dns.query; content:\"login-ejemplo.test\"; nocase;",
            // bsize of another length.
            "dns.query; content:\"login-ejemplo.test\"; bsize:19;",
            "dns.query; content:\"login-ejemplo.test\"; bsize:>18;",
            // endswith without dotprefix: any name that ends with the text.
            "dns.query; content:\"ejemplo.test\"; endswith;",
            "dns.query; dotprefix; content:\"ejemplo.test\"; endswith;",
            "dns.query; content:\"login-\"; startswith; bsize:18;",
            // A second content, a negated one and one with hex bytes never give an entry (§118, m-1).
            "dns.query; content:\"login\"; content:\"ejemplo.test\"; bsize:18;",
            "dns.query; content:\"login-ejemplo.test\"; bsize:18; content:\"login-ejemplo.test\";",
            "dns.query; content:!\"login-ejemplo.test\"; bsize:18;",
            "dns.query; dotprefix; content:!\".login-ejemplo.test\"; endswith;",
            "dns.query; content:\"login|2d|ejemplo.test\"; bsize:18;",
            "dns.query; dotprefix; content:\".login|2d|ejemplo.test\"; endswith;",
            "dns.query; content:\"login-ejemplo.test\"; bsize:18; pcre:\"/x/\";",
            "http.host; content:\"login-ejemplo.test\"; bsize:18;",
            "http.uri; content:\"/login\"; bsize:6;",
            "content:\"login-ejemplo.test\"; bsize:18;",
            "dns.query; content:\"login-ejemplo.test\"; bsize:18; isdataat:!1,relative;",
        ];
        for detect in partial {
            let r = et(2_050_000, "ET PHISHING", detect, "", "2026_06_01");
            assert_eq!(counts(&r), FILTERED, "{detect}");
        }
        // §118, m-3: only `alert` (a `pass` rule is an allow rule, the opposite meaning).
        let ok = rule(2_050_000, "ET PHISHING", EXACT, "", "2026_06_01");
        for action in ["pass", "drop", "reject", "alertx"] {
            let text = ok.replacen("alert", action, 1);
            assert_eq!(
                counts(&parse_suricata_et(&text, TODAY, None)),
                FILTERED,
                "{action}"
            );
        }
        // Not a rule at all.
        for line in [
            "alert dns any any -> any any (msg:\"x\"; sid:2050000",
            "garbage",
            "alert (msg:\"unterminated; sid:2050000;)",
            "(msg:\"x\"; sid:2050000; metadata:updated_at 2026_06_01;)",
        ] {
            assert_eq!(
                counts(&parse_suricata_et(line, TODAY, None)),
                MALFORMED,
                "{line}"
            );
        }
    }

    /// §118, I-1 (c): a ruleset of mostly filtered rules has a small skipped share.
    #[test]
    fn et_filtered_rules_stay_out_of_skipped() {
        let mut text = rule(2_050_000, "ET PHISHING", EXACT, "", "2026_06_01");
        text.push('\n');
        for sid in 2_050_001..2_050_031 {
            text.push_str(&rule(sid, "ET PHISHING", EXACT, "", "2020_01_01"));
            text.push('\n');
        }
        text.push_str("not a rule\n");
        assert_eq!(counts(&parse_suricata_et(&text, TODAY, None)), (1, 1, 30));
    }

    #[test]
    fn hashes_text_needs_a_whole_token() {
        let h = "a".repeat(64);
        let upper = "AB".repeat(32);
        let text = format!(
            "\u{feff}# Zscaler IOCs\n\n{h}\n- {h},\n* {upper}\n  {h},,  \n\
             SHA256: {h}\n{h} sample.apk\n{h}0\n{}\nhxxp://x.example/{h}\n\"{h}\"\n",
            &h[..63]
        );
        let (hashes, skipped) = parse_hashes_text(&text);
        assert_eq!(hashes, vec![[0xaa; 32], [0xaa; 32], [0xab; 32], [0xaa; 32]]);
        assert_eq!(skipped, 6);
    }

    #[test]
    fn hashes_text_drops_legit_lines() {
        let h = "b".repeat(64);
        let c = "c".repeat(64);
        let text = format!(
            "{h}\n{c},legit-signed\n{c} # LEGIT installer\n- {c}, legitimate\nLegit: {c}\n"
        );
        let (hashes, skipped) = parse_hashes_text(&text);
        assert_eq!(hashes, vec![[0xbb; 32]]);
        assert_eq!(skipped, 4);
    }

    /// AdGuard and uBlock keep the existing `adblock` reader (§64.3): an include line is a
    /// comment, never expanded (nothing is read but the downloaded file).
    #[test]
    fn adblock_include_lines_are_not_expanded() {
        let r = parse_adblock("!#include x.txt\n!#include https://lists.example/y.txt\n");
        assert_eq!(counts(&r), (0, 0, 0));
        let r = parse_adblock("!#include x.txt\n||a.example^\n");
        assert_eq!(r.report.domains, suffix("a.example"));
    }

    /// §123: `$doc` is an option like any other, a well-formed rule the policy leaves out.
    #[test]
    fn adblock_doc_rules_are_filtered_and_counted() {
        let r = parse_adblock("||a.example^$doc\n||b.example^$document\n||c.example^\n");
        assert_eq!(r.report.domains, suffix("c.example"));
        assert_eq!(counts(&r), (1, 0, 2));
    }

    fn suffix(name: &str) -> Vec<(String, MatchKind)> {
        vec![(name.to_owned(), MatchKind::Suffix)]
    }

    /// §123: each well-formed rule the policy leaves out (`$`, a path, a regex, `@@`, an IP the
    /// reader does not take, a wildcard, a cosmetic rule) is filtered, never skipped.
    #[test]
    fn adblock_policy_rules_are_filtered() {
        for line in [
            "||t.example^$third-party",
            "||c.example^$third-party,important",
            "||d.example^$~third-party",
            "||e.example^$domain=a.example|b.example",
            "$popup,domain=a.example",
            "@@||ok.example^",
            "@@||ok.example^$document",
            "||a.example/path^",
            "||a.example/ads/*.js",
            "||a.example/ads/b\\c.js",
            "||a.example:8080^",
            "||b.example",
            "||c.example^|",
            "||*.d.example^",
            "||ads*.example^",
            "||[2001:db8::1]^",
            "|https://a.example/banner",
            "/banner/ads/",
            "/ads/banner.gif$image",
            "/ads/banner$image,domain=a.example/b",
            "-ad-300x250.",
            "/^https?:\\/\\/[a-z]+\\.example\\//$third-party",
            "/ads[0-9]+\\.example$/",
            "##.banner",
            "a.example##.ad",
            "a.example#@#.ad",
            "a.example#?#div:has(> .ad)",
            "a.example#$#body { padding: 0 !important; }",
            "a.example#%#//scriptlet('abort-on-property-read', 'ads')",
            "a.example$$script[data-ad]",
            "||\u{440}\u{444}-\u{440}\u{435}\u{43a}\u{43b}\u{430}\u{43c}\u{430}.\u{440}\u{444}^",
        ] {
            assert_eq!(counts(&parse_adblock(line)), FILTERED, "{line}");
        }
    }

    /// §123: only a line that is not a well-formed rule is skipped.
    #[test]
    fn adblock_malformed_lines_are_skipped() {
        for line in [
            "<html>",
            "<div class=\"x\">",
            "some free text",
            "||a b.example^",
            "||^",
            "||",
            "@@",
            "||a..example^",
            "||x..example^|",
            "||.example/ads",
            "||e.example^$",
            "||f.example^$,",
            "||g.example^$=x",
            "{\"rules\": []}",
            "# not a cosmetic rule",
        ] {
            assert_eq!(counts(&parse_adblock(line)), MALFORMED, "{line}");
        }
        // Comments, blank lines and a header are not counted.
        let r = parse_adblock("\u{feff}[Adblock Plus 2.0]\n! Title: x\n\n   \n! c\r\n");
        assert_eq!(counts(&r), (0, 0, 0));
    }

    /// The entries are exactly those of `korin-core`'s reader, and every line is counted once.
    #[test]
    fn adblock_entries_match_the_core_reader() {
        let text = concat!(
            "[Adblock Plus 2.0]\n! c\n||ads.a.example^\n||T.B.example.^\n||1.2.3.4^\n",
            "||t.b.example^$third-party\n##.banner\n@@||ok.example^\n||a.example/path^\n",
            "not a rule\n||a..example^\n||x.example^\n",
        );
        let r = parse_adblock(text);
        assert_eq!(
            r.report.domains,
            parse_list(text, ListFormat::Adblock).domains
        );
        assert_eq!(counts(&r), (4, 2, 4));
    }

    /// §123: a section of mostly option rules has a small skipped share.
    #[test]
    fn adblock_filtered_rules_stay_out_of_skipped() {
        let mut text = String::from("||a.example^\n");
        for i in 0..30 {
            text.push_str(&format!("||t{i}.example^$third-party\n"));
        }
        text.push_str("not a rule\n");
        assert_eq!(counts(&parse_adblock(&text)), (1, 1, 30));
    }
}
