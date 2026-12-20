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
/// items. An item that is not a name (a URL, a mapping, text) is skipped.
pub fn parse_echap_websites(text: &str) -> ParseReport {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut report = ParseReport::default();
    // Indentation of the `websites:` key whose block is open.
    let mut block: Option<usize> = None;
    for line in text.lines() {
        let content = line.trim_end();
        let trimmed = content.trim_start();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = content.len() - trimmed.len();
        if let Some(key_indent) = block {
            if indent >= key_indent && (trimmed == "-" || trimmed.starts_with("- ")) {
                let item = strip_yaml_comment(trimmed.get(1..).unwrap_or_default()).trim();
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
        if let Some(rest) = key.strip_prefix("websites:") {
            if strip_yaml_comment(rest).trim().is_empty() {
                block = Some(indent + trimmed.len() - key.len());
            } else {
                // `websites: [a, b]` or a value on the same line: not read, never silent.
                report.skipped += 1;
            }
        }
    }
    report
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

/// `suricata-et`: the ET-authored, recent rules of `emerging-phishing.rules` that match one exact
/// name (`dns.query`/`tls.sni`; `content:"<n>"`; `bsize:<len(n)>`) or one name and its
/// subdomains (`dotprefix; content:".<n>"; endswith`). `today` is the build date (`YYYY-MM-DD`);
/// with an invalid one no rule is recent. Blank lines and `#` lines (disabled rules) are not
/// rules; every other line that gives no entry is counted in `skipped`.
pub fn parse_suricata_et(text: &str, today: &str) -> ParseReport {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut report = ParseReport::default();
    let window = recent_window(today);
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        match window.and_then(|w| et_rule_entry(line, w)) {
            Some(entry) => report.domains.push(entry),
            None => report.skipped += 1,
        }
    }
    report
}

/// First and last day (days since the epoch) of the window of recent rules: from the same day
/// [`ET_MAX_AGE_MONTHS`] months before `today` (the month's last day if it has fewer) to `today`.
fn recent_window(today: &str) -> Option<(i64, i64)> {
    let last = fp::date_days(today)?;
    let y: i64 = today.get(0..4)?.parse().ok()?;
    let m: i64 = today.get(5..7)?.parse().ok()?;
    let d: u32 = today.get(8..10)?.parse().ok()?;
    let months = y * 12 + (m - 1) - ET_MAX_AGE_MONTHS;
    let (fy, fm) = (months.div_euclid(12), months.rem_euclid(12) + 1);
    let first = (1..=d)
        .rev()
        .find_map(|day| fp::date_days(&format!("{fy:04}-{fm:02}-{day:02}")))?;
    Some((first, last))
}

/// The entry of one rule line, or `None` if any condition fails.
fn et_rule_entry(line: &str, (first, last): (i64, i64)) -> Option<(String, MatchKind)> {
    let open = line.find('(')?;
    let body = line.get(open + 1..)?.strip_suffix(')')?;
    let options = split_options(body)?;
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
    // (a) the ET-authored BSD range.
    let sid: u64 = one("sid")?.parse().ok()?;
    if !(ET_SID_MIN..=ET_SID_MAX).contains(&sid) {
        return None;
    }
    // (b) only the project's own references, and a msg that names no third party.
    for r in values("reference") {
        let (kind, target) = r?.split_once(',')?;
        if kind.trim().eq_ignore_ascii_case("url") && !own_reference(target.trim()) {
            return None;
        }
    }
    let msg = quoted(one("msg")?)?.to_ascii_lowercase();
    if ET_MSG_REFUSED.iter().any(|w| msg.contains(w)) {
        return None;
    }
    // (c) updated in the window.
    let updated = updated_at(one("metadata"))?;
    if !(first..=last).contains(&updated) {
        return None;
    }
    // (d) one of the two shapes.
    let shape: Vec<(&str, Option<&str>)> = options
        .iter()
        .filter(|(k, _)| !ET_NEUTRAL_OPTIONS.contains(k))
        .copied()
        .collect();
    et_shape(&shape)
}

/// `[buffer, content:"<n>", bsize:<len(n)>]` gives `<n>` exact; `[buffer, dotprefix,
/// content:".<n>", endswith]` gives `<n>` as a suffix (never a single label); the buffer is
/// `dns.query` or `tls.sni`. Any other sequence (no `bsize`, a different length, `startswith`, a
/// second `content`, a negated or hex content, `pcre`...) is a partial match and gives nothing.
fn et_shape(shape: &[(&str, Option<&str>)]) -> Option<(String, MatchKind)> {
    let buffer = |o: &(&str, Option<&str>)| matches!(o, ("dns.query" | "tls.sni", None));
    match shape {
        [b, ("content", Some(c)), ("bsize", Some(len))] if buffer(b) => {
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
fn updated_at(metadata: Option<&str>) -> Option<i64> {
    let mut found = metadata?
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

    fn et(sid: u64, msg: &str, detect: &str, extra: &str, updated: &str) -> ParseReport {
        parse_suricata_et(&rule(sid, msg, detect, extra, updated), TODAY)
    }

    fn exact(name: &str) -> Vec<(String, MatchKind)> {
        vec![(name.to_owned(), MatchKind::Exact)]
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
            assert!(r.domains.is_empty(), "{sid}");
            assert_eq!(r.skipped, 1);
        }
        for sid in [ET_SID_MIN, ET_SID_MAX] {
            let r = et(
                sid,
                "ET PHISHING Observed DNS Query",
                EXACT,
                "",
                "2026_06_01",
            );
            assert_eq!(r.domains, exact("login-ejemplo.test"), "{sid}");
        }
        // No sid, or two, is never a range.
        let no_sid =
            rule(2_050_000, "ET PHISHING", EXACT, "", "2026_06_01").replace("sid:2050000; ", "");
        let two = rule(
            2_050_000,
            "ET PHISHING",
            EXACT,
            "sid:2050001; ",
            "2026_06_01",
        );
        for text in [no_sid, two] {
            let r = parse_suricata_et(&text, TODAY);
            assert_eq!((r.domains.len(), r.skipped), (0, 1), "{text}");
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
            assert_eq!((r.domains.len(), r.skipped), (0, 1), "{extra}");
        }
        for msg in [
            "ET PHISHING Domain (Observed By Someone)",
            "ET PHISHING Domain (h/t @someone)",
            "ET PHISHING Compromised Site",
            "ET PHISHING Legitimate Service Abused",
        ] {
            let r = et(2_050_000, msg, EXACT, "", "2026_06_01");
            assert_eq!((r.domains.len(), r.skipped), (0, 1), "{msg}");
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
            assert_eq!(r.domains, exact("login-ejemplo.test"), "{extra}");
        }
    }

    #[test]
    fn et_rule_older_than_18_months_is_skipped() {
        // 18 months before 2026-12-20 is 2025-06-20.
        for (updated, kept) in [
            ("2025_06_20", true),
            ("2025_06_19", false),
            ("2023_01_01", false),
            ("2026_12_20", true),
            ("2026_12_21", false),
            ("2026_02_30", false),
            ("2026-06-01", false),
        ] {
            let r = et(2_050_000, "ET PHISHING", EXACT, "", updated);
            assert_eq!(r.domains.len() == 1, kept, "{updated}");
            assert_eq!(r.skipped, usize::from(!kept), "{updated}");
        }
        // No updated_at, or no metadata: out.
        let no_date = rule(2_050_000, "ET PHISHING", EXACT, "", "2026_06_01")
            .replace(", updated_at 2026_06_01", "");
        let r = parse_suricata_et(&no_date, TODAY);
        assert_eq!((r.domains.len(), r.skipped), (0, 1));
        // A day that does not exist moves to the month's last one.
        let r = parse_suricata_et(
            &rule(2_050_000, "ET", EXACT, "", "2024_02_29"),
            "2025-08-31",
        );
        assert_eq!(r.domains.len(), 1);
        let r = parse_suricata_et(
            &rule(2_050_000, "ET", EXACT, "", "2024_02_28"),
            "2025-08-31",
        );
        assert!(r.domains.is_empty());
        // An invalid build date makes no rule recent.
        let r = parse_suricata_et(
            &rule(2_050_000, "ET", EXACT, "", "2026_06_01"),
            "2026-13-01",
        );
        assert_eq!((r.domains.len(), r.skipped), (0, 1));
    }

    #[test]
    fn et_bsize_rule_is_exact() {
        let r = et(2_050_000, "ET PHISHING", EXACT, "", "2026_06_01");
        assert_eq!(r.domains, exact("login-ejemplo.test"));
        let tls = "alert tls $HOME_NET any -> $EXTERNAL_NET any (msg:\"ET PHISHING TA461 Domain in TLS SNI\"; \
                   flow:established,to_server; tls.sni; content:\"Pago.Ejemplo.test\"; bsize:17; fast_pattern; \
                   reference:url,www.proofpoint.com/x; classtype:social-engineering; sid:2060001; rev:2; \
                   metadata:created_at 2025_09_01, updated_at 2026_11_30;)\n\
                   # alert dns any any -> any any (msg:\"disabled\"; dns.query; content:\"off.test\"; bsize:8; sid:2050002; metadata:updated_at 2026_11_30;)\n";
        let r = parse_suricata_et(tls, TODAY);
        assert_eq!(r.domains, exact("pago.ejemplo.test"));
        assert_eq!(r.skipped, 0);
    }

    #[test]
    fn et_dotprefix_endswith_rule_is_suffix() {
        let dot = "dns.query; dotprefix; content:\".cuenta-ejemplo.test\"; nocase; endswith;";
        let r = et(2_050_000, "ET PHISHING", dot, "", "2026_06_01");
        assert_eq!(
            r.domains,
            vec![("cuenta-ejemplo.test".to_owned(), MatchKind::Suffix)]
        );
        let sni = dot.replace("dns.query", "tls.sni");
        let r = et(2_050_000, "ET PHISHING", &sni, "", "2026_06_01");
        assert_eq!(r.domains.len(), 1);
        // Never a one-label suffix (a whole TLD).
        let tld = "dns.query; dotprefix; content:\".test\"; endswith;";
        let r = et(2_050_000, "ET PHISHING", tld, "", "2026_06_01");
        assert_eq!((r.domains.len(), r.skipped), (0, 1));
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
            "dns.query; content:\"login\"; content:\"ejemplo.test\"; bsize:18;",
            "dns.query; content:!\"login-ejemplo.test\"; bsize:18;",
            "dns.query; content:\"login|2d|ejemplo.test\"; bsize:18;",
            "dns.query; content:\"login-ejemplo.test\"; bsize:18; pcre:\"/x/\";",
            "http.host; content:\"login-ejemplo.test\"; bsize:18;",
            "http.uri; content:\"/login\"; bsize:6;",
            "content:\"login-ejemplo.test\"; bsize:18;",
            "dns.query; bsize:18; content:\"login-ejemplo.test\";",
            "dns.query; content:\"login-ejemplo.test\"; bsize:18; isdataat:!1,relative;",
        ];
        for detect in partial {
            let r = et(2_050_000, "ET PHISHING", detect, "", "2026_06_01");
            assert_eq!((r.domains.len(), r.skipped), (0, 1), "{detect}");
        }
        // Not a rule at all.
        for line in [
            "alert dns any any -> any any (msg:\"x\"; sid:2050000",
            "garbage",
            "alert (msg:\"unterminated; sid:2050000;)",
        ] {
            let r = parse_suricata_et(line, TODAY);
            assert_eq!((r.domains.len(), r.skipped), (0, 1), "{line}");
        }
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
        let r = parse_list(
            "!#include x.txt\n!#include https://lists.example/y.txt\n",
            ListFormat::Adblock,
        );
        assert!(r.domains.is_empty());
        assert_eq!(r.skipped, 0);
        let r = parse_list("!#include x.txt\n||a.example^\n", ListFormat::Adblock);
        assert_eq!(r.domains, vec![("a.example".to_owned(), MatchKind::Suffix)]);
    }

    #[test]
    fn adblock_doc_rules_are_skipped_and_counted() {
        let r = parse_list(
            "||a.example^$doc\n||b.example^$document\n||c.example^\n",
            ListFormat::Adblock,
        );
        assert_eq!(r.domains, vec![("c.example".to_owned(), MatchKind::Suffix)]);
        assert_eq!(r.skipped, 2);
    }
}
