// SPDX-License-Identifier: Apache-2.0
//! Parsers for downloaded blocklists (hosts, plain domain lists, adblock rules).

use crate::domain::normalize;

/// Supported source list formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListFormat {
    /// `IP domain [domain...]` lines.
    Hosts,
    /// One domain per line.
    Domains,
    /// Adblock rules; only exact `||domain^` rules are used.
    Adblock,
}

/// Result of parsing a list.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ParseReport {
    /// Normalized domains in input order (not deduplicated).
    pub domains: Vec<String>,
    /// Number of rejected items.
    pub skipped: usize,
}

const HOSTS_IPS: [&str; 4] = ["0.0.0.0", "127.0.0.1", "::", "::1"];
const HOSTS_IGNORED: [&str; 5] = [
    "localhost",
    "localhost.localdomain",
    "local",
    "broadcasthost",
    "0.0.0.0",
];

/// Parse `text` according to `format`.
pub fn parse_list(text: &str, format: ListFormat) -> ParseReport {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut report = ParseReport::default();
    for line in text.lines() {
        match format {
            ListFormat::Hosts => parse_hosts_line(line, &mut report),
            ListFormat::Domains => parse_domains_line(line, &mut report),
            ListFormat::Adblock => parse_adblock_line(line, &mut report),
        }
    }
    report
}

fn strip_hash_comment(line: &str) -> &str {
    line.split('#').next().unwrap_or("").trim()
}

fn parse_hosts_line(line: &str, report: &mut ParseReport) {
    let content = strip_hash_comment(line);
    if content.is_empty() {
        return;
    }
    let mut tokens = content.split_whitespace();
    match tokens.next() {
        Some(ip) if HOSTS_IPS.contains(&ip) => {}
        _ => {
            report.skipped += 1;
            return;
        }
    }
    for token in tokens {
        let lower = token.to_ascii_lowercase();
        if HOSTS_IGNORED.contains(&lower.as_str()) || lower.starts_with("ip6-") {
            continue;
        }
        match normalize(token) {
            Some(d) => report.domains.push(d),
            None => report.skipped += 1,
        }
    }
}

fn parse_domains_line(line: &str, report: &mut ParseReport) {
    let content = strip_hash_comment(line);
    if content.is_empty() {
        return;
    }
    match normalize(content) {
        Some(d) => report.domains.push(d),
        None => report.skipped += 1,
    }
}

fn parse_adblock_line(line: &str, report: &mut ParseReport) {
    let content = line.trim();
    if content.is_empty() || content.starts_with('!') {
        return;
    }
    let rule = content.strip_suffix("$third-party").unwrap_or(content);
    let domain = rule
        .strip_prefix("||")
        .and_then(|r| r.strip_suffix('^'))
        .and_then(normalize);
    match domain {
        Some(d) => report.domains.push(d),
        None => report.skipped += 1,
    }
}
