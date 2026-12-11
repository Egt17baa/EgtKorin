// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
use korin_core::filter::MatchKind;
use korin_core::lists::{ListFormat, ParseReport, parse_list};

fn names(r: &ParseReport) -> Vec<&str> {
    r.domains.iter().map(|(d, _)| d.as_str()).collect()
}

#[test]
fn hosts_format() {
    let r = parse_list(
        "# c\n0.0.0.0 ads.a.com t.b.com # x\n127.0.0.1 localhost\n1.2.3.4 evil.com\nnot a line\n",
        ListFormat::Hosts,
    );
    assert_eq!(names(&r), vec!["ads.a.com", "t.b.com"]);
    assert_eq!(r.skipped, 2);
}

#[test]
fn hosts_ignored_names_and_bad_tokens() {
    let r = parse_list(
        "::1 ip6-localhost ip6-loopback\n:: local broadcasthost localhost.localdomain 0.0.0.0\n0.0.0.0 ok.com bad_..\r\n",
        ListFormat::Hosts,
    );
    assert_eq!(names(&r), vec!["ok.com"]);
    assert_eq!(r.skipped, 1);
}

#[test]
fn adblock_format() {
    let r = parse_list(
        "! c\n||ads.a.com^\n||t.b.com^$third-party\n##.banner\n@@||ok.com^\n",
        ListFormat::Adblock,
    );
    assert_eq!(
        r.domains,
        vec![("ads.a.com".to_string(), MatchKind::Suffix)]
    );
    assert_eq!(r.skipped, 3);
}

#[test]
fn adblock_rejects_paths_and_wildcards() {
    let r = parse_list(
        "||a.com/path^\n||b.com\n||c.com^|\n||*.d.com^\n",
        ListFormat::Adblock,
    );
    assert!(r.domains.is_empty());
    assert_eq!(r.skipped, 4);
}

#[test]
fn domains_format() {
    let r = parse_list("A.com\n\nb.com # note\nbad_..\n", ListFormat::Domains);
    assert_eq!(names(&r), vec!["a.com", "b.com"]);
    assert_eq!(r.skipped, 1);
}

#[test]
fn keeps_duplicates_in_order() {
    let r = parse_list("b.com\na.com\nb.com\n", ListFormat::Domains);
    assert_eq!(names(&r), vec!["b.com", "a.com", "b.com"]);
}

#[test]
fn bom_is_stripped() {
    let r = parse_list("\u{feff}0.0.0.0 a.com", ListFormat::Hosts);
    assert_eq!(names(&r), vec!["a.com"]);
    assert_eq!(r.skipped, 0);
}

#[test]
fn hosts_tabs_and_multiple_spaces() {
    let r = parse_list("0.0.0.0\ta.com   b.com\t\tc.com\n", ListFormat::Hosts);
    assert_eq!(names(&r), vec!["a.com", "b.com", "c.com"]);
    assert_eq!(r.skipped, 0);
}

#[test]
fn crlf_domains_and_adblock() {
    let r = parse_list("a.com\r\nb.com\r\n", ListFormat::Domains);
    assert_eq!(names(&r), vec!["a.com", "b.com"]);
    assert_eq!(r.skipped, 0);
    let r = parse_list("! c\r\n||a.com^\r\n||b.com^\r\n", ListFormat::Adblock);
    assert_eq!(names(&r), vec!["a.com", "b.com"]);
    assert_eq!(r.skipped, 0);
}

#[test]
fn adblock_other_options_skipped() {
    let r = parse_list("||a.com^$important\n", ListFormat::Adblock);
    assert!(r.domains.is_empty());
    assert_eq!(r.skipped, 1);
}

#[test]
fn third_party_and_other_options_skipped() {
    let r = parse_list(
        "||t.b.com^$third-party\n||c.com^$third-party,important\n||d.com^$~third-party\n||e.com^$\n",
        ListFormat::Adblock,
    );
    assert!(r.domains.is_empty(), "{:?}", r.domains);
    assert_eq!(r.skipped, 4);
}

#[test]
fn match_kinds_per_format() {
    let hosts = parse_list("0.0.0.0 github.io\n", ListFormat::Hosts);
    assert_eq!(
        hosts.domains,
        vec![("github.io".to_string(), MatchKind::Exact)]
    );
    let plain = parse_list("github.io\n", ListFormat::Domains);
    assert_eq!(
        plain.domains,
        vec![("github.io".to_string(), MatchKind::Exact)]
    );
    let adblock = parse_list("||ads.example^\n", ListFormat::Adblock);
    assert_eq!(
        adblock.domains,
        vec![("ads.example".to_string(), MatchKind::Suffix)]
    );
}
