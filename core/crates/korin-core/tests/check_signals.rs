// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
//! The link checker's analyzers (`check::signals`) and the level aggregator (`check::verdict`):
//! one minimal case per signal, the brand token's boundaries, the never-block rules that only
//! count for «Danger», and the invariant that a missing list never yields «No match».

use std::sync::LazyLock;

use korin_core::check::{
    Analyzer, CheckLimits, CheckLists, CheckListsInput, CheckedItem, Findings, HostKind, IssueCode,
    Level, ListInput, ListSlot, MissingWhy, ParsedUrl, Severity, Signal, SignalCode, analyze,
    analyze_with, analyzers, level_of, parse_url,
};
use korin_core::filter::{DomainSet, MatchKind};
use proptest::prelude::*;
use proptest::test_runner::{Config, TestRunner};

use MatchKind::{Exact, Suffix};

const KEY: [u8; 16] = [7; 16];
const KPS1: &str = "KPS1\nblogspot.com\nco.uk\ncom\nio\ntest\nuk\n";
const BRANDS: &str =
    r#"{"version":1,"brands":[{"id":"ejemplo","tokens":["ejemplo"],"domains":["ejemplo.test"]}]}"#;
const PARAMS: &str = "utm_*\nfbclid\n";

fn kfl(entries: &[(&str, MatchKind)]) -> Vec<u8> {
    DomainSet::build_with_key(KEY, entries.iter().map(|(n, k)| (n.to_string(), *k)))
        .to_bytes()
        .expect("serialises")
}

/// The owned bytes of every slot, so that a test changes one thing and loads.
struct Data {
    phishing: Vec<u8>,
    malware: Vec<u8>,
    shorteners: Vec<u8>,
    hosting: Vec<u8>,
    psl: Vec<u8>,
    brands: Vec<u8>,
    params: Vec<u8>,
    never_block: Vec<String>,
    /// Slots left out, and how.
    absent: Vec<(ListSlot, MissingWhy)>,
}

impl Default for Data {
    /// Every slot given and valid. The danger lists name only hosts no other test uses.
    fn default() -> Self {
        Data {
            phishing: kfl(&[("phish.test", Suffix)]),
            malware: kfl(&[("malware.test", Suffix)]),
            shorteners: kfl(&[("bit.ly", Exact)]),
            hosting: kfl(&[("github.io", Suffix), ("sites.google.com", Exact)]),
            psl: KPS1.as_bytes().to_vec(),
            brands: BRANDS.as_bytes().to_vec(),
            params: PARAMS.as_bytes().to_vec(),
            never_block: Vec::new(),
            absent: Vec::new(),
        }
    }
}

impl Data {
    fn without(mut self, slot: ListSlot, why: MissingWhy) -> Self {
        self.absent.push((slot, why));
        self
    }

    fn input<'a>(&self, slot: ListSlot, bytes: &'a [u8]) -> ListInput<'a> {
        match self.absent.iter().find(|(s, _)| *s == slot) {
            Some((_, MissingWhy::NotGiven)) => ListInput::NotGiven,
            Some((_, MissingWhy::Unreadable)) => ListInput::Unreadable,
            Some((_, MissingWhy::AbsentByManifest)) => ListInput::AbsentByManifest,
            None => ListInput::Bytes(bytes),
        }
    }

    fn load(&self) -> CheckLists {
        CheckLists::load(CheckListsInput {
            phishing: self.input(ListSlot::Phishing, &self.phishing),
            malware: self.input(ListSlot::Malware, &self.malware),
            shorteners: self.input(ListSlot::Shorteners, &self.shorteners),
            hosting: self.input(ListSlot::Hosting, &self.hosting),
            psl: self.input(ListSlot::Psl, &self.psl),
            brands: self.input(ListSlot::Brands, &self.brands),
            params: self.input(ListSlot::Params, &self.params),
            allow: Vec::new(),
            never_block: self.never_block.clone(),
        })
    }
}

static FULL: LazyLock<CheckLists> = LazyLock::new(|| Data::default().load());

fn parse(link: &str) -> ParsedUrl {
    parse_url(link, &CheckLimits::default()).expect("parses")
}

fn findings(link: &str, lists: &CheckLists) -> Findings {
    analyze(&CheckedItem::new(parse(link), lists), lists)
}

fn codes(f: &Findings) -> Vec<SignalCode> {
    f.signals.iter().map(|s| s.code).collect()
}

fn has(f: &Findings, code: SignalCode) -> bool {
    f.signals.iter().any(|s| s.code == code)
}

fn part(f: &Findings, code: SignalCode) -> &str {
    &f.signals
        .iter()
        .find(|s| s.code == code)
        .unwrap_or_else(|| panic!("no {code:?} in {f:?}"))
        .part
}

fn level(f: &Findings) -> Level {
    level_of(&f.signals, &f.issues, 1)
}

// --- Codes ------------------------------------------------------------------------------------

#[test]
fn signal_codes_are_snake_case_unique_and_fixed_severity() {
    let expected = [
        (SignalCode::ListPhishing, "list_phishing", Severity::Danger),
        (SignalCode::ListMalware, "list_malware", Severity::Danger),
        (
            SignalCode::SchemeDangerous,
            "scheme_dangerous",
            Severity::Caution,
        ),
        (
            SignalCode::SchemeUnknown,
            "scheme_unknown",
            Severity::Caution,
        ),
        (SignalCode::Http, "http", Severity::Caution),
        (SignalCode::IpHost, "ip_host", Severity::Caution),
        (SignalCode::Userinfo, "userinfo", Severity::Caution),
        (SignalCode::Port, "port", Severity::Caution),
        (SignalCode::Punycode, "punycode", Severity::Caution),
        (SignalCode::MixedScript, "mixed_script", Severity::Caution),
        (
            SignalCode::ConfusableBrand,
            "confusable_brand",
            Severity::Caution,
        ),
        (
            SignalCode::BrandInDomain,
            "brand_in_domain",
            Severity::Caution,
        ),
        (SignalCode::Shortener, "shortener", Severity::Caution),
        (SignalCode::Hosting, "hosting", Severity::Caution),
        (
            SignalCode::UserContentHost,
            "user_content_host",
            Severity::Caution,
        ),
        (
            SignalCode::ManySubdomains,
            "many_subdomains",
            Severity::Caution,
        ),
        (SignalCode::LongHost, "long_host", Severity::Caution),
        (SignalCode::QrWifiOpen, "qr_wifi_open", Severity::Caution),
        (SignalCode::QrWifiWeak, "qr_wifi_weak", Severity::Caution),
        (
            SignalCode::QrPremiumNumber,
            "qr_premium_number",
            Severity::Caution,
        ),
        (
            SignalCode::BrandNamedElsewhere,
            "brand_named_elsewhere",
            Severity::Caution,
        ),
        (SignalCode::BrandInPath, "brand_in_path", Severity::Caution),
        (SignalCode::AsksAction, "asks_action", Severity::Caution),
    ];
    assert_eq!(SignalCode::ALL.len(), expected.len());
    for ((code, text, severity), listed) in expected.iter().zip(SignalCode::ALL) {
        assert_eq!(*code, listed, "ALL keeps the declaration order");
        assert_eq!(code.code(), *text);
        assert_eq!(code.severity(), *severity, "{text}");
    }
    assert_eq!(Severity::Danger.code(), "danger");
    assert_eq!(Severity::Caution.code(), "caution");
}

#[test]
fn issue_codes_name_the_slot() {
    for slot in ListSlot::ALL {
        assert_eq!(
            IssueCode::ListMissing(slot).code(),
            format!("list_missing:{}", slot.code())
        );
        assert_eq!(
            IssueCode::ListUnreadable(slot).code(),
            format!("list_unreadable:{}", slot.code())
        );
    }
    let fixed = [
        (IssueCode::TooManyItems, "too_many_items"),
        (IssueCode::LinkTooLong, "link_too_long"),
        (IssueCode::BadHost, "bad_host"),
        (IssueCode::Unparsable, "unparsable"),
        (IssueCode::TimeLimit, "time_limit"),
        (
            IssueCode::BareDomainsNotSearched,
            "bare_domains_not_searched",
        ),
        (
            IssueCode::WifiPasswordHoldsAddress,
            "wifi_password_holds_address",
        ),
    ];
    for (issue, text) in fixed {
        assert_eq!(issue.code(), text);
    }
    assert_eq!(
        IssueCode::missing(ListSlot::Psl, MissingWhy::NotGiven),
        Some(IssueCode::ListMissing(ListSlot::Psl))
    );
    assert_eq!(
        IssueCode::missing(ListSlot::Psl, MissingWhy::Unreadable),
        Some(IssueCode::ListUnreadable(ListSlot::Psl))
    );
    // Plan 5c Task FP-7: absent by the manifest is a note of the report, never an issue.
    assert_eq!(
        IssueCode::missing(ListSlot::Malware, MissingWhy::AbsentByManifest),
        None
    );
}

#[test]
fn level_codes() {
    let expected = [
        (Level::Danger, "danger"),
        (Level::Caution, "caution"),
        (Level::NoMatch, "nomatch"),
        (Level::Unchecked, "unchecked"),
        (Level::Empty, "empty"),
    ];
    for (level, text) in expected {
        assert_eq!(level.code(), text);
    }
}

/// Every code this task fixes is in the tables of `docs/formats.md` (the full two-way check of the
/// report's codes is Task 10's `codes_match_formats_md`).
#[test]
fn every_code_is_documented() {
    let doc = include_str!("../../../../docs/formats.md");
    let mut all: Vec<String> = SignalCode::ALL
        .iter()
        .map(|c| c.code().to_string())
        .collect();
    all.extend(["danger", "caution", "nomatch", "unchecked", "empty"].map(String::from));
    for slot in ListSlot::ALL {
        all.push(IssueCode::ListMissing(slot).code().to_string());
        all.push(IssueCode::ListUnreadable(slot).code().to_string());
    }
    for issue in [
        IssueCode::TooManyItems,
        IssueCode::LinkTooLong,
        IssueCode::BadHost,
        IssueCode::Unparsable,
        IssueCode::TimeLimit,
        IssueCode::BareDomainsNotSearched,
        IssueCode::WifiPasswordHoldsAddress,
    ] {
        all.push(issue.code().to_string());
    }
    for code in all {
        assert!(
            doc.contains(&format!("| `{code}` |")),
            "{code} not in docs/formats.md"
        );
    }
}

#[test]
fn analyzer_ids_are_unique() {
    let ids: Vec<&str> = analyzers().iter().map(|a| a.id()).collect();
    assert_eq!(
        ids,
        [
            "lists",
            "scheme",
            "address",
            "letters",
            "brand",
            "shortener",
            "hosting"
        ]
    );
}

// --- Lists ------------------------------------------------------------------------------------

#[test]
fn phishing_list_hit_is_danger() {
    let f = findings("https://login.phish.test/", &FULL);
    assert_eq!(codes(&f), [SignalCode::ListPhishing]);
    assert_eq!(part(&f, SignalCode::ListPhishing), "login.phish.test");
    assert_eq!(level(&f), Level::Danger);
}

#[test]
fn malware_list_hit_is_danger() {
    let f = findings("https://malware.test/", &FULL);
    assert_eq!(codes(&f), [SignalCode::ListMalware]);
    assert_eq!(level(&f), Level::Danger);
}

#[test]
fn a_host_in_both_danger_lists_names_both() {
    let data = Data {
        malware: kfl(&[("phish.test", Exact)]),
        ..Data::default()
    };
    let f = findings("https://phish.test/", &data.load());
    assert_eq!(
        codes(&f),
        [SignalCode::ListMalware, SignalCode::ListPhishing]
    );
}

#[test]
fn never_block_name_is_not_danger() {
    let data = Data {
        never_block: vec!["phish.test".into()],
        ..Data::default()
    };
    let f = findings("https://phish.test/", &data.load());
    assert!(f.signals.is_empty(), "{f:?}");
    assert_eq!(level(&f), Level::NoMatch);
}

/// «You allowed this domain» never changes the level (spec 5c §11 bis.3).
#[test]
fn user_allow_keeps_danger() {
    let data = Data::default();
    let bytes_p = data.phishing.clone();
    let bytes_m = data.malware.clone();
    let lists = CheckLists::load(CheckListsInput {
        phishing: ListInput::Bytes(&bytes_p),
        malware: ListInput::Bytes(&bytes_m),
        psl: ListInput::Bytes(KPS1.as_bytes()),
        allow: vec![korin_core::dns::AllowEntry::new(
            "phish.test",
            &[
                korin_core::dns::Category::Phishing,
                korin_core::dns::Category::Malware,
            ],
        )],
        ..CheckListsInput::default()
    });
    assert!(lists.user_allows("phish.test"));
    let f = findings("https://phish.test/", &lists);
    assert!(has(&f, SignalCode::ListPhishing));
    assert_eq!(level(&f), Level::Danger);
}

/// Review M1 of Task 6: a missing `phishing` or `malware` list makes `danger().blocking_entry`
/// give `None`, which must never read as «no match».
#[test]
fn missing_danger_list_is_an_issue_never_no_match() {
    for (slot, why, issue) in [
        (
            ListSlot::Phishing,
            MissingWhy::NotGiven,
            IssueCode::ListMissing(ListSlot::Phishing),
        ),
        (
            ListSlot::Phishing,
            MissingWhy::Unreadable,
            IssueCode::ListUnreadable(ListSlot::Phishing),
        ),
        (
            ListSlot::Malware,
            MissingWhy::NotGiven,
            IssueCode::ListMissing(ListSlot::Malware),
        ),
        (
            ListSlot::Malware,
            MissingWhy::Unreadable,
            IssueCode::ListUnreadable(ListSlot::Malware),
        ),
    ] {
        let lists = Data::default().without(slot, why).load();
        assert_eq!(lists.danger().blocking_entry("plain.test"), None);
        let f = findings("https://plain.test/", &lists);
        assert_eq!(f.issues, [issue], "{slot:?} {why:?}");
        assert_eq!(level(&f), Level::Unchecked);
    }
    // Both missing: both named, once each.
    let lists = Data::default()
        .without(ListSlot::Phishing, MissingWhy::NotGiven)
        .without(ListSlot::Malware, MissingWhy::Unreadable)
        .load();
    let f = findings("https://plain.test/", &lists);
    assert_eq!(
        f.issues,
        [
            IssueCode::ListMissing(ListSlot::Phishing),
            IssueCode::ListUnreadable(ListSlot::Malware)
        ]
    );
}

/// The other danger list still gives «Danger» when one is missing.
#[test]
fn missing_malware_list_keeps_phishing_danger() {
    let lists = Data::default()
        .without(ListSlot::Malware, MissingWhy::NotGiven)
        .load();
    let f = findings("https://phish.test/", &lists);
    assert!(has(&f, SignalCode::ListPhishing));
    assert_eq!(f.issues, [IssueCode::ListMissing(ListSlot::Malware)]);
    assert_eq!(level(&f), Level::Danger);
}

// --- Scheme -----------------------------------------------------------------------------------

#[test]
fn dangerous_scheme_is_caution() {
    for (link, scheme) in [
        ("javascript:alert(1)", "javascript"),
        ("data:text/html,<p>x", "data"),
        ("intent://x#Intent;end", "intent"),
        ("file:///etc/passwd", "file"),
    ] {
        let f = findings(link, &FULL);
        assert_eq!(codes(&f), [SignalCode::SchemeDangerous], "{link}");
        assert_eq!(part(&f, SignalCode::SchemeDangerous), scheme);
        assert!(f.issues.is_empty(), "{link}: {f:?}");
        assert_eq!(level(&f), Level::Caution);
    }
}

#[test]
fn unknown_scheme_is_caution() {
    let f = findings("mailto:someone@plain.test", &FULL);
    assert_eq!(codes(&f), [SignalCode::SchemeUnknown]);
    assert_eq!(part(&f, SignalCode::SchemeUnknown), "mailto");
    // A special scheme other than http and https still has its host checked.
    let f = findings("ftp://phish.test/", &FULL);
    assert_eq!(
        codes(&f),
        [SignalCode::ListPhishing, SignalCode::SchemeUnknown]
    );
    assert_eq!(part(&f, SignalCode::SchemeUnknown), "ftp");
}

#[test]
fn http_is_caution_https_is_not() {
    let f = findings("http://plain.test/", &FULL);
    assert_eq!(codes(&f), [SignalCode::Http]);
    assert_eq!(part(&f, SignalCode::Http), "http");
    assert_eq!(level(&f), Level::Caution);
    let f = findings("https://plain.test/", &FULL);
    assert!(f.signals.is_empty() && f.issues.is_empty(), "{f:?}");
    assert_eq!(level(&f), Level::NoMatch);
}

// --- Address ----------------------------------------------------------------------------------

#[test]
fn ip_host_signal() {
    let f = findings("https://0x7f.1/", &FULL);
    assert_eq!(codes(&f), [SignalCode::IpHost]);
    assert_eq!(part(&f, SignalCode::IpHost), "127.0.0.1");
    let f = findings("https://[::1]/", &FULL);
    assert_eq!(codes(&f), [SignalCode::IpHost]);
    assert_eq!(part(&f, SignalCode::IpHost), "[::1]");
}

#[test]
fn userinfo_signal_on_at_before_host() {
    let f = findings("https://ejemplo.test@plain.test/", &FULL);
    assert_eq!(codes(&f), [SignalCode::Userinfo]);
    assert_eq!(part(&f, SignalCode::Userinfo), "plain.test");
    assert_eq!(level(&f), Level::Caution);
    // Even with nothing before the `@`.
    assert!(has(
        &findings("https://@plain.test/", &FULL),
        SignalCode::Userinfo
    ));
}

#[test]
fn port_signal_only_for_a_non_default_port() {
    let f = findings("https://plain.test:8443/", &FULL);
    assert_eq!(codes(&f), [SignalCode::Port]);
    assert_eq!(part(&f, SignalCode::Port), "8443");
    assert!(
        findings("https://plain.test:443/", &FULL)
            .signals
            .is_empty()
    );
}

#[test]
fn long_host_over_eighty_bytes() {
    // 76 + ".test" = 81 bytes.
    let long = format!("{}.{}.test", "a".repeat(40), "b".repeat(35));
    assert_eq!(long.len(), 81);
    let f = findings(&format!("https://{long}/"), &FULL);
    assert_eq!(codes(&f), [SignalCode::LongHost]);
    assert_eq!(part(&f, SignalCode::LongHost), long);
    let eighty = format!("{}.{}.test", "a".repeat(40), "b".repeat(34));
    assert_eq!(eighty.len(), 80);
    assert!(
        findings(&format!("https://{eighty}/"), &FULL)
            .signals
            .is_empty()
    );
}

#[test]
fn many_subdomains_from_four_labels_left_of_the_registrable() {
    let f = findings("https://a.b.c.d.plain.test/", &FULL);
    assert_eq!(codes(&f), [SignalCode::ManySubdomains]);
    assert_eq!(part(&f, SignalCode::ManySubdomains), "a.b.c.d.plain.test");
    assert!(
        findings("https://a.b.c.plain.test/", &FULL)
            .signals
            .is_empty()
    );
    // The registrable comes from the PSL, not from a label count.
    assert!(
        findings("https://a.b.c.plain.co.uk/", &FULL)
            .signals
            .is_empty()
    );
    assert!(has(
        &findings("https://a.b.c.d.plain.co.uk/", &FULL),
        SignalCode::ManySubdomains
    ));
}

/// A host that is itself a public suffix has nothing left of a registrable domain.
#[test]
fn deep_public_suffix_host_has_no_subdomains() {
    let data = Data {
        psl: b"KPS1\na.b.c.d.test\ntest\n".to_vec(),
        ..Data::default()
    };
    let lists = data.load();
    let f = findings("https://a.b.c.d.test/", &lists);
    assert!(f.signals.is_empty() && f.issues.is_empty(), "{f:?}");
    assert!(has(
        &findings("https://w.x.y.z.e.a.b.c.d.test/", &lists),
        SignalCode::ManySubdomains
    ));
}

#[test]
fn without_psl_many_subdomains_is_an_issue_not_silence() {
    let lists = Data::default()
        .without(ListSlot::Psl, MissingWhy::NotGiven)
        .load();
    let f = findings("https://a.b.c.d.plain.test/", &lists);
    assert!(f.signals.is_empty(), "{f:?}");
    assert_eq!(f.issues, [IssueCode::ListMissing(ListSlot::Psl)]);
    assert_eq!(level(&f), Level::Unchecked);
}

// --- Registrable ------------------------------------------------------------------------------

#[test]
fn registrable_is_the_psl_registrable() {
    let item = CheckedItem::new(parse("https://a.b.plain.co.uk/"), &FULL);
    assert_eq!(item.registrable.as_deref(), Some("plain.co.uk"));
    // A host that is itself a public suffix has none.
    let item = CheckedItem::new(parse("https://co.uk/"), &FULL);
    assert_eq!(item.registrable, None);
}

#[test]
fn registrable_without_psl_is_the_whole_host() {
    let lists = Data::default()
        .without(ListSlot::Psl, MissingWhy::Unreadable)
        .load();
    let item = CheckedItem::new(parse("https://a.b.plain.co.uk/"), &lists);
    assert_eq!(item.registrable.as_deref(), Some("a.b.plain.co.uk"));
    let f = analyze(&item, &lists);
    assert_eq!(f.issues, [IssueCode::ListUnreadable(ListSlot::Psl)]);
}

#[test]
fn registrable_of_an_address_is_the_address_and_none_without_host() {
    let item = CheckedItem::new(parse("http://192.0.2.1/"), &FULL);
    assert_eq!(item.registrable.as_deref(), Some("192.0.2.1"));
    let item = CheckedItem::new(parse("javascript:alert(1)"), &FULL);
    assert_eq!(item.registrable, None);
}

// --- Letters ----------------------------------------------------------------------------------

#[test]
fn punycode_signal_when_typed_as_xn() {
    let f = findings("https://xn--mnchen-3ya.test/", &FULL);
    assert_eq!(codes(&f), [SignalCode::Punycode]);
    assert_eq!(part(&f, SignalCode::Punycode), "xn--mnchen-3ya.test");
    // The same name typed in Unicode is not «punycode».
    assert!(findings("https://münchen.test/", &FULL).signals.is_empty());
}

#[test]
fn mixed_script_signal_per_label() {
    let cyrillic_a = "p\u{430}ypal";
    let f = findings(&format!("https://{cyrillic_a}.plain.test/"), &FULL);
    assert_eq!(codes(&f), [SignalCode::MixedScript]);
    assert_eq!(part(&f, SignalCode::MixedScript), cyrillic_a);
    let f = findings(
        &format!("https://{cyrillic_a}.{cyrillic_a}.plain.test/"),
        &FULL,
    );
    assert_eq!(
        codes(&f),
        [SignalCode::MixedScript, SignalCode::MixedScript]
    );
    // One script per label is not mixed.
    assert!(
        findings("https://\u{43f}\u{440}\u{438}.test/", &FULL)
            .signals
            .is_empty()
    );
}

// --- Brand ------------------------------------------------------------------------------------

#[test]
fn brand_on_foreign_domain() {
    let f = findings("https://ejemplo.cuenta.test/", &FULL);
    assert_eq!(codes(&f), [SignalCode::BrandInDomain]);
    assert_eq!(part(&f, SignalCode::BrandInDomain), "ejemplo");
    assert_eq!(level(&f), Level::Caution);
}

#[test]
fn brand_official_subdomain_is_silent() {
    for link in [
        "https://ejemplo.test/",
        "https://www.ejemplo.test/",
        "https://ejemplo.ejemplo.test/",
    ] {
        let f = findings(link, &FULL);
        assert!(f.signals.is_empty() && f.issues.is_empty(), "{link}: {f:?}");
    }
    // Hanging from the official domain means a whole label: `xejemplo.test` is not under it.
    assert!(has(
        &findings("https://ejemplo.xejemplo.test/", &FULL),
        SignalCode::BrandInDomain
    ));
}

#[test]
fn brand_token_needs_label_or_hyphen_boundary() {
    for (link, signal) in [
        ("https://ejemplo.cuenta.test/", true),
        ("https://ejemplo-login.test/", true),
        ("https://contraejemplos.test/", false),
        ("https://ejemplos.test/", false),
    ] {
        let f = findings(link, &FULL);
        assert_eq!(has(&f, SignalCode::BrandInDomain), signal, "{link}: {f:?}");
        assert!(!has(&f, SignalCode::ConfusableBrand), "{link}: {f:?}");
    }
    assert_eq!(
        part(
            &findings("https://ejemplo-login.test/", &FULL),
            SignalCode::BrandInDomain
        ),
        "ejemplo-login"
    );
    // A part between hyphens anywhere in the label.
    assert!(has(
        &findings("https://acceso-ejemplo-es.test/", &FULL),
        SignalCode::BrandInDomain
    ));
}

/// Review N1 of Task 7: punycode puts a label's ASCII letters before its last `-`, so the ASCII
/// form of `eñjemplo` (`xn--ejemplo-…`) has a part `ejemplo` that is not in the name. The token is
/// matched on the labels as shown.
#[test]
fn brand_token_ignores_the_parts_of_a_punycode_label() {
    for link in ["https://eñjemplo.test/", "https://xn--ejemplo-4za.test/"] {
        let f = findings(link, &FULL);
        let host = parse(link).host.expect("host");
        assert!(host.ascii.starts_with("xn--ejemplo-"), "{}", host.ascii);
        assert!(!has(&f, SignalCode::BrandInDomain), "{link}: {f:?}");
        // `ñ` folds to `n`: `enjemplo` is not a look-alike of `ejemplo` either.
        assert!(!has(&f, SignalCode::ConfusableBrand), "{link}: {f:?}");
    }
    assert!(has(
        &findings("https://ejemplo-login.test/", &FULL),
        SignalCode::BrandInDomain
    ));
    // A Unicode label with the token as a whole part between hyphens still matches.
    let f = findings("https://ejemplo-año.test/", &FULL);
    assert_eq!(part(&f, SignalCode::BrandInDomain), "ejemplo-año");
}

#[test]
fn confusable_brand_uses_the_same_boundary() {
    for (link, signal) in [
        ("https://ejemp1o.cuenta.test/", true),
        ("https://ejemp1o-login.test/", true),
        ("https://contraejemp1os.test/", false),
        ("https://ejemp1os.test/", false),
    ] {
        let f = findings(link, &FULL);
        assert_eq!(
            has(&f, SignalCode::ConfusableBrand),
            signal,
            "{link}: {f:?}"
        );
        assert!(!has(&f, SignalCode::BrandInDomain), "{link}: {f:?}");
    }
    assert_eq!(
        part(
            &findings("https://ejemp1o-login.test/", &FULL),
            SignalCode::ConfusableBrand
        ),
        "ejemp1o-login"
    );
}

#[test]
fn confusable_brand_in_another_script() {
    // `ejemplo` with a Cyrillic `е` (U+0435) and `о` (U+043E).
    let label = "\u{435}jempl\u{43e}";
    let f = findings(&format!("https://{label}.test/"), &FULL);
    assert_eq!(part(&f, SignalCode::ConfusableBrand), label);
    assert!(has(&f, SignalCode::MixedScript));
    assert!(!has(&f, SignalCode::BrandInDomain));
}

/// A token whose skeleton differs from itself (`m` is `rn`) still meets its look-alike.
#[test]
fn confusable_brand_compares_skeletons_on_both_sides() {
    let brands =
        r#"{"version":1,"brands":[{"id":"marca","tokens":["marca"],"domains":["marca.test"]}]}"#;
    let data = Data {
        brands: brands.as_bytes().to_vec(),
        ..Data::default()
    };
    let lists = data.load();
    assert!(has(
        &findings("https://rnarca.test/", &lists),
        SignalCode::ConfusableBrand
    ));
    let f = findings("https://marca.cuenta.test/", &lists);
    assert_eq!(codes(&f), [SignalCode::BrandInDomain]);
}

/// Review M2 of Task 6: an official domain that is a public suffix never silences the signal.
#[test]
fn official_domain_that_is_a_public_suffix_never_silences() {
    let brands = r#"{"version":1,"brands":[{"id":"ejemplo","tokens":["ejemplo"],"domains":["co.uk","blogspot.com","ejemplo.test"]}]}"#;
    let data = Data {
        brands: brands.as_bytes().to_vec(),
        ..Data::default()
    };
    let lists = data.load();
    for link in ["https://ejemplo.co.uk/", "https://ejemplo.blogspot.com/"] {
        let f = findings(link, &lists);
        assert_eq!(codes(&f), [SignalCode::BrandInDomain], "{link}");
    }
    assert!(
        findings("https://www.ejemplo.test/", &lists)
            .signals
            .is_empty()
    );
    // Without the PSL the suffix cannot be told apart: the check is then incomplete, never clean.
    let lists = Data {
        brands: brands.as_bytes().to_vec(),
        ..Data::default()
    }
    .without(ListSlot::Psl, MissingWhy::NotGiven)
    .load();
    let f = findings("https://ejemplo.co.uk/", &lists);
    assert!(f.issues.contains(&IssueCode::ListMissing(ListSlot::Psl)));
    assert_ne!(level(&f), Level::NoMatch);
}

/// Lists whose `marcas.json` is `brands`.
fn with_brands(brands: &str) -> CheckLists {
    Data {
        brands: brands.as_bytes().to_vec(),
        ..Data::default()
    }
    .load()
}

/// A 3-character token (`ejm`) and a longer one (`paquetix`).
const SHORT_BRANDS: &str = r#"{"version":1,"brands":[{"id":"ejm","tokens":["ejm"],"domains":["ejm.test"]},{"id":"paquetix","tokens":["paquetix"],"domains":["paquetix.test"]}]}"#;

/// Director §100.2: a 3-character token matches only as an exact whole label or part between
/// hyphens of the host as shown.
#[test]
fn three_letter_token_matches_a_whole_part_only() {
    let lists = with_brands(SHORT_BRANDS);
    for (link, label) in [
        ("https://ejm-entrega.test/", "ejm-entrega"),
        ("https://ejm.cuenta.test/", "ejm"),
        ("https://envio-ejm-es.test/", "envio-ejm-es"),
    ] {
        let f = findings(link, &lists);
        assert_eq!(codes(&f), [SignalCode::BrandInDomain], "{link}: {f:?}");
        assert_eq!(part(&f, SignalCode::BrandInDomain), label);
    }
    for link in [
        "https://aejm.test/",
        "https://ejmx.test/",
        "https://ejmejm.test/",
        "https://aejm-entrega.test/",
        "https://ejm.test/",
        "https://www.ejm.test/",
    ] {
        let f = findings(link, &lists);
        assert!(f.signals.is_empty(), "{link}: {f:?}");
    }
}

/// Director §100.2: a 3-character token is never matched by skeleton (`lng` is not `ing`); a
/// longer token still is.
#[test]
fn three_letter_token_is_never_a_look_alike() {
    let lists = with_brands(SHORT_BRANDS);
    for link in [
        "https://ej\u{43c}.test/",
        "https://ejrn-entrega.test/",
        "https://\u{435}jm.test/",
        "https://\u{435}jm-entrega.test/",
    ] {
        let f = findings(link, &lists);
        assert!(!has(&f, SignalCode::ConfusableBrand), "{link}: {f:?}");
        assert!(!has(&f, SignalCode::BrandInDomain), "{link}: {f:?}");
    }
    // `1` and `l` share a skeleton: the 3-character `e1m` brand never meets `elm`.
    let lists = with_brands(
        r#"{"version":1,"brands":[{"id":"e1m","tokens":["e1m"],"domains":["e1m.test"]}]}"#,
    );
    let f = findings("https://elm-entrega.test/", &lists);
    assert!(f.signals.is_empty(), "{f:?}");
    // The 8-character token keeps its look-alike match.
    let lists = with_brands(SHORT_BRANDS);
    assert!(has(
        &findings("https://paquet\u{ed}x-entrega.test/", &lists),
        SignalCode::ConfusableBrand
    ));
}

/// `ejemplo` (official `ejemplobanco.test`) with the homonyms `ejemplo.test` (a town of the same
/// name) and `co.uk` (a public suffix), and `paquetix`.
const HOMONYM_BRANDS: &str = r#"{"version":1,"brands":[{"id":"ejemplo","tokens":["ejemplo"],"domains":["ejemplobanco.test"],"homonyms":["ejemplo.test","co.uk"]},{"id":"paquetix","tokens":["paquetix"],"domains":["paquetix.test"]}]}"#;

/// Director §100.3: under a homonym (the domain or a subdomain), that brand gives neither
/// `brand_in_domain` nor `confusable_brand`.
#[test]
fn homonym_domain_gives_no_brand_signal_for_that_brand() {
    let lists = with_brands(HOMONYM_BRANDS);
    for link in [
        "https://ejemplo.test/",
        "https://www.ejemplo.test/",
        "https://ejemplo.ejemplo.test/",
        "https://ejemp1o.ejemplo.test/",
        "https://sede-ejemplo.ejemplo.test/",
    ] {
        let f = findings(link, &lists);
        assert!(f.signals.is_empty() && f.issues.is_empty(), "{link}: {f:?}");
    }
    // Hanging from the homonym means a whole label; elsewhere the brand still gives its signals.
    for (link, code) in [
        ("https://ejemplo.xejemplo.test/", SignalCode::BrandInDomain),
        ("https://ejemplo-ciudad.test/", SignalCode::BrandInDomain),
        ("https://ejemp1o.cuenta.test/", SignalCode::ConfusableBrand),
    ] {
        let f = findings(link, &lists);
        assert_eq!(codes(&f), [code], "{link}: {f:?}");
    }
    // A homonym the PSL calls a public suffix silences nothing, like an official domain.
    let f = findings("https://ejemplo.co.uk/", &lists);
    assert_eq!(codes(&f), [SignalCode::BrandInDomain]);
}

/// Director §100.3: a homonym is never official: it silences no other brand and no other signal.
#[test]
fn homonym_is_never_official() {
    let lists = with_brands(HOMONYM_BRANDS);
    let f = findings("https://paquetix.ejemplo.test/", &lists);
    assert_eq!(codes(&f), [SignalCode::BrandInDomain], "{f:?}");
    assert_eq!(part(&f, SignalCode::BrandInDomain), "paquetix");
    let f = findings("https://paquet\u{ed}x-ejemplo.ejemplo.test/", &lists);
    assert_eq!(codes(&f), [SignalCode::ConfusableBrand], "{f:?}");
    // Other analyzers are not silenced either.
    let f = findings("http://www.ejemplo.test:8080/", &lists);
    assert!(
        has(&f, SignalCode::Http) && has(&f, SignalCode::Port),
        "{f:?}"
    );
    // The brand's own official domain is still the only one that silences it.
    assert!(
        findings("https://ejemplo.ejemplobanco.test/", &lists)
            .signals
            .is_empty()
    );
}

/// Review m5 of the reader change: with the PSL loaded, a token is compared only with the labels
/// of the registrable domain and its subdomains, never with those that form the public suffix (a
/// token equal to an open TLD would otherwise mark the whole TLD). Without the PSL the labels are
/// all compared, as before: a missing list never gives a cleaner result.
#[test]
fn brand_token_never_matches_a_public_suffix_label() {
    let brands = r#"{"version":1,"brands":[{"id":"ejm","tokens":["ejm","com","blogspot"],"domains":["ejm.test"]},{"id":"paquetix","tokens":["paquetix"],"domains":["paquetix.test"]}]}"#;
    let lists = with_brands(brands);
    for link in [
        "https://www.ejm/",
        "https://tienda.ejm/",
        "https://paquetes.com/",
        "https://otra.blogspot.com/",
        "https://otra.co.uk/",
        "https://ejem\u{43c}.ejm/",
    ] {
        let f = findings(link, &lists);
        assert!(
            !has(&f, SignalCode::BrandInDomain) && !has(&f, SignalCode::ConfusableBrand),
            "{link}: {f:?}"
        );
    }
    // The same tokens as labels, or parts, of the registrable domain or its subdomains.
    for (link, label) in [
        ("https://ejm.tienda.com/", "ejm"),
        ("https://com-entrega.test/", "com-entrega"),
        ("https://ejm.otra.blogspot.com/", "ejm"),
        ("https://blogspot.otra.test/", "blogspot"),
        ("https://paquetix-entrega.test/", "paquetix-entrega"),
        ("https://paquetix.co.uk/", "paquetix"),
    ] {
        let f = findings(link, &lists);
        assert_eq!(codes(&f), [SignalCode::BrandInDomain], "{link}: {f:?}");
        assert_eq!(part(&f, SignalCode::BrandInDomain), label, "{link}");
    }
    // Without the PSL the suffix cannot be told: every label is compared, and the PSL is missing.
    let lists = Data {
        brands: brands.as_bytes().to_vec(),
        ..Data::default()
    }
    .without(ListSlot::Psl, MissingWhy::NotGiven)
    .load();
    let f = findings("https://www.ejm/", &lists);
    assert!(has(&f, SignalCode::BrandInDomain), "{f:?}");
    assert!(f.issues.contains(&IssueCode::ListMissing(ListSlot::Psl)));
}

#[test]
fn missing_brands_is_an_issue() {
    let lists = Data::default()
        .without(ListSlot::Brands, MissingWhy::Unreadable)
        .load();
    let f = findings("https://ejemplo.cuenta.test/", &lists);
    assert!(f.signals.is_empty());
    assert_eq!(f.issues, [IssueCode::ListUnreadable(ListSlot::Brands)]);
    assert_eq!(level(&f), Level::Unchecked);
}

/// Never-block only counts for «Danger»: it silences no brand signal.
#[test]
fn never_block_does_not_silence_brand() {
    let data = Data {
        never_block: vec!["cuenta.test".into()],
        ..Data::default()
    };
    assert!(has(
        &findings("https://ejemplo.cuenta.test/", &data.load()),
        SignalCode::BrandInDomain
    ));
}

// --- Shortener and hosting --------------------------------------------------------------------

#[test]
fn shortener_is_caution_never_no_match() {
    let f = findings("https://bit.ly/abc", &FULL);
    assert_eq!(codes(&f), [SignalCode::Shortener]);
    assert_eq!(part(&f, SignalCode::Shortener), "bit.ly");
    assert_eq!(level(&f), Level::Caution);
    // An exact entry is only that name.
    assert!(!has(
        &findings("https://x.bit.ly/abc", &FULL),
        SignalCode::Shortener
    ));
    let lists = Data::default()
        .without(ListSlot::Shorteners, MissingWhy::NotGiven)
        .load();
    let f = findings("https://bit.ly/abc", &lists);
    assert_eq!(f.issues, [IssueCode::ListMissing(ListSlot::Shorteners)]);
    assert_ne!(level(&f), Level::NoMatch);
}

#[test]
fn hosting_only_on_subdomains() {
    let f = findings("https://estafa.github.io/", &FULL);
    assert_eq!(codes(&f), [SignalCode::Hosting]);
    assert_eq!(part(&f, SignalCode::Hosting), "estafa.github.io");
    assert_eq!(level(&f), Level::Caution);
    assert!(findings("https://github.io/", &FULL).signals.is_empty());
}

#[test]
fn hosting_rules_run_under_a_never_block_parent() {
    let data = Data {
        never_block: vec!["github.io".into(), "google.com".into()],
        ..Data::default()
    };
    let lists = data.load();
    assert!(has(
        &findings("https://estafa.github.io/", &lists),
        SignalCode::Hosting
    ));
    assert!(has(
        &findings("https://sites.google.com/view/x", &lists),
        SignalCode::UserContentHost
    ));
}

/// Review point 6 (§63.5.1, R-128).
#[test]
fn page_on_user_content_host_is_caution_never_no_match() {
    let data = Data {
        never_block: vec!["google.com".into()],
        ..Data::default()
    };
    let lists = data.load();
    let item = CheckedItem::new(parse("https://sites.google.com/view/x"), &lists);
    assert_eq!(item.registrable.as_deref(), Some("google.com"));
    let f = analyze(&item, &lists);
    assert_eq!(codes(&f), [SignalCode::UserContentHost]);
    assert_eq!(part(&f, SignalCode::UserContentHost), "sites.google.com");
    assert_eq!(level(&f), Level::Caution);
    let f = findings("https://www.google.com/", &lists);
    assert!(!has(&f, SignalCode::UserContentHost), "{f:?}");
    assert_eq!(level(&f), Level::NoMatch);
}

#[test]
fn missing_hosting_is_an_issue() {
    let lists = Data::default()
        .without(ListSlot::Hosting, MissingWhy::NotGiven)
        .load();
    let f = findings("https://sites.google.com/view/x", &lists);
    assert_eq!(f.issues, [IssueCode::ListMissing(ListSlot::Hosting)]);
    assert_eq!(level(&f), Level::Unchecked);
}

/// Cleaning is not a security result (Task 8): a missing parameter list adds no issue here.
#[test]
fn missing_params_adds_no_issue() {
    let lists = Data::default()
        .without(ListSlot::Params, MissingWhy::NotGiven)
        .load();
    let f = findings("https://plain.test/?utm_source=x", &lists);
    assert!(f.issues.is_empty() && f.signals.is_empty(), "{f:?}");
}

// --- Parts ------------------------------------------------------------------------------------

#[test]
fn part_is_cut_to_part_bytes_on_a_char_boundary() {
    let max = CheckLimits::default().part_bytes;
    let s = Signal::new(SignalCode::Hosting, &"é".repeat(max));
    assert!(s.part.len() <= max);
    assert_eq!(
        s.part.len(),
        max,
        "256 is even, so 128 two-byte letters fit"
    );
    let s = Signal::new(SignalCode::Hosting, &format!("a{}", "é".repeat(max)));
    assert_eq!(s.part.len(), max - 1);
    assert!(s.part.starts_with('a'));
}

// --- Aggregator -------------------------------------------------------------------------------

#[test]
fn danger_wins_over_caution() {
    let signals = [
        Signal::new(SignalCode::Http, "http"),
        Signal::new(SignalCode::ListPhishing, "x.test"),
    ];
    assert_eq!(
        level_of(&signals, &[IssueCode::ListMissing(ListSlot::Malware)], 1),
        Level::Danger
    );
    assert_eq!(level_of(&signals[..1], &[], 1), Level::Caution);
    // A caution with a problem is still caution.
    assert_eq!(
        level_of(&signals[..1], &[IssueCode::TimeLimit], 1),
        Level::Caution
    );
}

#[test]
fn issue_without_signal_is_unchecked() {
    assert_eq!(level_of(&[], &[IssueCode::Unparsable], 1), Level::Unchecked);
    assert_eq!(level_of(&[], &[IssueCode::TimeLimit], 0), Level::Unchecked);
}

#[test]
fn zero_items_is_empty() {
    assert_eq!(level_of(&[], &[], 0), Level::Empty);
}

#[test]
fn items_without_signal_or_issue_is_no_match() {
    assert_eq!(level_of(&[], &[], 3), Level::NoMatch);
}

// --- Analyzer contract ------------------------------------------------------------------------

/// A test analyzer registered apart from the built-in ones.
struct Extra;

impl Analyzer for Extra {
    fn id(&self) -> &'static str {
        "extra"
    }

    fn analyze(&self, item: &CheckedItem, _lists: &CheckLists, out: &mut Findings) {
        if item.url.input.contains("extra") {
            out.signals
                .push(Signal::new(SignalCode::QrWifiWeak, "extra"));
            out.issues.push(IssueCode::TimeLimit);
        }
    }
}

#[test]
fn analyzer_contract_adding_one_touches_no_other() {
    let lists = Data::default()
        .without(ListSlot::Brands, MissingWhy::NotGiven)
        .load();
    for link in [
        "http://user@login.phish.test:8080/extra",
        "https://a.b.c.d.ejemplo.cuenta.test/extra",
        "javascript:extra",
        "https://plain.test/",
    ] {
        let item = CheckedItem::new(parse(link), &lists);
        let base = analyze(&item, &lists);
        let mut after: Vec<&dyn Analyzer> = analyzers().to_vec();
        after.push(&Extra);
        let more = analyze_with(&after, &item, &lists);
        let mut before: Vec<&dyn Analyzer> = vec![&Extra];
        before.extend_from_slice(analyzers());
        let first = analyze_with(&before, &item, &lists);

        let extra = analyze_with(&[&Extra], &item, &lists);
        let mut expected = base.clone();
        expected.signals.extend(extra.signals.iter().cloned());
        expected.issues.extend(extra.issues.iter().copied());
        assert_eq!(more, expected, "{link}");

        // Placed first, it changes nothing the others add either.
        assert_eq!(
            first.signals[extra.signals.len()..],
            base.signals[..],
            "{link}"
        );
        assert_eq!(
            first.issues[extra.issues.len()..],
            base.issues[..],
            "{link}"
        );
    }
}

// --- Invariant: a missing list never yields «No match» ----------------------------------------

/// The slots whose absence leaves a check incomplete. `params` is only for cleaning the link,
/// which is not a security result (Task 8): it adds no issue.
const SECURITY_SLOTS: [ListSlot; 6] = [
    ListSlot::Phishing,
    ListSlot::Malware,
    ListSlot::Shorteners,
    ListSlot::Hosting,
    ListSlot::Psl,
    ListSlot::Brands,
];

static WITHOUT_ONE: LazyLock<Vec<(ListSlot, MissingWhy, CheckLists)>> = LazyLock::new(|| {
    SECURITY_SLOTS
        .iter()
        .flat_map(|&slot| {
            [MissingWhy::NotGiven, MissingWhy::Unreadable]
                .map(|why| (slot, why, Data::default().without(slot, why).load()))
        })
        .collect()
});

fn host_strategy() -> impl Strategy<Value = String> {
    let label = prop_oneof![
        "[a-z0-9]([a-z0-9-]{0,8}[a-z0-9])?",
        prop::sample::select(vec![
            "ejemplo",
            "ejemp1o",
            "ejemplo-login",
            "p\u{430}ypal",
            "m\u{fc}nchen",
            "xn--mnchen-3ya",
            "www",
            "phish",
            "bit",
            "sites",
            "github",
            "google",
        ])
        .prop_map(String::from),
    ];
    let tld = prop::sample::select(vec![
        "test", "com", "co.uk", "io", "ly", "example", "invalid",
    ]);
    let domain = (prop::collection::vec(label, 0..7), tld).prop_map(|(labels, tld)| {
        let mut host = labels.join(".");
        if !host.is_empty() {
            host.push('.');
        }
        host.push_str(tld);
        host
    });
    prop_oneof![
        8 => domain,
        1 => (any::<u8>(), any::<u8>()).prop_map(|(a, b)| format!("10.{a}.{b}.1")),
        1 => Just("[2001:db8::1]".to_string()),
    ]
}

fn link_strategy() -> impl Strategy<Value = ParsedUrl> {
    let special = (
        prop::sample::select(vec!["http", "https", "https", "https", "ftp", "wss"]),
        prop::option::of("[a-z.]{0,6}"),
        host_strategy(),
        prop::option::of(any::<u16>()),
        "[a-z0-9/?=&._-]{0,12}",
    )
        .prop_map(|(scheme, user, host, port, rest)| {
            let user = user.map(|u| format!("{u}@")).unwrap_or_default();
            let port = port.map(|p| format!(":{p}")).unwrap_or_default();
            format!("{scheme}://{user}{host}{port}/{rest}")
        });
    let other = (
        prop::sample::select(vec![
            "javascript:",
            "data:",
            "intent:",
            "file:",
            "mailto:",
            "tel:",
            "foo:",
        ]),
        "[a-z0-9@./]{0,12}",
    )
        .prop_map(|(scheme, rest)| format!("{scheme}{rest}"));
    prop_oneof![9 => special, 1 => other].prop_filter_map("parses", |link| {
        parse_url(&link, &CheckLimits::default()).ok()
    })
}

#[test]
fn each_missing_slot_prevents_no_match() {
    let mut runner = TestRunner::new(Config::with_cases(512));
    runner
        .run(&link_strategy(), |url| {
            for (slot, why, lists) in WITHOUT_ONE.iter() {
                let item = CheckedItem::new(url.clone(), lists);
                let f = analyze(&item, lists);
                prop_assert_ne!(
                    level_of(&f.signals, &f.issues, 1),
                    Level::NoMatch,
                    "{:?} {:?} {:?} {:?}",
                    slot,
                    why,
                    url.input,
                    f
                );
                // Danger lists (review M1): whenever there is a domain to look up, the missing list
                // is named, whatever else the item has.
                let domain = url
                    .host
                    .as_ref()
                    .is_some_and(|h| h.kind == HostKind::Domain);
                if matches!(slot, ListSlot::Phishing | ListSlot::Malware) && domain {
                    let issue = IssueCode::missing(*slot, *why).expect("an issue");
                    prop_assert!(f.issues.contains(&issue));
                }
            }
            Ok(())
        })
        .unwrap();
}

/// The property above is not vacuous: with every list present, a plain link is «No match».
#[test]
fn every_list_present_plain_link_is_no_match() {
    let f = findings("https://www.plain.test/path?q=1", &FULL);
    assert_eq!(f, Findings::default());
    assert_eq!(level(&f), Level::NoMatch);
}

/// Review m-3 (director §106.4): with the PSL loaded, a host the list names as a suffix by one of
/// its rules has no label to compare; without the PSL every label still is.
#[test]
fn host_that_is_a_public_suffix_compares_no_label() {
    let brands = r#"{"version":1,"brands":[{"id":"ejm","tokens":["blogspot","ejm"],"domains":["ejm.test"]}]}"#;
    let lists = with_brands(brands);
    for link in ["https://blogspot.com/", "https://blogspot.com/ejm"] {
        let f = findings(link, &lists);
        assert!(
            !has(&f, SignalCode::BrandInDomain) && !has(&f, SignalCode::ConfusableBrand),
            "{link}: {f:?}"
        );
    }
    // A registrable name under it still compares its own labels.
    let f = findings("https://blogspot.blogspot.com/", &lists);
    assert_eq!(part(&f, SignalCode::BrandInDomain), "blogspot");
    let lists = Data {
        brands: brands.as_bytes().to_vec(),
        ..Data::default()
    }
    .without(ListSlot::Psl, MissingWhy::NotGiven)
    .load();
    let f = findings("https://blogspot.com/", &lists);
    assert!(has(&f, SignalCode::BrandInDomain), "{f:?}");
}

// --- a brand joined to a word -------------------------------------------------------------------

/// `ejemplo`, `ejm` and `sitio` are written as names, the last two too short to be read joined;
/// `ejmtienda` is a token that is no name.
const GLUED_BRANDS: &str = r#"{"version":1,"brands":[
  {"id":"ejemplo","tokens":["ejemplo","ejm","sitio","ejmtienda","ejemplonorte"],
   "domains":["ejemplo.test","ejemploclientes.test"],"homonyms":["avisoejemplo.test"],
   "names":["Éjemplo","Ejemplo Norte","Sitio"],"names_cased":["EJM"]}]}"#;

fn glued_lists() -> CheckLists {
    Data {
        brands: GLUED_BRANDS.as_bytes().to_vec(),
        ..Data::default()
    }
    .load()
}

#[test]
fn a_brand_joined_to_a_listed_word_is_in_the_domain() {
    let lists = glued_lists();
    for (host, shown) in [
        ("ejemplopago.test", "ejemplopago"),
        ("pagoejemplo.test", "pagoejemplo"),
        ("EjemploPago.test", "ejemplopago"),
        ("ejemploverifica24.test", "ejemploverifica24"),
        ("verifica24ejemplo.test", "verifica24ejemplo"),
        ("ejemplopagoseguro.test", "ejemplopagoseguro"),
        ("ejemplosedeoficial.test", "ejemplosedeoficial"),
        ("es-ejemplopago.test", "es-ejemplopago"),
        ("ejemplopago.cuenta.test", "ejemplopago"),
        ("ejemplonorteaviso.test", "ejemplonorteaviso"),
    ] {
        let f = findings(&format!("https://{host}/"), &lists);
        assert_eq!(codes(&f), [SignalCode::BrandInDomain], "{host}: {f:?}");
        assert_eq!(part(&f, SignalCode::BrandInDomain), shown, "{host}");
    }
}

#[test]
fn a_brand_joined_to_anything_else_is_silent() {
    let lists = glued_lists();
    for host in [
        // No listed word, or something more than listed words.
        "ejemplos.test",
        "contraejemplos.test",
        "ejemplopan.test",
        "ejemplopagopan.test",
        "ejemplo24.test",
        "24ejemplo.test",
        "ejemplo24pago.test",
        "ejemplopagox.test",
        // Not at an end.
        "pagoejemplopago.test",
        // Words that known sites join to a name.
        "ejemploonline.test",
        "ejemploapp.test",
        "ejemplonet.test",
        "ejemploweb.test",
        "ejemploinfo.test",
        "ejemploespana.test",
        "ejemplomovil.test",
        "portalejemplo.test",
        "ayudaejemplo.test",
        "loginejemplo.test",
        // Fewer than six characters.
        "ejmpago.test",
        "avisoejm.test",
        "sitiopago.test",
        "multasitio.test",
        // A token that is no name of the brand.
        "ejmtiendapago.test",
        // Official, or a homonym, and what is under them.
        "ejemploclientes.test",
        "www.ejemploclientes.test",
        "avisoejemplo.test",
        // Never by likeness.
        "ejernplopago.test",
        "ej\u{435}mplopago.test",
        // Words alone.
        "pagoseguro.test",
    ] {
        let f = findings(&format!("https://{host}/"), &lists);
        assert!(!has(&f, SignalCode::BrandInDomain), "{host}: {f:?}");
        assert!(!has(&f, SignalCode::ConfusableBrand), "{host}: {f:?}");
    }
    // The public suffix is never compared, and the path is not read.
    for link in [
        "https://otra.test/ejemplopago",
        "https://otra.test/?ejemplopago",
    ] {
        assert!(codes(&findings(link, &lists)).is_empty(), "{link}");
    }
    // A brand with no name has no joined form.
    let f = findings("https://ejemplopago.test/", &FULL);
    assert!(codes(&f).is_empty(), "{f:?}");
}

/// The whole part comes first, and a brand gives one signal.
#[test]
fn a_joined_brand_gives_one_signal_and_the_whole_part_first() {
    let f = findings("https://ejemplopago.ejemplo-x.test/", &glued_lists());
    assert_eq!(codes(&f), [SignalCode::BrandInDomain]);
    assert_eq!(part(&f, SignalCode::BrandInDomain), "ejemplo-x");
}
