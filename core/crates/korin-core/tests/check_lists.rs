// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
//! The link checker's list context (`check::lists`) and its own data files (`check::data`): the
//! «Danger» match uses the DNS filter's own rules, never-block covers what it covers in the filter,
//! the user's exceptions never hide a danger entry, and data that does not validate is missing,
//! never empty.

use korin_core::check::limits::{
    MAX_BRAND_DOMAINS, MAX_BRAND_TOKENS, MAX_BRANDS, MAX_BRANDS_JSON_BYTES, MAX_PARAMS_BYTES,
    MAX_PARAMS_LINES,
};
use korin_core::check::{
    CheckDataError, CheckLists, CheckListsInput, ListInput, ListSlot, MissingWhy, parse_brands,
    parse_tracking_params,
};
use korin_core::dns::{AllowEntry, BlockMode, Category, DnsEngine};
use korin_core::filter::{DomainSet, MatchKind};

const KEY: [u8; 16] = [7; 16];

fn set(entries: &[(&str, MatchKind)]) -> DomainSet {
    DomainSet::build_with_key(KEY, entries.iter().map(|(n, k)| (n.to_string(), *k)))
}

fn kfl(entries: &[(&str, MatchKind)]) -> Vec<u8> {
    set(entries).to_bytes().expect("serialises")
}

use MatchKind::{Exact, Suffix};

const BRANDS: &str =
    r#"{"version":1,"brands":[{"id":"ejemplo","tokens":["ejemplo"],"domains":["ejemplo.test"]}]}"#;
const PARAMS: &str = "# SPDX-License-Identifier: Apache-2.0\nutm_*\nfbclid\n";
const KPS1: &str = "KPS1\ncom\ntest\n";

/// Every slot given and valid; the danger lists from `phishing` and `malware`.
fn loaded<'a>(
    phishing: &'a [u8],
    malware: &'a [u8],
    never_block: &[&str],
    allow: Vec<AllowEntry>,
) -> CheckListsInput<'a> {
    CheckListsInput {
        phishing: ListInput::Bytes(phishing),
        malware: ListInput::Bytes(malware),
        never_block: never_block.iter().map(|s| s.to_string()).collect(),
        allow,
        ..CheckListsInput::default()
    }
}

// --- DomainSet -------------------------------------------------------------------------------

#[test]
fn proper_parent_never_matches_self() {
    for kind in [Exact, Suffix] {
        let s = set(&[("duckdns.org", kind)]);
        assert_eq!(s.matches_proper_parent("duckdns.org"), None, "{kind:?}");
        assert_eq!(
            s.matches_proper_parent("x.duckdns.org"),
            Some(2),
            "{kind:?}"
        );
        assert_eq!(
            s.matches_proper_parent("a.b.duckdns.org"),
            Some(2),
            "{kind:?}"
        );
        assert_eq!(s.matches_proper_parent("org"), None, "{kind:?}");
        assert_eq!(s.matches_proper_parent("xduckdns.org"), None, "{kind:?}");
    }
    // The most specific parent wins.
    let s = set(&[("duckdns.org", Exact), ("b.duckdns.org", Suffix)]);
    assert_eq!(s.matches_proper_parent("a.b.duckdns.org"), Some(3));
    // A one-label entry is never a parent (as in `matches_normalized`).
    assert_eq!(set(&[("org", Suffix)]).matches_proper_parent("x.org"), None);
    assert_eq!(DomainSet::default().matches_proper_parent("x.y.org"), None);
}

#[test]
fn exact_entry_is_not_matched_by_proper_parent_rule_of_its_own_name() {
    let s = set(&[("sites.google.com", Exact)]);
    assert!(s.matches_exact_entry("sites.google.com"));
    assert_eq!(s.matches_proper_parent("sites.google.com"), None);
    assert_eq!(s.matches_proper_parent("x.sites.google.com"), Some(3));
    assert!(!s.matches_exact_entry("x.sites.google.com"));
    assert!(!s.matches_exact_entry("google.com"));
    // Only an exact entry: a suffix entry for the same name is not one.
    assert!(!set(&[("sites.google.com", Suffix)]).matches_exact_entry("sites.google.com"));
    assert!(!DomainSet::default().matches_exact_entry("sites.google.com"));
}

// --- DnsEngine -------------------------------------------------------------------------------

/// An engine with never-block `names` as the app sends it: every category (EngineConfig.kt).
fn never_block_engine(names: &[&str]) -> DnsEngine {
    let all = [
        Category::Malware,
        Category::Phishing,
        Category::Trackers,
        Category::Ads,
    ];
    let mut e = DnsEngine::new(BlockMode::NxDomain);
    e.set_allow_entries(names.iter().map(|n| AllowEntry::new(n, &all)).collect());
    e
}

#[test]
fn never_block_covers_subdomains_always_for_ads_by_depth_for_danger() {
    let mut e = never_block_engine(&["google.com"]);
    e.set_list(Category::Ads, set(&[("x.y.google.com", Exact)]));
    e.set_list(Category::Trackers, set(&[("t.google.com", Suffix)]));
    e.set_list(Category::Phishing, set(&[("sites.google.com", Exact)]));
    e.set_list(Category::Malware, set(&[("google.com", Suffix)]));
    // Ads and trackers: never-block wins at any depth.
    assert_eq!(e.blocking_entry("x.y.google.com"), None);
    assert_eq!(e.blocking_entry("a.t.google.com"), None);
    // Phishing: only when never-block has at least as many labels as the blocking entry.
    assert_eq!(
        e.blocking_entry("sites.google.com"),
        Some((Category::Phishing, 3))
    );
    // Malware suffix `google.com` (2 labels) is overridden by never-block `google.com` (2).
    assert_eq!(e.blocking_entry("google.com"), None);
    assert_eq!(e.blocking_entry("deep.a.google.com"), None);
    // A name outside never-block is blocked as usual.
    let mut e = never_block_engine(&["google.com"]);
    e.set_list(Category::Ads, set(&[("ads.test", Exact)]));
    assert_eq!(e.blocking_entry("ads.test"), Some((Category::Ads, 2)));
}

#[test]
fn blocking_entry_is_the_first_category_in_priority_not_overridden() {
    let mut e = DnsEngine::new(BlockMode::NxDomain);
    e.set_list(Category::Ads, set(&[("x.test", Exact)]));
    e.set_list(Category::Phishing, set(&[("x.test", Suffix)]));
    e.set_list(Category::Malware, set(&[("a.x.test", Exact)]));
    assert_eq!(e.blocking_entry("a.x.test"), Some((Category::Malware, 3)));
    assert_eq!(e.blocking_entry("x.test"), Some((Category::Phishing, 2)));
    // A phishing exception as specific as the entry falls through to the next category.
    e.set_allow_entries(vec![AllowEntry::new("x.test", &[Category::Phishing])]);
    assert_eq!(e.blocking_entry("x.test"), Some((Category::Ads, 2)));
    assert_eq!(e.blocking_entry("other.test"), None);
}

#[test]
fn allow_depth_for_is_per_category_and_most_specific() {
    let mut e = DnsEngine::new(BlockMode::NxDomain);
    e.set_allow_entries(vec![
        AllowEntry::new("example.test", &[Category::Phishing]),
        AllowEntry::new("a.example.test", &[Category::Malware]),
    ]);
    assert_eq!(
        e.allow_depth_for("x.a.example.test", Category::Malware),
        Some(3)
    );
    assert_eq!(
        e.allow_depth_for("x.a.example.test", Category::Phishing),
        Some(2)
    );
    assert_eq!(e.allow_depth_for("x.a.example.test", Category::Ads), None);
    assert_eq!(e.allow_depth_for("other.test", Category::Phishing), None);
}

// --- CheckLists: danger ----------------------------------------------------------------------

#[test]
fn danger_uses_filter_rules() {
    let phishing = kfl(&[("evil.test", Exact), ("bad.test", Suffix)]);
    let malware = kfl(&[("c2.test", Suffix)]);
    let lists = CheckLists::load(loaded(&phishing, &malware, &[], vec![]));
    let d = lists.danger();
    assert_eq!(d.blocking_entry("evil.test"), Some((Category::Phishing, 2)));
    // An exact entry does not reach subdomains; a suffix entry does.
    assert_eq!(d.blocking_entry("a.evil.test"), None);
    assert_eq!(d.blocking_entry("bad.test"), Some((Category::Phishing, 2)));
    assert_eq!(
        d.blocking_entry("a.b.bad.test"),
        Some((Category::Phishing, 2))
    );
    assert_eq!(d.blocking_entry("x.c2.test"), Some((Category::Malware, 2)));
    assert_eq!(d.blocking_entry("good.test"), None);
    assert!(lists.missing_why(ListSlot::Phishing).is_none());
    assert!(lists.missing_why(ListSlot::Malware).is_none());
}

#[test]
fn danger_never_uses_ads_or_trackers() {
    // The danger context has only the phishing and malware lists: nothing else can become a «Danger».
    let phishing = kfl(&[]);
    let malware = kfl(&[]);
    let lists = CheckLists::load(loaded(&phishing, &malware, &[], vec![]));
    assert_eq!(lists.danger().blocking_entry("anything.test"), None);
}

#[test]
fn never_block_overrides_like_the_filter() {
    let phishing = kfl(&[("safe.test", Exact), ("x.test", Suffix)]);
    let malware = kfl(&[("deep.safe.test", Exact)]);
    let lists = CheckLists::load(loaded(
        &phishing,
        &malware,
        &["safe.test", "x.test"],
        vec![],
    ));
    // The filter, configured as the app configures it, decides the same.
    let mut filter = never_block_engine(&["safe.test", "x.test"]);
    filter.set_list(
        Category::Phishing,
        set(&[("safe.test", Exact), ("x.test", Suffix)]),
    );
    filter.set_list(Category::Malware, set(&[("deep.safe.test", Exact)]));
    for name in [
        "safe.test",
        "a.safe.test",
        "deep.safe.test",
        "x.test",
        "a.x.test",
        "y.test",
    ] {
        assert_eq!(
            lists.danger().blocking_entry(name),
            filter.blocking_entry(name),
            "{name}"
        );
    }
    assert_eq!(lists.danger().blocking_entry("safe.test"), None);
    assert_eq!(lists.danger().blocking_entry("a.x.test"), None);
    assert_eq!(
        lists.danger().blocking_entry("deep.safe.test"),
        Some((Category::Malware, 3))
    );
}

#[test]
fn never_block_parent_does_not_hide_deeper_danger_entry() {
    let phishing = kfl(&[("sites.google.com", Exact)]);
    let malware = kfl(&[]);
    let lists = CheckLists::load(loaded(&phishing, &malware, &["google.com"], vec![]));
    assert_eq!(
        lists.danger().blocking_entry("sites.google.com"),
        Some((Category::Phishing, 3))
    );
    assert_eq!(lists.danger().blocking_entry("www.google.com"), None);
}

#[test]
fn never_block_is_not_a_user_exception() {
    let phishing = kfl(&[("google.com", Exact)]);
    let malware = kfl(&[]);
    let lists = CheckLists::load(loaded(&phishing, &malware, &["google.com"], vec![]));
    assert_eq!(
        lists
            .user()
            .allow_depth_for("google.com", Category::Phishing),
        None
    );
    assert_eq!(lists.user().blocking_entry("google.com"), None);
}

#[test]
fn user_allow_does_not_hide_danger() {
    let phishing = kfl(&[("evil.test", Exact)]);
    let malware = kfl(&[]);
    let allow = vec![AllowEntry::new("evil.test", &[Category::Phishing])];
    let lists = CheckLists::load(loaded(&phishing, &malware, &[], allow));
    let (cat, depth) = lists
        .danger()
        .blocking_entry("evil.test")
        .expect("still a danger entry");
    assert_eq!(cat, Category::Phishing);
    let allowed = lists.user().allow_depth_for("evil.test", cat);
    assert!(allowed.is_some_and(|a| a >= depth));
    // The user context blocks nothing: it has no lists.
    assert_eq!(lists.user().blocking_entry("evil.test"), None);
}

#[test]
fn user_allow_of_a_parent_is_not_for_a_deeper_danger_entry() {
    let phishing = kfl(&[("c2.example.test", Exact)]);
    let malware = kfl(&[]);
    let allow = vec![AllowEntry::new("example.test", &[Category::Phishing])];
    let lists = CheckLists::load(loaded(&phishing, &malware, &[], allow));
    let (cat, depth) = lists.danger().blocking_entry("c2.example.test").unwrap();
    let allowed = lists.user().allow_depth_for("c2.example.test", cat);
    assert_eq!(allowed, Some(2));
    assert!(allowed.is_some_and(|a| a < depth));
}

#[test]
fn plain_user_allow_is_not_for_phishing() {
    let phishing = kfl(&[("evil.test", Exact)]);
    let malware = kfl(&[]);
    let allow = vec![AllowEntry::from("evil.test")];
    let lists = CheckLists::load(loaded(&phishing, &malware, &[], allow));
    assert_eq!(
        lists.danger().blocking_entry("evil.test"),
        Some((Category::Phishing, 2))
    );
    assert_eq!(
        lists
            .user()
            .allow_depth_for("evil.test", Category::Phishing),
        None
    );
    assert_eq!(
        lists.user().allow_depth_for("evil.test", Category::Malware),
        None
    );
    assert_eq!(
        lists.user().allow_depth_for("evil.test", Category::Ads),
        Some(2)
    );
}

// --- CheckLists: missing ---------------------------------------------------------------------

#[test]
fn unreadable_list_is_missing_not_empty() {
    let good = kfl(&[("x.test", Suffix)]);
    let input = CheckListsInput {
        phishing: ListInput::Bytes(b"not a KFL2 file"),
        malware: ListInput::Unreadable,
        shorteners: ListInput::Bytes(&good[..good.len() - 1]),
        hosting: ListInput::Bytes(b""),
        psl: ListInput::Bytes(b"KPS1\n"),
        brands: ListInput::Bytes(br#"{"version":1,"brands":[]}"#),
        params: ListInput::Bytes(b"\xff\xfe"),
        ..CheckListsInput::default()
    };
    let lists = CheckLists::load(input);
    for slot in ListSlot::ALL {
        assert_eq!(
            lists.missing_why(slot),
            Some(MissingWhy::Unreadable),
            "{slot:?}"
        );
    }
    assert_eq!(lists.missing().len(), ListSlot::ALL.len());
    assert!(lists.shorteners().is_none());
    assert!(lists.hosting().is_none());
    assert!(lists.psl().is_none());
    assert!(lists.brands().is_none());
    assert!(lists.params().is_none());
}

#[test]
fn not_given_list_is_missing() {
    let lists = CheckLists::load(CheckListsInput::default());
    for slot in ListSlot::ALL {
        assert_eq!(
            lists.missing_why(slot),
            Some(MissingWhy::NotGiven),
            "{slot:?}"
        );
    }
    assert_eq!(lists.danger().blocking_entry("x.test"), None);
}

#[test]
fn every_valid_list_loads_and_nothing_is_missing() {
    let phishing = kfl(&[("evil.test", Exact)]);
    let malware = kfl(&[("c2.test", Suffix)]);
    let shorteners = kfl(&[("short.test", Exact)]);
    let hosting = kfl(&[("host.test", Exact), ("sites.host.test", Exact)]);
    let input = CheckListsInput {
        phishing: ListInput::Bytes(&phishing),
        malware: ListInput::Bytes(&malware),
        shorteners: ListInput::Bytes(&shorteners),
        hosting: ListInput::Bytes(&hosting),
        psl: ListInput::Bytes(KPS1.as_bytes()),
        brands: ListInput::Bytes(BRANDS.as_bytes()),
        params: ListInput::Bytes(PARAMS.as_bytes()),
        ..CheckListsInput::default()
    };
    let lists = CheckLists::load(input);
    assert!(lists.missing().is_empty(), "{:?}", lists.missing());
    assert_eq!(
        lists.shorteners().unwrap().matches_normalized("short.test"),
        Some(2)
    );
    let hosting = lists.hosting().unwrap();
    assert_eq!(hosting.matches_proper_parent("x.host.test"), Some(2));
    assert!(hosting.matches_exact_entry("sites.host.test"));
    assert_eq!(lists.psl().unwrap().registrable("a.b.test"), Some("b.test"));
    assert_eq!(lists.brands().unwrap()[0].id, "ejemplo");
    assert!(lists.params().unwrap().matches("UTM_source"));
}

#[test]
fn list_slot_codes_are_snake_case_and_distinct() {
    let codes: Vec<&str> = ListSlot::ALL.iter().map(|s| s.code()).collect();
    assert_eq!(
        codes,
        [
            "phishing",
            "malware",
            "shorteners",
            "hosting",
            "psl",
            "brands",
            "params"
        ]
    );
}

// --- marcas.json -----------------------------------------------------------------------------

fn brands_json(brands: &str) -> String {
    format!(r#"{{"version":1,"brands":[{brands}]}}"#)
}

fn brand(id: &str, tokens: &[&str], domains: &[&str]) -> String {
    let q = |v: &[&str]| {
        v.iter()
            .map(|s| format!("{s:?}"))
            .collect::<Vec<_>>()
            .join(",")
    };
    format!(
        r#"{{"id":{id:?},"tokens":[{}],"domains":[{}]}}"#,
        q(tokens),
        q(domains)
    )
}

#[test]
fn brands_parse_the_documented_shape() {
    let json = brands_json(&format!(
        "{},{}",
        brand(
            "ejemplo",
            &["ejemplo", "ejemplobank"],
            &["ejemplo.test", "ejemplo.es"]
        ),
        brand("otra-marca", &["otra2"], &["otra.test"])
    ));
    let brands = parse_brands(&json).expect("valid");
    assert_eq!(brands.len(), 2);
    assert_eq!(brands[0].id, "ejemplo");
    assert_eq!(brands[0].tokens, ["ejemplo", "ejemplobank"]);
    assert_eq!(brands[0].domains, ["ejemplo.test", "ejemplo.es"]);
    assert_eq!(brands[1].id, "otra-marca");
}

#[test]
fn brands_reject_short_token() {
    let json = brands_json(&brand("ejemplo", &["abc"], &["ejemplo.test"]));
    assert!(matches!(
        parse_brands(&json),
        Err(CheckDataError::BadToken { brand: 0 })
    ));
    let json = brands_json(&brand("ejemplo", &["abcd"], &["ejemplo.test"]));
    assert!(parse_brands(&json).is_ok());
}

#[test]
fn brands_reject_a_token_that_is_not_lowercase_ascii() {
    for token in ["Ejemplo", "ejémplo", "ejem-plo", "ejem.plo", "ejem plo", ""] {
        let json = brands_json(&brand("ejemplo", &[token], &["ejemplo.test"]));
        assert_eq!(
            parse_brands(&json).err(),
            Some(CheckDataError::BadToken { brand: 0 }),
            "{token:?}"
        );
    }
    let long = "a".repeat(64);
    let json = brands_json(&brand("ejemplo", &[&long], &["ejemplo.test"]));
    assert!(parse_brands(&json).is_err());
}

#[test]
fn brands_reject_unknown_field() {
    let json = r#"{"version":1,"brands":[{"id":"ejemplo","tokens":["ejemplo"],"domains":["ejemplo.test"],"x":1}]}"#;
    assert!(matches!(parse_brands(json), Err(CheckDataError::Json(_))));
    let json = r#"{"version":1,"brands":[],"extra":true}"#;
    assert!(matches!(parse_brands(json), Err(CheckDataError::Json(_))));
    // Missing fields, the array form of a struct and a repeated key are not the documented shape.
    for json in [
        r#"{"version":1}"#,
        r#"{"version":1,"brands":[{"id":"ejemplo","tokens":["ejemplo"]}]}"#,
        r#"[1,[]]"#,
        r#"{"version":1,"brands":[["ejemplo",["ejemplo"],["ejemplo.test"]]]}"#,
        r#"{"version":1,"version":1,"brands":[]}"#,
    ] {
        assert!(
            matches!(parse_brands(json), Err(CheckDataError::Json(_))),
            "{json}"
        );
    }
}

#[test]
fn brands_reject_a_domain_that_is_not_normalised() {
    for d in [
        "Ejemplo.test",
        "ejemplo.test.",
        "test",
        "ejemplo..test",
        "ejémplo.test",
        " ejemplo.test",
        "",
    ] {
        let json = brands_json(&brand("ejemplo", &["ejemplo"], &[d]));
        assert_eq!(
            parse_brands(&json).err(),
            Some(CheckDataError::BadDomain { brand: 0 }),
            "{d:?}"
        );
    }
}

#[test]
fn brands_reject_bad_or_repeated_ids_and_empty_lists() {
    for id in ["", "Ejemplo", "eje mplo", "ejemplo_1", &"a".repeat(65)] {
        let json = brands_json(&brand(id, &["ejemplo"], &["ejemplo.test"]));
        assert_eq!(
            parse_brands(&json).err(),
            Some(CheckDataError::BadId { brand: 0 }),
            "{id:?}"
        );
    }
    let twice = brands_json(&format!(
        "{},{}",
        brand("ejemplo", &["ejemplo"], &["ejemplo.test"]),
        brand("ejemplo", &["otra"], &["otra.test"])
    ));
    assert_eq!(
        parse_brands(&twice).err(),
        Some(CheckDataError::DuplicateId { brand: 1 })
    );
    let json = brands_json(&brand("ejemplo", &[], &["ejemplo.test"]));
    assert_eq!(
        parse_brands(&json).err(),
        Some(CheckDataError::BadToken { brand: 0 })
    );
    let json = brands_json(&brand("ejemplo", &["ejemplo"], &[]));
    assert_eq!(
        parse_brands(&json).err(),
        Some(CheckDataError::BadDomain { brand: 0 })
    );
    let json = brands_json(&brand(
        "ejemplo",
        &["ejemplo", "ejemplo"],
        &["ejemplo.test"],
    ));
    assert_eq!(
        parse_brands(&json).err(),
        Some(CheckDataError::BadToken { brand: 0 })
    );
    let json = brands_json(&brand("ejemplo", &["ejemplo"], &["e.test", "e.test"]));
    assert_eq!(
        parse_brands(&json).err(),
        Some(CheckDataError::BadDomain { brand: 0 })
    );
    assert_eq!(
        parse_brands(r#"{"version":1,"brands":[]}"#).err(),
        Some(CheckDataError::Empty)
    );
}

#[test]
fn brands_reject_other_versions() {
    assert_eq!(
        parse_brands(r#"{"version":2,"brands":[]}"#).err(),
        Some(CheckDataError::UnsupportedVersion(2))
    );
}

#[test]
fn brands_limits() {
    let tokens: Vec<String> = (0..=MAX_BRAND_TOKENS)
        .map(|i| format!("tok{i:03}"))
        .collect();
    let refs: Vec<&str> = tokens.iter().map(String::as_str).collect();
    let json = brands_json(&brand("ejemplo", &refs, &["ejemplo.test"]));
    assert_eq!(
        parse_brands(&json).err(),
        Some(CheckDataError::BadToken { brand: 0 })
    );
    let json = brands_json(&brand(
        "ejemplo",
        &refs[..MAX_BRAND_TOKENS],
        &["ejemplo.test"],
    ));
    assert!(parse_brands(&json).is_ok());

    let domains: Vec<String> = (0..=MAX_BRAND_DOMAINS)
        .map(|i| format!("d{i}.test"))
        .collect();
    let refs: Vec<&str> = domains.iter().map(String::as_str).collect();
    let json = brands_json(&brand("ejemplo", &["ejemplo"], &refs));
    assert_eq!(
        parse_brands(&json).err(),
        Some(CheckDataError::BadDomain { brand: 0 })
    );
    let json = brands_json(&brand("ejemplo", &["ejemplo"], &refs[..MAX_BRAND_DOMAINS]));
    assert!(parse_brands(&json).is_ok());

    let many: Vec<String> = (0..=MAX_BRANDS)
        .map(|i| brand(&format!("b{i}"), &["ejemplo"], &["ejemplo.test"]))
        .collect();
    assert_eq!(
        parse_brands(&brands_json(&many.join(","))).err(),
        Some(CheckDataError::TooMany)
    );
    let json = brands_json(&many[..MAX_BRANDS].join(","));
    assert!(json.len() <= MAX_BRANDS_JSON_BYTES);
    assert_eq!(parse_brands(&json).map(|b| b.len()), Ok(MAX_BRANDS));

    let mut big = brands_json(&brand("ejemplo", &["ejemplo"], &["ejemplo.test"]));
    big.push_str(&" ".repeat(MAX_BRANDS_JSON_BYTES + 1 - big.len()));
    assert_eq!(parse_brands(&big).err(), Some(CheckDataError::TooLarge));
    big.pop();
    assert!(parse_brands(&big).is_ok());
}

// --- parámetros de rastreo -------------------------------------------------------------------

#[test]
fn params_prefix_and_exact() {
    let p = parse_tracking_params("# comment\nutm_*\n\nfbclid  # Meta\n  gclid\r\n").expect("ok");
    for yes in [
        "utm_source",
        "UTM_Medium",
        "utm_",
        "fbclid",
        "FBCLID",
        "gclid",
    ] {
        assert!(p.matches(yes), "{yes}");
    }
    for no in [
        "utm", "fbclid2", "xfbclid", "fbcli", "", "gclid ", "ﬀbclid", "id",
    ] {
        assert!(!p.matches(no), "{no}");
    }
}

#[test]
fn params_reject_bad_lines() {
    for (text, line) in [
        ("fbclid\nUtm_*\n", 2),
        ("*\n", 1),
        ("utm_**\n", 1),
        ("u*tm\n", 1),
        ("fbclid gclid\n", 1),
        ("fb=clid\n", 1),
        ("fbclíd\n", 1),
        ("ok\n\n# c\nfb&clid\n", 4),
    ] {
        assert_eq!(
            parse_tracking_params(text).err(),
            Some(CheckDataError::BadParam { line }),
            "{text:?}"
        );
    }
    let long = "a".repeat(65);
    assert_eq!(
        parse_tracking_params(&long).err(),
        Some(CheckDataError::BadParam { line: 1 })
    );
    assert!(parse_tracking_params(&"a".repeat(64)).is_ok());
    assert_eq!(
        parse_tracking_params("fbclid\ngclid\nfbclid\n").err(),
        Some(CheckDataError::DuplicateParam { line: 3 })
    );
    assert_eq!(
        parse_tracking_params("utm_*\nutm_*\n").err(),
        Some(CheckDataError::DuplicateParam { line: 2 })
    );
}

#[test]
fn params_without_entries_are_not_a_list() {
    for text in [
        "",
        "\n\n",
        "# only a comment\n",
        "# SPDX-License-Identifier: Apache-2.0\n",
    ] {
        assert_eq!(
            parse_tracking_params(text).err(),
            Some(CheckDataError::Empty),
            "{text:?}"
        );
    }
}

#[test]
fn params_limits_and_bom() {
    assert!(
        parse_tracking_params("\u{feff}# SPDX-License-Identifier: Apache-2.0\nfbclid\n").is_ok()
    );
    let lines: String = (0..MAX_PARAMS_LINES).map(|i| format!("p{i}\n")).collect();
    assert!(parse_tracking_params(&lines).is_ok());
    let over = format!("{lines}#\n");
    assert_eq!(
        parse_tracking_params(&over).err(),
        Some(CheckDataError::TooManyLines)
    );
    let mut big = String::from("fbclid\n");
    big.push_str(&"#".repeat(MAX_PARAMS_BYTES + 1 - big.len()));
    assert_eq!(
        parse_tracking_params(&big).err(),
        Some(CheckDataError::TooLarge)
    );
    big.pop();
    assert!(parse_tracking_params(&big).is_ok());
}

/// The committed fuzz seeds of `check_data` (`core/fuzz/seeds/check_data/`) stay what they are
/// meant to be: a `marcas.json` and a parameter list that load.
#[test]
fn check_data_fuzz_seeds_are_valid() {
    let seed = |name: &str| {
        let path = format!(
            "{}/../../fuzz/seeds/check_data/{name}",
            env!("CARGO_MANIFEST_DIR")
        );
        std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
    };
    let brands = seed("brands");
    let brands = std::str::from_utf8(&brands).expect("UTF-8");
    assert!(parse_brands(brands).expect("the brands seed loads").len() >= 2);
    let params = seed("params");
    let params = std::str::from_utf8(&params).expect("UTF-8");
    let p = parse_tracking_params(params).expect("the params seed loads");
    assert!(p.matches("utm_source") && p.matches("fbclid"));
}
