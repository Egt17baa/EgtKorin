// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
//! The link checker's list context (`check::lists`) and its own data files (`check::data`): the
//! «Danger» match uses the DNS filter's own rules, never-block covers what it covers in the filter,
//! the user's exceptions never hide a danger entry, and data that does not validate is missing,
//! never empty.

use korin_core::check::data::{
    MAX_BRAND_NAME_BYTES, MAX_BRAND_NAME_WORDS, MAX_BRAND_NAMES, MIN_BRAND_NAME_CHARS,
};
use korin_core::check::limits::{
    MAX_BRAND_DOMAINS, MAX_BRAND_TOKENS, MAX_BRANDS, MAX_BRANDS_JSON_BYTES, MAX_PARAMS_BYTES,
    MAX_PARAMS_LINES, MIN_BRAND_TOKEN_CHARS, NEVER_BLOCK_BYTES, NEVER_BLOCK_ENTRIES,
};
use korin_core::check::{
    Brand, CheckDataError, CheckLists, CheckListsInput, ListInput, ListSlot, MissingWhy,
    parse_brands, parse_tracking_params, reserved_never_block,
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

/// `n` filler never-block names, `f0.test`, `f1.test`, …
fn filler(n: usize) -> Vec<String> {
    (0..n).map(|i| format!("f{i}.test")).collect()
}

#[test]
fn never_block_past_the_filter_cap_is_still_danger() {
    // The filter receives only the first NEVER_BLOCK_ENTRIES distinct names (EngineConfig.reserved).
    let mut names = filler(NEVER_BLOCK_ENTRIES - 1);
    names.push("last.test".into()); // the 256th: inside the cap
    names.push("evil.test".into()); // the 257th: past it
    names.extend(filler(400).into_iter().skip(NEVER_BLOCK_ENTRIES));
    assert!(names.len() > NEVER_BLOCK_ENTRIES + 1);
    let phishing = kfl(&[("evil.test", Exact), ("last.test", Exact)]);
    let malware = kfl(&[]);
    let input = CheckListsInput {
        phishing: ListInput::Bytes(&phishing),
        malware: ListInput::Bytes(&malware),
        never_block: names.clone(),
        ..CheckListsInput::default()
    };
    let lists = CheckLists::load(input);
    assert_eq!(
        lists.danger().blocking_entry("evil.test"),
        Some((Category::Phishing, 2))
    );
    assert_eq!(lists.danger().blocking_entry("last.test"), None);
    // The same as a filter given exactly the names the app sends it.
    let reserved = reserved_never_block(&names);
    assert_eq!(reserved.len(), NEVER_BLOCK_ENTRIES);
    assert_eq!(reserved.last().map(String::as_str), Some("last.test"));
    let refs: Vec<&str> = reserved.iter().map(String::as_str).collect();
    let mut filter = never_block_engine(&refs);
    filter.set_list(
        Category::Phishing,
        set(&[("evil.test", Exact), ("last.test", Exact)]),
    );
    for name in ["evil.test", "last.test", "f0.test", "f300.test"] {
        assert_eq!(
            lists.danger().blocking_entry(name),
            filter.blocking_entry(name),
            "{name}"
        );
    }
}

#[test]
fn reserved_never_block_is_the_apps_selection() {
    // Invalid names are dropped before the cap (EngineConfig.parseNeverBlock), repeats count once
    // (`distinct`), file order is kept, then at most NEVER_BLOCK_ENTRIES names.
    let mut names = vec![
        "Bad Name".to_string(),
        "a.test".into(),
        "A.TEST.".into(),
        "".into(),
    ];
    names.extend(filler(NEVER_BLOCK_ENTRIES));
    let got = reserved_never_block(&names);
    assert_eq!(got.len(), NEVER_BLOCK_ENTRIES);
    assert_eq!(got[0], "a.test");
    assert_eq!(got[1], "f0.test");
    assert_eq!(got.last().map(String::as_str), Some("f254.test"));
    // Idempotent: the app may send names it already selected.
    assert_eq!(reserved_never_block(&got), got);
    // The byte room: every normalised name fits, so for names of at most 253 bytes the entry cap
    // is the one that binds (each entry's JSON is the name plus 67 bytes, comma included).
    let long: Vec<String> = (0..NEVER_BLOCK_ENTRIES)
        .map(|i| {
            format!(
                "{i:03}.{}.{}.{}.{}",
                "a".repeat(63),
                "b".repeat(63),
                "c".repeat(63),
                "d".repeat(57)
            )
        })
        .collect();
    assert!(long.iter().all(|n| n.len() == 253));
    const { assert!(NEVER_BLOCK_ENTRIES * (253 + 67) <= NEVER_BLOCK_BYTES) };
    assert_eq!(reserved_never_block(&long), long);
}

/// The caps mirror the app's `AllowListPolicy` (the filter's source of truth): a change on one side
/// fails here until the other follows.
#[test]
fn never_block_caps_match_allow_list_policy_kt() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../android/app/src/main/kotlin/io/github/egt17baa/egtkorin/filter/AllowListPolicy.kt"
    );
    let kt = std::fs::read_to_string(path).unwrap_or_else(|e| panic!("{path}: {e}"));
    assert!(
        kt.contains(&format!(
            "const val NEVER_BLOCK_ENTRIES = {NEVER_BLOCK_ENTRIES}\n"
        )),
        "NEVER_BLOCK_ENTRIES differs from {path}"
    );
    assert_eq!(NEVER_BLOCK_BYTES, 96 * 1024);
    assert!(
        kt.contains("const val NEVER_BLOCK_BYTES = 96 * 1024\n"),
        "NEVER_BLOCK_BYTES differs from {path}"
    );
    let config = std::fs::read_to_string(path.replace("AllowListPolicy.kt", "EngineConfig.kt"))
        .expect("EngineConfig.kt");
    // The selection rule this crate mirrors: distinct, then the entry cap, then the byte room.
    assert!(config.contains(
        "            .distinct()\n            .take(AllowListPolicy.NEVER_BLOCK_ENTRIES)\n            .takeWhile { name ->\n                bytes += size(AllowEntry.neverBlock(name))\n                bytes <= AllowListPolicy.NEVER_BLOCK_BYTES\n"
    ));
    assert!(
        config.contains(
            "val entries = reserved(inputs.neverBlock).map(AllowEntry::neverBlock) + users"
        )
    );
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
    assert!(lists.user_allows("evil.test"));
    // The user context blocks nothing: it has no lists.
    assert_eq!(lists.user().blocking_entry("evil.test"), None);
}

#[test]
fn user_allow_must_cover_every_blocking_category() {
    let phishing = kfl(&[("x.test", Exact)]);
    let malware = kfl(&[("x.test", Exact)]);
    let only = |cats: &[Category]| {
        let allow = vec![AllowEntry::new("x.test", cats)];
        CheckLists::load(loaded(&phishing, &malware, &[], allow))
    };
    // Listed as both: the filter, with the user's entry merged in, still blocks it under the
    // category the user did not allow.
    let lists = only(&[Category::Phishing]);
    assert_eq!(
        lists
            .danger()
            .blocking_entries("x.test")
            .collect::<Vec<_>>(),
        [(Category::Malware, 2), (Category::Phishing, 2)]
    );
    assert!(!lists.user_allows("x.test"));
    // The reported (first) category alone is not enough either.
    let lists = only(&[Category::Malware]);
    assert_eq!(
        lists.danger().blocking_entry("x.test"),
        Some((Category::Malware, 2))
    );
    assert!(!lists.user_allows("x.test"));
    // Both allowed, each at least as specific as its entry: the filter lets it through.
    let lists = only(&[Category::Malware, Category::Phishing]);
    assert!(lists.user_allows("x.test"));
    // The filter agrees: the same entries merged into one engine block nothing.
    let mut filter = DnsEngine::new(BlockMode::NxDomain);
    filter.set_list(Category::Phishing, set(&[("x.test", Exact)]));
    filter.set_list(Category::Malware, set(&[("x.test", Exact)]));
    filter.set_allow_entries(vec![AllowEntry::new("x.test", &[Category::Phishing])]);
    assert_eq!(
        filter.blocking_entry("x.test"),
        Some((Category::Malware, 2))
    );
    filter.set_allow_entries(vec![AllowEntry::new("x.test", &[Category::Malware])]);
    assert_eq!(
        filter.blocking_entry("x.test"),
        Some((Category::Phishing, 2))
    );
    filter.set_allow_entries(vec![AllowEntry::new(
        "x.test",
        &[Category::Malware, Category::Phishing],
    )]);
    assert_eq!(filter.blocking_entry("x.test"), None);
}

#[test]
fn user_allows_is_false_when_nothing_blocks() {
    let phishing = kfl(&[("evil.test", Exact)]);
    let malware = kfl(&[]);
    let allow = vec![AllowEntry::new("good.test", &[Category::Phishing])];
    let lists = CheckLists::load(loaded(&phishing, &malware, &[], allow));
    assert!(!lists.user_allows("good.test"));
}

#[test]
fn blocking_entries_are_every_category_not_overridden_in_priority_order() {
    let mut e = DnsEngine::new(BlockMode::NxDomain);
    e.set_list(Category::Ads, set(&[("x.test", Exact)]));
    e.set_list(Category::Trackers, set(&[("x.test", Suffix)]));
    e.set_list(Category::Phishing, set(&[("x.test", Suffix)]));
    e.set_list(Category::Malware, set(&[("a.x.test", Exact)]));
    let all = |e: &DnsEngine, n: &str| e.blocking_entries(n).collect::<Vec<_>>();
    assert_eq!(
        all(&e, "a.x.test"),
        [
            (Category::Malware, 3),
            (Category::Phishing, 2),
            (Category::Trackers, 2)
        ]
    );
    e.set_allow_entries(vec![AllowEntry::new(
        "x.test",
        &[Category::Phishing, Category::Ads],
    )]);
    assert_eq!(all(&e, "x.test"), [(Category::Trackers, 2)]);
    assert_eq!(e.blocking_entry("x.test"), Some((Category::Trackers, 2)));
    assert!(all(&e, "other.test").is_empty());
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
    assert!(!lists.user_allows("c2.example.test"));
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

/// Director §100.2: a token of 3 characters is accepted (it matches only as an exact whole part,
/// never as a look-alike: `check_signals.rs`); shorter is refused.
#[test]
fn tokens_shorter_than_3_are_refused() {
    assert_eq!(MIN_BRAND_TOKEN_CHARS, 3);
    for token in ["ab", "a", "e1"] {
        let json = brands_json(&brand("ejemplo", &[token], &["ejemplo.test"]));
        assert_eq!(
            parse_brands(&json).err(),
            Some(CheckDataError::BadToken { brand: 0 }),
            "{token:?}"
        );
    }
    for token in ["ejm", "e1m", "ejmp"] {
        let json = brands_json(&brand("ejemplo", &[token], &["ejemplo.test"]));
        assert!(parse_brands(&json).is_ok(), "{token:?}");
    }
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

// --- marcas.json: nombres escritos en un mensaje (`names`, `names_cased`) --------------------

/// A brand with the optional name lists; `None` leaves the field out of the JSON.
fn brand_named(id: &str, names: Option<&[&str]>, names_cased: Option<&[&str]>) -> String {
    // JSON strings (Rust's `{:?}` writes `\u{a0}`, which JSON does not read).
    let q = |v: &[&str]| {
        v.iter()
            .map(|s| serde_json::to_string(s).expect("a string"))
            .collect::<Vec<_>>()
            .join(",")
    };
    let mut fields = format!(r#""id":{id:?},"tokens":["{id}"],"domains":["{id}.test"]"#);
    if let Some(n) = names {
        fields.push_str(&format!(r#","names":[{}]"#, q(n)));
    }
    if let Some(n) = names_cased {
        fields.push_str(&format!(r#","names_cased":[{}]"#, q(n)));
    }
    format!("{{{fields}}}")
}

/// `parse_brands` of one brand `paquetix` with these name lists.
fn parse_named(
    names: Option<&[&str]>,
    names_cased: Option<&[&str]>,
) -> Result<Vec<Brand>, CheckDataError> {
    parse_brands(&brands_json(&brand_named("paquetix", names, names_cased)))
}

const BAD_NAME: Option<CheckDataError> = Some(CheckDataError::BadName { brand: 0 });

#[test]
fn brands_without_names_still_parse() {
    let brands = parse_brands(BRANDS).expect("a file without names is still valid");
    assert!(brands[0].names.is_empty());
    assert!(brands[0].names_cased.is_empty());
    let brands = parse_named(Some(&[]), Some(&[])).expect("empty lists are valid");
    assert!(brands[0].names.is_empty() && brands[0].names_cased.is_empty());
}

#[test]
fn brands_accept_names_and_names_cased() {
    let max_bytes = format!("{}é", "a".repeat(MAX_BRAND_NAME_BYTES - 2));
    assert_eq!(max_bytes.len(), MAX_BRAND_NAME_BYTES);
    let names: &[&str] = &[
        "Paquetix",
        "paquetix envíos",
        "Paquetix Envíos Rápidos Hoy",
        "Paque-tix S.A. & D'Ejemplo",
        "ПАКЕТИКС",
        "Envios24",
        &max_bytes,
    ];
    let cased: &[&str] = &["Ejemplo", "EJM", "EJMP", "E.J.M.", "Ejemplo Norte", "Ñandú"];
    let brands = parse_named(Some(names), Some(cased)).expect("valid names");
    assert_eq!(brands[0].names, names);
    assert_eq!(brands[0].names_cased, cased);
    // Only one of the two lists.
    let brands = parse_named(None, Some(&["Ejemplo"])).expect("valid");
    assert!(brands[0].names.is_empty());
    assert_eq!(brands[0].names_cased, ["Ejemplo"]);
}

#[test]
fn brands_reject_name_too_short() {
    // At least MIN_BRAND_NAME_CHARS letters or digits; spaces and punctuation do not count.
    for name in ["PQ", "P.Q.", "P-Q", "P Q", "P&Q", "''", "-", "."] {
        assert_eq!(parse_named(None, Some(&[name])).err(), BAD_NAME, "{name:?}");
        assert_eq!(parse_named(Some(&[name]), None).err(), BAD_NAME, "{name:?}");
    }
    assert_eq!(MIN_BRAND_NAME_CHARS, 3);
    assert!(parse_named(None, Some(&["PQR"])).is_ok());
}

#[test]
fn brands_reject_name_too_long() {
    let over = format!("{}é", "a".repeat(MAX_BRAND_NAME_BYTES - 1));
    assert_eq!(over.len(), MAX_BRAND_NAME_BYTES + 1);
    assert_eq!(parse_named(Some(&[&over]), None).err(), BAD_NAME);
    let cased = format!("P{}", "a".repeat(MAX_BRAND_NAME_BYTES));
    assert_eq!(parse_named(None, Some(&[&cased])).err(), BAD_NAME);
}

#[test]
fn brands_reject_name_with_bad_char() {
    for name in [
        "",
        "Paque_tix",
        "Paquetix!",
        "Paque/tix",
        "Paque\ttix",
        "Paque\ntix",
        "Paque\u{a0}tix",
        "Paque\u{200b}tix",
        "Paque\u{ad}tix",
        "Paquetix\u{fe0f}",
        "Paque:tix",
        "Paque,tix",
        "P@quetix",
        "Paquetix.test/x",
        "Paquetix\u{301}",
        " Paquetix",
        "Paquetix ",
        "Paquetix  Envios",
        "Paquetix \u{3000}Envios",
    ] {
        assert_eq!(parse_named(Some(&[name]), None).err(), BAD_NAME, "{name:?}");
        assert_eq!(parse_named(None, Some(&[name])).err(), BAD_NAME, "{name:?}");
    }
}

#[test]
fn brands_reject_name_with_five_words() {
    assert_eq!(MAX_BRAND_NAME_WORDS, 4);
    let five = "Uno Dos Tres Cuatro Cinco";
    assert_eq!(parse_named(Some(&[five]), None).err(), BAD_NAME);
    assert_eq!(parse_named(None, Some(&[five])).err(), BAD_NAME);
    // A word of punctuation alone is still a word.
    assert_eq!(
        parse_named(Some(&["Uno & Dos y Tres"]), None).err(),
        BAD_NAME
    );
    assert!(parse_named(Some(&["Uno Dos Tres Cuatro"]), Some(&["Uno & Dos Tres"])).is_ok());
}

#[test]
fn brands_reject_names_cased_lowercase_start() {
    for name in [
        "ejemplo", "eJEMPLO", "1Ejemplo", "'Ejemplo", ".Ejemplo", "éjemplo",
    ] {
        assert_eq!(parse_named(None, Some(&[name])).err(), BAD_NAME, "{name:?}");
    }
    // In `names` the case is free.
    assert!(parse_named(Some(&["ejemplo", "1ejemplo"]), Some(&["Paquetix"])).is_ok());
}

#[test]
fn brands_reject_repeated_name_across_lists() {
    assert_eq!(
        parse_named(Some(&["Paquetix"]), Some(&["PAQUETIX"])).err(),
        BAD_NAME
    );
    assert_eq!(
        parse_named(Some(&["Paquetix", "paquetix"]), None).err(),
        BAD_NAME
    );
    assert_eq!(
        parse_named(None, Some(&["Ejemplo", "EJEMPLO"])).err(),
        BAD_NAME
    );
    assert_eq!(
        parse_named(Some(&["Paquetix Envíos"]), Some(&["Paquetix ENVÍOS"])).err(),
        BAD_NAME
    );
    // The index is the brand's.
    let json = brands_json(&format!(
        "{},{}",
        brand_named("ejemplo", Some(&["Ejemplo"]), None),
        brand_named("paquetix", Some(&["Paquetix"]), Some(&["Paquetix"]))
    ));
    assert_eq!(
        parse_brands(&json).err(),
        Some(CheckDataError::BadName { brand: 1 })
    );
}

#[test]
fn brands_reject_more_than_16_names() {
    assert_eq!(MAX_BRAND_NAMES, 16);
    let names: Vec<String> = (0..=MAX_BRAND_NAMES)
        .map(|i| format!("Paquetix {i:02}"))
        .collect();
    let refs: Vec<&str> = names.iter().map(String::as_str).collect();
    assert_eq!(parse_named(Some(&refs), None).err(), BAD_NAME);
    assert_eq!(parse_named(None, Some(&refs)).err(), BAD_NAME);
    // The limit is per list: 16 in each.
    let cased: Vec<String> = (0..MAX_BRAND_NAMES)
        .map(|i| format!("Ejemplo {i:02}"))
        .collect();
    let cased: Vec<&str> = cased.iter().map(String::as_str).collect();
    let brands = parse_named(Some(&refs[..MAX_BRAND_NAMES]), Some(&cased)).expect("16 + 16");
    assert_eq!(brands[0].names.len() + brands[0].names_cased.len(), 32);
}

/// Director §100.2 withdraws §96.1.6's «a name of 4 letters or fewer goes in `names_cased`, all
/// in capitals»: a short name in `names` is matched in any case («Ejem: su paquete…» as well as
/// «EJEM»), like every other name there.
#[test]
fn brands_accept_short_name_in_names() {
    for name in ["Ejem", "EJM", "ejm", "E-J-M-P", "EJ 2", "Ejm"] {
        let brands = parse_named(Some(&[name]), None).expect(name);
        assert_eq!(brands[0].names, [name]);
        assert!(brands[0].names_cased.is_empty());
    }
}

/// Kept from §96.1.6 (director §100.2): `names_cased` only needs its capital at the start; an
/// entry written all in capitals is matched only all in capitals (the message matcher, commit 2).
#[test]
fn brands_accept_short_names_cased_in_any_capitalisation() {
    for name in [
        "Ejm", "EJm", "Ejmp", "E-j-m", "EJ m", "EJM", "EJMP", "E-J-M", "EJ2", "ÑJM",
    ] {
        assert!(parse_named(None, Some(&[name])).is_ok(), "{name:?}");
    }
    for name in ["ejm", "eJM", "2EJ"] {
        assert_eq!(parse_named(None, Some(&[name])).err(), BAD_NAME, "{name:?}");
    }
}

/// Review M2 of Task 10b commit 1: repeated names are compared as the message matcher compares
/// them (`fold_for_match`), not only in lowercase.
#[test]
fn brands_reject_names_that_fold_the_same() {
    for (names, cased) in [
        (&["Éjemplo"][..], &["Ejemplo"][..]),
        (&["Paquetix"][..], &["ＰＡＱＵＥＴＩＸ"][..]),
        (&["Paquetix Envíos"][..], &["Paquetix Envios"][..]),
        (&["Ejemplo", "Ejémplo"][..], &[][..]),
    ] {
        assert_eq!(
            parse_named(Some(names), Some(cased)).err(),
            BAD_NAME,
            "{names:?} {cased:?}"
        );
    }
    assert!(parse_named(Some(&["Ejemplo"]), Some(&["Ejemplo Norte"])).is_ok());
}

/// Review M1 of Task 10b commit 1: two brands that share a name (or names that fold the same)
/// would both be named by one message; the file is refused, naming the later brand.
#[test]
fn brands_reject_a_name_shared_by_two_brands() {
    for (first, second) in [
        (
            brand_named("ejemplo", Some(&["Ejemplo"]), None),
            brand_named("paquetix", Some(&["Paquetix", "Ejemplo"]), None),
        ),
        (
            brand_named("ejemplo", None, Some(&["Ejemplo"])),
            brand_named("paquetix", Some(&["ÉJEMPLO"]), None),
        ),
        (
            brand_named("ejemplo", Some(&["Ejem Norte"]), None),
            brand_named("paquetix", None, Some(&["Ejem Norte"])),
        ),
    ] {
        let json = brands_json(&format!("{first},{second}"));
        assert_eq!(
            parse_brands(&json).err(),
            Some(CheckDataError::SharedName { brand: 1 }),
            "{json}"
        );
    }
    let json = brands_json(&format!(
        "{},{}",
        brand_named("ejemplo", Some(&["Ejemplo"]), None),
        brand_named("paquetix", Some(&["Paquetix"]), Some(&["Ejemplo Sur"]))
    ));
    assert!(parse_brands(&json).is_ok());
}

#[test]
fn brands_reject_names_that_are_not_a_list_of_strings() {
    for json in [
        r#"{"version":1,"brands":[{"id":"paquetix","tokens":["paquetix"],"domains":["paquetix.test"],"names":null}]}"#,
        r#"{"version":1,"brands":[{"id":"paquetix","tokens":["paquetix"],"domains":["paquetix.test"],"names":"Paquetix"}]}"#,
        r#"{"version":1,"brands":[{"id":"paquetix","tokens":["paquetix"],"domains":["paquetix.test"],"names_cased":[1]}]}"#,
        r#"{"version":1,"brands":[{"id":"paquetix","tokens":["paquetix"],"domains":["paquetix.test"],"names":[],"names":[]}]}"#,
    ] {
        assert!(
            matches!(parse_brands(json), Err(CheckDataError::Json(_))),
            "{json}"
        );
    }
}

// --- marcas.json: dominios de otro titular con el mismo nombre (`homonyms`, §100.3) -----------

/// One brand `ejemplo` (official `ejemplo.test`) with this raw `homonyms` value.
fn brand_homonyms(homonyms: &str) -> String {
    brands_json(&format!(
        r#"{{"id":"ejemplo","tokens":["ejemplo"],"domains":["ejemplo.test"],"homonyms":{homonyms}}}"#
    ))
}

const BAD_HOMONYM: Option<CheckDataError> = Some(CheckDataError::BadHomonym { brand: 0 });

#[test]
fn marcas_without_homonyms_still_parse() {
    let brands = parse_brands(BRANDS).expect("a file without homonyms is still valid");
    assert!(brands[0].homonyms.is_empty());
    let brands = parse_brands(&brand_homonyms("[]")).expect("an empty list is valid");
    assert!(brands[0].homonyms.is_empty());
    let brands = parse_brands(&brand_homonyms(
        r#"["ejemplo-ciudad.test","ayto.ejemplo.example"]"#,
    ))
    .expect("valid");
    assert_eq!(
        brands[0].homonyms,
        ["ejemplo-ciudad.test", "ayto.ejemplo.example"]
    );
    assert_eq!(brands[0].domains, ["ejemplo.test"]);
}

#[test]
fn homonym_and_official_overlap_is_refused() {
    assert_eq!(
        parse_brands(&brand_homonyms(r#"["ejemplo.test"]"#)).err(),
        BAD_HOMONYM
    );
    assert_eq!(
        parse_brands(&brand_homonyms(r#"["ejemplo-ciudad.test","ejemplo.test"]"#)).err(),
        BAD_HOMONYM
    );
    // The index is the brand's.
    let json = brands_json(&format!(
        "{},{}",
        brand("paquetix", &["paquetix"], &["paquetix.test"]),
        r#"{"id":"ejemplo","tokens":["ejemplo"],"domains":["ejemplo.test"],"homonyms":["ejemplo.test"]}"#
    ));
    assert_eq!(
        parse_brands(&json).err(),
        Some(CheckDataError::BadHomonym { brand: 1 })
    );
}

/// The rules and limits of the official domains; a malformed `homonyms` rejects the whole file,
/// never silences anything.
#[test]
fn brands_reject_bad_homonyms() {
    for d in [
        "Ejemplo-ciudad.test",
        "ejemplo-ciudad.test.",
        "test",
        "ejemplo..test",
        "ejémplo.test",
        " ejemplo.test",
        "",
    ] {
        let raw = serde_json::to_string(&[d]).expect("json");
        assert_eq!(
            parse_brands(&brand_homonyms(&raw)).err(),
            BAD_HOMONYM,
            "{d:?}"
        );
    }
    assert_eq!(
        parse_brands(&brand_homonyms(r#"["ciudad.test","ciudad.test"]"#)).err(),
        BAD_HOMONYM
    );
    let over: Vec<String> = (0..=MAX_BRAND_DOMAINS)
        .map(|i| format!("h{i}.test"))
        .collect();
    let raw = serde_json::to_string(&over).expect("json");
    assert_eq!(parse_brands(&brand_homonyms(&raw)).err(), BAD_HOMONYM);
    let raw = serde_json::to_string(&over[..MAX_BRAND_DOMAINS]).expect("json");
    assert!(parse_brands(&brand_homonyms(&raw)).is_ok());
    for raw in ["null", r#""ciudad.test""#, "[1]", "{}"] {
        assert!(
            matches!(
                parse_brands(&brand_homonyms(raw)),
                Err(CheckDataError::Json(_))
            ),
            "{raw}"
        );
    }
    let twice = r#"{"version":1,"brands":[{"id":"ejemplo","tokens":["ejemplo"],"domains":["ejemplo.test"],"homonyms":[],"homonyms":[]}]}"#;
    assert!(matches!(parse_brands(twice), Err(CheckDataError::Json(_))));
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

/// Director §128.2 (R-156): a brand holds up to 256 official domains and up to 256 homonyms (a
/// holder's own published list of country sites fits); 257 are refused. The numbers are written
/// out, so a change of the constant fails here.
#[test]
fn brand_domains_and_homonyms_cap_is_256() {
    assert_eq!(MAX_BRAND_DOMAINS, 256);
    let names = |prefix: &str, n: usize| -> Vec<String> {
        (0..n).map(|i| format!("{prefix}{i}.test")).collect()
    };
    let at = names("d", 256);
    let refs: Vec<&str> = at.iter().map(String::as_str).collect();
    assert_eq!(
        parse_brands(&brands_json(&brand("ejemplo", &["ejemplo"], &refs)))
            .expect("256 domains are accepted")[0]
            .domains
            .len(),
        256
    );
    let over = names("d", 257);
    let refs: Vec<&str> = over.iter().map(String::as_str).collect();
    assert_eq!(
        parse_brands(&brands_json(&brand("ejemplo", &["ejemplo"], &refs))).err(),
        Some(CheckDataError::BadDomain { brand: 0 })
    );

    let at = serde_json::to_string(&names("h", 256)).expect("json");
    assert_eq!(
        parse_brands(&brand_homonyms(&at)).expect("256 homonyms are accepted")[0]
            .homonyms
            .len(),
        256
    );
    let over = serde_json::to_string(&names("h", 257)).expect("json");
    assert_eq!(
        parse_brands(&brand_homonyms(&over)).err(),
        Some(CheckDataError::BadHomonym { brand: 0 })
    );
}

// ---------------------------------------------------------------------------
// A name and the same with one `www.` are one site in the danger lists
// ---------------------------------------------------------------------------

/// The lists with these entries of phishing, all exact, and nothing missing that a level needs.
fn with_phishing(entries: &[&str], allow: &[&str], never_block: &[&str]) -> CheckLists {
    let entries: Vec<(&str, MatchKind)> = entries.iter().map(|n| (*n, Exact)).collect();
    let phishing = set(&entries).to_bytes().unwrap();
    CheckLists::load(CheckListsInput {
        phishing: ListInput::Bytes(&phishing),
        allow: allow
            .iter()
            .map(|n| AllowEntry::new(n, &[Category::Phishing]))
            .collect(),
        never_block: never_block.iter().map(|n| (*n).to_string()).collect(),
        ..CheckListsInput::default()
    })
}

#[test]
fn the_checker_says_danger_of_the_www_pair_as_the_filter_blocks_it() {
    use korin_core::check::{CheckLimits, Level, check_text};
    let level = |lists: &CheckLists, text: &str| {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
        check_text(lists, text, deadline, &CheckLimits::default()).level
    };
    for entry in ["phish.test", "www.phish.test"] {
        let lists = with_phishing(&[entry], &[], &[]);
        for text in [
            "https://phish.test/a",
            "https://www.phish.test/a",
            "Mira www.phish.test",
        ] {
            assert_eq!(level(&lists, text), Level::Danger, "{entry}: {text}");
        }
        assert_ne!(level(&lists, "https://mail.otra.test/a"), Level::Danger);
    }
    let lists = with_phishing(&["phish.test"], &[], &[]);
    for text in ["https://mail.phish.test/a", "https://www.www.phish.test/a"] {
        assert_ne!(level(&lists, text), Level::Danger, "{text}");
    }
}

#[test]
fn the_users_exception_of_a_name_is_for_its_www_pair_too() {
    let lists = with_phishing(&["phish.test"], &["phish.test"], &[]);
    assert!(lists.user_allows("phish.test") && lists.user_allows("www.phish.test"));
    let lists = with_phishing(&["phish.test"], &["www.phish.test"], &[]);
    assert!(lists.user_allows("www.phish.test") && !lists.user_allows("phish.test"));
    let lists = with_phishing(&["www.phish.test"], &["phish.test"], &[]);
    assert!(lists.user_allows("phish.test") && !lists.user_allows("www.phish.test"));
    // Never blocked: neither is dangerous.
    let lists = with_phishing(&["phish.test"], &[], &["phish.test"]);
    for name in ["phish.test", "www.phish.test"] {
        assert_eq!(lists.danger().blocking_entry(name), None, "{name}");
    }
}
