// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
//! Tracking parameter removal (`check::clean`): the segments of the query whose name is on the list
//! are cut out with their `&`, everything else stays byte for byte, anything that cannot be split
//! without ambiguity is «not cleaned», and cleaning never changes the level.

use std::sync::LazyLock;

use korin_core::check::{
    CheckLimits, CheckLists, CheckListsInput, CheckedItem, CleanOutcome, ListInput, ParsedUrl,
    TrackingParams, analyze, clean_url, level_of, parse_tracking_params, parse_url,
};
use korin_core::filter::{DomainSet, MatchKind};
use proptest::prelude::*;

const PARAMS: &str = "utm_*\nfbclid\ngclid\nmc_eid\n";

static TRACKING: LazyLock<TrackingParams> =
    LazyLock::new(|| parse_tracking_params(PARAMS).expect("the test list loads"));

fn parse(link: &str) -> ParsedUrl {
    parse_url(link, &CheckLimits::default()).expect("parses")
}

fn clean(link: &str) -> CleanOutcome {
    clean_url(&parse(link), Some(&TRACKING), &CheckLimits::default())
}

fn cleaned(url: &str, removed: &[&str]) -> CleanOutcome {
    CleanOutcome::Cleaned {
        url: url.to_string(),
        removed: removed.iter().map(|s| s.to_string()).collect(),
    }
}

// --- The tests of the plan --------------------------------------------------------------------

#[test]
fn utm_and_fbclid_removed_rest_byte_identical() {
    assert_eq!(
        clean("https://Shop.Example/a/b?id=7&utm_source=news&x=%2F&fbclid=AbC#top"),
        cleaned(
            "https://Shop.Example/a/b?id=7&x=%2F#top",
            &["utm_source", "fbclid"]
        )
    );
    // At the start, in the middle and at the end, each with one `&`.
    assert_eq!(
        clean("https://shop.example/?utm_medium=m&id=7"),
        cleaned("https://shop.example/?id=7", &["utm_medium"])
    );
    assert_eq!(
        clean("https://shop.example/?id=7&gclid=1&q=2"),
        cleaned("https://shop.example/?id=7&q=2", &["gclid"])
    );
    assert_eq!(
        clean("https://shop.example/?id=7&gclid=1"),
        cleaned("https://shop.example/?id=7", &["gclid"])
    );
    // Every occurrence, in order.
    assert_eq!(
        clean("https://shop.example/?utm_source=a&id=7&utm_source=b"),
        cleaned("https://shop.example/?id=7", &["utm_source", "utm_source"])
    );
}

#[test]
fn prefix_rule_matches_case_insensitive() {
    assert_eq!(
        clean("https://shop.example/p?UTM_Source=a&Utm_Campaign=b&keep=1&FBCLID=c"),
        cleaned(
            "https://shop.example/p?keep=1",
            &["UTM_Source", "Utm_Campaign", "FBCLID"]
        )
    );
    // The name is percent-decoded to compare (`%75` is `u`, `%5F` is `_`); `removed` holds it as it
    // was written in the link.
    assert_eq!(
        clean("https://shop.example/?%75tm%5Fid=1&k=2"),
        cleaned("https://shop.example/?k=2", &["%75tm%5Fid"])
    );
    // `utm_` itself is a name with that prefix; `utm` and `xutm_a` are not.
    assert_eq!(
        clean("https://shop.example/?utm_=1&utm=2&xutm_a=3"),
        cleaned("https://shop.example/?utm=2&xutm_a=3", &["utm_"])
    );
    // An exact name is matched whole: `fbclid2` and `gclidx` stay.
    assert_eq!(
        clean("https://shop.example/?fbclid2=1&gclidx=2"),
        CleanOutcome::Unchanged
    );
}

#[test]
fn fragment_and_encoding_untouched() {
    // Upper and lower case percent-encoding, `+`, raw non-ASCII and an encoded `&` in the segments
    // that stay; a fragment that looks like a query.
    assert_eq!(
        clean(
            "https://shop.example/%7Euser/a%2fb?q=a+b&r=%2F%2f&s=%C3%B1&t=ñ&u=x%26y&utm_term=z#a?utm_source=1&fbclid=2"
        ),
        cleaned(
            "https://shop.example/%7Euser/a%2fb?q=a+b&r=%2F%2f&s=%C3%B1&t=ñ&u=x%26y#a?utm_source=1&fbclid=2",
            &["utm_term"]
        )
    );
    // A fragment alone is never touched.
    assert_eq!(
        clean("https://shop.example/#utm_source=1"),
        CleanOutcome::Unchanged
    );
    // Userinfo, port and the host as written stay.
    assert_eq!(
        clean("https://u:p@SHOP.example:8443/x?fbclid=1&a=1"),
        cleaned("https://u:p@SHOP.example:8443/x?a=1", &["fbclid"])
    );
}

#[test]
fn no_tracking_params_is_unchanged() {
    for link in [
        "https://shop.example/",
        "https://shop.example",
        "https://shop.example/?",
        "https://shop.example/?a=1&b=2",
        "https://shop.example/?&&",
        "https://shop.example/?utm",
        "https://shop.example/?q=utm_source%3D1",
        "http://shop.example/a?id=fbclid",
    ] {
        assert_eq!(clean(link), CleanOutcome::Unchanged, "{link}");
    }
}

#[test]
fn bad_percent_in_name_is_not_cleaned() {
    for link in [
        "https://shop.example/?utm_source=1&a%zz=2",
        "https://shop.example/?utm_source=1&a%=2",
        "https://shop.example/?utm_source=1&a%4=2",
        "https://shop.example/?%=1",
        "https://shop.example/?utm_%G1=1",
    ] {
        assert_eq!(clean(link), CleanOutcome::NotCleaned, "{link}");
    }
    // A `%` in a value is copied as it is: values are never decoded.
    assert_eq!(
        clean("https://shop.example/?a=100%&utm_source=1"),
        cleaned("https://shop.example/?a=100%", &["utm_source"])
    );
}

#[test]
fn semicolon_separator_is_not_cleaned() {
    for link in [
        "https://shop.example/?a=1;utm_source=2",
        "https://shop.example/?utm_source=2;a=1",
        "https://shop.example/?a=1;b=2",
        "https://shop.example/?a=x;y&fbclid=1",
    ] {
        assert_eq!(clean(link), CleanOutcome::NotCleaned, "{link}");
    }
    // A `;` in the path or the fragment is not in the query.
    assert_eq!(
        clean("https://shop.example/a;b?fbclid=1#c;d"),
        cleaned("https://shop.example/a;b#c;d", &["fbclid"])
    );
    // An encoded `;` (`%3B`) in a value is data, not a separator.
    assert_eq!(
        clean("https://shop.example/?a=x%3By&fbclid=1"),
        cleaned("https://shop.example/?a=x%3By", &["fbclid"])
    );
}

#[test]
fn missing_list_is_not_cleaned() {
    let limits = CheckLimits::default();
    for link in [
        "https://shop.example/?utm_source=1",
        "https://shop.example/?a=1",
        "https://shop.example/",
    ] {
        assert_eq!(
            clean_url(&parse(link), None, &limits),
            CleanOutcome::NotCleaned,
            "{link}"
        );
    }
    // A link that cleaning does not apply to stays «not applicable» without a list too.
    assert_eq!(
        clean_url(&parse("mailto:a@shop.example?utm_source=1"), None, &limits),
        CleanOutcome::NotApplicable
    );
}

fn kfl(entries: &[(&str, MatchKind)]) -> Vec<u8> {
    DomainSet::build_with_key([7; 16], entries.iter().map(|(n, k)| (n.to_string(), *k)))
        .to_bytes()
        .expect("serialises")
}

static LISTS: LazyLock<CheckLists> = LazyLock::new(|| {
    let phishing = kfl(&[("phish.test", MatchKind::Suffix)]);
    let malware = kfl(&[("malware.test", MatchKind::Suffix)]);
    let shorteners = kfl(&[("bit.ly", MatchKind::Exact)]);
    let hosting = kfl(&[("github.io", MatchKind::Suffix)]);
    let brands = r#"{"version":1,"brands":[{"id":"ejemplo","tokens":["ejemplo"],"domains":["ejemplo.test"]}]}"#;
    CheckLists::load(CheckListsInput {
        phishing: ListInput::Bytes(&phishing),
        malware: ListInput::Bytes(&malware),
        shorteners: ListInput::Bytes(&shorteners),
        hosting: ListInput::Bytes(&hosting),
        psl: ListInput::Bytes(b"KPS1\ncom\nio\nly\ntest\n"),
        brands: ListInput::Bytes(brands.as_bytes()),
        params: ListInput::Bytes(PARAMS.as_bytes()),
        allow: Vec::new(),
        never_block: Vec::new(),
    })
});

/// The level of `url` alone, as the report would give it.
fn level_of_url(url: &ParsedUrl) -> korin_core::check::Level {
    let findings = analyze(&CheckedItem::new(url.clone(), &LISTS), &LISTS);
    level_of(&findings.signals, &findings.issues, 1)
}

/// Cleans `link` with the lists' own parameter list and checks that the cleaned link (if any) has
/// the level of the link as given, and that `analyze` gives the same findings before and after
/// cleaning (cleaning reads nothing it writes).
fn assert_level_kept(link: &str) {
    let limits = CheckLimits::default();
    let url = parse(link);
    let before = level_of_url(&url);
    let outcome = clean_url(&url, LISTS.params(), &limits);
    // Cleaning took the link by reference and left it as it was.
    assert_eq!(url, parse(link));
    assert_eq!(level_of_url(&url), before, "{link}");
    if let CleanOutcome::Cleaned { url: clean, .. } = outcome {
        let again = parse(&clean);
        assert_eq!(level_of_url(&again), before, "{link} -> {clean}");
        let a = analyze(&CheckedItem::new(url.clone(), &LISTS), &LISTS);
        let b = analyze(&CheckedItem::new(again, &LISTS), &LISTS);
        assert_eq!(a.signals, b.signals, "{link} -> {clean}");
        assert_eq!(a.issues, b.issues, "{link} -> {clean}");
    }
}

#[test]
fn cleaning_never_changes_the_level() {
    for link in [
        // Danger, caution of several kinds, no match; each with tracking parameters.
        "https://login.phish.test/?utm_source=sms&id=1",
        "https://malware.test/x?fbclid=1",
        "http://shop.example/?gclid=1",
        "https://ejemplo-login.test/?utm_campaign=x",
        "https://bit.ly/abc?utm_source=x",
        "https://u@shop.example:8443/?utm_source=x",
        "https://1.2.3.4/?fbclid=1",
        "https://xn--ejemplo-4za.test/?utm_source=x",
        "https://user.github.io/?utm_source=x",
        "https://shop.example/?utm_source=x&a=1#frag",
        "https://shop.example/a;b?a=1;utm_source=x",
    ] {
        assert_level_kept(link);
    }
    // A missing parameter list adds no issue: the level is that of the full lists.
    let url = parse("https://shop.example/?utm_source=x");
    assert_eq!(
        clean_url(&url, None, &CheckLimits::default()),
        CleanOutcome::NotCleaned
    );
    assert_eq!(level_of_url(&url), korin_core::check::Level::NoMatch);
}

#[test]
fn non_http_is_not_applicable() {
    for link in [
        "mailto:a@shop.example?utm_source=1",
        "javascript:alert(1)//?utm_source=1",
        "data:text/html,?utm_source=1",
        "intent://x?utm_source=1#Intent;end",
        "file:///etc/x?utm_source=1",
        "ftp://shop.example/?utm_source=1",
        "wss://shop.example/?utm_source=1",
        "foo://shop.example/?utm_source=1",
        "tel:+34600000000?utm_source=1",
    ] {
        assert_eq!(clean(link), CleanOutcome::NotApplicable, "{link}");
    }
}

// --- Edge cases -------------------------------------------------------------------------------

#[test]
fn removing_every_parameter_drops_the_question_mark() {
    assert_eq!(
        clean("https://shop.example/p?utm_source=1&fbclid=2"),
        cleaned("https://shop.example/p", &["utm_source", "fbclid"])
    );
    assert_eq!(
        clean("https://shop.example?fbclid=2#f"),
        cleaned("https://shop.example#f", &["fbclid"])
    );
    // What is left is only empty segments: they carry no parameter, so the `?` goes too.
    assert_eq!(
        clean("https://shop.example/?&fbclid=2&"),
        cleaned("https://shop.example/", &["fbclid"])
    );
}

#[test]
fn empty_segments_that_stay_are_kept_as_written() {
    // A trailing `&`, a repeated `&&` and a leading `&` among parameters that stay are kept: only
    // the removed segment and one `&` go.
    assert_eq!(
        clean("https://shop.example/?a=1&&fbclid=2&b=3&"),
        cleaned("https://shop.example/?a=1&&b=3&", &["fbclid"])
    );
    assert_eq!(
        clean("https://shop.example/?&a=1&fbclid=2"),
        cleaned("https://shop.example/?&a=1", &["fbclid"])
    );
}

#[test]
fn name_without_equals_is_the_whole_segment() {
    assert_eq!(
        clean("https://shop.example/?fbclid&a&utm_x"),
        cleaned("https://shop.example/?a", &["fbclid", "utm_x"])
    );
    // Only the first `=` ends the name: `a=fbclid=1` is the name `a`.
    assert_eq!(
        clean("https://shop.example/?a=fbclid=1&utm_source==x"),
        cleaned("https://shop.example/?a=fbclid=1", &["utm_source"])
    );
    // An empty name never matches.
    assert_eq!(
        clean("https://shop.example/?=fbclid"),
        CleanOutcome::Unchanged
    );
}

#[test]
fn plus_in_a_name_never_makes_an_exact_name() {
    // `+` (a space in a form) and a space are both outside the list's alphabet, so the name matches
    // the same whichever way a server reads it: `fbclid+` is not `fbclid`, `utm_a+b` starts with
    // `utm_` either way.
    assert_eq!(
        clean("https://shop.example/?fbclid+=1&utm_a+b=2"),
        cleaned("https://shop.example/?fbclid+=1", &["utm_a+b"])
    );
    assert_eq!(
        clean("https://shop.example/?%2Bfbclid=1&fb+clid=2"),
        CleanOutcome::Unchanged
    );
}

#[test]
fn decoded_non_ascii_is_compared_byte_for_byte() {
    // A non-ASCII byte never matches a byte of the list, valid UTF-8 or not; what comes before it
    // still counts for a prefix.
    assert_eq!(
        clean("https://shop.example/?fbclid%C3%A9=1&gclid%FF=2&utm_%FF=3&utm_%C3%B1=4"),
        cleaned(
            "https://shop.example/?fbclid%C3%A9=1&gclid%FF=2",
            &["utm_%FF", "utm_%C3%B1"]
        )
    );
    // A raw non-ASCII name is compared the same way.
    assert_eq!(
        clean("https://shop.example/?ñ=1&utm_ñ=2"),
        cleaned("https://shop.example/?ñ=1", &["utm_ñ"])
    );
}

#[test]
fn name_that_decodes_to_a_separator_is_not_cleaned() {
    // `fbclid%3D1` is the name `fbclid=1` to a reader that splits first and `fbclid` to one that
    // decodes first: the query cannot be split without ambiguity.
    for link in [
        "https://shop.example/?fbclid%3D1=2",
        "https://shop.example/?a%26fbclid=1",
        "https://shop.example/?a%3bb=1&utm_source=1",
        "https://shop.example/?q%3Dx",
    ] {
        assert_eq!(clean(link), CleanOutcome::NotCleaned, "{link}");
    }
}

#[test]
fn result_that_a_browser_would_trim_is_not_cleaned() {
    // Cutting the query would leave a space or a control character at the end, which a browser
    // trims: the link would change beyond the parameters removed.
    for link in [
        "https://shop.example/a ?utm_source=1",
        "https://shop.example/?a= &utm_source=1",
        "https://shop.example/a\u{1}?fbclid=1",
    ] {
        assert_eq!(clean(link), CleanOutcome::NotCleaned, "{link:?}");
    }
    // With something after the cut, nothing is trimmed.
    assert_eq!(
        clean("https://shop.example/a ?utm_source=1#f"),
        cleaned("https://shop.example/a #f", &["utm_source"])
    );
}

#[test]
fn the_link_is_cleaned_as_a_browser_reads_it() {
    // `ParsedUrl::input` is the link after trimming and removing tabs and newlines; the cleaned link
    // is built from it.
    assert_eq!(
        clean("  https://shop.example/\t?a=1&\nfbclid=2  "),
        cleaned("https://shop.example/?a=1", &["fbclid"])
    );
}

#[test]
fn inconsistent_parsed_url_is_not_cleaned_and_never_panics() {
    let limits = CheckLimits::default();
    let good = parse("https://shop.example/x?fbclid=1&a=2");
    let mut bad = good.clone();
    bad.query = Some(30..300);
    assert_eq!(
        clean_url(&bad, Some(&TRACKING), &limits),
        CleanOutcome::NotCleaned
    );
    // A range that does not start after a `?`.
    let mut bad = good.clone();
    bad.query = Some(21..27);
    assert_eq!(
        clean_url(&bad, Some(&TRACKING), &limits),
        CleanOutcome::NotCleaned
    );
    // A range inside a character.
    let mut bad = parse("https://shop.example/?ñ=1&fbclid=1");
    bad.query = Some(23..30);
    assert_eq!(
        clean_url(&bad, Some(&TRACKING), &limits),
        CleanOutcome::NotCleaned
    );
    // A host that is not the input's.
    let mut bad = good.clone();
    if let Some(host) = &mut bad.host {
        host.ascii = "other.example".to_string();
    }
    assert_eq!(
        clean_url(&bad, Some(&TRACKING), &limits),
        CleanOutcome::NotCleaned
    );
    // An input longer than the limit.
    let small = CheckLimits {
        link_bytes: 10,
        ..limits
    };
    assert_eq!(
        clean_url(&good, Some(&TRACKING), &small),
        CleanOutcome::NotCleaned
    );
    // A query that a parse would not give.
    let mut bad = good.clone();
    bad.query = None;
    assert_eq!(
        clean_url(&bad, Some(&TRACKING), &limits),
        CleanOutcome::NotCleaned
    );
}

#[test]
fn outcome_codes_are_fixed() {
    assert_eq!(cleaned("x", &[]).code(), "cleaned");
    assert_eq!(CleanOutcome::Unchanged.code(), "unchanged");
    assert_eq!(CleanOutcome::NotCleaned.code(), "not_cleaned");
    assert_eq!(CleanOutcome::NotApplicable.code(), "not_applicable");
}

// --- Properties -------------------------------------------------------------------------------

/// A query segment from a small alphabet that reaches every rule: names on the list in any case,
/// percent-encoding (good and bad), `+`, `=`, empty segments.
fn segment() -> impl Strategy<Value = String> {
    let name = prop_oneof![
        Just("utm_source".to_string()),
        Just("UTM_x".to_string()),
        Just("fbclid".to_string()),
        Just("%66bclid".to_string()),
        Just("gclid".to_string()),
        Just("id".to_string()),
        Just(String::new()),
        "[a-z_%0-9A-F+]{0,6}",
    ];
    let value = prop_oneof![Just(None), "[a-zA-Z0-9%=+]{0,5}".prop_map(Some)];
    (name, value).prop_map(|(n, v)| match v {
        Some(v) => format!("{n}={v}"),
        None => n,
    })
}

proptest! {
    #[test]
    fn cleaned_links_keep_host_and_kept_segments(
        path in "/[a-z/%2F]{0,6}",
        segments in prop::collection::vec(segment(), 0..6),
        fragment in prop::option::of("[a-z?&=_]{0,8}"),
    ) {
        let query = segments.join("&");
        let fragment = fragment.map(|f| format!("#{f}")).unwrap_or_default();
        let link = format!("https://shop.example{path}?{query}{fragment}");
        let url = parse(&link);
        match clean_url(&url, Some(&TRACKING), &CheckLimits::default()) {
            CleanOutcome::Cleaned { url: out, removed } => {
                prop_assert!(!removed.is_empty());
                prop_assert!(out.len() < link.len());
                let again = parse(&out);
                prop_assert_eq!(&again.host, &url.host);
                prop_assert_eq!(&again.input, &out);
                let head = format!("https://shop.example{path}");
                prop_assert!(out.starts_with(&head));
                prop_assert!(out.ends_with(&fragment));
                // Cleaning again finds nothing more.
                prop_assert_eq!(
                    clean_url(&again, Some(&TRACKING), &CheckLimits::default()),
                    CleanOutcome::Unchanged
                );
                // The kept segments are the given ones without the removed ones, in order.
                let kept: Vec<&str> = again
                    .query
                    .clone()
                    .map(|q| out[q].split('&').collect())
                    .unwrap_or_default();
                let mut given = segments.iter().map(String::as_str);
                for k in kept {
                    prop_assert!(given.any(|g| g == k));
                }
            }
            CleanOutcome::Unchanged | CleanOutcome::NotCleaned => {}
            CleanOutcome::NotApplicable => prop_assert!(false, "an https link"),
        }
    }
}

// --- Fuzz seeds -------------------------------------------------------------------------------

/// The committed fuzz seeds of `check_clean` (`core/fuzz/seeds/check_clean/`) stay what they are
/// meant to be: a link with tracking parameters among ones that stay (userinfo, port, encoding, an
/// empty segment, a fragment that looks like a query), and one whose every parameter goes.
#[test]
fn check_clean_fuzz_seeds_are_cleaned() {
    let seed = |name: &str| {
        let path = format!(
            "{}/../../fuzz/seeds/check_clean/{name}",
            env!("CARGO_MANIFEST_DIR")
        );
        let bytes = std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
        String::from_utf8(bytes).expect("the seed is UTF-8")
    };
    assert_eq!(
        clean(&seed("tracking_kept_and_fragment")),
        cleaned(
            "https://u@Shop.Example:8443/a%2Fb;c?id=7&&q=a+b#frag?utm_x=1&gclid=2",
            &["utm_source", "Fbclid", "%75tm_id"]
        )
    );
    assert_eq!(
        clean(&seed("every_param_removed")),
        cleaned("http://shop.example/p", &["utm_source", "gclid"])
    );
}
