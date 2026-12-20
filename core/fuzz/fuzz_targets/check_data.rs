// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
#![no_main]
//! `check::parse_brands` and `check::parse_tracking_params` over arbitrary text (bytes read as
//! lossy UTF-8): never a panic; a loaded file is within its limits, has at least one entry and
//! every entry keeps the documented rules (re-checked here independently: ids, tokens, official
//! domains, homonyms, and no name that folds the same twice in the file); every parameter of a
//! loaded list matches itself in any ASCII case, and every prefix matches a longer name.
//! `CheckLists::load` with the same bytes has the brands or the parameters exactly when the parser
//! accepts them, and otherwise names the slot as unreadable, never as an empty list.
use std::collections::HashSet;

use korin_core::check::limits::{
    MAX_BRAND_DOMAINS, MAX_BRAND_TOKENS, MAX_BRANDS, MAX_BRANDS_JSON_BYTES, MAX_PARAMS_BYTES,
    MAX_PARAMS_LINES, MIN_BRAND_TOKEN_CHARS,
};
use korin_core::check::{
    CheckLists, CheckListsInput, ListInput, ListSlot, MissingWhy, fold_for_match, parse_brands,
    parse_tracking_params,
};
use korin_core::domain::normalize;
use libfuzzer_sys::fuzz_target;

fn check_brands(text: &str) -> bool {
    let Ok(brands) = parse_brands(text) else {
        return false;
    };
    assert!(text.len() <= MAX_BRANDS_JSON_BYTES);
    assert!(!brands.is_empty() && brands.len() <= MAX_BRANDS);
    let mut ids = HashSet::new();
    let mut names = HashSet::new();
    for b in &brands {
        assert!(!b.id.is_empty() && ids.insert(b.id.as_str()));
        assert!(
            b.id.bytes()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
        );
        assert!(!b.tokens.is_empty() && b.tokens.len() <= MAX_BRAND_TOKENS);
        assert_eq!(
            b.tokens.iter().collect::<HashSet<_>>().len(),
            b.tokens.len()
        );
        for t in &b.tokens {
            assert!(t.len() >= MIN_BRAND_TOKEN_CHARS && t.len() <= 63);
            assert!(
                t.bytes()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
            );
        }
        assert!(!b.domains.is_empty() && b.domains.len() <= MAX_BRAND_DOMAINS);
        assert_eq!(
            b.domains.iter().collect::<HashSet<_>>().len(),
            b.domains.len()
        );
        for d in &b.domains {
            assert_eq!(normalize(d).as_deref(), Some(d.as_str()));
            assert!(d.contains('.'));
        }
        assert!(b.homonyms.len() <= MAX_BRAND_DOMAINS);
        assert_eq!(
            b.homonyms.iter().collect::<HashSet<_>>().len(),
            b.homonyms.len()
        );
        for h in &b.homonyms {
            assert_eq!(normalize(h).as_deref(), Some(h.as_str()));
            assert!(h.contains('.'));
            assert!(!b.domains.contains(h));
        }
        // No name twice, in a brand or across brands, as the matcher folds them.
        for n in b.names.iter().chain(&b.names_cased) {
            assert!(names.insert(fold_for_match(n)));
        }
    }
    true
}

fn check_params(text: &str) -> bool {
    let Ok(params) = parse_tracking_params(text) else {
        return false;
    };
    assert!(text.len() <= MAX_PARAMS_BYTES);
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    assert!(text.lines().count() <= MAX_PARAMS_LINES);
    let mut entries = 0;
    for line in text.lines() {
        let entry = line.split('#').next().unwrap_or("").trim_ascii();
        if entry.is_empty() {
            continue;
        }
        entries += 1;
        match entry.strip_suffix('*') {
            Some(prefix) => {
                assert!(!prefix.is_empty());
                assert!(params.matches(&format!("{prefix}x")));
                assert!(params.matches(&format!("{}Z", prefix.to_ascii_uppercase())));
            }
            None => {
                assert!(params.matches(entry));
                assert!(params.matches(&entry.to_ascii_uppercase()));
            }
        }
    }
    assert!(entries > 0);
    true
}

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    let brands_ok = check_brands(&text);
    let params_ok = check_params(&text);
    let lists = CheckLists::load(CheckListsInput {
        brands: ListInput::Bytes(text.as_bytes()),
        params: ListInput::Bytes(text.as_bytes()),
        ..CheckListsInput::default()
    });
    assert_eq!(lists.brands().is_some(), brands_ok);
    assert_eq!(lists.params().is_some(), params_ok);
    let unreadable = |slot| lists.missing_why(slot) == Some(MissingWhy::Unreadable);
    assert_eq!(unreadable(ListSlot::Brands), !brands_ok);
    assert_eq!(unreadable(ListSlot::Params), !params_ok);
    // The raw bytes too: invalid UTF-8 is unreadable, never an empty list.
    if std::str::from_utf8(data).is_err() {
        let lists = CheckLists::load(CheckListsInput {
            brands: ListInput::Bytes(data),
            params: ListInput::Bytes(data),
            ..CheckListsInput::default()
        });
        assert!(lists.brands().is_none() && lists.params().is_none());
        assert_eq!(
            lists.missing_why(ListSlot::Brands),
            Some(MissingWhy::Unreadable)
        );
        assert_eq!(
            lists.missing_why(ListSlot::Params),
            Some(MissingWhy::Unreadable)
        );
    }
});
