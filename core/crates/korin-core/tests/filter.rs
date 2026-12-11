// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
use korin_core::domain::normalize;
use korin_core::filter::{DomainSet, FilterError, MatchKind};
use korin_core::siphash::siphash24;
use proptest::prelude::*;
use std::collections::HashMap;

const KEY: [u8; 16] = *b"0123456789abcdef";
const HEADER: usize = 36;

fn set(entries: &[(&str, MatchKind)]) -> DomainSet {
    DomainSet::build_with_key(KEY, entries.iter().map(|(d, k)| (d.to_string(), *k)))
}

fn suffix(domains: &[&str]) -> DomainSet {
    let e: Vec<_> = domains.iter().map(|d| (*d, MatchKind::Suffix)).collect();
    set(&e)
}

#[test]
fn normalize_cases() {
    assert_eq!(
        normalize("WWW.Ads.Example.COM."),
        Some("www.ads.example.com".into())
    );
    assert_eq!(normalize(""), None);
    assert_eq!(normalize("a..b"), None);
    assert_eq!(normalize("bad domain.com"), None);
    assert_eq!(normalize(&"a".repeat(64)), None);
}

#[test]
fn normalize_boundaries() {
    let l63 = "a".repeat(63);
    assert!(normalize(&l63).is_some());
    assert!(normalize(&"a".repeat(64)).is_none());
    // 63+1+63+1+63+1+61 = 253
    let d253 = format!("{l63}.{l63}.{l63}.{}", "a".repeat(61));
    assert_eq!(d253.len(), 253);
    assert!(normalize(&d253).is_some());
    assert!(normalize(&format!("{d253}.")).is_some());
    let d254 = format!("{l63}.{l63}.{l63}.{}", "a".repeat(62));
    assert_eq!(d254.len(), 254);
    assert!(normalize(&d254).is_none());
    assert!(normalize(&format!("{d254}.")).is_none());
    assert!(normalize("a..").is_none());
}

#[test]
fn suffix_matching() {
    let s = suffix(&["ads.example.com"]);
    assert!(s.matches("ads.example.com"));
    assert!(s.matches("WWW.Ads.Example.COM."));
    assert!(!s.matches("notads.example.com"));
    assert!(!s.matches("example.com"));
}

#[test]
fn parent_suffix_entry_matches_subdomain() {
    let s = suffix(&["example.com", "com"]);
    assert!(s.matches("x.example.com"));
    assert!(s.matches("com"), "an entry always matches its own name");
    assert!(
        !s.matches("other.com"),
        "single-label entries are never suffixes"
    );
}

#[test]
fn exact_entry_matches_only_itself() {
    let s = set(&[("github.io", MatchKind::Exact)]);
    assert!(s.matches("github.io"));
    assert!(s.matches("GitHub.IO."));
    assert!(!s.matches("user.github.io"));
    assert!(!s.matches("io"));
}

#[test]
fn adblock_style_suffix_blocks_subdomains() {
    let s = set(&[("ads.example", MatchKind::Suffix)]);
    assert!(s.matches("ads.example"));
    assert!(s.matches("x.ads.example"));
    assert!(s.matches("a.b.x.ads.example"));
}

#[test]
fn same_name_both_kinds_are_two_entries() {
    let s = set(&[("a.com", MatchKind::Exact), ("a.com", MatchKind::Suffix)]);
    assert_eq!(s.len(), 2);
    assert_eq!(s.kind_counts(), (1, 1));
    assert!(s.matches("x.a.com"));
}

#[test]
fn matches_normalized_reports_most_specific_depth() {
    let s = set(&[
        ("example.com", MatchKind::Suffix),
        ("a.example.com", MatchKind::Exact),
        ("b.example.com", MatchKind::Suffix),
    ]);
    assert_eq!(s.matches_normalized("example.com"), Some(2));
    assert_eq!(s.matches_normalized("a.example.com"), Some(3));
    assert_eq!(s.matches_normalized("x.a.example.com"), Some(2));
    assert_eq!(s.matches_normalized("y.x.b.example.com"), Some(3));
    assert_eq!(s.matches_normalized("example.org"), None);
    assert_eq!(DomainSet::default().matches_normalized("example.com"), None);
}

#[test]
fn entry_value_is_keyed_siphash_with_kind_bit() {
    let e = set(&[("a.com", MatchKind::Exact)]).to_bytes().unwrap();
    let s = set(&[("a.com", MatchKind::Suffix)]).to_bytes().unwrap();
    let h = siphash24(&KEY, b"a.com");
    assert_eq!(e[HEADER..], (h & !1).to_le_bytes());
    assert_eq!(s[HEADER..], (h | 1).to_le_bytes());
}

#[test]
fn build_normalizes_drops_invalid_and_dedups() {
    let s = set(&[
        ("WWW.A.COM.", MatchKind::Suffix),
        ("www.a.com", MatchKind::Suffix),
        ("bad..name", MatchKind::Exact),
        ("", MatchKind::Exact),
    ]);
    assert_eq!(s.len(), 1);
    assert!(s.matches("x.www.a.com"));
}

#[test]
fn kfl2_layout_and_roundtrip() {
    let s = set(&[
        ("a.com", MatchKind::Exact),
        ("b.x.com", MatchKind::Suffix),
        ("a.com", MatchKind::Exact),
    ]);
    assert_eq!(s.len(), 2);
    assert_eq!(s.key(), KEY);
    assert_eq!(s.max_labels(), 3);
    let b = s.to_bytes().unwrap();
    assert_eq!(b.len(), HEADER + 16);
    assert_eq!(&b[..4], b"KFL2");
    assert_eq!(b[4..6], 2u16.to_le_bytes());
    assert_eq!(b[6..8], [0, 0]);
    assert_eq!(b[8..12], 2u32.to_le_bytes());
    assert_eq!(b[12..28], KEY);
    assert_eq!(b[28], 3);
    assert_eq!(b[29..36], [0; 7]);
    let r = DomainSet::from_bytes(&b).unwrap();
    assert_eq!(r, s);
    assert!(r.matches("a.com"));
    assert!(!r.matches("x.a.com"));
    assert!(r.matches("y.b.x.com"));
}

#[test]
fn empty_set_roundtrips() {
    let s = set(&[]);
    assert_eq!(s.max_labels(), 0);
    let b = s.to_bytes().unwrap();
    assert_eq!(b.len(), HEADER);
    assert_eq!(DomainSet::from_bytes(&b).unwrap(), s);
}

fn blob(count: u32, max_labels: u8, values: &[u64]) -> Vec<u8> {
    let mut v = b"KFL2".to_vec();
    v.extend_from_slice(&2u16.to_le_bytes());
    v.extend_from_slice(&0u16.to_le_bytes());
    v.extend_from_slice(&count.to_le_bytes());
    v.extend_from_slice(&KEY);
    v.push(max_labels);
    v.extend_from_slice(&[0; 7]);
    for x in values {
        v.extend_from_slice(&x.to_le_bytes());
    }
    v
}

#[test]
fn blob_helper_is_valid() {
    assert!(DomainSet::from_bytes(&blob(2, 2, &[6, 7])).is_ok());
    assert!(DomainSet::from_bytes(&blob(0, 0, &[])).is_ok());
}

#[test]
fn bad_magic_rejected() {
    let mut b = blob(0, 0, &[]);
    b[3] = b'1';
    assert_eq!(DomainSet::from_bytes(&b), Err(FilterError::BadMagic));
}

#[test]
fn other_versions_rejected() {
    for v in [0u16, 1, 3, u16::MAX] {
        let mut b = blob(0, 0, &[]);
        b[4..6].copy_from_slice(&v.to_le_bytes());
        assert_eq!(
            DomainSet::from_bytes(&b),
            Err(FilterError::UnsupportedVersion(v))
        );
    }
}

#[test]
fn every_reserved_byte_must_be_zero() {
    for i in [6, 7, 29, 30, 31, 32, 33, 34, 35] {
        let mut b = blob(1, 2, &[7]);
        b[i] = 1;
        assert_eq!(
            DomainSet::from_bytes(&b),
            Err(FilterError::ReservedNonZero),
            "byte {i}"
        );
    }
}

#[test]
fn truncation_and_trailing_bytes_rejected() {
    let full = blob(2, 2, &[6, 7]);
    for n in [0, 4, 12, 35, HEADER, full.len() - 1] {
        assert_eq!(
            DomainSet::from_bytes(&full[..n]),
            Err(FilterError::Truncated),
            "length {n}"
        );
    }
    let mut extra = full.clone();
    extra.push(0);
    assert_eq!(DomainSet::from_bytes(&extra), Err(FilterError::Truncated));
}

#[test]
fn huge_count_with_short_body_is_truncated() {
    let b = blob(u32::MAX, 2, &[1]);
    assert_eq!(DomainSet::from_bytes(&b), Err(FilterError::Truncated));
}

#[test]
fn non_ascending_values_rejected() {
    for vals in [[7u64, 6], [7, 7]] {
        assert_eq!(
            DomainSet::from_bytes(&blob(2, 2, &vals)),
            Err(FilterError::NotSorted)
        );
    }
}

#[test]
fn zero_max_labels_with_entries_rejected() {
    assert_eq!(
        DomainSet::from_bytes(&blob(1, 0, &[7])),
        Err(FilterError::MaxLabelsZero)
    );
}

#[test]
fn max_labels_prunes_deeper_parents() {
    let s = suffix(&["a.b.c"]);
    assert_eq!(s.max_labels(), 3);
    let mut b = s.to_bytes().unwrap();
    b[28] = 2;
    let pruned = DomainSet::from_bytes(&b).unwrap();
    assert!(
        pruned.matches("a.b.c"),
        "the query name itself is always probed"
    );
    assert!(
        !pruned.matches("x.a.b.c"),
        "parents deeper than max_labels are not probed"
    );
    assert!(s.matches("x.a.b.c"));
}

#[test]
fn max_labels_is_deepest_entry() {
    let s = set(&[
        ("a.com", MatchKind::Suffix),
        ("x.y.z.w.com", MatchKind::Exact),
    ]);
    assert_eq!(s.max_labels(), 5);
    let deep = format!("{}.a.com", vec!["q"; 100].join("."));
    assert!(s.matches(&deep));
}

#[test]
fn two_builds_differ_in_key_but_not_behaviour() {
    let entries = [
        ("ads.example".to_string(), MatchKind::Suffix),
        ("github.io".to_string(), MatchKind::Exact),
        ("t.b.com".to_string(), MatchKind::Suffix),
    ];
    let a = DomainSet::build(entries.clone()).unwrap();
    let b = DomainSet::build(entries).unwrap();
    assert_ne!(a.key(), b.key());
    assert_ne!(a.to_bytes().unwrap(), b.to_bytes().unwrap());
    for q in [
        "ads.example",
        "x.ads.example",
        "github.io",
        "user.github.io",
        "t.b.com",
        "q.t.b.com",
        "b.com",
        "unrelated.org",
    ] {
        assert_eq!(a.matches_normalized(q), b.matches_normalized(q), "{q}");
    }
}

/// Reference semantics: label count of the most specific entry matching `q`.
fn reference(entries: &HashMap<String, (bool, bool)>, q: &str) -> Option<u8> {
    let labels: Vec<&str> = q.split('.').collect();
    for i in 0..labels.len() {
        let p = labels[i..].join(".");
        let n = labels.len() - i;
        if let Some(&(exact, sfx)) = entries.get(&p)
            && ((i == 0 && (exact || sfx)) || (i > 0 && n >= 2 && sfx))
        {
            return Some(n as u8);
        }
    }
    None
}

proptest! {
    #[test]
    fn roundtrip_matches(domains in prop::collection::vec("[a-z0-9]{1,8}(\\.[a-z0-9]{1,8}){1,3}", 0..20)) {
        let s = DomainSet::build(domains.iter().map(|d| (d.clone(), MatchKind::Suffix))).unwrap();
        let r = DomainSet::from_bytes(&s.to_bytes().unwrap()).unwrap();
        prop_assert_eq!(&s, &r);
        for d in &domains {
            prop_assert!(r.matches(d));
        }
    }

    #[test]
    fn agrees_with_reference_semantics(
        entries in prop::collection::vec(("[ab]{1,2}(\\.[ab]{1,2}){0,3}", any::<bool>()), 0..12),
        queries in prop::collection::vec("[ab]{1,2}(\\.[ab]{1,2}){0,5}", 1..20),
    ) {
        let mut map: HashMap<String, (bool, bool)> = HashMap::new();
        for (d, is_suffix) in &entries {
            let e = map.entry(d.clone()).or_default();
            if *is_suffix { e.1 = true } else { e.0 = true }
        }
        let s = DomainSet::build_with_key(KEY, entries.iter().map(|(d, sfx)| {
            (d.clone(), if *sfx { MatchKind::Suffix } else { MatchKind::Exact })
        }));
        for q in &queries {
            prop_assert_eq!(s.matches_normalized(q), reference(&map, q), "query {}", q);
        }
    }
}

#[test]
fn to_bytes_is_fallible_not_panicking() {
    let s = DomainSet::build_with_key(KEY, [("a.com".to_string(), MatchKind::Exact)]);
    let r: Result<Vec<u8>, FilterError> = s.to_bytes();
    assert_eq!(DomainSet::from_bytes(&r.unwrap()).unwrap(), s);
    assert_eq!(
        FilterError::TooLarge.to_string(),
        "set has more than u32::MAX entries"
    );
}

// ---------------------------------------------------------------------------
// Stable file names: rebuild under the key of the previous set
// ---------------------------------------------------------------------------

fn owned(entries: &[(&str, MatchKind)]) -> Vec<(String, MatchKind)> {
    entries.iter().map(|(d, k)| (d.to_string(), *k)).collect()
}

#[test]
fn rebuild_unchanged_reuses_the_key_for_the_same_normalized_entries() {
    let prev = DomainSet::build(owned(&[
        ("a.example", MatchKind::Exact),
        ("b.example", MatchKind::Suffix),
    ]))
    .unwrap();
    let prev_bytes = prev.to_bytes().unwrap();
    // Same normalised set: other order, case, trailing dot, a duplicate and an invalid entry.
    let same = owned(&[
        ("B.Example.", MatchKind::Suffix),
        ("a.example", MatchKind::Exact),
        ("a.example", MatchKind::Exact),
        ("bad name", MatchKind::Exact),
    ]);
    let again = DomainSet::rebuild_unchanged(&prev, same).expect("unchanged set");
    assert_eq!(again.key(), prev.key());
    assert_eq!(again.to_bytes().unwrap(), prev_bytes);
}

#[test]
fn rebuild_unchanged_refuses_any_change() {
    let base = [
        ("a.example", MatchKind::Exact),
        ("b.example", MatchKind::Suffix),
    ];
    let prev = DomainSet::build(owned(&base)).unwrap();
    let changes: [&[(&str, MatchKind)]; 4] = [
        // added
        &[
            ("a.example", MatchKind::Exact),
            ("b.example", MatchKind::Suffix),
            ("c.example", MatchKind::Exact),
        ],
        // removed
        &[("a.example", MatchKind::Exact)],
        // kind changed
        &[
            ("a.example", MatchKind::Suffix),
            ("b.example", MatchKind::Suffix),
        ],
        // empty
        &[],
    ];
    for c in changes {
        assert!(
            DomainSet::rebuild_unchanged(&prev, owned(c)).is_none(),
            "{c:?}"
        );
    }
}
