// SPDX-License-Identifier: Apache-2.0
use korin_core::domain::normalize;
use korin_core::filter::{DomainSet, FilterError};
use proptest::prelude::*;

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
fn suffix_matching() {
    let s = DomainSet::build(["ads.example.com".to_string()]);
    assert!(s.matches("ads.example.com"));
    assert!(s.matches("WWW.Ads.Example.COM."));
    assert!(!s.matches("notads.example.com"));
    assert!(!s.matches("example.com"));
}

#[test]
fn parent_entry_matches_subdomain() {
    let s = DomainSet::build(["example.com".to_string(), "com".to_string()]);
    assert!(s.matches("x.example.com"));
    assert!(
        !s.matches("other.com"),
        "single-label entries are never suffixes"
    );
}

#[test]
fn roundtrip_and_corruption() {
    let s = DomainSet::build(["a.com".into(), "b.com".into(), "a.com".into()]);
    assert_eq!(s.len(), 2);
    let b = s.to_bytes();
    assert_eq!(b.len(), 12 + 16);
    assert!(DomainSet::from_bytes(&b).unwrap().matches("x.a.com"));
    assert!(matches!(
        DomainSet::from_bytes(&b[..b.len() - 1]),
        Err(FilterError::Truncated)
    ));
    let mut bad = b.clone();
    bad[0] = b'X';
    assert!(matches!(
        DomainSet::from_bytes(&bad),
        Err(FilterError::BadMagic)
    ));
    let mut ver = b.clone();
    ver[4] = 2;
    assert!(matches!(
        DomainSet::from_bytes(&ver),
        Err(FilterError::UnsupportedVersion(2))
    ));
    let mut unsorted = b.clone();
    let n = unsorted.len();
    unsorted.swap(n - 1, n - 9);
    assert!(matches!(
        DomainSet::from_bytes(&unsorted),
        Err(FilterError::NotSorted)
    ));
}

proptest! {
    #[test]
    fn roundtrip_matches(domains in prop::collection::vec("[a-z0-9]{1,8}(\\.[a-z0-9]{1,8}){1,3}", 0..20)) {
        let s = DomainSet::build(domains.clone());
        let r = DomainSet::from_bytes(&s.to_bytes()).unwrap();
        prop_assert_eq!(s.len(), r.len());
        for d in &domains {
            prop_assert!(r.matches(d));
            prop_assert_eq!(s.matches(d), r.matches(d));
        }
    }
}
