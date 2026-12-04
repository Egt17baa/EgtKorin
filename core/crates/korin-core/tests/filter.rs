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

fn header(count: u32) -> Vec<u8> {
    let mut v = b"KFL1".to_vec();
    v.extend_from_slice(&1u16.to_le_bytes());
    v.extend_from_slice(&0u16.to_le_bytes());
    v.extend_from_slice(&count.to_le_bytes());
    v
}

#[test]
fn duplicate_hashes_rejected() {
    let mut b = header(2);
    b.extend_from_slice(&7u64.to_le_bytes());
    b.extend_from_slice(&7u64.to_le_bytes());
    assert!(matches!(
        DomainSet::from_bytes(&b),
        Err(FilterError::NotSorted)
    ));
}

#[test]
fn huge_count_with_short_body_is_truncated() {
    let mut b = header(u32::MAX);
    b.extend_from_slice(&[0u8; 8]);
    assert!(matches!(
        DomainSet::from_bytes(&b),
        Err(FilterError::Truncated)
    ));
}

#[test]
fn short_inputs_are_truncated() {
    let full = header(0);
    for n in [0, 4, 11] {
        assert!(matches!(
            DomainSet::from_bytes(&full[..n]),
            Err(FilterError::Truncated)
        ));
    }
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
fn nonzero_reserved_field_is_rejected() {
    for idx in [6, 7] {
        let mut b = header(0);
        b[idx] = 1;
        assert!(matches!(
            DomainSet::from_bytes(&b),
            Err(FilterError::ReservedNonZero)
        ));
    }
    assert!(DomainSet::from_bytes(&header(0)).is_ok());
}
