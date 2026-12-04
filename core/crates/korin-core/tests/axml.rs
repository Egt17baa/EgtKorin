// SPDX-License-Identifier: Apache-2.0
use korin_core::scan::{ManifestInfo, parse_axml};
use proptest::prelude::*;

#[path = "support/axml_writer.rs"]
mod axml_writer;
use axml_writer::{Spec, build, build_manifest};

fn expected() -> ManifestInfo {
    ManifestInfo {
        package: Some("com.example.app".to_string()),
        permissions: vec![
            "android.permission.INTERNET".to_string(),
            "android.permission.READ_SMS".to_string(),
        ],
    }
}

#[test]
fn parses_utf16() {
    assert_eq!(parse_axml(&build_manifest(false)), Some(expected()));
}

#[test]
fn parses_utf8() {
    assert_eq!(parse_axml(&build_manifest(true)), Some(expected()));
}

#[test]
fn parses_uses_permission_sdk_23() {
    for utf8 in [false, true] {
        let mut s = Spec::standard(utf8);
        s.perm_element = "uses-permission-sdk-23";
        assert_eq!(parse_axml(&build(&s)), Some(expected()));
    }
}

#[test]
fn dedupes_permissions() {
    let mut s = Spec::standard(true);
    s.perms = vec![
        "android.permission.INTERNET",
        "android.permission.INTERNET",
        "android.permission.READ_SMS",
    ];
    assert_eq!(parse_axml(&build(&s)), Some(expected()));
}

#[test]
fn drops_empty_permissions() {
    let mut s = Spec::standard(false);
    s.perms = vec!["", "android.permission.INTERNET"];
    let info = parse_axml(&build(&s)).expect("valid");
    assert_eq!(info.permissions, vec!["android.permission.INTERNET"]);
}

#[test]
fn obfuscated_attribute_name_uses_resource_map() {
    for utf8 in [false, true] {
        let mut s = Spec::standard(utf8);
        s.obfuscate_name = true;
        assert_eq!(parse_axml(&build(&s)), Some(expected()));
    }
}

#[test]
fn wrong_first_chunk_type_is_none() {
    for utf8 in [false, true] {
        let mut b = build_manifest(utf8);
        b[0] = 0x04;
        assert_eq!(parse_axml(&b), None);
    }
}

#[test]
fn bad_file_header_is_none() {
    let mut b = build_manifest(false);
    b[2] = 4; // header size < 8
    assert_eq!(parse_axml(&b), None);
    let mut b = build_manifest(false);
    b[4..8].copy_from_slice(&u32::MAX.to_le_bytes()); // size > buffer
    assert_eq!(parse_axml(&b), None);
    assert_eq!(parse_axml(&[]), None);
}

#[test]
fn every_truncation_is_none_in_both_encodings() {
    for utf8 in [false, true] {
        let b = build_manifest(utf8);
        for n in 0..b.len() {
            assert_eq!(parse_axml(&b[..n]), None, "len {n} utf8={utf8}");
        }
        assert!(parse_axml(&b).is_some());
    }
}

#[test]
fn corrupt_chunk_size_returns_partial_result() {
    let b = build_manifest(false);
    // Find the second start element (first permission) and corrupt its size.
    let mut starts = Vec::new();
    let mut pos = 8;
    while pos + 8 <= b.len() {
        let ty = u16::from_le_bytes([b[pos], b[pos + 1]]);
        let sz = u32::from_le_bytes([b[pos + 4], b[pos + 5], b[pos + 6], b[pos + 7]]) as usize;
        if ty == 0x0102 {
            starts.push(pos);
        }
        pos += sz;
    }
    let mut m = b.clone();
    m[starts[1] + 4..starts[1] + 8].copy_from_slice(&2u32.to_le_bytes());
    let info = parse_axml(&m).expect("partial");
    assert_eq!(info.package.as_deref(), Some("com.example.app"));
    assert!(info.permissions.is_empty());
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(1024))]

    #[test]
    fn random_bytes_never_panic(bytes in proptest::collection::vec(any::<u8>(), 0..512)) {
        let _ = parse_axml(&bytes);
    }

    #[test]
    fn random_bytes_with_valid_header_never_panic(
        body in proptest::collection::vec(any::<u8>(), 0..512)
    ) {
        let mut b = vec![0x03, 0x00, 0x08, 0x00];
        b.extend_from_slice(&((8 + body.len()) as u32).to_le_bytes());
        b.extend_from_slice(&body);
        let _ = parse_axml(&b);
    }

    #[test]
    fn mutated_valid_buffer_never_panics(
        utf8 in any::<bool>(),
        flips in proptest::collection::vec((any::<usize>(), any::<u8>()), 1..16),
    ) {
        let mut b = build_manifest(utf8);
        for (i, v) in flips {
            let n = b.len();
            b[i % n] = v;
        }
        let _ = parse_axml(&b);
    }
}
