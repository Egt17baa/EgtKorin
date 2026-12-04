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
        truncated: false,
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
    assert!(
        info.truncated,
        "entries after the corrupt chunk may be missing"
    );
}

fn le32(b: &[u8], off: usize) -> usize {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]]) as usize
}

fn first_start_element(b: &[u8]) -> usize {
    let mut pos = 8;
    while pos + 8 <= b.len() {
        if u16::from_le_bytes([b[pos], b[pos + 1]]) == 0x0102 {
            return pos;
        }
        pos += le32(b, pos + 4);
    }
    panic!("no start element");
}

#[test]
fn large_string_repeated_is_skipped_quickly() {
    for utf8 in [false, true] {
        let big: &'static str = Box::leak("A".repeat(8192).into_boxed_str());
        let mut s = Spec::standard(utf8);
        s.perms = vec![big; 200];
        s.attrs_per_perm = 300;
        let buf = build(&s);
        let t = std::time::Instant::now();
        let info = parse_axml(&buf).expect("valid");
        // Generous bound (as in tests/exhaustion.rs): a loaded CI runner in a
        // debug build must not flake; the regression it guards was minutes.
        assert!(t.elapsed().as_secs() < 30, "took {:?}", t.elapsed());
        assert!(info.permissions.is_empty());
        assert_eq!(info.package.as_deref(), Some("com.example.app"));
    }
}

#[test]
fn distinct_permissions_are_capped() {
    let names: Vec<&'static str> = (0..3000)
        .map(|i| &*Box::leak(format!("p.{i:05}").into_boxed_str()))
        .collect();
    let mut s = Spec::standard(true);
    s.perms = names;
    let info = parse_axml(&build(&s)).expect("valid");
    assert_eq!(info.permissions.len(), 1024);
    assert!(info.truncated, "permissions cap must be reported");
}

#[test]
fn exactly_1024_permissions_is_not_truncated() {
    let names: Vec<&'static str> = (0..1024)
        .map(|i| &*Box::leak(format!("p.{i:05}").into_boxed_str()))
        .collect();
    let mut s = Spec::standard(true);
    s.perms = names;
    let info = parse_axml(&build(&s)).expect("valid");
    assert_eq!(info.permissions.len(), 1024);
    assert!(!info.truncated);
}

#[test]
fn huge_declared_string_length_does_not_panic() {
    for utf8 in [false, true] {
        let mut b = build_manifest(utf8);
        let strings_start = 8 + le32(&b, 8 + 20);
        let first = strings_start + le32(&b, 8 + 28);
        b[first..first + 4].copy_from_slice(&[0xFF; 4]);
        let _ = parse_axml(&b);
    }
}

#[test]
fn pool_offset_out_of_range_does_not_panic() {
    for utf8 in [false, true] {
        let mut b = build_manifest(utf8);
        for i in 0..8 {
            let o = 8 + 28 + i * 4;
            b[o..o + 4].copy_from_slice(&0xFFFF_FFF0u32.to_le_bytes());
        }
        assert_eq!(parse_axml(&b), Some(ManifestInfo::default()));
    }
}

#[test]
fn hostile_attribute_geometry_does_not_panic() {
    for utf8 in [false, true] {
        let base = build_manifest(utf8);
        let ext = first_start_element(&base) + 16;
        let mut b = base.clone();
        b[ext + 10..ext + 12].copy_from_slice(&0xFFFFu16.to_le_bytes());
        let _ = parse_axml(&b);
        let mut b = base.clone();
        b[ext + 12..ext + 14].copy_from_slice(&0xFFFFu16.to_le_bytes());
        let _ = parse_axml(&b);
    }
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
