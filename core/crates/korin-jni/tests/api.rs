// SPDX-License-Identifier: Apache-2.0
//! Tests for the safe API behind the JNI entry points.

use korin_core::manifest::{ListKind, SourceInfo, generate_keypair, sign_manifest};
use korin_jni::api::{ListInfo, ManifestInfo, check_list_file, verify_manifest, version};

const SHA_ABC: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

fn manifest_json() -> Vec<u8> {
    format!(
        r#"{{"format":1,"generated_at":"2026-12-04T00:00:00Z","lists":[{{"id":"ads","kind":"ads","file":"ads-0123456789abcdef.kfl","sha256":"{SHA_ABC}","size":3,"sources":[{{"name":"own","url":"https://example.invalid/","license":"Apache-2.0"}}]}}]}}"#
    )
    .into_bytes()
}

fn signed(manifest: &[u8]) -> (String, [u8; 64]) {
    let (public, seed) = generate_keypair();
    let sig = sign_manifest(manifest, &seed).expect("sign");
    (hex::encode(public), sig)
}

#[test]
fn version_is_workspace_version() {
    assert_eq!(version(), env!("CARGO_PKG_VERSION"));
    assert_eq!(version(), korin_core::VERSION);
}

#[test]
fn valid_manifest_is_summarised() {
    let m = manifest_json();
    let (public, sig) = signed(&m);
    let info = verify_manifest(&public, &sig, &m).expect("valid");
    assert_eq!(
        info,
        ManifestInfo {
            generated_at_unix: 1_796_342_400,
            lists: vec![ListInfo {
                id: "ads".into(),
                kind: ListKind::Ads,
                file: "ads-0123456789abcdef.kfl".into(),
                sha256: SHA_ABC.into(),
                size: 3,
                sources: vec![SourceInfo {
                    name: "own".into(),
                    url: "https://example.invalid/".into(),
                    license: "Apache-2.0".into(),
                }],
            }],
        }
    );
}

#[test]
fn manifest_info_json_is_compact_and_mirrors_manifest() {
    let m = manifest_json();
    let (public, sig) = signed(&m);
    let info = verify_manifest(&public, &sig, &m).expect("valid");
    assert_eq!(
        serde_json::to_string(&info).expect("json"),
        format!(
            r#"{{"generated_at_unix":1796342400,"lists":[{{"id":"ads","kind":"ads","file":"ads-0123456789abcdef.kfl","sha256":"{SHA_ABC}","size":3,"sources":[{{"name":"own","url":"https://example.invalid/","license":"Apache-2.0"}}]}}]}}"#
        )
    );
}

#[test]
fn tampered_signature_is_rejected() {
    let m = manifest_json();
    let (public, mut sig) = signed(&m);
    sig[0] ^= 1;
    assert_eq!(
        verify_manifest(&public, &sig, &m).unwrap_err(),
        "bad signature"
    );
}

#[test]
fn tampered_manifest_is_rejected() {
    let mut m = manifest_json();
    let (public, sig) = signed(&m);
    let last = m.len() - 1;
    m[last] = b' ';
    assert_eq!(
        verify_manifest(&public, &sig, &m).unwrap_err(),
        "bad signature"
    );
}

#[test]
fn invalid_public_hex_is_rejected() {
    let m = manifest_json();
    let (_, sig) = signed(&m);
    for bad in ["zz", "", &"0".repeat(63), &"g".repeat(64), &"00".repeat(33)] {
        assert_eq!(
            verify_manifest(bad, &sig, &m).unwrap_err(),
            "public key must be 64 hex characters",
            "{bad:?}"
        );
    }
}

#[test]
fn signature_must_be_exactly_64_bytes() {
    let m = manifest_json();
    let (public, sig) = signed(&m);
    for len in [0, 63, 65] {
        let mut s = sig.to_vec();
        s.resize(len, 0);
        assert_eq!(
            verify_manifest(&public, &s, &m).unwrap_err(),
            "signature must be 64 bytes"
        );
    }
}

#[test]
fn manifest_over_1_mib_is_rejected_before_verifying() {
    let m = vec![b' '; 1024 * 1024 + 1];
    let (public, sig) = signed(&m);
    assert_eq!(
        verify_manifest(&public, &sig, &m).unwrap_err(),
        "manifest larger than 1 MiB"
    );
}

#[test]
fn signed_non_json_manifest_is_rejected() {
    let m = b"not json".to_vec();
    let (public, sig) = signed(&m);
    let err = verify_manifest(&public, &sig, &m).unwrap_err();
    assert!(err.starts_with("invalid manifest JSON"), "{err}");
}

#[test]
fn list_file_with_right_hash_and_size_passes() {
    assert_eq!(check_list_file(SHA_ABC, 3, b"abc"), Ok(()));
}

#[test]
fn list_file_with_wrong_hash_fails() {
    assert_eq!(
        check_list_file(SHA_ABC, 3, b"abd").unwrap_err(),
        "file hash does not match manifest"
    );
}

#[test]
fn list_file_with_wrong_size_fails() {
    assert_eq!(
        check_list_file(SHA_ABC, 4, b"abc").unwrap_err(),
        "file size does not match manifest"
    );
    assert_eq!(
        check_list_file(SHA_ABC, 2, b"abc").unwrap_err(),
        "file size does not match manifest"
    );
}

#[test]
fn list_file_hash_must_be_lowercase_hex_64() {
    for bad in ["", "abc", &SHA_ABC.to_uppercase(), &"g".repeat(64)] {
        assert_eq!(
            check_list_file(bad, 3, b"abc").unwrap_err(),
            "sha256 must be 64 lowercase hex characters",
            "{bad:?}"
        );
    }
}
