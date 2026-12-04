// SPDX-License-Identifier: Apache-2.0
use korin_core::manifest::{
    ListKind, ManifestError, generate_keypair, sign_manifest, verify_manifest,
};

const SHA: &str = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";

fn manifest(format: u32, id: &str, file: &str, sha: &str) -> Vec<u8> {
    format!(
        r#"{{"format":{format},"generated_at":"2026-12-04T00:00:00Z","lists":[{{"id":"{id}","kind":"ads","file":"{file}","sha256":"{sha}","size":12,"sources":[]}}]}}"#
    )
    .into_bytes()
}

fn verify_signed(m: &[u8]) -> Result<korin_core::manifest::Manifest, ManifestError> {
    let (pk, sk) = generate_keypair();
    verify_manifest(m, &sign_manifest(m, &sk), &pk)
}

#[test]
fn sign_verify_and_tamper() {
    let (pk, sk) = generate_keypair();
    let m = br#"{"format":1,"generated_at":"2026-12-04T00:00:00Z","lists":[{"id":"ads","kind":"ads","file":"ads.kfl","sha256":"275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f","size":12,"sources":[]}]}"#;
    let sig = sign_manifest(m, &sk);
    assert_eq!(
        verify_manifest(m, &sig, &pk).unwrap().lists[0].kind,
        ListKind::Ads
    );
    let mut t = m.to_vec();
    t[20] ^= 1;
    assert!(matches!(
        verify_manifest(&t, &sig, &pk),
        Err(ManifestError::BadSignature)
    ));
    let (pk2, _) = generate_keypair();
    assert!(matches!(
        verify_manifest(m, &sig, &pk2),
        Err(ManifestError::BadSignature)
    ));
}

#[test]
fn rejects_path_traversal() {
    let m = manifest(1, "a", "../x", SHA);
    assert!(matches!(verify_signed(&m), Err(ManifestError::Invalid(_))));
}

#[test]
fn wrong_length_signature_is_bad_signature() {
    let (pk, sk) = generate_keypair();
    let m = manifest(1, "a", "a.kfl", SHA);
    let sig = sign_manifest(&m, &sk);
    assert!(matches!(
        verify_manifest(&m, &sig[..63], &pk),
        Err(ManifestError::BadSignature)
    ));
    assert!(matches!(
        verify_manifest(&m, &[], &pk),
        Err(ManifestError::BadSignature)
    ));
}

#[test]
fn unknown_field_is_rejected() {
    let m = br#"{"format":1,"generated_at":"x","lists":[],"extra":1}"#;
    assert!(matches!(verify_signed(m), Err(ManifestError::Json(_))));
}

#[test]
fn unsigned_garbage_fails_signature_before_parse() {
    let (pk, sk) = generate_keypair();
    let sig = sign_manifest(b"other", &sk);
    assert!(matches!(
        verify_manifest(b"not json", &sig, &pk),
        Err(ManifestError::BadSignature)
    ));
    assert!(matches!(
        verify_signed(b"not json"),
        Err(ManifestError::Json(_))
    ));
}

#[test]
fn validation_rules() {
    assert!(verify_signed(&manifest(1, "a", "a.kfl", SHA)).is_ok());
    let invalid = |m: Vec<u8>| matches!(verify_signed(&m), Err(ManifestError::Invalid(_)));
    assert!(invalid(manifest(1, "a", "a.kfl", &SHA.to_uppercase())));
    for f in ["a\\u0000b", "C:x", ".hidden", &"a".repeat(129)] {
        assert!(invalid(manifest(1, "a", f, SHA)), "file {f:?}");
    }
    assert!(verify_signed(&manifest(1, "a", &"a".repeat(128), SHA)).is_ok());
    assert!(invalid(manifest(2, "a", "a.kfl", SHA)));
    assert!(invalid(manifest(1, "", "a.kfl", SHA)));
    for f in ["a/b", "a\\\\b", "", "..", "."] {
        assert!(invalid(manifest(1, "a", f, SHA)), "file {f:?}");
    }
    assert!(invalid(manifest(1, "a", "a.kfl", &SHA[..63])));
    assert!(invalid(manifest(1, "a", "a.kfl", &format!("{SHA}0"))));
    assert!(invalid(manifest(1, "a", "a.kfl", &SHA.replace('2', "g"))));
}

#[test]
fn weak_or_invalid_public_key_is_bad_key() {
    let (_, sk) = generate_keypair();
    let m = manifest(1, "a", "a.kfl", SHA);
    let sig = sign_manifest(&m, &sk);
    let mut identity = [0u8; 32];
    identity[0] = 1; // identity point: weak key
    assert!(matches!(
        verify_manifest(&m, &sig, &identity),
        Err(ManifestError::BadKey)
    ));
}

#[test]
fn duplicate_id_or_file_is_rejected() {
    let e = |id: &str, file: &str| {
        format!(
            r#"{{"id":"{id}","kind":"ads","file":"{file}","sha256":"{SHA}","size":1,"sources":[]}}"#
        )
    };
    let m = |a: String, b: String| {
        format!(r#"{{"format":1,"generated_at":"x","lists":[{a},{b}]}}"#).into_bytes()
    };
    assert!(verify_signed(&m(e("a", "a.kfl"), e("b", "b.kfl"))).is_ok());
    assert!(matches!(
        verify_signed(&m(e("a", "a.kfl"), e("a", "b.kfl"))),
        Err(ManifestError::Invalid(_))
    ));
    assert!(matches!(
        verify_signed(&m(e("a", "a.kfl"), e("b", "a.kfl"))),
        Err(ManifestError::Invalid(_))
    ));
}
