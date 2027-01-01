// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
use korin_core::manifest::{
    ListEntry, ListKind, MANIFEST_SIGNING_CONTEXT, Manifest, ManifestError, generate_keypair,
    sign_manifest, validate_manifest_json, verify_manifest,
};
use sha2::{Digest, Sha256};

const SHA: &str = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";

fn manifest(format: u32, id: &str, file: &str, sha: &str) -> Vec<u8> {
    format!(
        r#"{{"format":{format},"generated_at":"2026-12-04T00:00:00Z","lists":[{{"id":"{id}","kind":"ads","file":"{file}","sha256":"{sha}","size":12,"sources":[]}}]}}"#
    )
    .into_bytes()
}

fn verify_signed(m: &[u8]) -> Result<korin_core::manifest::Manifest, ManifestError> {
    let (pk, sk) = generate_keypair();
    verify_manifest(m, &sign_manifest(m, &sk).unwrap(), &pk)
}

#[test]
fn sign_verify_and_tamper() {
    let (pk, sk) = generate_keypair();
    let m = br#"{"format":1,"generated_at":"2026-12-04T00:00:00Z","lists":[{"id":"ads","kind":"ads","file":"ads.kfl","sha256":"275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f","size":12,"sources":[]}]}"#;
    let sig = sign_manifest(m, &sk).unwrap();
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
    let sig = sign_manifest(&m, &sk).unwrap();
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
    let sig = sign_manifest(b"other", &sk).unwrap();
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
    let sig = sign_manifest(&m, &sk).unwrap();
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
        format!(r#"{{"format":1,"generated_at":"2026-12-04T00:00:00Z","lists":[{a},{b}]}}"#)
            .into_bytes()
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

fn with_generated_at(g: &str) -> Vec<u8> {
    format!(r#"{{"format":1,"generated_at":"{g}","lists":[]}}"#).into_bytes()
}

#[test]
fn generated_at_strict_format() {
    for ok in [
        "2026-12-04T00:00:00Z",
        "2024-02-29T23:59:59Z",
        "2000-02-29T12:00:00Z",
        "1970-01-01T00:00:00Z",
    ] {
        assert!(verify_signed(&with_generated_at(ok)).is_ok(), "{ok}");
    }
    for bad in [
        "x",
        "",
        "2023-02-29T00:00:00Z",
        "1900-02-29T00:00:00Z",
        "2026-12-04T24:00:00Z",
        "2026-12-04T00:60:00Z",
        "2026-12-04T00:00:60Z",
        "2026-12-04T00:00:00",
        "2026-12-04T00:00:00+00:00",
        "2026-12-04t00:00:00Z",
        "2026-12-04 00:00:00Z",
        "2026-13-01T00:00:00Z",
        "2026-00-01T00:00:00Z",
        "2026-04-31T00:00:00Z",
        "2026-12-00T00:00:00Z",
        "2026-12-04T00:00:00Zz",
        "+026-12-04T00:00:00Z",
        "2026-12-04T0a:00:00Z",
        "２０２６-12-04T00:00:00Z",
    ] {
        assert!(
            matches!(
                verify_signed(&with_generated_at(bad)),
                Err(ManifestError::Invalid(_))
            ),
            "{bad:?}"
        );
    }
}

#[test]
fn generated_at_unix_values() {
    let at = |g: &str| {
        validate_manifest_json(&with_generated_at(g))
            .unwrap()
            .generated_at_unix()
    };
    assert_eq!(at("1970-01-01T00:00:00Z"), Some(0));
    assert_eq!(at("2026-12-04T00:00:00Z"), Some(1_796_342_400));
    assert_eq!(at("2000-02-29T12:34:56Z"), Some(951_827_696));
    assert_eq!(at("1969-12-31T23:59:59Z"), Some(-1));
}

#[test]
fn generated_at_unix_is_none_when_invalid() {
    // A manifest built in code skips validation; an invalid timestamp must not read as 1970.
    for bad in ["", "2026-12-04", "2026-02-30T00:00:00Z"] {
        let m = Manifest {
            format: 1,
            generated_at: bad.to_string(),
            lists: Vec::new(),
            withheld: Vec::new(),
            incomplete: Vec::new(),
            carried: Vec::new(),
            ignored: 0,
            incomplete_ignored: 0,
            carried_ignored: 0,
        };
        assert_eq!(m.generated_at_unix(), None, "{bad:?}");
    }
}

#[test]
fn validate_manifest_json_rejects_bad_input() {
    assert!(matches!(
        validate_manifest_json(b"nope"),
        Err(ManifestError::Json(_))
    ));
    assert!(matches!(
        validate_manifest_json(&with_generated_at("x")),
        Err(ManifestError::Invalid(_))
    ));
}

#[test]
fn zero_seed_is_rejected_not_panic() {
    assert!(sign_manifest(b"m", &[0u8; 32]).is_err());
}

fn with_context(m: &[u8]) -> Vec<u8> {
    [MANIFEST_SIGNING_CONTEXT, m].concat()
}

#[test]
fn keypair_is_seed_only_and_signature_matches_derived_key() {
    let (pk, seed) = generate_keypair();
    let sig = sign_manifest(b"hello", &seed).unwrap();
    let key = ed25519_compact::PublicKey::new(pk);
    assert!(
        key.verify(
            with_context(b"hello"),
            &ed25519_compact::Signature::new(sig)
        )
        .is_ok()
    );
    // A wrong seed gives a signature that does not verify under pk.
    let (_, other) = generate_keypair();
    let sig2 = sign_manifest(b"hello", &other).unwrap();
    assert!(
        key.verify(
            with_context(b"hello"),
            &ed25519_compact::Signature::new(sig2)
        )
        .is_err()
    );
}

#[test]
fn signing_context_is_fixed() {
    assert_eq!(MANIFEST_SIGNING_CONTEXT, b"EgtKorin manifest v1\0");
}

/// N6: a signature over the bare bytes (for example the same key signing
/// another artefact that happens to parse as a manifest) is not a manifest
/// signature, and a manifest signature does not cover the bare bytes.
#[test]
fn signature_is_domain_separated() {
    let m = manifest(1, "ads", "ads.kfl", SHA);
    let (pk, seed) = generate_keypair();
    let kp = ed25519_compact::KeyPair::from_seed(ed25519_compact::Seed::new(seed));
    let bare = kp.sk.sign(&m, None);
    assert_eq!(
        verify_manifest(&m, bare.as_ref(), &pk),
        Err(ManifestError::BadSignature)
    );
    let ctx = kp.sk.sign(with_context(&m), None);
    assert!(verify_manifest(&m, ctx.as_ref(), &pk).is_ok());
    let sig = sign_manifest(&m, &seed).unwrap();
    let key = ed25519_compact::PublicKey::new(pk);
    assert!(
        key.verify(&m, &ed25519_compact::Signature::new(sig))
            .is_err()
    );
}

fn entry(body: &[u8]) -> ListEntry {
    ListEntry {
        id: "a".into(),
        kind: ListKind::Ads,
        file: "a.kfl".into(),
        sha256: hex::encode(Sha256::digest(body)),
        size: body.len() as u64,
        sources: vec![],
    }
}

#[test]
fn list_entry_check_outcomes() {
    let body = b"0123456789";
    let e = entry(body);
    assert_eq!(e.check(&body[..]), Ok(()));
    // Same size, different content.
    assert_eq!(
        e.check(&b"0123456780"[..]),
        Err(ManifestError::HashMismatch)
    );
    // Too short and too long.
    assert_eq!(e.check(&body[..9]), Err(ManifestError::SizeMismatch));
    assert_eq!(
        e.check(&b"0123456789x"[..]),
        Err(ManifestError::SizeMismatch)
    );
    // Empty file entry works.
    assert_eq!(entry(b"").check(&b""[..]), Ok(()));
}

#[test]
fn list_entry_check_reads_at_most_size_plus_one() {
    struct Endless(u64);
    impl std::io::Read for Endless {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.0 += buf.len() as u64;
            buf.fill(b'a');
            Ok(buf.len())
        }
    }
    let e = entry(b"0123456789");
    let mut r = Endless(0);
    assert_eq!(e.check(&mut r), Err(ManifestError::SizeMismatch));
    assert!(r.0 <= 64 * 1024, "read {} bytes", r.0);
}

#[test]
fn list_entry_check_io_error() {
    struct Boom;
    impl std::io::Read for Boom {
        fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
            Err(std::io::Error::other("boom"))
        }
    }
    assert!(matches!(entry(b"x").check(Boom), Err(ManifestError::Io(_))));
}

/// `serde` derives also accept a struct as a sequence of its field values, and a unit enum as
/// a one-key object (`{"ads":null}`). The manifest format is objects and plain strings only: each
/// of those other forms, at every level, is rejected (signed or not).
#[test]
fn array_and_enum_object_forms_are_rejected() {
    let ok = format!(
        r#"{{"format":1,"generated_at":"2026-12-04T00:00:00Z","lists":[{{"id":"ads","kind":"ads","file":"ads.kfl","sha256":"{SHA}","size":12,"sources":[{{"name":"n","url":"https://e.org/l","license":"MIT"}}]}}]}}"#
    );
    assert!(verify_signed(ok.as_bytes()).is_ok());
    let bad = [
        // Manifest as an array.
        format!(
            r#"[1,"2026-12-04T00:00:00Z",[{{"id":"ads","kind":"ads","file":"ads.kfl","sha256":"{SHA}","size":12,"sources":[]}}]]"#
        ),
        // ListEntry as an array.
        format!(
            r#"{{"format":1,"generated_at":"2026-12-04T00:00:00Z","lists":[["ads","ads","ads.kfl","{SHA}",12,[]]]}}"#
        ),
        // SourceInfo as an array.
        format!(
            r#"{{"format":1,"generated_at":"2026-12-04T00:00:00Z","lists":[{{"id":"ads","kind":"ads","file":"ads.kfl","sha256":"{SHA}","size":12,"sources":[["n","https://e.org/l","MIT"]]}}]}}"#
        ),
        // ListKind as a one-key object.
        format!(
            r#"{{"format":1,"generated_at":"2026-12-04T00:00:00Z","lists":[{{"id":"ads","kind":{{"ads":null}},"file":"ads.kfl","sha256":"{SHA}","size":12,"sources":[]}}]}}"#
        ),
    ];
    let accepted: Vec<&String> = bad
        .iter()
        .filter(|m| {
            !matches!(verify_signed(m.as_bytes()), Err(ManifestError::Json(_)))
                || !matches!(
                    validate_manifest_json(m.as_bytes()),
                    Err(ManifestError::Json(_))
                )
        })
        .collect();
    assert!(accepted.is_empty(), "accepted: {accepted:#?}");
}

/// The shared JSON-level fixtures of manifest.json (`fixtures/json/manifest/`):
/// the engine accepts every `accept-*.json` and refuses every `reject-*.json` (BOM,
/// repeated keys, NaN and Infinity, lone surrogates, a boolean where a number goes, bytes that
/// are not UTF-8, trailing data...), like every Python reader of a manifest
/// (`scripts/test_strict_json.py`). The manifest's field rules are tested here only.
#[test]
fn shared_json_level_fixtures_agree() {
    let dir = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../fixtures/json/manifest"
    );
    let mut wrong = Vec::new();
    let mut seen = 0;
    for entry in std::fs::read_dir(dir).unwrap_or_else(|e| panic!("{dir}: {e}")) {
        let path = entry.expect("entry").path();
        let name = path
            .file_name()
            .expect("name")
            .to_string_lossy()
            .into_owned();
        let accept = if name.starts_with("accept-") {
            true
        } else if name.starts_with("reject-") {
            false
        } else {
            panic!("{name}: neither accept-* nor reject-*");
        };
        let bytes = std::fs::read(&path).expect("read");
        let parsed = validate_manifest_json(&bytes);
        let verified = verify_signed(&bytes);
        if parsed.is_ok() != accept || verified.is_ok() != accept {
            wrong.push(format!(
                "{name}: {:?} / {:?}",
                parsed.map(|_| ()),
                verified.map(|_| ())
            ));
        }
        seen += 1;
    }
    assert!(seen >= 30, "only {seen} fixtures in {dir}");
    assert!(wrong.is_empty(), "disagree with the file name: {wrong:#?}");
}

fn lists_manifest(entries: &[(&str, &str, &str)]) -> Vec<u8> {
    let lists: Vec<String> = entries
        .iter()
        .map(|(id, kind, file)| {
            format!(
                r#"{{"id":"{id}","kind":{kind},"file":"{file}","sha256":"{SHA}","size":12,"sources":[]}}"#
            )
        })
        .collect();
    format!(
        r#"{{"format":1,"generated_at":"2026-12-04T00:00:00Z","lists":[{}]}}"#,
        lists.join(",")
    )
    .into_bytes()
}

/// Forward compatibility (plan 5c Task 11): a kind this version does not know neither breaks the
/// signature nor the manifest. Its entry is counted in `ignored` and is not in `lists`, so it is
/// never installed.
#[test]
fn manifest_with_unknown_kind_verifies_and_ignores_it() {
    let m = lists_manifest(&[
        ("ads", r#""ads""#, "ads.kfl"),
        ("future", r#""future""#, "future.bin"),
        ("other", r#""ADS""#, "other.bin"),
    ]);
    let v = verify_signed(&m).expect("verifies");
    assert_eq!(v.ignored, 2);
    assert_eq!(v.lists.len(), 1);
    assert_eq!(v.lists[0].kind, ListKind::Ads);
    assert_eq!(validate_manifest_json(&m).expect("valid").ignored, 2);

    // The three caution kinds are known kinds, not ignored ones.
    let m = lists_manifest(&[
        ("shorteners", r#""shorteners""#, "s.kfl"),
        ("hosting", r#""hosting""#, "h.kfl"),
        ("psl", r#""psl""#, "p.kps"),
    ]);
    let v = verify_signed(&m).expect("verifies");
    assert_eq!(v.ignored, 0);
    let kinds: Vec<ListKind> = v.lists.iter().map(|l| l.kind).collect();
    assert_eq!(
        kinds,
        [ListKind::Shorteners, ListKind::Hosting, ListKind::Psl]
    );
    // A known manifest has nothing ignored.
    assert_eq!(
        verify_signed(&manifest(1, "a", "a.kfl", SHA))
            .unwrap()
            .ignored,
        0
    );

    // An ignored entry is not checked beyond strict JSON and a string `kind`
    // (the tests below): no rule of the format applies to it.
    for m in [
        lists_manifest(&[("f", r#""future""#, "../x")]),
        lists_manifest(&[("", r#""future""#, "f.bin")]),
    ] {
        assert_eq!(verify_signed(&m).expect("verifies").ignored, 1);
    }
    // The kind is still a string.
    let json = |m: Vec<u8>| matches!(verify_signed(&m), Err(ManifestError::Json(_)));
    assert!(json(lists_manifest(&[("f", "1", "f.bin")])));
    assert!(json(lists_manifest(&[(
        "f",
        r#"{"future":null}"#,
        "f.bin"
    )])));
    assert!(json(lists_manifest(&[("f", "null", "f.bin")])));
}

#[test]
fn stalkerware_kind_round_trips() {
    let m = lists_manifest(&[("stalkerware", r#""stalkerware""#, "s.khs")]);
    let v = verify_signed(&m).expect("verifies");
    assert_eq!((v.lists.len(), v.ignored), (1, 0));
    assert_eq!(v.lists[0].kind, ListKind::Stalkerware);
    let json = serde_json::to_string(&v).expect("json");
    assert!(json.contains(r#""kind":"stalkerware""#), "{json}");
    assert_eq!(validate_manifest_json(json.as_bytes()).expect("valid"), v);
}

/// It is asked by hash, not by the link checker.
#[test]
fn stalkerware_is_not_a_caution_kind() {
    assert!(!ListKind::Stalkerware.is_caution());
}

/// The committed seeds of the `manifest_verify` fuzz target are manifests that verify, with the
/// caution kinds and an unknown kind among them.
#[test]
fn manifest_verify_fuzz_seeds_verify() {
    let dir = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fuzz/seeds/manifest_verify"
    );
    // The other target over manifests starts from one of these.
    let same = ["/carried_kind", "/../manifest_json/carried_kind"];
    let [one, other] = same.map(|f| std::fs::read(format!("{dir}{f}")).expect("a seed"));
    assert_eq!(one, other);
    let mut kinds = std::collections::HashSet::new();
    let mut ignored = 0;
    let mut incomplete = false;
    let mut carried = false;
    for entry in std::fs::read_dir(dir).unwrap_or_else(|e| panic!("{dir}: {e}")) {
        let path = entry.expect("entry").path();
        let m = verify_signed(&std::fs::read(&path).expect("read"))
            .unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        kinds.extend(m.lists.iter().map(|l| l.kind));
        ignored += m.ignored;
        incomplete |= !m.incomplete.is_empty() && m.incomplete_ignored > 0;
        carried |= !m.carried.is_empty() && m.carried_ignored > 0;
    }
    assert!(
        incomplete,
        "no seed with a known and an unknown incomplete kind"
    );
    assert!(carried, "no seed with a known and an unknown carried kind");
    for k in [
        ListKind::Shorteners,
        ListKind::Hosting,
        ListKind::Psl,
        ListKind::Stalkerware,
    ] {
        assert!(kinds.contains(&k), "no seed with {k:?}");
    }
    assert!(ignored > 0, "no seed with an unknown kind");
}

/// A manifest whose `lists` is the given raw JSON entries.
fn raw_lists(entries: &[&str]) -> Vec<u8> {
    format!(
        r#"{{"format":1,"generated_at":"2026-12-04T00:00:00Z","lists":[{}]}}"#,
        entries.join(",")
    )
    .into_bytes()
}

fn known(id: &str, file: &str) -> String {
    format!(
        r#"{{"id":"{id}","kind":"ads","file":"{file}","sha256":"{SHA}","size":12,"sources":[]}}"#
    )
}

/// The V1 compatibility contract: an entry of an unknown string kind is ignored
/// whole, whatever other fields it has.
#[test]
fn unknown_kind_entry_with_extra_fields_is_ignored() {
    let m = raw_lists(&[
        &known("ads", "ads.kfl"),
        r#"{"id":"f","kind":"future","file":"f.bin","sha256":"x","size":-1,"sources":{},"mirrors":["https://e.org"],"weight":1.5,"meta":{"a":[null,true]}}"#,
    ]);
    let v = verify_signed(&m).expect("verifies");
    assert_eq!((v.lists.len(), v.ignored), (1, 1));
    assert_eq!(v.lists[0].id, "ads");
}

#[test]
fn unknown_kind_entry_without_file_or_sha_is_ignored() {
    let m = raw_lists(&[
        &known("ads", "ads.kfl"),
        r#"{"kind":"future"}"#,
        r#"{"kind":"later","id":""}"#,
    ]);
    let v = verify_signed(&m).expect("verifies");
    assert_eq!((v.lists.len(), v.ignored), (1, 2));
    // Only unknown entries: valid, nothing to install.
    let v = verify_signed(&raw_lists(&[r#"{"kind":"future"}"#])).expect("verifies");
    assert_eq!((v.lists.len(), v.ignored), (0, 1));
}

#[test]
fn unknown_kind_entry_does_not_collide_with_known_ids_or_files() {
    let m = raw_lists(&[
        &known("ads", "ads.kfl"),
        &format!(
            r#"{{"id":"ads","kind":"future","file":"ads.kfl","sha256":"{SHA}","size":12,"sources":[]}}"#
        ),
        r#"{"id":"ads","kind":"future","file":"../ads.kfl"}"#,
    ]);
    let v = verify_signed(&m).expect("verifies");
    assert_eq!((v.lists.len(), v.ignored), (1, 2));
    // Two known entries still collide.
    assert!(matches!(
        verify_signed(&raw_lists(&[
            &known("ads", "ads.kfl"),
            &known("ads", "b.kfl")
        ])),
        Err(ManifestError::Invalid(_))
    ));
}

#[test]
fn known_kind_entry_with_extra_field_is_refused() {
    for kind in [
        "ads",
        "shorteners",
        "hosting",
        "psl",
        "hashes",
        "stalkerware",
    ] {
        let e = format!(
            r#"{{"id":"a","kind":"{kind}","file":"a.kfl","sha256":"{SHA}","size":12,"sources":[],"mirrors":[]}}"#
        );
        assert!(
            matches!(
                verify_signed(&raw_lists(&[&e])),
                Err(ManifestError::Json(_))
            ),
            "{kind}"
        );
    }
    // A known kind still needs every field.
    let e = r#"{"id":"a","kind":"ads","file":"a.kfl"}"#;
    assert!(matches!(
        verify_signed(&raw_lists(&[e])),
        Err(ManifestError::Json(_))
    ));
}

#[test]
fn top_level_unknown_field_is_refused() {
    let m = format!(
        r#"{{"format":1,"generated_at":"2026-12-04T00:00:00Z","lists":[{}],"mirrors":[]}}"#,
        known("ads", "ads.kfl")
    );
    assert!(matches!(
        verify_signed(m.as_bytes()),
        Err(ManifestError::Json(_))
    ));
    // `kind` missing, or not a string, is refused too.
    for e in [
        r#"{"id":"f"}"#,
        r#"{"kind":1}"#,
        r#"{"kind":null}"#,
        r#"{"kind":["future"]}"#,
        r#""future""#,
        "[]",
    ] {
        assert!(
            matches!(verify_signed(&raw_lists(&[e])), Err(ManifestError::Json(_))),
            "{e}"
        );
    }
}

#[test]
fn duplicate_key_inside_unknown_entry_is_refused() {
    for e in [
        r#"{"kind":"future","x":1,"x":2}"#,
        r#"{"kind":"future","meta":{"a":1,"a":1}}"#,
        r#"{"kind":"future","kind":"later"}"#,
        r#"{"kind":"future","kind":"ads"}"#,
        r#"{"kind":"future","n":1e400}"#,
    ] {
        let m = raw_lists(&[&known("ads", "ads.kfl"), e]);
        assert!(
            matches!(verify_signed(&m), Err(ManifestError::Json(_))),
            "{e}"
        );
        assert!(
            matches!(validate_manifest_json(&m), Err(ManifestError::Json(_))),
            "{e}"
        );
    }
}

/// Plan 5c Task FP-3 (amendment 66): a kind the channel withheld in this
/// publication is named in the signed manifest, apart from a kind this generation does not carry.
#[test]
fn withheld_kind_is_named_in_the_signed_manifest() {
    let m = format!(
        r#"{{"format":1,"generated_at":"2026-12-04T00:00:00Z","lists":[{{"id":"ads","kind":"ads","file":"ads.kfl","sha256":"{SHA}","size":12,"sources":[]}}],"withheld":["phishing"]}}"#
    );
    let parsed = verify_signed(m.as_bytes()).unwrap();
    assert_eq!(parsed.withheld, vec![ListKind::Phishing]);
    assert_eq!(parsed.ignored, 0);
    // Written back only when not empty: older manifests keep their exact bytes.
    let json = serde_json::to_string(&parsed).unwrap();
    assert!(json.contains(r#""withheld":["phishing"]"#), "{json}");
    let plain = validate_manifest_json(&manifest(1, "ads", "ads.kfl", SHA)).unwrap();
    assert!(plain.withheld.is_empty());
    assert!(!serde_json::to_string(&plain).unwrap().contains("withheld"));
    // A kind this version does not know is dropped (forward compatibility).
    let m = format!(
        r#"{{"format":1,"generated_at":"2026-12-04T00:00:00Z","lists":[{{"id":"ads","kind":"ads","file":"ads.kfl","sha256":"{SHA}","size":12,"sources":[]}}],"withheld":["phishing","futuro"]}}"#
    );
    let parsed = validate_manifest_json(m.as_bytes()).unwrap();
    assert_eq!(parsed.withheld, vec![ListKind::Phishing]);
    assert_eq!(parsed.ignored, 0);
}

#[test]
fn manifest_with_kind_both_listed_and_withheld_is_invalid() {
    let with = |withheld: &str| {
        format!(
            r#"{{"format":1,"generated_at":"2026-12-04T00:00:00Z","lists":[{{"id":"ads","kind":"ads","file":"ads.kfl","sha256":"{SHA}","size":12,"sources":[]}}],"withheld":{withheld}}}"#
        )
    };
    assert!(matches!(
        validate_manifest_json(with(r#"["ads"]"#).as_bytes()),
        Err(ManifestError::Invalid(_))
    ));
    assert!(matches!(
        validate_manifest_json(with(r#"["phishing","phishing"]"#).as_bytes()),
        Err(ManifestError::Invalid(_))
    ));
    for bad in [r#"[1]"#, r#""phishing""#, r#"null"#, r#"[null]"#] {
        assert!(
            validate_manifest_json(with(bad).as_bytes()).is_err(),
            "{bad}"
        );
    }
}

/// A manifest with the lists `hashes` and `malware` and the given `incomplete` value.
fn with_incomplete(incomplete: &str) -> String {
    format!(
        r#"{{"format":1,"generated_at":"2026-12-04T00:00:00Z","lists":[{{"id":"malware","kind":"malware","file":"malware.kfl","sha256":"{SHA}","size":12,"sources":[]}},{{"id":"hashes","kind":"hashes","file":"hashes.khs","sha256":"{SHA}","size":12,"sources":[]}}],"withheld":["phishing"],"incomplete":{incomplete}}}"#
    )
}

/// A kind published without a source that gave much of it is named in the signed manifest.
#[test]
fn incomplete_kind_is_named_in_the_signed_manifest() {
    let parsed = verify_signed(with_incomplete(r#"["hashes"]"#).as_bytes()).unwrap();
    assert_eq!(parsed.incomplete, vec![ListKind::Hashes]);
    assert_eq!(parsed.incomplete_ignored, 0);
    let json = serde_json::to_string(&parsed).unwrap();
    assert!(
        json.ends_with(r#""withheld":["phishing"],"incomplete":["hashes"]}"#),
        "{json}"
    );
    // Written only when not empty: a manifest without it keeps its exact bytes.
    for m in [
        manifest(1, "ads", "ads.kfl", SHA),
        with_incomplete("[]").into_bytes(),
    ] {
        let plain = validate_manifest_json(&m).unwrap();
        assert!(plain.incomplete.is_empty());
        assert!(
            !serde_json::to_string(&plain)
                .unwrap()
                .contains("incomplete")
        );
    }
    // The reader asks for no order and takes any known kind.
    let parsed = validate_manifest_json(with_incomplete(r#"["hashes","malware"]"#).as_bytes());
    assert_eq!(
        parsed.unwrap().incomplete,
        vec![ListKind::Hashes, ListKind::Malware]
    );
}

/// A kind this version does not know is dropped and counted; the known ones stay.
#[test]
fn unknown_incomplete_kind_is_dropped() {
    let parsed =
        validate_manifest_json(with_incomplete(r#"["futuro","hashes","futuro"]"#).as_bytes())
            .unwrap();
    assert_eq!(parsed.incomplete, vec![ListKind::Hashes]);
    assert_eq!((parsed.incomplete_ignored, parsed.ignored), (2, 0));
}

#[test]
fn malformed_incomplete_is_invalid() {
    let invalid = |v: &str| match validate_manifest_json(with_incomplete(v).as_bytes()) {
        Err(ManifestError::Invalid(m)) => m,
        r => panic!("{v}: {r:?}"),
    };
    assert_eq!(
        invalid(r#"["hashes","hashes"]"#),
        "duplicate incomplete kind"
    );
    // Neither a kind that is not published nor, so, a withheld one.
    for v in [r#"["ads"]"#, r#"["hashes","phishing"]"#] {
        assert_eq!(invalid(v), "an incomplete kind that is not listed", "{v}");
    }
    for bad in [
        "null",
        "[null]",
        "[1]",
        r#""hashes""#,
        "{}",
        r#"[["hashes"]]"#,
        r#"[{"hashes":null}]"#,
        r#"["hashes"],"incomplete":["hashes"]"#,
    ] {
        assert!(
            matches!(
                validate_manifest_json(with_incomplete(bad).as_bytes()),
                Err(ManifestError::Json(_))
            ),
            "{bad}"
        );
    }
}

/// A manifest of 2026-12-08T12:00:00Z with the lists `ads` and `hashes`, `phishing` withheld, and
/// the given `carried` value.
fn with_carried(carried: &str) -> String {
    format!(
        r#"{{"format":1,"generated_at":"2026-12-08T12:00:00Z","lists":[{{"id":"ads","kind":"ads","file":"ads.kfl","sha256":"{SHA}","size":12,"sources":[]}},{{"id":"hashes","kind":"hashes","file":"hashes.khs","sha256":"{SHA}","size":12,"sources":[]}}],"withheld":["phishing"],"incomplete":["hashes"],"carried":{carried}}}"#
    )
}

/// The given kinds, each with the given date.
fn carried(items: &[(&str, &str)]) -> String {
    let items: Vec<String> = items
        .iter()
        .map(|(kind, at)| format!(r#"{{"kind":"{kind}","generated_at":"{at}"}}"#))
        .collect();
    format!("[{}]", items.join(","))
}

/// A list published again from an earlier publication is named in the signed manifest with the
/// date of that publication.
#[test]
fn a_carried_list_says_its_own_date() {
    let value = carried(&[("hashes", "2026-12-07T06:00:00Z")]);
    let parsed = verify_signed(with_carried(&value).as_bytes()).unwrap();
    assert_eq!(parsed.carried.len(), 1);
    assert_eq!(parsed.carried[0].kind, ListKind::Hashes);
    assert_eq!(parsed.carried[0].generated_at_unix(), Some(1_796_623_200));
    assert_eq!((parsed.carried_ignored, parsed.ignored), (0, 0));
    let json = serde_json::to_string(&parsed).unwrap();
    assert!(
        json.ends_with(&format!(r#""incomplete":["hashes"],"carried":{value}}}"#)),
        "{json}"
    );
    // Written only when not empty: a manifest without it keeps its exact bytes.
    for m in [
        manifest(1, "ads", "ads.kfl", SHA),
        with_carried("[]").into_bytes(),
    ] {
        let plain = validate_manifest_json(&m).unwrap();
        assert!(plain.carried.is_empty());
        assert!(!serde_json::to_string(&plain).unwrap().contains("carried"));
    }
}

/// The date is earlier than the manifest's, by 7 days at most.
#[test]
fn a_carried_list_is_at_most_seven_days_older() {
    for (at, want) in [
        ("2026-12-08T11:59:59Z", None),
        ("2026-12-01T12:00:00Z", None),
        (
            "2026-12-01T11:59:59Z",
            Some("a carried kind over 7 days old"),
        ),
        (
            "1970-01-01T00:00:00Z",
            Some("a carried kind over 7 days old"),
        ),
        (
            "2026-12-08T12:00:00Z",
            Some("a carried kind not older than the manifest"),
        ),
        (
            "2026-12-09T12:00:00Z",
            Some("a carried kind not older than the manifest"),
        ),
        (
            "2026-12-07",
            Some("carried generated_at must be YYYY-MM-DDTHH:MM:SSZ"),
        ),
        (
            "",
            Some("carried generated_at must be YYYY-MM-DDTHH:MM:SSZ"),
        ),
    ] {
        let value = carried(&[("ads", at)]);
        let got = validate_manifest_json(with_carried(&value).as_bytes());
        match want {
            None => assert_eq!(got.unwrap().carried[0].generated_at, at),
            Some(why) => assert_eq!(got, Err(ManifestError::Invalid(why)), "{at}"),
        }
    }
}

#[test]
fn malformed_carried_is_invalid() {
    let day = "2026-12-07T06:00:00Z";
    for (items, want) in [
        (
            vec![("ads", day), ("ads", "2026-12-06T06:00:00Z")],
            "duplicate carried kind",
        ),
        // Neither a kind that is not published nor, so, a withheld one.
        (vec![("malware", day)], "a carried kind that is not listed"),
        (
            vec![("ads", day), ("phishing", day)],
            "a carried kind that is not listed",
        ),
    ] {
        let got = validate_manifest_json(with_carried(&carried(&items)).as_bytes());
        assert_eq!(got, Err(ManifestError::Invalid(want)), "{items:?}");
    }
    for bad in [
        "null",
        "{}",
        r#""ads""#,
        r#"["ads"]"#,
        "[null]",
        "[[]]",
        r#"[["ads","2026-12-07T06:00:00Z"]]"#,
        r#"[{"kind":"ads"}]"#,
        r#"[{"generated_at":"2026-12-07T06:00:00Z"}]"#,
        r#"[{"kind":1,"generated_at":"2026-12-07T06:00:00Z"}]"#,
        r#"[{"kind":"ads","generated_at":1796623200}]"#,
        r#"[{"kind":"ads","generated_at":null}]"#,
        r#"[{"kind":"ads","generated_at":"2026-12-07T06:00:00Z","size":1}]"#,
        r#"[{"kind":"ads","kind":"ads","generated_at":"2026-12-07T06:00:00Z"}]"#,
        r#"[{"kind":"future","kind":"future"}]"#,
        r#"[],"carried":[]"#,
    ] {
        assert!(
            matches!(
                validate_manifest_json(with_carried(bad).as_bytes()),
                Err(ManifestError::Json(_))
            ),
            "{bad}"
        );
    }
}

/// A kind this version does not know is dropped whole and counted; the known ones stay.
#[test]
fn unknown_carried_kind_is_dropped() {
    let value = r#"[{"kind":"future","since":3},{"kind":"ads","generated_at":"2026-12-07T06:00:00Z"},{"kind":"future"}]"#;
    let parsed = validate_manifest_json(with_carried(value).as_bytes()).unwrap();
    assert_eq!(parsed.carried.len(), 1);
    assert_eq!(parsed.carried[0].kind, ListKind::Ads);
    assert_eq!((parsed.carried_ignored, parsed.ignored), (2, 0));
}
