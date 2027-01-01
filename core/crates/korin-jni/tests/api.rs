// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
//! Tests for the safe API behind the JNI entry points.

use korin_core::manifest::{ListKind, SourceInfo, generate_keypair, sign_manifest};
use std::os::fd::OwnedFd;

use korin_core::dns::{AllowEntry, BlockMode, Category};
use korin_core::scan::reply::{
    ANALYZER_VERSION, AppReply, MAX_REPLY_BYTES, PROTOCOL_VERSION, Reply, ReplyError, ReplyKind,
    parse_reply,
};
use korin_core::tunnel::{EnabledCategories, FilterConfig};
use korin_jni::api::{
    ListInfo, MAX_ALLOW_ENTRIES, MAX_CONFIG_BYTES, MAX_LIST_BYTES, MAX_MANIFEST_BYTES,
    MAX_PUBLIC_KEYS, ManifestInfo, SIGNATURE_BYTES, check_list_file, check_list_reader,
    check_list_size, check_manifest_len, check_sha256_hex, check_sig_len, filter_poll_events,
    filter_start, filter_status, filter_stop, filter_update, parse_filter_config, parse_upstream,
    passthrough_start, validate_list_file, verify_manifest, version,
};
use korin_jni::api::{
    MAX_APP_FDS, MAX_BUDGET_MS, MAX_DEX_BUDGET_BYTES, MAX_MATCH_HASHES, MAX_NAME_UNITS,
    MAX_PATH_BYTES, MAX_SCAN_CONTEXTS, MAX_SCAN_PATHS, MAX_TRACKERS_JSON_BYTES, analyze_app_fds,
    analyze_file_fd, analyzer_version, check_list_path, check_raw_fds, check_reply_len, hash_app,
    hash_fd, match_hashes, name_findings, parse_analysis, scan_close, scan_open,
};
use std::os::fd::{AsFd, BorrowedFd};

#[path = "support/filter.rs"]
mod support;
use support::*;
#[path = "support/apk.rs"]
mod apk;
#[path = "../../korin-core/tests/support/dex.rs"]
mod dex;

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
    let info = verify_manifest(&[&public], &sig, &m).expect("valid");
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
            ignored: 0,
            withheld: Vec::new(),
            carried: Vec::new(),
            incomplete: Vec::new(),
        }
    );
}

#[test]
fn manifest_info_json_is_compact_and_mirrors_manifest() {
    let m = manifest_json();
    let (public, sig) = signed(&m);
    let info = verify_manifest(&[&public], &sig, &m).expect("valid");
    assert_eq!(
        serde_json::to_string(&info).expect("json"),
        format!(
            r#"{{"generated_at_unix":1796342400,"lists":[{{"id":"ads","kind":"ads","file":"ads-0123456789abcdef.kfl","sha256":"{SHA_ABC}","size":3,"sources":[{{"name":"own","url":"https://example.invalid/","license":"Apache-2.0"}}]}}],"ignored":0,"withheld":[],"incomplete":[],"carried":[]}}"#
        )
    );
}

/// Plan 5c Task FP-7 (amendment 66 change 1): a manifest with `withheld` verifies, and the summary
/// names the withheld kinds apart from the lists, so the app can tell «withheld» (a fault) from
/// «not named» (outside the generation's scope).
#[test]
fn manifest_info_names_withheld_kinds() {
    let m = format!(
        r#"{{"format":1,"generated_at":"2026-12-04T00:00:00Z","lists":[{{"id":"ads","kind":"ads","file":"ads-0123456789abcdef.kfl","sha256":"{SHA_ABC}","size":3,"sources":[]}}],"withheld":["malware","phishing"]}}"#
    )
    .into_bytes();
    let (public, sig) = signed(&m);
    let info = verify_manifest(&[&public], &sig, &m).expect("valid");
    assert_eq!(info.withheld, [ListKind::Malware, ListKind::Phishing]);
    let json = serde_json::to_string(&info).expect("json");
    assert!(
        json.ends_with(
            r#","ignored":0,"withheld":["malware","phishing"],"incomplete":[],"carried":[]}"#
        ),
        "{json}"
    );
}

/// A published list that lacks an important part is named in the summary, apart from the withheld
/// kinds: the app takes it as partial. A name this version does not know never reaches the app.
#[test]
fn manifest_info_names_incomplete_kinds() {
    let m = format!(
        r#"{{"format":1,"generated_at":"2026-12-04T00:00:00Z","lists":[{{"id":"hashes","kind":"hashes","file":"hashes-0123456789abcdef.khs","sha256":"{SHA_ABC}","size":3,"sources":[]}}],"withheld":["phishing"],"incomplete":["hashes","future"]}}"#
    )
    .into_bytes();
    let (public, sig) = signed(&m);
    let info = verify_manifest(&[&public], &sig, &m).expect("valid");
    assert_eq!(info.incomplete, [ListKind::Hashes]);
    let json = serde_json::to_string(&info).expect("json");
    assert!(
        json.ends_with(
            r#","ignored":0,"withheld":["phishing"],"incomplete":["hashes"],"carried":[]}"#
        ),
        "{json}"
    );
}

/// A list published again from an earlier publication reaches the app with the date of that one.
#[test]
fn manifest_info_says_the_date_of_carried_lists() {
    let m = format!(
        r#"{{"format":1,"generated_at":"2026-12-04T00:00:00Z","lists":[{{"id":"ads","kind":"ads","file":"ads-0123456789abcdef.kfl","sha256":"{SHA_ABC}","size":3,"sources":[]}}],"carried":[{{"kind":"future"}},{{"kind":"ads","generated_at":"2026-12-03T00:00:00Z"}}]}}"#
    )
    .into_bytes();
    let (public, sig) = signed(&m);
    let info = verify_manifest(&[&public], &sig, &m).expect("valid");
    let json = serde_json::to_string(&info).expect("json");
    assert!(
        json.ends_with(
            r#","incomplete":[],"carried":[{"kind":"ads","generated_at_unix":1796256000}]}"#
        ),
        "{json}"
    );
}

/// Plan 5c Task 11: the summary has only the kinds this version knows, the three caution kinds
/// among them, and counts the rest in `ignored`; an ignored entry never reaches the app.
#[test]
fn manifest_info_has_known_kinds_and_counts_ignored() {
    let entry = |kind: &str, file: &str| {
        format!(
            r#"{{"id":"{kind}","kind":"{kind}","file":"{file}","sha256":"{SHA_ABC}","size":3,"sources":[]}}"#
        )
    };
    let m = format!(
        r#"{{"format":1,"generated_at":"2026-12-04T00:00:00Z","lists":[{},{},{},{},{}]}}"#,
        entry("shorteners", "shorteners-ba7816bf8f01cfea.kfl"),
        entry("future", "future-ba7816bf8f01cfea.bin"),
        entry("hosting", "hosting-ba7816bf8f01cfea.kfl"),
        entry("psl", "psl-ba7816bf8f01cfea.kps"),
        entry("later", "later.bin"),
    )
    .into_bytes();
    let (public, sig) = signed(&m);
    let info = verify_manifest(&[&public], &sig, &m).expect("valid");
    assert_eq!(info.ignored, 2);
    let kinds: Vec<ListKind> = info.lists.iter().map(|l| l.kind).collect();
    assert_eq!(
        kinds,
        [ListKind::Shorteners, ListKind::Hosting, ListKind::Psl]
    );
    let json = serde_json::to_string(&info).expect("json");
    assert!(
        json.ends_with(r#","ignored":2,"withheld":[],"incomplete":[],"carried":[]}"#),
        "{json}"
    );
    assert!(
        json.contains(r#""kind":"psl","file":"psl-ba7816bf8f01cfea.kps""#),
        "{json}"
    );
    assert!(
        !json.contains("future") && !json.contains("later"),
        "{json}"
    );
}

#[test]
fn tampered_signature_is_rejected() {
    let m = manifest_json();
    let (public, mut sig) = signed(&m);
    sig[0] ^= 1;
    assert_eq!(
        verify_manifest(&[&public], &sig, &m).unwrap_err(),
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
        verify_manifest(&[&public], &sig, &m).unwrap_err(),
        "bad signature"
    );
}

#[test]
fn invalid_public_hex_is_rejected() {
    let m = manifest_json();
    let (_, sig) = signed(&m);
    for bad in ["zz", "", &"0".repeat(63), &"g".repeat(64), &"00".repeat(33)] {
        assert_eq!(
            verify_manifest(&[bad], &sig, &m).unwrap_err(),
            "public key must be 64 lowercase hex characters",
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
            verify_manifest(&[&public], &s, &m).unwrap_err(),
            "signature must be 64 bytes"
        );
    }
}

#[test]
fn manifest_over_1_mib_is_rejected_before_verifying() {
    let m = vec![b' '; 1024 * 1024 + 1];
    let (public, sig) = signed(&m);
    assert_eq!(
        verify_manifest(&[&public], &sig, &m).unwrap_err(),
        "manifest larger than 1 MiB"
    );
}

#[test]
fn signed_non_json_manifest_is_rejected() {
    let m = b"not json".to_vec();
    let (public, sig) = signed(&m);
    let err = verify_manifest(&[&public], &sig, &m).unwrap_err().message;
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

#[test]
fn list_size_cap_matches_kotlin() {
    // BundledLists.MAX_LIST_BYTES = 64L shl 20.
    assert_eq!(MAX_LIST_BYTES, 64 << 20);
}

#[test]
fn list_size_gate_converts_jlong() {
    assert_eq!(check_list_size(3, 3), Ok(3));
    assert_eq!(check_list_size(0, 0), Ok(0));
    for neg in [-1, i64::MIN] {
        assert_eq!(check_list_size(neg, 3).unwrap_err(), "negative size");
    }
    let cap = i64::try_from(MAX_LIST_BYTES).expect("cap fits i64");
    assert_eq!(
        check_list_size(cap, 3).unwrap_err(),
        "file size does not match manifest"
    );
    for big in [cap + 1, i64::MAX] {
        // The cap wins even when the array length would match.
        let len = usize::try_from(big).unwrap_or(usize::MAX);
        assert_eq!(
            check_list_size(big, len).unwrap_err(),
            "list file larger than 64 MiB"
        );
    }
    assert_eq!(
        check_list_size(4, 3).unwrap_err(),
        "file size does not match manifest"
    );
    // 2^32 + 3 must not be truncated to 3 (armeabi-v7a has a 32-bit usize).
    assert_eq!(
        check_list_size((1 << 32) + 3, 3).unwrap_err(),
        "list file larger than 64 MiB"
    );
}

#[test]
fn byte_length_gates() {
    assert_eq!(check_sig_len(SIGNATURE_BYTES), Ok(()));
    for len in [0, 63, 65, usize::MAX] {
        assert_eq!(
            check_sig_len(len).unwrap_err(),
            "signature must be 64 bytes"
        );
    }
    assert_eq!(check_manifest_len(0), Ok(()));
    assert_eq!(check_manifest_len(MAX_MANIFEST_BYTES), Ok(()));
    for len in [MAX_MANIFEST_BYTES + 1, usize::MAX] {
        assert_eq!(
            check_manifest_len(len).unwrap_err(),
            "manifest larger than 1 MiB"
        );
    }
}

#[test]
fn list_file_over_cap_is_rejected_without_reading() {
    // An endless reader: the cap must reject the size before any read.
    let err = check_list_reader(SHA_ABC, MAX_LIST_BYTES + 1, std::io::repeat(0))
        .unwrap_err()
        .message;
    assert_eq!(err, "list file larger than 64 MiB");
    assert_eq!(
        check_list_file(SHA_ABC, u64::MAX, b"abc").unwrap_err(),
        "list file larger than 64 MiB"
    );
}

#[test]
fn list_reader_checks_hash_and_size() {
    assert_eq!(check_list_reader(SHA_ABC, 3, &b"abc"[..]), Ok(()));
    assert_eq!(
        check_list_reader(SHA_ABC, 3, &b"abd"[..]).unwrap_err(),
        "file hash does not match manifest"
    );
    assert_eq!(
        check_list_reader(&SHA_ABC.to_uppercase(), 3, &b"abc"[..]).unwrap_err(),
        "sha256 must be 64 lowercase hex characters"
    );
    assert_eq!(check_sha256_hex(SHA_ABC), Ok(()));
    assert_eq!(
        check_sha256_hex("abc").unwrap_err(),
        "sha256 must be 64 lowercase hex characters"
    );
}

#[test]
fn list_reader_read_failure_starts_with_read_error() {
    // Kotlin's `checkListAt` tells a read failure by this prefix.
    struct Boom;
    impl std::io::Read for Boom {
        fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
            Err(std::io::Error::other("boom"))
        }
    }
    let err = check_list_reader(SHA_ABC, 3, Boom).unwrap_err().message;
    assert!(err.starts_with("read error"), "{err}");
}

#[test]
fn verify_manifest_accepts_second_key() {
    let m = manifest_json();
    let (public, sig) = signed(&m);
    let (other, _) = generate_keypair();
    let other = hex::encode(other);
    assert!(verify_manifest(&[&other, &public], &sig, &m).is_ok());
    assert!(verify_manifest(&[&public, &other], &sig, &m).is_ok());
    // Eight keys, the right one last.
    let mut keys: Vec<String> = (0..7).map(|_| hex::encode(generate_keypair().0)).collect();
    keys.push(public);
    assert_eq!(keys.len(), MAX_PUBLIC_KEYS);
    assert!(verify_manifest(&keys, &sig, &m).is_ok());
    // None of them signed it.
    keys.pop();
    assert_eq!(
        verify_manifest(&keys, &sig, &m).unwrap_err(),
        "bad signature"
    );
}

#[test]
fn verify_manifest_key_count_is_1_to_8() {
    let m = manifest_json();
    let (public, sig) = signed(&m);
    let none: [&str; 0] = [];
    assert_eq!(
        verify_manifest(&none, &sig, &m).unwrap_err(),
        "need 1 to 8 public keys"
    );
    let nine = vec![public; MAX_PUBLIC_KEYS + 1];
    assert_eq!(
        verify_manifest(&nine, &sig, &m).unwrap_err(),
        "need 1 to 8 public keys"
    );
}

#[test]
fn verify_manifest_rejects_uppercase_key() {
    let m = manifest_json();
    let (public, sig) = signed(&m);
    let upper = public.to_uppercase();
    assert_ne!(upper, public);
    assert_eq!(
        verify_manifest(&[&upper], &sig, &m).unwrap_err(),
        "public key must be 64 lowercase hex characters"
    );
    // A malformed key anywhere in the set rejects the set, even next to the right key.
    assert_eq!(
        verify_manifest(&[&public, &upper], &sig, &m).unwrap_err(),
        "public key must be 64 lowercase hex characters"
    );
}

#[test]
fn verify_manifest_json_error_message_is_fixed() {
    // Signed by the key holder but not JSON: the parser's text (which quotes the signer's
    // bytes) must not reach the app.
    for m in [
        &b"not json"[..],
        b"{\"format\":1,\"generated_at\":\"evil text\"",
        b"[]",
    ] {
        let (public, sig) = signed(m);
        assert_eq!(
            verify_manifest(&[&public], &sig, m).unwrap_err(),
            "invalid manifest JSON"
        );
    }
}

fn full_config() -> serde_json::Value {
    serde_json::json!({
        "upstream": ["9.9.9.9:53", "[2620:fe::fe]:53"],
        "block_mode": "nxdomain",
        "categories": {"ads": true, "trackers": false, "phishing": true, "malware": true},
        "paused": true,
        "lists": [{"kind": "ads", "path": "/data/ads.kfl"}, {"kind": "malware", "path": "/data/m.kfl"}],
        "allow": ["example.com"],
    })
}

#[test]
fn config_example_is_parsed() {
    let spec = parse_filter_config(&full_config().to_string()).expect("valid config");
    assert_eq!(
        spec.config,
        FilterConfig {
            upstream: vec![
                "9.9.9.9:53".parse().expect("addr"),
                "[2620:fe::fe]:53".parse().expect("addr")
            ],
            block_mode: BlockMode::NxDomain,
            categories: EnabledCategories {
                ads: true,
                trackers: false,
                phishing: true,
                malware: true
            },
            paused: true,
        }
    );
    assert_eq!(spec.lists.len(), 2);
    assert_eq!(spec.lists[0].category, Category::Ads);
    assert_eq!(spec.lists[0].path, std::path::Path::new("/data/ads.kfl"));
    assert_eq!(spec.lists[1].category, Category::Malware);
    // A plain name is granted for trackers and ads only.
    assert_eq!(
        spec.allow,
        vec![AllowEntry::new(
            "example.com",
            &[Category::Trackers, Category::Ads]
        )]
    );

    let mut zero = full_config();
    zero["block_mode"] = "zero".into();
    assert_eq!(
        parse_filter_config(&zero.to_string())
            .expect("zero")
            .config
            .block_mode,
        BlockMode::NullIp
    );
}

#[test]
fn config_unknown_field_rejected() {
    let mut top = full_config();
    top["extra"] = true.into();
    let mut nested = full_config();
    nested["categories"]["porn"] = true.into();
    let mut list = full_config();
    list["lists"][0]["sha256"] = "00".into();
    for cfg in [top, nested, list] {
        let err = parse_filter_config(&cfg.to_string()).unwrap_err().message;
        assert!(err.starts_with("invalid filter config: "), "{err}");
        assert!(err.contains("unknown field"), "{err}");
    }
}

/// `serde` derives also accept a struct as a sequence of its field values, and a unit enum as
/// a one-key object (`{"zero":null}`). `configJson` is objects and plain strings only: each of
/// those other forms, at every level, is rejected.
#[test]
fn config_array_and_enum_object_forms_rejected() {
    parse_filter_config(&full_config().to_string()).expect("valid config");
    let whole = serde_json::json!([
        ["9.9.9.9:53"],
        "nxdomain",
        {"ads": true, "trackers": false, "phishing": true, "malware": true},
        true,
        [],
        []
    ]);
    let mut categories = full_config();
    categories["categories"] = serde_json::json!([true, false, true, true]);
    let mut list = full_config();
    list["lists"][0] = serde_json::json!(["ads", "/data/ads.kfl"]);
    let mut granted = full_config();
    granted["allow"] = serde_json::json!([["example.com", ["ads"]]]);
    let mut block_mode = full_config();
    block_mode["block_mode"] = serde_json::json!({"zero": null});
    let mut list_kind = full_config();
    list_kind["lists"][0]["kind"] = serde_json::json!({"ads": null});
    let mut grant_kind = full_config();
    grant_kind["allow"] =
        serde_json::json!([{"domain": "example.com", "categories": [{"ads": null}]}]);
    let accepted: Vec<String> = [
        whole, categories, list, granted, block_mode, list_kind, grant_kind,
    ]
    .iter()
    .filter(|cfg| {
        !parse_filter_config(&cfg.to_string())
            .is_err_and(|e| e.message.starts_with("invalid filter config: "))
    })
    .map(ToString::to_string)
    .collect();
    assert!(accepted.is_empty(), "accepted: {accepted:#?}");
}

#[test]
fn config_missing_or_bad_fields_rejected() {
    for field in [
        "upstream",
        "block_mode",
        "categories",
        "paused",
        "lists",
        "allow",
    ] {
        let mut cfg = full_config();
        cfg.as_object_mut().expect("object").remove(field);
        let err = parse_filter_config(&cfg.to_string()).unwrap_err().message;
        assert!(err.starts_with("invalid filter config: "), "{field}: {err}");
    }
    let cases: [(&str, serde_json::Value, &str); 7] = [
        ("block_mode", "null".into(), "invalid filter config: "),
        (
            "upstream",
            serde_json::json!(["9.9.9.9"]),
            "invalid filter config: upstream address",
        ),
        (
            "upstream",
            serde_json::json!(["9.9.9.9:5353"]),
            "invalid filter configuration: upstream port must be 53",
        ),
        (
            "upstream",
            serde_json::json!([]),
            "invalid filter configuration: upstream needs 1 to 4 resolvers",
        ),
        (
            "lists",
            serde_json::json!([{"kind": "hashes", "path": "/x"}]),
            "invalid filter config: ",
        ),
        (
            "lists",
            serde_json::json!([{"kind": "ads", "path": "rel/ads.kfl"}]),
            "invalid filter config: list path must be absolute",
        ),
        (
            "lists",
            serde_json::json!([{"kind": "ads", "path": "/a"}, {"kind": "ads", "path": "/b"}]),
            "more than one list for category Ads",
        ),
    ];
    for (field, value, expected) in cases {
        let mut cfg = full_config();
        cfg[field] = value;
        let err = parse_filter_config(&cfg.to_string()).unwrap_err().message;
        assert!(err.starts_with(expected), "{field}: {err}");
    }
    let err = parse_filter_config("not json").unwrap_err().message;
    assert!(err.starts_with("invalid filter config: "), "{err}");
}

#[test]
fn config_allow_over_limit_rejected() {
    let at_limit: Vec<String> = (0..MAX_ALLOW_ENTRIES)
        .map(|i| format!("d{i}.example"))
        .collect();
    let mut cfg = full_config();
    cfg["allow"] = at_limit.clone().into();
    assert_eq!(
        parse_filter_config(&cfg.to_string())
            .expect("at limit")
            .allow
            .len(),
        MAX_ALLOW_ENTRIES
    );
    let mut over = at_limit;
    over.push("one-more.example".into());
    cfg["allow"] = over.into();
    let err = parse_filter_config(&cfg.to_string()).unwrap_err();
    // CORE-P09: a limit of this app, not a broken content.
    assert_eq!(err.kind, korin_jni::api::ErrorKind::Limit);
    assert!(
        err.message
            .starts_with("invalid filter config: allow has more than 10000 entries"),
        "{err}"
    );
}

#[test]
fn config_over_1_mib_rejected() {
    let mut cfg = full_config().to_string();
    cfg.push_str(&" ".repeat(MAX_CONFIG_BYTES + 1 - cfg.len()));
    assert_eq!(
        parse_filter_config(&cfg).unwrap_err(),
        "configJson larger than 1 MiB"
    );
    cfg.pop();
    assert!(parse_filter_config(&cfg).is_ok());
}

#[test]
fn upstream_json_is_parsed() {
    assert_eq!(
        parse_upstream(r#"["9.9.9.9:53"]"#).expect("valid"),
        vec!["9.9.9.9:53".parse().expect("addr")]
    );
    assert!(parse_upstream(r#"["9.9.9.9:54"]"#).is_err());
    assert!(parse_upstream(r#"{"upstream":[]}"#).is_err());
    assert!(parse_upstream("[]").is_err());
    let big = format!("[{}\"192.0.2.53:53\"]", " ".repeat(MAX_CONFIG_BYTES));
    assert_eq!(
        parse_upstream(&big).unwrap_err(),
        "upstreamJson larger than 1 MiB"
    );
}

fn start_blocking(dir: &TempDir) -> (i64, std::os::unix::net::UnixDatagram) {
    let ads = dir.write("ads.kfl", &kfl(&["ads.example.com"]));
    let (tun, peer) = tun_pair();
    let id = filter_start(OwnedFd::from(tun), &config_json(Some(&ads), &[])).expect("start");
    (id, peer)
}

#[test]
fn unknown_handle_throws() {
    for id in [0, -1, i64::MIN, i64::MAX] {
        assert_eq!(filter_status(id).unwrap_err(), "unknown filter handle");
        assert_eq!(filter_stop(id).unwrap_err(), "unknown filter handle");
        assert_eq!(
            filter_poll_events(id, 10).unwrap_err(),
            "unknown filter handle"
        );
        assert_eq!(
            filter_update(id, &config_json(None, &[])).unwrap_err(),
            "unknown filter handle"
        );
    }
}

#[test]
fn stop_twice_is_ok() {
    let dir = TempDir::new("stop");
    let (id, _peer) = start_blocking(&dir);
    assert!(id > 0);
    assert_eq!(filter_status(id), Ok(0));
    assert_eq!(filter_stop(id), Ok(()));
    assert_eq!(filter_stop(id), Ok(()));
    assert_eq!(filter_status(id), Ok(1));
    assert_eq!(
        filter_poll_events(id, 10).expect("stopped handle polls empty"),
        r#"{"dropped":0,"events":[]}"#
    );
    assert_eq!(
        filter_update(id, &config_json(None, &[])).unwrap_err(),
        "filter is stopped"
    );
    // Ids are never reused.
    let (next, _peer2) = start_blocking(&dir);
    assert!(next > id);
    filter_stop(next).expect("stop");
}

#[test]
fn poll_events_json_shape() {
    let dir = TempDir::new("poll");
    let (id, peer) = start_blocking(&dir);
    peer.send(&query_v4("x.ads.example.com", TYPE_A, 0x4242))
        .expect("send");
    assert_eq!(recv_reply(&peer), (0x4242, 0, [0, 0, 0, 0]));

    let json = filter_poll_events(id, 10).expect("poll");
    let v: serde_json::Value = serde_json::from_str(&json).expect("json");
    assert_eq!(v["dropped"], 0);
    let events = v["events"].as_array().expect("events");
    assert_eq!(events.len(), 1);
    let e = events[0].as_object().expect("event");
    let mut keys: Vec<&str> = e.keys().map(String::as_str).collect();
    keys.sort_unstable();
    assert_eq!(keys, ["category", "domain", "dst", "src", "t"]);
    assert!(e["t"].as_i64().expect("t") > 1_700_000_000_000);
    assert_eq!(e["domain"], "x.ads.example.com");
    assert_eq!(e["category"], "ads");
    assert_eq!(e["src"], "10.0.0.2:40000");
    assert_eq!(e["dst"], "10.111.222.1:53");
    // Drained: the next poll is empty; max 0 is allowed.
    assert_eq!(
        filter_poll_events(id, 0).expect("poll"),
        r#"{"dropped":0,"events":[]}"#
    );
    assert_eq!(
        filter_poll_events(id, -1).unwrap_err(),
        "max must not be negative"
    );
    filter_stop(id).expect("stop");
}

#[test]
fn filter_update_reloads_and_surfaces_errors() {
    let dir = TempDir::new("update");
    let (id, peer) = start_blocking(&dir);
    let bad = dir.write("bad.kfl", b"KFL2 truncated");
    let err = filter_update(id, &config_json(Some(&bad), &[]))
        .unwrap_err()
        .message;
    assert!(err.starts_with("invalid list"), "{err}");
    let mut wrong_port: serde_json::Value =
        serde_json::from_str(&config_json(None, &[])).expect("json");
    wrong_port["upstream"] = serde_json::json!(["192.0.2.53:5353"]);
    assert!(filter_update(id, &wrong_port.to_string()).is_err());
    // The old engine keeps running and blocking.
    peer.send(&query_v4("ads.example.com", TYPE_A, 1))
        .expect("send");
    assert_eq!(recv_reply(&peer).0, 1);
    assert_eq!(filter_status(id), Ok(0));

    // A valid update with an allowlist entry is applied: the name is no longer blocked, so it
    // goes upstream (192.0.2.53:53, where nothing answers) and produces no event.
    let ads = dir.write("ads2.kfl", &kfl(&["ads.example.com"]));
    filter_update(id, &config_json(Some(&ads), &["ads.example.com"])).expect("update");
    let _ = filter_poll_events(id, 100).expect("drain");
    peer.send(&query_v4("ads.example.com", TYPE_A, 2))
        .expect("send");
    std::thread::sleep(std::time::Duration::from_millis(300));
    assert_eq!(
        filter_poll_events(id, 100).expect("poll"),
        r#"{"dropped":0,"events":[]}"#
    );
    filter_stop(id).expect("stop");
}

#[test]
fn start_error_closes_the_fd() {
    let (tun, peer) = tun_pair();
    let err = filter_start(OwnedFd::from(tun), "{}").unwrap_err().message;
    assert!(err.starts_with("invalid filter config: "), "{err}");
    // The tun end was closed by the failed start: the peer has no one to talk to.
    assert!(peer.send(b"x").is_err());

    let (tun, peer) = tun_pair();
    assert!(passthrough_start(OwnedFd::from(tun), "[]").is_err());
    assert!(peer.send(b"x").is_err());
}

#[test]
fn passthrough_starts_and_stops() {
    let (tun, _peer) = tun_pair();
    let id = passthrough_start(OwnedFd::from(tun), r#"["192.0.2.53:53"]"#).expect("start");
    assert_eq!(filter_status(id), Ok(0));
    assert_eq!(
        filter_poll_events(id, 10).expect("poll"),
        r#"{"dropped":0,"events":[]}"#
    );
    // A pass-through has no engine: an update would be silently ignored, so it is refused.
    assert_eq!(
        filter_update(id, &config_json(None, &[])).unwrap_err(),
        "filter is a pass-through"
    );
    assert_eq!(filter_status(id), Ok(0));
    filter_stop(id).expect("stop");
    assert_eq!(filter_status(id), Ok(1));
}

#[test]
fn validate_list_file_rejects_truncated_kfl() {
    let dir = TempDir::new("validate");
    let good = kfl(&["ads.example.com", "tracker.example.net"]);
    let path = dir.write("ok.kfl", &good);
    for kind in ["ads", "trackers", "phishing", "malware"] {
        assert_eq!(validate_list_file(kind, &path), Ok(()), "{kind}");
    }
    let cut = dir.write("cut.kfl", &good[..good.len() - 1]);
    let err = validate_list_file("ads", &cut).unwrap_err().message;
    assert!(err.starts_with("invalid list"), "{err}");
    let header_only = dir.write("hdr.kfl", &good[..10]);
    assert!(validate_list_file("malware", &header_only).is_err());
}

/// Plan 5c Task 11: `shorteners` and `hosting` are KFL2 sets and `psl` a KPS1 file, each loaded
/// as the link checker loads it; the wrong format for the kind is refused.
#[test]
fn validate_list_file_checks_caution_kinds() {
    let dir = TempDir::new("validate-caution");
    let set = kfl(&["bit.ly", "github.io"]);
    let kfl_path = dir.write("ok.kfl", &set);
    for kind in ["shorteners", "hosting"] {
        assert_eq!(validate_list_file(kind, &kfl_path), Ok(()), "{kind}");
    }
    let cut = dir.write("cut.kfl", &set[..set.len() - 1]);
    let err = validate_list_file("hosting", &cut).unwrap_err().message;
    assert!(err.starts_with("invalid list"), "{err}");
    let kps = dir.write("ok.kps", b"KPS1\nco.uk\ncom\nuk\n");
    assert_eq!(validate_list_file("psl", &kps), Ok(()));
    let bad = dir.write("bad.kps", b"KPS1\nco.uk\n.com\n");
    let err = validate_list_file("psl", &bad).unwrap_err().message;
    assert!(err.starts_with("invalid list"), "{err}");
    // A KPS1 file is not a KFL2 set, and the other way round.
    assert!(validate_list_file("shorteners", &kps).is_err());
    assert!(validate_list_file("psl", &kfl_path).is_err());
    assert_eq!(
        validate_list_file("psl", "relative.kps").unwrap_err(),
        "list path must be absolute"
    );
}

#[test]
fn stalkerware_list_file_is_a_hash_list() {
    let dir = TempDir::new("validate-stalkerware");
    let good = khs(&[b"fabricated sample one", b"fabricated sample two"]);
    let path = dir.write("ok.khs", &good);
    assert_eq!(validate_list_file("stalkerware", &path), Ok(()));
    let cut = dir.write("cut.khs", &good[..good.len() - 1]);
    let err = validate_list_file("stalkerware", &cut).unwrap_err().message;
    assert!(err.starts_with("invalid list"), "{err}");
    let kfl_path = dir.write("ok.kfl", &kfl(&["ads.example.com"]));
    assert!(validate_list_file("stalkerware", &kfl_path).is_err());
}

#[test]
fn validate_list_file_checks_khs_and_arguments() {
    let dir = TempDir::new("validate-khs");
    let good = khs(&[b"fabricated sample one", b"fabricated sample two"]);
    let path = dir.write("ok.khs", &good);
    assert_eq!(validate_list_file("hashes", &path), Ok(()));
    let cut = dir.write("cut.khs", &good[..good.len() - 1]);
    let err = validate_list_file("hashes", &cut).unwrap_err().message;
    assert!(err.starts_with("invalid list"), "{err}");
    // A KHS1 file is not a KFL2 list, and the other way round.
    assert!(validate_list_file("ads", &path).is_err());
    let kfl_path = dir.write("ok.kfl", &kfl(&["ads.example.com"]));
    assert!(validate_list_file("hashes", &kfl_path).is_err());

    assert_eq!(
        validate_list_file("porn", &path).unwrap_err(),
        "unknown list kind"
    );
    assert_eq!(
        validate_list_file("ads", "relative.kfl").unwrap_err(),
        "list path must be absolute"
    );
    let missing = dir.0.join("missing.kfl");
    let err = validate_list_file("ads", missing.to_str().expect("utf-8"))
        .unwrap_err()
        .message;
    assert!(err.starts_with("cannot read list"), "{err}");
}

// ---------------------------------------------------------------------------
// App scan contexts
// ---------------------------------------------------------------------------

/// The scan registry is global and holds at most four contexts: every test that opens one runs
/// under this lock, so `fifth_context_is_refused` sees only its own.
fn scan_lock() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    LOCK.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn sha_of(bytes: &[u8]) -> [u8; 32] {
    korin_core::hashset::sha256_reader(bytes).expect("in-memory read")
}

/// `(dir, path of an APK whose DEX holds the fabricated tracker, its bytes)`.
fn tracker_apk(tag: &str) -> (TempDir, String, Vec<u8>) {
    let dir = TempDir::new(tag);
    let bytes = apk::apk_with_dex(&dex::build_dex(&[apk::FAKE_TYPE, "Lcom/example/Main;"]));
    let path = dir.write("base.apk", &bytes);
    (dir, path, bytes)
}

#[test]
fn scan_open_rejects_bad_license() {
    let _g = scan_lock();
    let mit = apk::trackers_json().replace("Apache-2.0", "MIT");
    assert_eq!(
        scan_open(&mit, None).unwrap_err(),
        r#"invalid trackers: unexpected license "MIT""#
    );
    assert_eq!(
        scan_open("not json", None).unwrap_err(),
        "invalid trackers: invalid tracker JSON: expected ident at line 1 column 2"
    );
    // The detail is cut at 200 characters (it may quote the input).
    let long_id = apk::trackers_json().replace("\"fake\"", &format!("\"{}\"", "X".repeat(1000)));
    let err = scan_open(&long_id, None).unwrap_err().message;
    assert!(err.starts_with("invalid trackers: invalid id"), "{err}");
    assert_eq!(err.chars().count(), "invalid trackers: ".len() + 200);
    let big = format!(
        "{}{}",
        apk::trackers_json(),
        " ".repeat(MAX_TRACKERS_JSON_BYTES)
    );
    assert_eq!(
        scan_open(&big, None).unwrap_err(),
        "trackersJson larger than 1 MiB"
    );
    assert_eq!(MAX_TRACKERS_JSON_BYTES, 1024 * 1024);
}

/// The budget of the app tests: the whole of the defaults.
const BUDGET_MS: i64 = 90_000;
const DEX_BUDGET: i64 = 512 << 20;

#[test]
fn scan_open_without_hashes_reports_hashes_false() {
    let _g = scan_lock();
    let (_dir, path, _) = tracker_apk("scan-nohash");
    let id = scan_open(&apk::trackers_json(), None).expect("open");
    assert!(id > 0);
    let v: serde_json::Value =
        serde_json::from_str(&hash_app(id, &[&path], BUDGET_MS).expect("hash")).expect("json");
    assert_eq!(v["hashes"], false);
    assert_eq!(v["files"][0]["known"], false);
    scan_close(id).expect("close");
}

/// `nativeHashApp` hashes only: its JSON has no tracker field at all.
#[test]
fn hash_app_json_has_no_tracker_fields() {
    let _g = scan_lock();
    let (dir, path, bytes) = tracker_apk("hash-shape");
    let split = dir.write(
        "split.apk",
        &apk::stored_zip(&[("res/raw/x", b"fabricated")]),
    );
    let missing = dir.0.join("gone.apk").to_str().expect("utf-8").to_owned();
    let hashes = dir.write("h.khs", &khs(&[&bytes]));
    let id = scan_open(&apk::trackers_json(), Some(&hashes)).expect("open");
    let json = hash_app(id, &[&path, &split, &missing], BUDGET_MS).expect("hash");
    let split_bytes = std::fs::read(&split).expect("split");
    assert_eq!(
        json,
        format!(
            r#"{{"hashes":true,"files":[{{"sha256":"{}","size":{},"known":true,"issue":null}},{{"sha256":"{}","size":{},"known":false,"issue":null}},{{"sha256":null,"size":0,"known":false,"issue":"unreadable"}}]}}"#,
            hex::encode(sha_of(&bytes)),
            bytes.len(),
            hex::encode(sha_of(&split_bytes)),
            split_bytes.len(),
        )
    );
    assert!(!json.contains("tracker"), "{json}");
    scan_close(id).expect("close");
}

#[test]
fn hash_app_rejects_budget_out_of_range() {
    let _g = scan_lock();
    let (_dir, path, _) = tracker_apk("hash-budget");
    let id = scan_open(&apk::trackers_json(), None).expect("open");
    assert_eq!(MAX_BUDGET_MS, 600_000);
    for bad in [0, -1, MAX_BUDGET_MS + 1, i64::MIN, i64::MAX] {
        assert_eq!(
            hash_app(id, &[&path], bad).unwrap_err(),
            "budget out of range",
            "{bad}"
        );
    }
    for good in [1, MAX_BUDGET_MS] {
        assert!(hash_app(id, &[&path], good).is_ok(), "{good}");
    }
    // The budget is checked before the handle.
    assert_eq!(hash_app(0, &[&path], 0).unwrap_err(), "budget out of range");
    scan_close(id).expect("close");
}

#[test]
fn hash_app_rejects_65_paths() {
    let _g = scan_lock();
    let (_dir, path, _) = tracker_apk("hash-65");
    let id = scan_open(&apk::trackers_json(), None).expect("open");
    assert_eq!(MAX_SCAN_PATHS, 64);
    let many = vec![path.as_str(); MAX_SCAN_PATHS + 1];
    assert_eq!(
        hash_app(id, &many, BUDGET_MS).unwrap_err(),
        "need 1 to 64 paths"
    );
    let none: [&str; 0] = [];
    assert_eq!(
        hash_app(id, &none, BUDGET_MS).unwrap_err(),
        "need 1 to 64 paths"
    );
    let v: serde_json::Value =
        serde_json::from_str(&hash_app(id, &many[..64], BUDGET_MS).expect("64 paths"))
            .expect("json");
    assert_eq!(v["files"].as_array().expect("files").len(), 64);
    // The count is checked before the budget and the handle.
    assert_eq!(hash_app(0, &many, 0).unwrap_err(), "need 1 to 64 paths");
    scan_close(id).expect("close");
}

#[test]
fn hash_app_rejects_relative_path() {
    let _g = scan_lock();
    let (_dir, path, _) = tracker_apk("hash-rel");
    let id = scan_open(&apk::trackers_json(), None).expect("open");
    for bad in ["base.apk", "", "./base.apk"] {
        assert_eq!(
            hash_app(id, &[path.as_str(), bad], BUDGET_MS).unwrap_err(),
            "path must be absolute",
            "{bad:?}"
        );
    }
    let long = format!("/{}", "a".repeat(MAX_PATH_BYTES));
    assert_eq!(
        hash_app(id, &[path.as_str(), &long], BUDGET_MS).unwrap_err(),
        "path too long"
    );
    let longest = format!("/{}", "a".repeat(MAX_PATH_BYTES - 1));
    assert!(hash_app(id, &[longest.as_str()], BUDGET_MS).is_ok());
    // Paths are checked before the budget and the handle.
    assert_eq!(
        hash_app(0, &["rel"], 0).unwrap_err(),
        "path must be absolute"
    );
    scan_close(id).expect("close");
}

#[test]
fn scan_app_unknown_handle_throws() {
    let _g = scan_lock();
    let (_dir, path, _) = tracker_apk("scan-unknown");
    let file = std::fs::File::open(&path).expect("open");
    for id in [0, -1, i64::MIN, i64::MAX] {
        assert_eq!(
            hash_app(id, &[&path], BUDGET_MS).unwrap_err(),
            "unknown scan handle"
        );
        assert_eq!(
            analyze_app_fds(id, &[file.as_fd()], BUDGET_MS, DEX_BUDGET).unwrap_err(),
            "unknown scan handle"
        );
        assert_eq!(
            match_hashes(id, &[[0u8; 32]]).unwrap_err(),
            "unknown scan handle"
        );
        assert_eq!(scan_close(id).unwrap_err(), "unknown scan handle");
    }
    // A closed context is no longer usable.
    let id = scan_open(&apk::trackers_json(), None).expect("open");
    scan_close(id).expect("close");
    assert_eq!(
        hash_app(id, &[&path], BUDGET_MS).unwrap_err(),
        "unknown scan handle"
    );
    assert_eq!(
        analyze_app_fds(id, &[file.as_fd()], BUDGET_MS, DEX_BUDGET).unwrap_err(),
        "unknown scan handle"
    );
    assert_eq!(
        match_hashes(id, &[[0u8; 32]]).unwrap_err(),
        "unknown scan handle"
    );
}

#[test]
fn analyze_app_fds_rejects_65_fds() {
    let _g = scan_lock();
    let (_dir, path, _) = tracker_apk("fds-65");
    let file = std::fs::File::open(&path).expect("open");
    let id = scan_open(&apk::trackers_json(), None).expect("open");
    assert_eq!(MAX_APP_FDS, 64);
    let many: Vec<BorrowedFd<'_>> = vec![file.as_fd(); MAX_APP_FDS + 1];
    assert_eq!(
        analyze_app_fds(id, &many, BUDGET_MS, DEX_BUDGET).unwrap_err(),
        "need 1 to 64 fds"
    );
    assert_eq!(
        analyze_app_fds(id, &[], BUDGET_MS, DEX_BUDGET).unwrap_err(),
        "need 1 to 64 fds"
    );
    assert_eq!(check_raw_fds(&[3; 65]).unwrap_err(), "need 1 to 64 fds");
    assert_eq!(check_raw_fds(&[]).unwrap_err(), "need 1 to 64 fds");
    // 64 copies of one descriptor: 64 readers, each reading the APK from its start.
    let reply = analyze_app_fds(id, &many[..64], BUDGET_MS, DEX_BUDGET).expect("64 fds");
    let Ok(Reply::App(r)) = parse_reply(&reply, ReplyKind::App) else {
        panic!("{}", String::from_utf8_lossy(&reply));
    };
    assert_eq!(r.trackers, vec!["fake"]);
    assert!(r.issues.is_empty(), "{r:?}");
    // The count is checked before the budgets and the handle.
    assert_eq!(
        analyze_app_fds(0, &many, 0, -1).unwrap_err(),
        "need 1 to 64 fds"
    );
    scan_close(id).expect("close");
}

#[test]
fn analyze_app_fds_rejects_negative_fd() {
    for bad in [&[-1][..], &[3, -1], &[i32::MIN], &[0, 1, 2, -7]] {
        assert_eq!(check_raw_fds(bad).unwrap_err(), "invalid fd", "{bad:?}");
    }
    // Zero is a descriptor like any other.
    assert_eq!(check_raw_fds(&[0, 1, 2, i32::MAX]), Ok(()));
    // The count first.
    assert_eq!(check_raw_fds(&[-1; 65]).unwrap_err(), "need 1 to 64 fds");
}

#[test]
fn analyze_app_fds_rejects_budgets_out_of_range() {
    let _g = scan_lock();
    let (_dir, path, _) = tracker_apk("fds-budget");
    let file = std::fs::File::open(&path).expect("open");
    let id = scan_open(&apk::trackers_json(), None).expect("open");
    let fds = [file.as_fd()];
    for bad in [0, -1, MAX_BUDGET_MS + 1, i64::MIN, i64::MAX] {
        assert_eq!(
            analyze_app_fds(id, &fds, bad, DEX_BUDGET).unwrap_err(),
            "budget out of range"
        );
    }
    assert_eq!(MAX_DEX_BUDGET_BYTES, 512 << 20);
    for bad in [-1, MAX_DEX_BUDGET_BYTES + 1, i64::MIN, i64::MAX] {
        assert_eq!(
            analyze_app_fds(id, &fds, BUDGET_MS, bad).unwrap_err(),
            "dex budget out of range"
        );
    }
    // A DEX budget of 0 is valid: nothing is left to read.
    let reply = analyze_app_fds(id, &fds, BUDGET_MS, 0).expect("zero dex budget");
    let Ok(Reply::App(r)) = parse_reply(&reply, ReplyKind::App) else {
        panic!("{}", String::from_utf8_lossy(&reply));
    };
    assert!(r.trackers.is_empty());
    assert_eq!(r.issues, vec!["dex_too_large"]);
    assert_eq!(r.dex_bytes, 1, "the probe byte");
    // One millisecond is valid too, whatever a loaded machine has time for.
    analyze_app_fds(id, &fds, 1, 0).expect("the least time budget");
    // Budgets are checked before the handle.
    assert_eq!(
        analyze_app_fds(0, &fds, BUDGET_MS, -1).unwrap_err(),
        "dex budget out of range"
    );
    scan_close(id).expect("close");
}

/// The tracker step's reply over descriptors validates, says what was
/// found, and `parse_analysis` gives it back unchanged (it is canonical).
#[test]
fn analyze_app_fds_reply_parses() {
    let _g = scan_lock();
    let (dir, path, _) = tracker_apk("fds-reply");
    let dex_len = dex::build_dex(&[apk::FAKE_TYPE, "Lcom/example/Main;"]).len() as u64;
    let split = dir.write(
        "split.apk",
        &apk::stored_zip(&[("res/raw/x", b"fabricated")]),
    );
    let (base, split) = (
        std::fs::File::open(&path).expect("base"),
        std::fs::File::open(&split).expect("split"),
    );
    let id = scan_open(&apk::trackers_json(), None).expect("open");
    let reply = analyze_app_fds(id, &[base.as_fd(), split.as_fd()], BUDGET_MS, DEX_BUDGET)
        .expect("analyze");
    let text = String::from_utf8(reply.clone()).expect("utf-8");
    assert_eq!(
        text,
        format!(
            r#"{{"v":1,"kind":"app","analyzer":6,"trackers":["fake"],"issues":[],"dex_bytes":{dex_len}}}"#
        )
    );
    assert_eq!(
        parse_reply(&reply, ReplyKind::App),
        Ok(Reply::App(AppReply {
            trackers: vec!["fake".into()],
            issues: vec![],
            dex_bytes: dex_len,
        }))
    );
    assert_eq!(parse_analysis(&reply, "app"), Ok(text));
    // A descriptor that is not a regular file (a pipe) is unreadable; the others are still analysed.
    let (pipe, _writer) = std::io::pipe().expect("pipe");
    let reply =
        analyze_app_fds(id, &[pipe.as_fd(), base.as_fd()], BUDGET_MS, DEX_BUDGET).expect("analyze");
    let Ok(Reply::App(r)) = parse_reply(&reply, ReplyKind::App) else {
        panic!("{}", String::from_utf8_lossy(&reply));
    };
    assert_eq!(r.trackers, vec!["fake"]);
    assert_eq!(r.issues, vec!["unreadable"]);
    scan_close(id).expect("close");
}

/// [S3] Without the `test-hooks` feature, an APK with the crash hook's entry
/// is analysed like any other. Compiled out under `--all-features`; it runs
/// in the plain `cargo test` of the local gate and of CI (core.yml).
#[cfg(not(feature = "test-hooks"))]
#[test]
fn test_hooks_absent_without_feature() {
    let _g = scan_lock();
    let dir = TempDir::new("fds-hooks");
    let dex = dex::build_dex(&[apk::FAKE_TYPE]);
    for hook in ["egtkorin-test-hook-crash", "egtkorin-test-hook-hang"] {
        let path = dir.write(
            &format!("{hook}.apk"),
            &apk::stored_zip(&[(hook, b"fabricated"), ("classes.dex", &dex)]),
        );
        let file = std::fs::File::open(&path).expect("open");
        let id = scan_open(&apk::trackers_json(), None).expect("open");
        let reply = analyze_app_fds(id, &[file.as_fd()], BUDGET_MS, DEX_BUDGET).expect("analyze");
        scan_close(id).expect("close");
        let Ok(Reply::App(r)) = parse_reply(&reply, ReplyKind::App) else {
            panic!("{}", String::from_utf8_lossy(&reply));
        };
        assert_eq!(r.trackers, vec!["fake"], "{hook}");
        assert!(r.issues.is_empty(), "{hook}: {r:?}");
    }
}

#[test]
fn analyzer_version_getter_equals_const() {
    assert_eq!(i64::from(analyzer_version()), i64::from(ANALYZER_VERSION));
    assert_eq!(PROTOCOL_VERSION, 1);
    assert_eq!(ANALYZER_VERSION, 6);
}

// ---------------------------------------------------------------------------
// The analyzer's reply (`parse_reply`, `nativeParseAnalysis`)
// ---------------------------------------------------------------------------

/// A valid app reply with `fields` replaced or added (JSON fragments).
fn app_reply(fields: &[(&str, &str)]) -> Vec<u8> {
    let mut all: Vec<(String, String)> = [
        ("v", "1"),
        ("kind", r#""app""#),
        ("analyzer", "6"),
        ("trackers", r#"["fake","other-2"]"#),
        ("issues", r#"["not_zip"]"#),
        ("dex_bytes", "10"),
    ]
    .iter()
    .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
    .collect();
    for (k, v) in fields {
        match all.iter_mut().find(|(name, _)| name == k) {
            Some(slot) => slot.1 = (*v).to_owned(),
            None => all.push(((*k).to_owned(), (*v).to_owned())),
        }
    }
    let body: Vec<String> = all.iter().map(|(k, v)| format!(r#""{k}":{v}"#)).collect();
    format!("{{{}}}", body.join(",")).into_bytes()
}

fn parse_err(bytes: &[u8]) -> String {
    parse_reply(bytes, ReplyKind::App)
        .expect_err("refused")
        .to_string()
}

#[test]
fn parse_accepts_a_valid_reply() {
    let r = parse_reply(&app_reply(&[]), ReplyKind::App).expect("valid");
    assert_eq!(
        r,
        Reply::App(AppReply {
            trackers: vec!["fake".into(), "other-2".into()],
            issues: vec!["not_zip".into()],
            dex_bytes: 10,
        })
    );
    // Canonical: whitespace and field order are not kept.
    let spaced = br#" { "dex_bytes" : 10 , "issues":["not_zip"], "trackers":["fake","other-2"],
        "analyzer":6, "kind":"app", "v":1 } "#;
    assert_eq!(
        parse_analysis(spaced, "app"),
        Ok(String::from_utf8(app_reply(&[])).expect("utf-8"))
    );
    assert_eq!(r.to_json().into_bytes(), app_reply(&[]));
}

#[test]
fn parse_rejects_unknown_field() {
    let e = parse_err(&app_reply(&[("verdict", r#""clean""#)]));
    assert!(
        e.starts_with("invalid reply JSON: unknown field `verdict`"),
        "{e}"
    );
    // A missing field, a repeated one, a wrong type.
    let e = parse_err(br#"{"v":1,"kind":"app","analyzer":6,"trackers":[],"issues":[]}"#);
    assert!(e.contains("missing field `dex_bytes`"), "{e}");
    let mut twice = app_reply(&[]);
    twice.pop();
    twice.extend_from_slice(br#","v":1}"#);
    let e = parse_err(&twice);
    assert!(e.contains("duplicate field `v`"), "{e}");
    for (k, v) in [
        ("dex_bytes", "-1"),
        ("dex_bytes", "1.5"),
        ("v", r#""1""#),
        ("trackers", r#""fake""#),
        ("trackers", "[1]"),
        ("issues", "null"),
    ] {
        let e = parse_err(&app_reply(&[(k, v)]));
        assert!(e.starts_with("invalid reply JSON: "), "{k}={v}: {e}");
    }
    for bad in [&b""[..], b"null", b"[]", b"{", b"\xff", b"{} {}"] {
        let e = parse_err(bad);
        assert!(e.starts_with("invalid reply JSON: "), "{bad:?}: {e}");
    }
}

#[test]
fn parse_rejects_wrong_kind() {
    assert_eq!(
        parse_reply(&app_reply(&[]), ReplyKind::File),
        Err(ReplyError::WrongKind)
    );
    assert_eq!(
        parse_err(&app_reply(&[("kind", r#""file""#)])),
        "wrong reply kind"
    );
    let e = parse_err(&app_reply(&[("kind", r#""apk""#)]));
    assert!(e.starts_with("invalid reply JSON: unknown variant"), "{e}");
    // An app reply that says it is a file is not a file reply: its fields are the app's.
    let e = parse_reply(&app_reply(&[("kind", r#""file""#)]), ReplyKind::File)
        .expect_err("refused")
        .to_string();
    assert!(
        e.starts_with("invalid reply JSON: unknown field `trackers`"),
        "{e}"
    );
    // A file reply where an app reply is expected.
    assert_eq!(
        parse_reply(&file_reply(&[]), ReplyKind::App),
        Err(ReplyError::WrongKind)
    );
    assert_eq!(
        parse_analysis(&app_reply(&[]), "file").unwrap_err(),
        "wrong reply kind"
    );
    for kind in ["", "App", "apps", &"a".repeat(100)] {
        assert_eq!(
            parse_analysis(&app_reply(&[]), kind).unwrap_err(),
            "unknown reply kind",
            "{kind:?}"
        );
    }
}

#[test]
fn parse_rejects_wrong_analyzer_version() {
    // "1": a reply of the analyzer before Task 29 (Rust audit I2); "2": one
    // before the final wave's fail-closed rules (engine audit F1–F4); "3":
    // one before the floor for a read of 0 bytes (the app's `read_empty`);
    // "4": one that took a disk image for a file read whole;
    // "5": one with no pages and no formats of pictures, video, sound and fonts.
    for v in ["0", "1", "2", "3", "4", "5", "7", "4294967295"] {
        assert_eq!(
            parse_err(&app_reply(&[("analyzer", v)])),
            "analyzer version mismatch"
        );
    }
    for v in ["0", "2", "4294967295"] {
        assert_eq!(
            parse_err(&app_reply(&[("v", v)])),
            "unsupported protocol version"
        );
    }
}

/// Over 256 KiB is refused from the length alone (`check_reply_len` is what
/// the JNI layer applies to the array length before copying anything).
#[test]
fn parse_rejects_over_256k_before_copy() {
    assert_eq!(MAX_REPLY_BYTES, 256 * 1024);
    assert_eq!(check_reply_len(MAX_REPLY_BYTES), Ok(()));
    assert_eq!(
        check_reply_len(MAX_REPLY_BYTES + 1).unwrap_err(),
        "reply too large"
    );
    assert_eq!(check_reply_len(usize::MAX).unwrap_err(), "reply too large");
    assert_eq!(
        korin_core::scan::reply::check_reply_len(MAX_REPLY_BYTES + 1),
        Err(ReplyError::TooLarge)
    );
    // A valid reply padded with spaces: at the cap it validates, one byte more it does not.
    let mut padded = app_reply(&[]);
    padded.resize(MAX_REPLY_BYTES, b' ');
    assert!(parse_reply(&padded, ReplyKind::App).is_ok());
    assert!(parse_analysis(&padded, "app").is_ok());
    padded.push(b' ');
    assert_eq!(parse_err(&padded), "reply too large");
    assert_eq!(
        parse_analysis(&padded, "app").unwrap_err(),
        "reply too large"
    );
    // Before the kind, too.
    assert_eq!(parse_analysis(&padded, "?").unwrap_err(), "reply too large");
}

#[test]
fn parse_rejects_duplicate_tracker() {
    assert_eq!(
        parse_err(&app_reply(&[("trackers", r#"["fake","other","fake"]"#)])),
        "duplicate tracker"
    );
    assert_eq!(
        parse_err(&app_reply(&[("issues", r#"["ratio","not_zip","ratio"]"#)])),
        "duplicate issue"
    );
}

#[test]
fn parse_rejects_bad_tracker_ids_and_issue_codes() {
    let longest = format!(r#"["{}"]"#, "a".repeat(64));
    assert!(parse_reply(&app_reply(&[("trackers", &longest)]), ReplyKind::App).is_ok());
    let too_long = format!(r#"["{}"]"#, "a".repeat(65));
    for ids in [
        r#"[""]"#,
        r#"["Fake"]"#,
        r#"["fa ke"]"#,
        r#"["fake_sdk"]"#,
        r#"["fake\u0000"]"#,
        r#"["fakë"]"#,
        too_long.as_str(),
    ] {
        assert_eq!(
            parse_err(&app_reply(&[("trackers", ids)])),
            "invalid tracker id",
            "{ids}"
        );
    }
    for codes in [
        r#"["pending"]"#,
        r#"["NOT_ZIP"]"#,
        r#"[""]"#,
        r#"["probe_net_open"]"#,
    ] {
        assert_eq!(
            parse_err(&app_reply(&[("issues", codes)])),
            "unknown issue code",
            "{codes}"
        );
    }
    // Every code of `ScanIssue` is accepted, all at once.
    let all = r#"["unreadable","too_large","not_zip","zip_limit","ambiguous","dex_invalid","dex_too_large","ratio","time_limit"]"#;
    assert!(parse_reply(&app_reply(&[("issues", all)]), ReplyKind::App).is_ok());
}

#[test]
fn parse_bounds_list_lengths_and_dex_bytes() {
    let ids = |n: usize| {
        let v: Vec<String> = (0..n).map(|i| format!(r#""t{i}""#)).collect();
        format!("[{}]", v.join(","))
    };
    assert!(parse_reply(&app_reply(&[("trackers", &ids(256))]), ReplyKind::App).is_ok());
    let e = parse_err(&app_reply(&[("trackers", &ids(257))]));
    assert!(e.contains("more than 256 elements"), "{e}");
    let codes: Vec<&str> = std::iter::repeat_n(r#""ratio""#, 17).collect();
    let e = parse_err(&app_reply(&[("issues", &format!("[{}]", codes.join(",")))]));
    assert!(e.contains("more than 16 elements"), "{e}");
    let most = (512u64 << 20) + 1;
    assert!(
        parse_reply(
            &app_reply(&[("dex_bytes", &most.to_string())]),
            ReplyKind::App
        )
        .is_ok()
    );
    assert_eq!(
        parse_err(&app_reply(&[("dex_bytes", &(most + 1).to_string())])),
        "dex_bytes out of range"
    );
}

#[test]
fn scan_close_twice_is_ok() {
    let _g = scan_lock();
    let id = scan_open(&apk::trackers_json(), None).expect("open");
    assert_eq!(scan_close(id), Ok(()));
    assert_eq!(scan_close(id), Ok(()));
    // Ids are never reused.
    let next = scan_open(&apk::trackers_json(), None).expect("open");
    assert!(next > id);
    scan_close(next).expect("close");
}

#[test]
fn fifth_context_is_refused() {
    let _g = scan_lock();
    assert_eq!(MAX_SCAN_CONTEXTS, 4);
    let ids: Vec<i64> = (0..MAX_SCAN_CONTEXTS)
        .map(|_| scan_open(&apk::trackers_json(), None).expect("open"))
        .collect();
    assert_eq!(
        scan_open(&apk::trackers_json(), None).unwrap_err(),
        "too many scan contexts"
    );
    // Closing one frees a slot.
    scan_close(ids[0]).expect("close");
    let again = scan_open(&apk::trackers_json(), None).expect("open after close");
    for id in ids.iter().skip(1).chain([&again]) {
        scan_close(*id).expect("close");
    }
}

#[test]
fn match_hashes_order_and_values() {
    let _g = scan_lock();
    let dir = TempDir::new("match");
    let hashes = dir.write("h.khs", &khs(&[b"fabricated one", b"fabricated two"]));
    let id = scan_open(&apk::trackers_json(), Some(&hashes)).expect("open");
    let one = sha_of(b"fabricated one");
    let two = sha_of(b"fabricated two");
    let other = sha_of(b"fabricated other");
    assert_eq!(
        match_hashes(id, &[other, two, one, other]),
        Ok(vec![false, true, true, false])
    );
    let empty: [[u8; 32]; 0] = [];
    assert_eq!(match_hashes(id, &empty), Ok(vec![]));
    scan_close(id).expect("close");
}

#[test]
fn match_hashes_rejects_31_byte_hash() {
    let _g = scan_lock();
    let dir = TempDir::new("match-31");
    let hashes = dir.write("h.khs", &khs(&[b"fabricated one"]));
    let id = scan_open(&apk::trackers_json(), Some(&hashes)).expect("open");
    let good = sha_of(b"fabricated one").to_vec();
    for bad in [vec![0u8; 31], vec![0u8; 33], Vec::new()] {
        assert_eq!(
            match_hashes(id, &[good.clone(), bad]).unwrap_err(),
            "hash must be 32 bytes"
        );
    }
    assert_eq!(MAX_MATCH_HASHES, 200_000);
    let too_many = vec![[0u8; 32]; MAX_MATCH_HASHES + 1];
    assert_eq!(match_hashes(id, &too_many).unwrap_err(), "too many hashes");
    let most = vec![[0u8; 32]; MAX_MATCH_HASHES];
    assert_eq!(
        match_hashes(id, &most).expect("200 000").len(),
        MAX_MATCH_HASHES
    );
    scan_close(id).expect("close");
}

#[test]
fn match_hashes_without_list_throws() {
    let _g = scan_lock();
    let id = scan_open(&apk::trackers_json(), None).expect("open");
    assert_eq!(
        match_hashes(id, &[[0u8; 32]]).unwrap_err(),
        "scan has no hash list"
    );
    scan_close(id).expect("close");
}

#[test]
fn scan_open_hash_list_errors() {
    let _g = scan_lock();
    let dir = TempDir::new("scan-open-khs");
    let good = khs(&[b"fabricated one"]);
    let cut = dir.write("cut.khs", &good[..good.len() - 1]);
    let err = scan_open(&apk::trackers_json(), Some(&cut))
        .unwrap_err()
        .message;
    assert!(err.starts_with("invalid list"), "{err}");
    assert_eq!(
        scan_open(&apk::trackers_json(), Some("rel.khs")).unwrap_err(),
        "list path must be absolute"
    );
    let missing = dir.0.join("missing.khs");
    let err = scan_open(
        &apk::trackers_json(),
        Some(missing.to_str().expect("utf-8")),
    )
    .unwrap_err()
    .message;
    assert!(err.starts_with("cannot read list"), "{err}");
}

#[test]
fn check_list_file_at_matches_check_list_file() {
    let dir = TempDir::new("list-at");
    let multi: Vec<u8> = (0..200_003u32).map(|i| (i % 251) as u8).collect();
    let multi_sha = hex::encode(sha_of(&multi));
    let cases: Vec<(String, i64, Vec<u8>)> = vec![
        (SHA_ABC.into(), 3, b"abc".to_vec()),
        (SHA_ABC.into(), 3, b"abd".to_vec()),
        (SHA_ABC.into(), 4, b"abc".to_vec()),
        (SHA_ABC.into(), 2, b"abc".to_vec()),
        (SHA_ABC.into(), 0, Vec::new()),
        (SHA_ABC.to_uppercase(), 3, b"abc".to_vec()),
        ("abc".into(), 3, b"abc".to_vec()),
        (
            SHA_ABC.into(),
            i64::try_from(MAX_LIST_BYTES).expect("cap") + 1,
            b"abc".to_vec(),
        ),
        (SHA_ABC.into(), i64::MAX, b"abc".to_vec()),
        (multi_sha.clone(), 200_003, multi.clone()),
        (multi_sha, 200_003, {
            let mut t = multi.clone();
            t[65_536] ^= 1;
            t
        }),
    ];
    for (i, (sha, size, bytes)) in cases.iter().enumerate() {
        let path = dir.write(&format!("{i}.bin"), bytes);
        let expected = check_list_file(sha, size.cast_unsigned(), bytes);
        assert_eq!(check_list_path(sha, *size, &path), expected, "case {i}");
    }
    // Negative sizes: the same message as `nativeCheckListFile` (from `check_list_size`).
    let abc = dir.write("abc", b"abc");
    for size in [-1, i64::MIN] {
        assert_eq!(
            check_list_path(SHA_ABC, size, &abc).unwrap_err(),
            check_list_size(size, 3).unwrap_err()
        );
    }
    // A malformed hash is reported before the size, as in `nativeCheckListFile`.
    assert_eq!(
        check_list_path("ABC", -1, &abc).unwrap_err(),
        "sha256 must be 64 lowercase hex characters"
    );
    // Path errors.
    assert_eq!(
        check_list_path(SHA_ABC, 3, "abc").unwrap_err(),
        "list path must be absolute"
    );
    let long = format!("/{}", "a".repeat(MAX_PATH_BYTES));
    assert_eq!(
        check_list_path(SHA_ABC, 3, &long).unwrap_err(),
        "list path too long"
    );
    let missing = dir.0.join("missing");
    let err = check_list_path(SHA_ABC, 3, missing.to_str().expect("utf-8"))
        .unwrap_err()
        .message;
    assert!(err.starts_with("cannot read list"), "{err}");
    let err = check_list_path(SHA_ABC, 3, dir.0.to_str().expect("utf-8"))
        .unwrap_err()
        .message;
    assert!(err.starts_with("cannot read list"), "{err}");
}

// ---------------------------------------------------------------------------
// Error kinds (spec 5b §6): every documented message has a stable kind
// ---------------------------------------------------------------------------

#[test]
fn error_kind_codes_are_stable() {
    use korin_jni::api::ErrorKind;
    let all = [
        (ErrorKind::Io, "io"),
        (ErrorKind::Content, "content"),
        (ErrorKind::Limit, "limit"),
        (ErrorKind::Memory, "memory"),
        (ErrorKind::Argument, "argument"),
        (ErrorKind::Internal, "internal"),
    ];
    for (kind, code) in all {
        assert_eq!(kind.code(), code);
    }
}

/// One call per message documented in `api` (and `docs/formats.md`, «Errores»), with the kind Kotlin
/// decides by and the text, which does not change. `CsvHashError` (Task 7c) is not here: it is only
/// `korin lists build`'s and never crosses JNI [7c-N6]. The messages only `lib.rs` produces (`null
/// argument`, `wrong element type`, `invalid tun fd`, JNI errors, a panic) are checked over JNI in
/// `tests/jvm.rs`.
#[test]
fn every_api_error_has_its_kind() {
    use ErrorKind::{Argument, Content, Io, Limit};
    use korin_jni::api::{ApiError, ErrorKind, check_declared_list_size};

    let _g = scan_lock();
    let dir = TempDir::new("kinds");
    let m = manifest_json();
    let (public, sig) = signed(&m);
    let mut bad_sig = sig;
    bad_sig[0] ^= 1;
    let not_json = b"not json".to_vec();
    let (public_nj, sig_nj) = signed(&not_json);
    let bad_rule = br#"{"format":2,"generated_at":"2026-12-04T00:00:00Z","lists":[]}"#.to_vec();
    let (public_rule, sig_rule) = signed(&bad_rule);
    let weak_key = format!("01{}", "00".repeat(31));
    struct Fails;
    impl std::io::Read for Fails {
        fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
            Err(std::io::Error::other("boom"))
        }
    }

    let ads = dir.write("ads.kfl", &kfl(&["ads.example.com"]));
    let good_khs = khs(&[b"fabricated one"]);
    let hashes = dir.write("h.khs", &good_khs);
    let cut_kfl = dir.write("cut.kfl", &kfl(&["ads.example.com"])[..20]);
    let cut_khs = dir.write("cut.khs", &good_khs[..good_khs.len() - 1]);
    let missing = dir.0.join("missing").to_str().expect("utf-8").to_owned();
    let not_file = dir.0.to_str().expect("utf-8").to_owned();
    let long_path = format!("/{}", "a".repeat(MAX_PATH_BYTES));
    let huge = dir.0.join("huge.bin");
    std::fs::File::create(&huge)
        .and_then(|f| f.set_len(MAX_LIST_BYTES + 1))
        .expect("sparse file");
    let huge = huge.to_str().expect("utf-8").to_owned();

    let cfg = |f: &dyn Fn(&mut serde_json::Value)| {
        let mut v: serde_json::Value =
            serde_json::from_str(&config_json(Some(&ads), &[])).expect("json");
        f(&mut v);
        v.to_string()
    };
    let big_json = format!("[{}]", " ".repeat(MAX_CONFIG_BYTES));
    let (tun, _peer) = tun_pair();
    let filter = filter_start(OwnedFd::from(tun), &config_json(None, &[])).expect("start");
    let (tun, _peer2) = tun_pair();
    let pass = passthrough_start(OwnedFd::from(tun), r#"["192.0.2.53:53"]"#).expect("pass");
    let stopped = {
        let (tun, _p) = tun_pair();
        let id = filter_start(OwnedFd::from(tun), &config_json(None, &[])).expect("start");
        filter_stop(id).expect("stop");
        id
    };

    let scan = scan_open(&apk::trackers_json(), Some(&hashes)).expect("open");
    let no_list = scan_open(&apk::trackers_json(), None).expect("open");
    let closed = scan_open(&apk::trackers_json(), None).expect("open");
    scan_close(closed).expect("close");
    let full: Vec<i64> = (0..2)
        .map(|_| scan_open(&apk::trackers_json(), None).expect("open"))
        .collect();
    let too_many_contexts = scan_open(&apk::trackers_json(), None);
    for id in full {
        scan_close(id).expect("close");
    }
    let many_trackers = {
        let one = |i: usize| {
            format!(r#"{{"id":"t{i}","name":"T","category":"ads","prefixes":["Lcom/t{i}/"]}}"#)
        };
        let list: Vec<String> = (0..300).map(one).collect();
        format!(
            r#"{{"format":1,"license":"Apache-2.0","trackers":[{}]}}"#,
            list.join(",")
        )
    };
    let paths_65: Vec<String> = (0..=MAX_SCAN_PATHS).map(|i| format!("/p{i}")).collect();
    let file = std::fs::File::open(&ads).expect("open");
    let fds_65: Vec<BorrowedFd<'_>> = (0..=MAX_APP_FDS).map(|_| file.as_fd()).collect();
    let one_fd = [file.as_fd()];

    fn e<T: std::fmt::Debug>(r: Result<T, ApiError>) -> ApiError {
        r.expect_err("an error")
    }
    let table: Vec<(ApiError, ErrorKind, &str)> = vec![
        // Manifest and list checks.
        (e(check_sig_len(63)), Content, "signature must be 64 bytes"),
        (
            e(check_manifest_len(MAX_MANIFEST_BYTES + 1)),
            Limit,
            "manifest larger than 1 MiB",
        ),
        (
            e(check_sha256_hex("abc")),
            Argument,
            "sha256 must be 64 lowercase hex characters",
        ),
        (e(check_list_size(-1, 3)), Argument, "negative size"),
        (e(check_declared_list_size(-1)), Argument, "negative size"),
        (
            e(check_list_size(i64::MAX, 3)),
            Limit,
            "list file larger than 64 MiB",
        ),
        (
            e(check_list_size(4, 3)),
            Content,
            "file size does not match manifest",
        ),
        (
            e(check_list_file(SHA_ABC, 3, b"abd")),
            Content,
            "file hash does not match manifest",
        ),
        (
            e(check_list_file(SHA_ABC, 4, b"abc")),
            Content,
            "file size does not match manifest",
        ),
        (e(check_list_reader(SHA_ABC, 3, Fails)), Io, "read error: "),
        (
            e(verify_manifest(&[] as &[&str], &sig, &m)),
            Limit,
            "need 1 to 8 public keys",
        ),
        (
            e(verify_manifest(&["ab"], &sig, &m)),
            Argument,
            "public key must be 64 lowercase hex characters",
        ),
        (
            e(verify_manifest(&[&weak_key], &sig, &m)),
            Argument,
            "bad public key",
        ),
        (
            e(verify_manifest(&[&public], &bad_sig, &m)),
            Content,
            "bad signature",
        ),
        (
            e(verify_manifest(&[&public_nj], &sig_nj, &not_json)),
            Content,
            "invalid manifest JSON",
        ),
        (
            e(verify_manifest(&[&public_rule], &sig_rule, &bad_rule)),
            Content,
            "invalid manifest: ",
        ),
        // configJson / upstreamJson.
        (
            e(parse_filter_config(&big_json)),
            Limit,
            "configJson larger than 1 MiB",
        ),
        (
            e(parse_filter_config("not json")),
            Content,
            "invalid filter config: ",
        ),
        (
            e(parse_filter_config(&cfg(&|v| {
                v["upstream"] = serde_json::json!(["192.0.2.53:54"])
            }))),
            Content,
            "invalid filter configuration: ",
        ),
        (
            e(parse_filter_config(&cfg(&|v| {
                v["lists"] =
                    serde_json::json!([{"kind": "ads", "path": ads}, {"kind": "ads", "path": ads}]);
            }))),
            Content,
            "more than one list for category",
        ),
        (
            e(parse_filter_config(&cfg(&|v| {
                v["lists"][0]["path"] = "rel.kfl".into()
            }))),
            Argument,
            "invalid filter config: list path must be absolute",
        ),
        (
            e(parse_upstream(&big_json)),
            Limit,
            "upstreamJson larger than 1 MiB",
        ),
        (
            e(parse_upstream("[]")),
            Content,
            "invalid filter configuration: ",
        ),
        // List files loaded as the filter or the scanner would.
        (
            e(validate_list_file("porn", &ads)),
            Argument,
            "unknown list kind",
        ),
        (
            e(validate_list_file("ads", "rel.kfl")),
            Argument,
            "list path must be absolute",
        ),
        (
            e(validate_list_file("ads", &long_path)),
            Argument,
            "list path too long",
        ),
        (
            e(validate_list_file("ads", &missing)),
            Io,
            "cannot read list",
        ),
        (
            e(validate_list_file("hashes", &missing)),
            Io,
            "cannot read list",
        ),
        (e(validate_list_file("ads", &huge)), Limit, "list "),
        (e(validate_list_file("hashes", &huge)), Limit, "list "),
        (
            e(validate_list_file("ads", &cut_kfl)),
            Content,
            "invalid list",
        ),
        (
            e(validate_list_file("hashes", &cut_khs)),
            Content,
            "invalid list",
        ),
        (
            e(check_list_path(SHA_ABC, 3, &missing)),
            Io,
            "cannot read list",
        ),
        (
            e(check_list_path(SHA_ABC, 3, &not_file)),
            Io,
            "cannot read list",
        ),
        (
            e(check_list_path(SHA_ABC, 3, "rel")),
            Argument,
            "list path must be absolute",
        ),
        (
            e(check_list_path(SHA_ABC, 3, &long_path)),
            Argument,
            "list path too long",
        ),
        (
            e(check_list_path(SHA_ABC, 3, &ads)),
            Content,
            "file size does not match manifest",
        ),
        // Filter registry.
        (
            e(filter_status(i64::MAX)),
            Argument,
            "unknown filter handle",
        ),
        (e(filter_stop(0)), Argument, "unknown filter handle"),
        (
            e(filter_poll_events(filter, -1)),
            Argument,
            "max must not be negative",
        ),
        (
            e(filter_update(stopped, &config_json(None, &[]))),
            Argument,
            "filter is stopped",
        ),
        (
            e(filter_update(pass, &config_json(None, &[]))),
            Argument,
            "filter is a pass-through",
        ),
        (
            e(filter_update(filter, "{}")),
            Content,
            "invalid filter config: ",
        ),
        (
            e(filter_update(filter, &config_json(Some(&missing), &[]))),
            Io,
            "cannot read list",
        ),
        (
            e(filter_update(filter, &config_json(Some(&cut_kfl), &[]))),
            Content,
            "invalid list",
        ),
        (
            e(filter_update(filter, &config_json(Some(&huge), &[]))),
            Limit,
            "list ",
        ),
        // Scan contexts.
        (
            e(scan_open(&" ".repeat(MAX_TRACKERS_JSON_BYTES + 1), None)),
            Limit,
            "trackersJson larger than 1 MiB",
        ),
        (e(too_many_contexts), Limit, "too many scan contexts"),
        (
            e(scan_open("not json", None)),
            Content,
            "invalid trackers: ",
        ),
        (
            e(scan_open(&many_trackers, None)),
            Limit,
            "invalid trackers: too many trackers",
        ),
        (
            e(scan_open(&apk::trackers_json(), Some("rel.khs"))),
            Argument,
            "list path must be absolute",
        ),
        (
            e(scan_open(&apk::trackers_json(), Some(&missing))),
            Io,
            "cannot read list",
        ),
        (
            e(scan_open(&apk::trackers_json(), Some(&huge))),
            Limit,
            "list ",
        ),
        (
            e(scan_open(&apk::trackers_json(), Some(&cut_khs))),
            Content,
            "invalid list",
        ),
        (e(scan_close(i64::MAX)), Argument, "unknown scan handle"),
        (
            e(hash_app(scan, &paths_65, BUDGET_MS)),
            Limit,
            "need 1 to 64 paths",
        ),
        (
            e(hash_app(scan, &[&long_path], BUDGET_MS)),
            Argument,
            "path too long",
        ),
        (
            e(hash_app(scan, &["rel.apk"], BUDGET_MS)),
            Argument,
            "path must be absolute",
        ),
        (e(hash_app(scan, &[&ads], 0)), Limit, "budget out of range"),
        (
            e(hash_app(closed, &[&ads], BUDGET_MS)),
            Argument,
            "unknown scan handle",
        ),
        (
            e(analyze_app_fds(scan, &fds_65, BUDGET_MS, DEX_BUDGET)),
            Limit,
            "need 1 to 64 fds",
        ),
        (
            e(analyze_app_fds(
                scan,
                &one_fd,
                MAX_BUDGET_MS + 1,
                DEX_BUDGET,
            )),
            Limit,
            "budget out of range",
        ),
        (
            e(analyze_app_fds(
                scan,
                &one_fd,
                BUDGET_MS,
                MAX_DEX_BUDGET_BYTES + 1,
            )),
            Limit,
            "dex budget out of range",
        ),
        (
            e(analyze_app_fds(closed, &one_fd, BUDGET_MS, DEX_BUDGET)),
            Argument,
            "unknown scan handle",
        ),
        (e(check_raw_fds(&[])), Limit, "need 1 to 64 fds"),
        (e(check_raw_fds(&[-1])), Argument, "invalid fd"),
        (
            e(match_hashes(scan, &vec![[0u8; 32]; MAX_MATCH_HASHES + 1])),
            Limit,
            "too many hashes",
        ),
        (
            e(match_hashes(scan, &[vec![0u8; 31]])),
            Argument,
            "hash must be 32 bytes",
        ),
        (
            e(match_hashes(closed, &[[0u8; 32]])),
            Argument,
            "unknown scan handle",
        ),
        (
            e(match_hashes(no_list, &[[0u8; 32]])),
            Argument,
            "scan has no hash list",
        ),
        // The analyzer's reply.
        (
            e(check_reply_len(MAX_REPLY_BYTES + 1)),
            Limit,
            "reply too large",
        ),
        (
            e(parse_analysis(b"{}", "zip")),
            Argument,
            "unknown reply kind",
        ),
        (
            e(parse_analysis(b"{", "app")),
            Content,
            "invalid reply JSON: ",
        ),
        (
            e(parse_analysis(&app_reply(&[]), "file")),
            Content,
            "wrong reply kind",
        ),
        (
            e(parse_analysis(&file_reply(&[("format", r#""x""#)]), "file")),
            Content,
            "unknown file format",
        ),
        (
            e(parse_analysis(
                &file_reply(&[("entries", r#"[{"path":"","sha256":"x"}]"#)]),
                "file",
            )),
            Content,
            "invalid entry hash",
        ),
        (
            e(parse_analysis(&file_reply(&[("issues", "[]")]), "file")),
            Content,
            "inconsistent reply",
        ),
        (
            e(korin_jni::api::parse_page_reply(b"{}", "x")),
            Content,
            "invalid cursor",
        ),
        // One file.
        (e(hash_fd(scan, one_fd[0], 0)), Limit, "budget out of range"),
        (
            e(hash_fd(0, one_fd[0], HASH_BUDGET_MS)),
            Argument,
            "unknown scan handle",
        ),
        (
            e(analyze_file_fd(scan, one_fd[0], 0)),
            Limit,
            "budget out of range",
        ),
        (
            e(analyze_file_fd(0, one_fd[0], FILE_BUDGET_MS)),
            Argument,
            "unknown scan handle",
        ),
        (e(name_findings(&"a".repeat(4097))), Limit, "name too long"),
    ];
    let failures: Vec<String> = table
        .iter()
        .filter(|(err, kind, text)| err.kind != *kind || !err.message.starts_with(text))
        .map(|(err, kind, text)| format!("{text:?}: expected {kind:?}, got {err:?}"))
        .collect();
    scan_close(scan).expect("close");
    scan_close(no_list).expect("close");
    filter_stop(filter).expect("stop");
    filter_stop(pass).expect("stop");
    assert!(failures.is_empty(), "{failures:#?}");
}

// ---------------------------------------------------------------------------
// One file (Plan 5b Task 11): `nativeHashFd`, `nativeAnalyzeFileFd`,
// `nativeNameFindings` and the file reply
// ---------------------------------------------------------------------------

/// The 120 s of the hash of one file in the app's process [N6].
const HASH_BUDGET_MS: i64 = 120_000;
const FILE_BUDGET_MS: i64 = 60_000;

fn hash_json(id: i64, fd: BorrowedFd<'_>, budget_ms: i64) -> serde_json::Value {
    serde_json::from_str(&hash_fd(id, fd, budget_ms).expect("hash")).expect("json")
}

/// A valid file reply with `fields` replaced or added (JSON fragments).
fn file_reply(fields: &[(&str, &str)]) -> Vec<u8> {
    let sha = "ab".repeat(32);
    let entries = format!(r#"[{{"path":"a.zip!/b","sha256":"{sha}"}}]"#);
    let mut all: Vec<(String, String)> = [
        ("v", "1"),
        ("kind", r#""file""#),
        ("analyzer", "6"),
        ("format", r#""apk""#),
        ("findings", r#"[{"code":"embedded_executable","path":"a.zip!/b"},{"code":"double_extension","path":""}]"#),
        ("entries", entries.as_str()),
        (
            "apk",
            r#"{"package":"com.example","permissions":["android.permission.SEND_SMS"],"accessibility_service":true,"notification_listener":false,"device_admin":false,"launcher":null,"trackers":["fake"]}"#,
        ),
        ("issues", r#"["launcher_unknown"]"#),
    ]
    .iter()
    .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
    .collect();
    for (k, v) in fields {
        match all.iter_mut().find(|(name, _)| name == k) {
            Some(slot) => slot.1 = (*v).to_owned(),
            None => all.push(((*k).to_owned(), (*v).to_owned())),
        }
    }
    let body: Vec<String> = all.iter().map(|(k, v)| format!(r#""{k}":{v}"#)).collect();
    format!("{{{}}}", body.join(",")).into_bytes()
}

fn parse_file_err(bytes: &[u8]) -> String {
    parse_reply(bytes, ReplyKind::File)
        .expect_err("refused")
        .to_string()
}

#[test]
fn hash_fd_matches_path_hash() {
    let _g = scan_lock();
    let (dir, path, bytes) = tracker_apk("fd-hash");
    let hashes = dir.write("h.khs", &khs(&[&bytes]));
    let id = scan_open(&apk::trackers_json(), Some(&hashes)).expect("open");
    let by_path: serde_json::Value =
        serde_json::from_str(&hash_app(id, &[&path], BUDGET_MS).expect("hash")).expect("json");
    let file = std::fs::File::open(&path).expect("open");
    let json = hash_fd(id, file.as_fd(), HASH_BUDGET_MS).expect("hash");
    assert_eq!(
        json,
        format!(
            r#"{{"hashes":true,"sha256":"{}","size":{},"known":true,"issue":null}}"#,
            hex::encode(sha_of(&bytes)),
            bytes.len()
        )
    );
    let v: serde_json::Value = serde_json::from_str(&json).expect("json");
    assert_eq!(v["sha256"], by_path["files"][0]["sha256"]);
    assert_eq!(v["size"], by_path["files"][0]["size"]);
    // Without a list: hashed, never known.
    let no_list = scan_open(&apk::trackers_json(), None).expect("open");
    let v = hash_json(no_list, file.as_fd(), HASH_BUDGET_MS);
    assert_eq!(v["hashes"], false);
    assert_eq!(v["known"], false);
    assert_eq!(v["sha256"], by_path["files"][0]["sha256"]);
    // Errors, in order: the budget, then the handle.
    for bad in [0, -1, MAX_BUDGET_MS + 1, i64::MIN] {
        assert_eq!(
            hash_fd(id, file.as_fd(), bad).unwrap_err(),
            "budget out of range"
        );
    }
    assert_eq!(
        hash_fd(0, file.as_fd(), 0).unwrap_err(),
        "budget out of range"
    );
    assert_eq!(
        hash_fd(0, file.as_fd(), HASH_BUDGET_MS).unwrap_err(),
        "unknown scan handle"
    );
    scan_close(id).expect("close");
    scan_close(no_list).expect("close");
    // A directory is neither a regular file nor a pipe.
    let id = scan_open(&apk::trackers_json(), None).expect("open");
    let d = std::fs::File::open(&dir.0).expect("dir");
    assert_eq!(
        hash_fd(id, d.as_fd(), HASH_BUDGET_MS).expect("hash"),
        r#"{"hashes":false,"sha256":null,"size":0,"known":false,"issue":"unreadable"}"#
    );
    scan_close(id).expect("close");
}

/// [S5] A pipe (a SAF provider that streams) is read in order; its bytes
/// hash like the file's.
#[test]
fn hash_fd_reads_a_pipe() {
    use std::io::Write;
    let _g = scan_lock();
    let bytes: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
    let id = scan_open(&apk::trackers_json(), None).expect("open");
    let (reader, mut writer) = std::io::pipe().expect("pipe");
    let sent = bytes.clone();
    let t = std::thread::spawn(move || {
        for chunk in sent.chunks(7_000) {
            writer.write_all(chunk).expect("write");
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        // Dropping the writer ends the stream.
    });
    let v = hash_json(id, reader.as_fd(), HASH_BUDGET_MS);
    t.join().expect("writer");
    assert_eq!(v["sha256"], hex::encode(sha_of(&bytes)));
    assert_eq!(v["size"], bytes.len());
    assert_eq!(v["issue"], serde_json::Value::Null);
    // An empty pipe whose writer is gone is an empty file.
    let (reader, writer) = std::io::pipe().expect("pipe");
    drop(writer);
    let v = hash_json(id, reader.as_fd(), HASH_BUDGET_MS);
    assert_eq!(v["sha256"], hex::encode(sha_of(b"")));
    assert_eq!(v["size"], 0);
    scan_close(id).expect("close");
}

/// A pipe that never ends cannot hold the hash past its budget: no hash,
/// `time_limit`.
#[test]
fn hash_fd_budget_is_time_limit() {
    use std::io::Write;
    let _g = scan_lock();
    let id = scan_open(&apk::trackers_json(), None).expect("open");
    let (reader, mut writer) = std::io::pipe().expect("pipe");
    writer
        .write_all(b"some bytes, then nothing")
        .expect("write");
    let started = std::time::Instant::now();
    let v = hash_json(id, reader.as_fd(), 200);
    assert!(started.elapsed() < std::time::Duration::from_secs(5));
    assert_eq!(
        v,
        serde_json::json!({"hashes":false,"sha256":null,"size":0,"known":false,"issue":"time_limit"})
    );
    drop(writer);
    scan_close(id).expect("close");
}

/// Over 4 GiB (a sparse file: nothing is written or read): `too_large`,
/// without a hash.
#[test]
fn hash_fd_over_4gib_is_too_large_without_hash() {
    let _g = scan_lock();
    let dir = TempDir::new("fd-4g");
    let big = dir.0.join("big.bin");
    let file = std::fs::File::create(&big).expect("create");
    file.set_len((4u64 << 30) + 1).expect("sparse");
    drop(file);
    let file = std::fs::File::open(&big).expect("open");
    let id = scan_open(&apk::trackers_json(), None).expect("open");
    let started = std::time::Instant::now();
    assert_eq!(
        hash_fd(id, file.as_fd(), HASH_BUDGET_MS).expect("hash"),
        r#"{"hashes":false,"sha256":null,"size":0,"known":false,"issue":"too_large"}"#
    );
    assert!(
        started.elapsed() < std::time::Duration::from_secs(5),
        "nothing read"
    );
    scan_close(id).expect("close");
}

/// The hash of a large file has no limit of size: a pipe stands for it.
#[test]
fn a_large_hash_has_only_a_limit_of_time() {
    use korin_jni::api::hash_large_fd;
    let _g = scan_lock();
    let dir = TempDir::new("fd-large");
    let big = dir.0.join("big.bin");
    let file = std::fs::File::create(&big).expect("create");
    file.set_len((4u64 << 30) + 1).expect("sparse");
    let file = std::fs::File::open(&big).expect("open");
    let id = scan_open(&apk::trackers_json(), None).expect("open");
    let json = hash_large_fd(id, file.as_fd(), 50).expect("hash");
    assert_eq!(
        json,
        r#"{"hashes":false,"sha256":null,"size":0,"known":false,"issue":"time_limit"}"#
    );
    let (_dir, path, _) = tracker_apk("fd-large-small");
    let small = std::fs::File::open(&path).expect("open");
    assert_eq!(
        hash_large_fd(id, small.as_fd(), HASH_BUDGET_MS),
        hash_fd(id, small.as_fd(), HASH_BUDGET_MS)
    );
    let bad = hash_large_fd(id, small.as_fd(), 600_001).unwrap_err();
    assert_eq!(bad, "budget out of range");
    scan_close(id).expect("close");
}

/// A page of something that cannot be read is the last one, and says so.
#[test]
fn a_page_of_a_pipe_is_unreadable() {
    use korin_jni::api::{analyze_file_page, parse_page_reply};
    let _g = scan_lock();
    let id = scan_open(&apk::trackers_json(), None).expect("open");
    let (reader, _writer) = std::io::pipe().expect("pipe");
    let (_dir, path, _) = tracker_apk("fd-page");
    let file = std::fs::File::open(&path).expect("open");
    let first = analyze_file_page(id, file.as_fd(), "", 1, 900_000).expect("page");
    let v: serde_json::Value = serde_json::from_slice(&first).expect("json");
    let next = v["next"].as_str().unwrap_or_default();
    for (cursor, format) in [("", "other"), (next, "apk")] {
        let reply = analyze_file_page(id, reader.as_fd(), cursor, 1, 1).expect("page");
        let want = format!(
            r#"{{"v":1,"kind":"page","analyzer":6,"format":"{format}","findings":[],"entries":[],"apk":null,"issues":["unreadable"],"next":null}}"#
        );
        assert_eq!(reply, want.as_bytes());
        assert_eq!(parse_page_reply(&reply, cursor).as_deref(), Ok(&want[..]));
        if next.is_empty() {
            break;
        }
    }
    scan_close(id).expect("close");
}

/// [S5] A regular file is read with `pread` from 0: the descriptor's own
/// offset (shared with the app's `ParcelFileDescriptor` after `dup`) is
/// neither used nor moved, and the descriptor stays open.
#[test]
fn hash_fd_leaves_caller_offset_unchanged() {
    use std::io::{Read, Seek, SeekFrom};
    let _g = scan_lock();
    let (_dir, path, bytes) = tracker_apk("fd-offset");
    let mut file = std::fs::File::open(&path).expect("open");
    file.seek(SeekFrom::Start(7)).expect("seek");
    let before = rustix_lseek_cur(&file);
    assert_eq!(before, 7);
    let id = scan_open(&apk::trackers_json(), None).expect("open");
    let v = hash_json(id, file.as_fd(), HASH_BUDGET_MS);
    assert_eq!(v["sha256"], hex::encode(sha_of(&bytes)), "hashed from 0");
    let reply = analyze_file_fd(id, file.as_fd(), FILE_BUDGET_MS).expect("analyze");
    assert!(parse_reply(&reply, ReplyKind::File).is_ok());
    assert_eq!(rustix_lseek_cur(&file), before);
    let mut rest = Vec::new();
    file.read_to_end(&mut rest).expect("still open");
    assert_eq!(rest, bytes[7..]);
    scan_close(id).expect("close");
}

/// `lseek(fd, 0, SEEK_CUR)` of the descriptor itself (std's
/// `stream_position` is exactly that call on a `File`).
fn rustix_lseek_cur(file: &std::fs::File) -> u64 {
    use std::io::Seek;
    let mut f = file;
    f.stream_position().expect("lseek")
}

/// `nativeAnalyzeFileFd` reads only a regular file: a pipe gets a reply
/// whose only issue is `unreadable`.
#[test]
fn analyze_fd_of_pipe_is_unreadable() {
    let _g = scan_lock();
    let id = scan_open(&apk::trackers_json(), None).expect("open");
    let (reader, _writer) = std::io::pipe().expect("pipe");
    let reply = analyze_file_fd(id, reader.as_fd(), FILE_BUDGET_MS).expect("analyze");
    assert_eq!(
        String::from_utf8(reply.clone()).expect("utf-8"),
        r#"{"v":1,"kind":"file","analyzer":6,"format":"other","findings":[],"entries":[],"apk":null,"issues":["unreadable"]}"#
    );
    let Ok(Reply::File(r)) = parse_reply(&reply, ReplyKind::File) else {
        panic!("{}", String::from_utf8_lossy(&reply));
    };
    assert_eq!(r.issues, vec!["unreadable"]);
    // A real file: the APK's facts and its trackers.
    let (_dir, path, _) = tracker_apk("fd-analyze");
    let file = std::fs::File::open(&path).expect("open");
    let reply = analyze_file_fd(id, file.as_fd(), FILE_BUDGET_MS).expect("analyze");
    let Ok(Reply::File(r)) = parse_reply(&reply, ReplyKind::File) else {
        panic!("{}", String::from_utf8_lossy(&reply));
    };
    assert_eq!(r.format, "apk");
    assert_eq!(
        r.apk.as_ref().map(|a| a.trackers.clone()),
        Some(vec!["fake".to_string()])
    );
    assert_eq!(
        parse_analysis(&reply, "file"),
        Ok(String::from_utf8(reply).expect("utf-8"))
    );
    // Errors, in order: the budget, then the handle.
    for bad in [0, -1, MAX_BUDGET_MS + 1] {
        assert_eq!(
            analyze_file_fd(id, file.as_fd(), bad).unwrap_err(),
            "budget out of range"
        );
    }
    assert_eq!(
        analyze_file_fd(0, file.as_fd(), FILE_BUDGET_MS).unwrap_err(),
        "unknown scan handle"
    );
    scan_close(id).expect("close");
}

#[test]
fn name_findings_bits() {
    assert_eq!(name_findings("factura.pdf"), Ok(0));
    assert_eq!(name_findings("factura.pdf.apk"), Ok(1));
    assert_eq!(name_findings("factura\u{202E}fdp.apk"), Ok(2));
    assert_eq!(name_findings("a\u{2066}.pdf.exe"), Ok(3));
    assert_eq!(name_findings(""), Ok(0));
    // The whole name is read (audit F3): an extension past byte 255 counts,
    // and so does padding before it (CORE-P25).
    let late = format!("{}.pdf.apk", "a".repeat(300));
    assert_eq!(name_findings(&late), Ok(1));
    assert_eq!(name_findings("factura.pdf\u{2003}.apk"), Ok(1));
    let late = format!("{}\u{202E}gpj.exe", "a".repeat(1000));
    assert_eq!(name_findings(&late), Ok(2));
}

#[test]
fn name_too_long_is_limit() {
    use korin_jni::api::ErrorKind;
    // Review I3: names up to 4096 units reach the rule whole; Android cuts
    // a longer one to its tail and calls the result partial.
    assert_eq!(MAX_NAME_UNITS, 4096);
    assert_eq!(name_findings(&"a".repeat(MAX_NAME_UNITS)), Ok(0));
    // UTF-16 units, not bytes: 4096 three-byte chars are 4096 units.
    assert_eq!(name_findings(&"\u{2066}".repeat(MAX_NAME_UNITS)), Ok(2));
    // The longest names the app sends are read whole.
    let wide = format!("{}.pdf.apk", "\u{FFFD}".repeat(MAX_NAME_UNITS - 8));
    assert_eq!(name_findings(&wide), Ok(1));
    let e = name_findings(&"a".repeat(MAX_NAME_UNITS + 1)).unwrap_err();
    assert_eq!(e, "name too long");
    assert_eq!(e.kind, ErrorKind::Limit);
    // A char outside the BMP is two units.
    let e = name_findings(&"\u{1F600}".repeat(MAX_NAME_UNITS / 2 + 1)).unwrap_err();
    assert_eq!(e, "name too long");
}

/// The encoder never sends more than 256 KiB: past what fits even with
/// the shortest paths, entries are left out from the end and
/// `result_limit` says so; what is kept validates, in order, with the
/// shortest entry paths (Rust audit I2, review I-1).
#[test]
fn file_reply_over_256k_drops_entries_and_says_result_limit() {
    use korin_core::scan::{FileAnalysis, FileFinding, FileFormat, FindingCode, encode_file_reply};
    let entries: Vec<(String, [u8; 32])> = (0..10_000u32)
        .map(|i| {
            (
                format!("dir/{i:05}/{}", "n".repeat(200)),
                sha_of(&i.to_le_bytes()),
            )
        })
        .collect();
    let a = FileAnalysis {
        format: FileFormat::Zip,
        findings: vec![FileFinding {
            code: FindingCode::EmbeddedApk,
            path: "dir/x.apk".into(),
        }],
        entries: entries.clone(),
        executable: Vec::new(),
        apk: None,
        issues: vec!["ratio".into()],
    };
    let bytes = encode_file_reply(&a);
    assert!(bytes.len() <= MAX_REPLY_BYTES, "{}", bytes.len());
    let Ok(Reply::File(r)) = parse_reply(&bytes, ReplyKind::File) else {
        panic!("{}", String::from_utf8_lossy(&bytes[..200]));
    };
    assert_eq!(r.issues, vec!["ratio", "result_limit"]);
    assert_eq!(r.findings.len(), 1);
    // About 2 880 hashes: with entries left out, entry paths stay at their
    // shortest (review I-1); the finding keeps its (short) name.
    assert!(
        r.entries.len() > 2_800 && r.entries.len() < entries.len(),
        "{}",
        r.entries.len()
    );
    assert_eq!(r.findings[0].path, "dir/x.apk");
    for (got, want) in r.entries.iter().zip(&entries) {
        assert_eq!(got.path, "…");
        assert_eq!(got.sha256, hex::encode(want.1));
    }
    // Close to the cap: one more entry would not have fitted.
    assert!(bytes.len() + 92 > MAX_REPLY_BYTES, "{}", bytes.len());
    // A reply that fits is sent whole, without `result_limit`.
    let small = FileAnalysis {
        entries: entries[..10].to_vec(),
        ..a.clone()
    };
    let Ok(Reply::File(r)) = parse_reply(&encode_file_reply(&small), ReplyKind::File) else {
        panic!("small");
    };
    assert_eq!(r.entries.len(), 10);
    assert_eq!(r.entries[0].path, entries[0].0);
    assert_eq!(r.issues, vec!["ratio"]);
}

/// Rust audit I2: when entries must be left out, the executable and
/// flagged ones are kept before permissions the risk score does not read,
/// before plain entries and before findings past the first; the result is
/// partial, never complete.
#[test]
fn file_reply_over_256k_keeps_executable_and_flagged_entries() {
    use korin_core::scan::{
        ApkFacts, FileAnalysis, FileFinding, FileFormat, FindingCode, encode_file_reply,
    };
    let mut entries: Vec<(String, [u8; 32])> = (0..6_000u32)
        .map(|i| (format!("assets/{i:05}"), sha_of(&i.to_le_bytes())))
        .collect();
    let mut executable = vec![false; entries.len()];
    // The last two: one flagged by a finding, one executable.
    entries.push(("payload/flagged.bin".into(), sha_of(b"flagged")));
    executable.push(false);
    entries.push(("lib/arm64-v8a/libx.so".into(), sha_of(b"executable")));
    executable.push(true);
    let findings: Vec<FileFinding> = (0..1000u32)
        .map(|i| FileFinding {
            code: FindingCode::DoubleExtension,
            path: if i == 999 {
                "payload/flagged.bin".into()
            } else {
                format!("names/{i:04}.pdf.exe")
            },
        })
        .collect();
    let permissions: Vec<String> = (0..1024u32)
        .map(|i| {
            if i < 4 {
                format!("android.permission.P{i}")
            } else {
                format!("com.example.{i:04}.{}", "x".repeat(230))
            }
        })
        .collect();
    let a = FileAnalysis {
        format: FileFormat::Apk,
        findings,
        entries,
        executable,
        apk: Some(ApkFacts {
            package: Some("com.example".into()),
            permissions,
            launcher: Some(true),
            ..ApkFacts::default()
        }),
        issues: Vec::new(),
    };
    let bytes = encode_file_reply(&a);
    assert!(bytes.len() <= MAX_REPLY_BYTES, "{}", bytes.len());
    let Ok(Reply::File(r)) = parse_reply(&bytes, ReplyKind::File) else {
        panic!("{}", String::from_utf8_lossy(&bytes[..200]));
    };
    assert_eq!(r.issues, vec!["result_limit"]);
    // Flagged first, then executable, then plain entries as room allows.
    assert_eq!(r.entries[0].sha256, hex::encode(sha_of(b"flagged")));
    // Entry paths at their shortest while entries are left out (review I-1).
    assert_eq!(r.entries[0].path, "…");
    assert_eq!(r.entries[1].sha256, hex::encode(sha_of(b"executable")));
    assert_eq!(r.entries[1].path, "…");
    assert!(
        r.entries.len() > 1_000 && r.entries.len() < 6_002,
        "{}",
        r.entries.len()
    );
    // Plain entries left out before findings and the platform permissions;
    // the other permissions before anything else.
    assert_eq!(r.findings.len(), 1000);
    let apk = r.apk.expect("apk");
    assert_eq!(
        apk.permissions,
        (0..4)
            .map(|i| format!("android.permission.P{i}"))
            .collect::<Vec<_>>()
    );
}

#[test]
fn parse_file_accepts_a_valid_reply() {
    let r = parse_reply(&file_reply(&[]), ReplyKind::File).expect("valid");
    let Reply::File(f) = &r else {
        panic!("{r:?}");
    };
    assert_eq!(f.format, "apk");
    assert_eq!(f.findings.len(), 2);
    assert_eq!(f.findings[1].path, "");
    assert_eq!(f.entries[0].sha256, "ab".repeat(32));
    let apk = f.apk.as_ref().expect("apk");
    assert_eq!(apk.package.as_deref(), Some("com.example"));
    assert_eq!(apk.launcher, None);
    assert!(apk.accessibility_service);
    assert_eq!(f.issues, vec!["launcher_unknown"]);
    assert_eq!(r.to_json().into_bytes(), file_reply(&[]));
    assert_eq!(
        parse_analysis(&file_reply(&[]), "file"),
        Ok(String::from_utf8(file_reply(&[])).expect("utf-8"))
    );
    // `apk` null (with any other format), an empty package, and the launcher known.
    assert!(
        parse_reply(
            &file_reply(&[("format", r#""zip""#), ("apk", "null")]),
            ReplyKind::File
        )
        .is_ok()
    );
    let apk = r#"{"package":null,"permissions":[],"accessibility_service":false,"notification_listener":false,"device_admin":false,"launcher":false,"trackers":[]}"#;
    assert!(parse_reply(&file_reply(&[("apk", apk)]), ReplyKind::File).is_ok());
    assert!(
        parse_reply(
            &file_reply(&[("apk", apk), ("issues", "[]")]),
            ReplyKind::File
        )
        .is_ok()
    );
    // Every format, finding and issue code.
    for format in [
        "zip",
        "officeopenxml",
        "pdf",
        "elf",
        "pe",
        "rar",
        "sevenzip",
        "gzip",
        "tar",
        "ole2",
        "other",
    ] {
        let f = format!(r#""{format}""#);
        assert!(
            parse_reply(
                &file_reply(&[("format", &f), ("apk", "null")]),
                ReplyKind::File
            )
            .is_ok(),
            "{format}"
        );
    }
    let codes = |list: &[&str]| {
        let v: Vec<String> = list.iter().map(|c| format!(r#""{c}""#)).collect();
        format!("[{}]", v.join(","))
    };
    let issues = codes(korin_core::scan::reply::ISSUE_CODES);
    assert!(parse_reply(&file_reply(&[("issues", &issues)]), ReplyKind::File).is_ok());
    let findings: Vec<String> = korin_core::scan::reply::FINDING_CODES
        .iter()
        .map(|c| format!(r#"{{"code":"{c}","path":"x"}}"#))
        .collect();
    let findings = format!("[{}]", findings.join(","));
    assert!(parse_reply(&file_reply(&[("findings", &findings)]), ReplyKind::File).is_ok());
}

/// A picture, video, sound or font is only told by its first bytes: a reply
/// that gives one of those formats and does not say that only its hash was
/// compared is refused, whatever else it says.
#[test]
fn parse_file_rejects_a_media_format_that_does_not_say_hash_only() {
    for format in ["image", "video", "sound", "font"] {
        let f = format!(r#""{format}""#);
        for (issues, fine) in [
            (r#"[]"#, false),
            (r#"["unreadable"]"#, false),
            (r#"["result_limit","time_limit"]"#, false),
            (r#"["hash_only_format"]"#, true),
            (r#"["unreadable","hash_only_format"]"#, true),
        ] {
            let reply = file_reply(&[("format", &f), ("apk", "null"), ("issues", issues)]);
            if fine {
                assert!(parse_reply(&reply, ReplyKind::File).is_ok(), "{format}");
            } else {
                assert_eq!(parse_file_err(&reply), "inconsistent reply", "{format}");
            }
        }
    }
}

/// Review I1 (Task 11): an unknown launcher is never a complete result. A
/// reply whose `apk.launcher` is null must say why (`launcher_unknown`, or
/// `manifest` when the manifest was not read), so the file stays partial
/// even if the analyzer lies.
#[test]
fn parse_file_rejects_unknown_launcher_without_its_issue() {
    for issues in [r#"[]"#, r#"["ratio"]"#, r#"["result_limit"]"#] {
        assert_eq!(
            parse_file_err(&file_reply(&[("issues", issues)])),
            "inconsistent reply",
            "{issues}"
        );
    }
    for issues in [
        r#"["launcher_unknown"]"#,
        r#"["manifest"]"#,
        r#"["ratio","launcher_unknown"]"#,
    ] {
        assert!(
            parse_reply(&file_reply(&[("issues", issues)]), ReplyKind::File).is_ok(),
            "{issues}"
        );
    }
}

/// Review m1 (Task 11): the fields of a reply agree. `apk` comes with the
/// `apk` format and only with it.
#[test]
fn parse_file_rejects_fields_that_disagree() {
    for format in ["zip", "pdf", "pe", "other", "officeopenxml", "rar"] {
        let f = format!(r#""{format}""#);
        assert_eq!(
            parse_file_err(&file_reply(&[("format", &f)])),
            "inconsistent reply",
            "{format} with apk facts"
        );
    }
    assert_eq!(
        parse_file_err(&file_reply(&[("apk", "null")])),
        "inconsistent reply",
        "apk format without apk facts"
    );
}

#[test]
fn parse_file_rejects_bad_hex() {
    for sha in [
        "AB".repeat(32),
        "ab".repeat(31),
        "ab".repeat(33),
        format!("{}g", "a".repeat(63)),
        String::new(),
    ] {
        let entries = format!(r#"[{{"path":"x","sha256":"{sha}"}}]"#);
        assert_eq!(
            parse_file_err(&file_reply(&[("entries", &entries)])),
            "invalid entry hash",
            "{sha}"
        );
    }
}

#[test]
fn parse_file_rejects_unknown_code() {
    for codes in [
        r#"["pending"]"#,
        r#"["not_zip"]"#,
        r#"["RATIO"]"#,
        r#"[""]"#,
        r#"["analyzer_died"]"#,
        r#"["too_large"]"#,
    ] {
        assert_eq!(
            parse_file_err(&file_reply(&[("issues", codes)])),
            "unknown issue code",
            "{codes}"
        );
    }
    #[cfg(not(feature = "test-hooks"))]
    assert_eq!(
        parse_file_err(&file_reply(&[("issues", r#"["probe_net_open"]"#)])),
        "unknown issue code"
    );
    #[cfg(feature = "test-hooks")]
    assert!(
        parse_reply(
            // As the test hook answers: no format read, no APK facts.
            &file_reply(&[
                ("format", r#""other""#),
                ("apk", "null"),
                (
                    "issues",
                    r#"["probe_files_denied","probe_quarantine_denied","probe_net_open"]"#
                ),
            ]),
            ReplyKind::File
        )
        .is_ok()
    );
    assert_eq!(
        parse_file_err(&file_reply(&[("issues", r#"["ratio","depth","ratio"]"#)])),
        "duplicate issue"
    );
    for finding in [
        r#"[{"code":"apk_high_risk","path":""}]"#,
        r#"[{"code":"Office_macro","path":""}]"#,
        r#"[{"code":"","path":""}]"#,
    ] {
        assert_eq!(
            parse_file_err(&file_reply(&[("findings", finding)])),
            "unknown finding code",
            "{finding}"
        );
    }
    assert_eq!(
        parse_file_err(&file_reply(&[("format", r#""docx""#)])),
        "unknown file format"
    );
    // The apk's trackers and permissions.
    let apk = |perms: &str, trackers: &str| {
        format!(
            r#"{{"package":"p","permissions":{perms},"accessibility_service":false,"notification_listener":false,"device_admin":false,"launcher":true,"trackers":{trackers}}}"#
        )
    };
    let e = |a: String| parse_file_err(&file_reply(&[("apk", &a)]));
    assert_eq!(e(apk("[]", r#"["Fake"]"#)), "invalid tracker id");
    assert_eq!(e(apk("[]", r#"["fake","fake"]"#)), "duplicate tracker");
    assert_eq!(e(apk(r#"[""]"#, "[]")), "invalid permission");
    let long = format!(r#"["{}"]"#, "p".repeat(257));
    assert_eq!(e(apk(&long, "[]")), "invalid permission");
    let longest = format!(r#"["{}"]"#, "p".repeat(256));
    assert!(
        parse_reply(
            &file_reply(&[("apk", &apk(&longest, "[]"))]),
            ReplyKind::File
        )
        .is_ok()
    );
    assert_eq!(e(apk(r#"["a","a"]"#, "[]")), "duplicate permission");
    let pkg = |p: &str| {
        format!(
            r#"{{"package":"{p}","permissions":[],"accessibility_service":false,"notification_listener":false,"device_admin":false,"launcher":true,"trackers":[]}}"#
        )
    };
    assert_eq!(e(pkg(&"p".repeat(257))), "package too long");
    assert!(
        parse_reply(
            &file_reply(&[("apk", &pkg(&"p".repeat(256)))]),
            ReplyKind::File
        )
        .is_ok()
    );
    // Paths: at most 4096 bytes.
    let at = |n: usize| format!(r#"[{{"code":"office_macro","path":"{}"}}]"#, "p".repeat(n));
    assert!(parse_reply(&file_reply(&[("findings", &at(4096))]), ReplyKind::File).is_ok());
    assert_eq!(
        parse_file_err(&file_reply(&[("findings", &at(4097))])),
        "path too long"
    );
    let entry = format!(
        r#"[{{"path":"{}","sha256":"{}"}}]"#,
        "p".repeat(4097),
        "ab".repeat(32)
    );
    assert_eq!(
        parse_file_err(&file_reply(&[("entries", &entry)])),
        "path too long"
    );
    // The schema: unknown, missing and wrong fields.
    for (k, v) in [
        ("verdict", r#""clean""#),
        ("trackers", "[]"),
        ("dex_bytes", "1"),
        ("format", "1"),
        ("apk", r#"{"package":null}"#),
        (
            "findings",
            r#"[{"code":"office_macro","path":"","extra":1}]"#,
        ),
        ("entries", r#"[{"path":"x"}]"#),
        ("issues", "null"),
    ] {
        let e = parse_file_err(&file_reply(&[(k, v)]));
        assert!(e.starts_with("invalid reply JSON: "), "{k}={v}: {e}");
    }
    let e = parse_file_err(
        br#"{"v":1,"kind":"file","analyzer":6,"findings":[],"entries":[],"apk":null,"issues":[]}"#,
    );
    assert!(e.contains("missing field `format`"), "{e}");
    let e = parse_file_err(
        br#"{"v":1,"kind":"file","analyzer":6,"format":"zip","findings":[],"entries":[],"issues":[]}"#,
    );
    assert!(e.contains("missing field `apk`"), "{e}");
    // An app reply may not carry file fields.
    let e = parse_err(&app_reply(&[("format", r#""zip""#)]));
    assert!(
        e.starts_with("invalid reply JSON: unknown field `format`"),
        "{e}"
    );
}

#[test]
fn parse_file_rejects_10001_entries() {
    let entries = |n: usize| {
        let one = format!(r#"{{"path":"","sha256":"{}"}}"#, "0".repeat(64));
        format!("[{}]", vec![one; n].join(","))
    };
    assert!(parse_reply(&file_reply(&[("entries", &entries(1000))]), ReplyKind::File).is_ok());
    let e = parse_file_err(&file_reply(&[("entries", &entries(10_001))]));
    // Over 256 KiB too; the cap on the list is checked first at a smaller entry size.
    assert!(
        e == "reply too large" || e.contains("more than 10000 elements"),
        "{e}"
    );
    let tiny = |n: usize| format!("[{}]", vec!["{\"path\":\"\",\"sha256\":\"\"}"; n].join(","));
    let e = parse_file_err(&file_reply(&[("entries", &tiny(10_001))]));
    assert!(e.contains("more than 10000 elements"), "{e}");
    let findings = |n: usize| {
        format!(
            "[{}]",
            vec![r#"{"code":"office_macro","path":""}"#; n].join(",")
        )
    };
    assert!(
        parse_reply(
            &file_reply(&[("findings", &findings(1000))]),
            ReplyKind::File
        )
        .is_ok()
    );
    let e = parse_file_err(&file_reply(&[("findings", &findings(1001))]));
    assert!(e.contains("more than 1000 elements"), "{e}");
    let codes: Vec<String> = (0..33).map(|_| r#""ratio""#.to_string()).collect();
    let e = parse_file_err(&file_reply(&[(
        "issues",
        &format!("[{}]", codes.join(",")),
    )]));
    assert!(e.contains("more than 32 elements"), "{e}");
    let perms: Vec<String> = (0..1025).map(|i| format!(r#""p{i}""#)).collect();
    let apk = format!(
        r#"{{"package":"p","permissions":[{}],"accessibility_service":false,"notification_listener":false,"device_admin":false,"launcher":true,"trackers":[]}}"#,
        perms.join(",")
    );
    let e = parse_file_err(&file_reply(&[("apk", &apk)]));
    assert!(e.contains("more than 1024 elements"), "{e}");
    let trackers: Vec<String> = (0..257).map(|i| format!(r#""t{i}""#)).collect();
    let apk = format!(
        r#"{{"package":"p","permissions":[],"accessibility_service":false,"notification_listener":false,"device_admin":false,"launcher":true,"trackers":[{}]}}"#,
        trackers.join(",")
    );
    let e = parse_file_err(&file_reply(&[("apk", &apk)]));
    assert!(e.contains("more than 256 elements"), "{e}");
}

/// Audit stale-trust M5: an `allow` entry may name the categories it was
/// granted for; a plain name is granted for trackers and ads only. Unknown
/// fields or kinds, and more than four categories, are refused.
#[test]
fn allow_entries_carry_their_categories() {
    let mut c = full_config();
    c["allow"] = serde_json::json!([
        "plain.example",
        {"domain": "c2.example", "categories": ["malware", "ads"]},
        {"domain": "none.example", "categories": []},
    ]);
    let spec = parse_filter_config(&c.to_string()).expect("valid");
    assert_eq!(
        spec.allow,
        vec![
            AllowEntry::new("plain.example", &[Category::Trackers, Category::Ads]),
            AllowEntry::new("c2.example", &[Category::Malware, Category::Ads]),
            AllowEntry::new("none.example", &[]),
        ]
    );
    for bad in [
        serde_json::json!([{"domain": "x.example", "categories": ["virus"]}]),
        serde_json::json!([{"domain": "x.example"}]),
        serde_json::json!([{"domain": "x.example", "categories": [], "extra": 1}]),
        serde_json::json!([{"domain": "x.example", "categories": ["ads", "ads", "ads", "ads", "ads"]}]),
        serde_json::json!([7]),
    ] {
        let mut c = full_config();
        c["allow"] = bad.clone();
        assert!(parse_filter_config(&c.to_string()).is_err(), "{bad}");
    }
}
