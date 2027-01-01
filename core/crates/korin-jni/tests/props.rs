// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
//! Property tests of the safe JNI-free API (`korin_jni::api`): random and
//! corrupted input must never panic and must always come back as `Ok`/`Err`
//! with the documented message. Properties P1-P12 of the Plan 3 Rust audit.

use std::io::Read;
use std::sync::OnceLock;

use korin_core::hashset::sha256_reader;
use korin_core::manifest::{ListKind, generate_keypair, sign_manifest};
use korin_core::scan::reply::MAX_REPLY_DEX_BYTES;
use korin_core::scan::{
    AppTrackers, Reply, ReplyEntry, ReplyFinding, ReplyKind, ScanIssue, encode_app_reply,
    parse_reply,
};
use korin_jni::api::{
    MAX_ALLOW_ENTRIES, MAX_CONFIG_BYTES, MAX_LIST_BYTES, MAX_MANIFEST_BYTES, check_list_file,
    check_list_reader, check_list_size, parse_filter_config, parse_upstream, verify_manifest,
};
use korin_jni::api::{
    MAX_BUDGET_MS, MAX_PATH_BYTES, MAX_SCAN_PATHS, hash_app, parse_analysis, scan_close, scan_open,
};
use proptest::prelude::*;
use serde_json::{Value, json};

/// Every error `verify_manifest` may return starts with one of these.
const VERIFY_ERRORS: &[&str] = &[
    "manifest larger than 1 MiB",
    "signature must be 64 bytes",
    "need 1 to 8 public keys",
    "public key must be 64 lowercase hex characters",
    "bad signature",
    "bad public key",
    "invalid manifest JSON",
    "invalid manifest:",
];

/// Every error `check_list_file` may return.
const LIST_ERRORS: &[&str] = &[
    "sha256 must be 64 lowercase hex characters",
    "list file larger than 64 MiB",
    "file size does not match manifest",
    "file hash does not match manifest",
];

/// One key pair per test run, like the `manifest_verify` fuzz target.
fn keys() -> &'static ([u8; 32], [u8; 32]) {
    static KEYS: OnceLock<([u8; 32], [u8; 32])> = OnceLock::new();
    KEYS.get_or_init(generate_keypair)
}

fn sha_hex(b: &[u8]) -> String {
    hex::encode(sha256_reader(b).expect("in-memory read"))
}

fn assert_closed_verify_error(err: &str, public_hex: &str) {
    assert!(
        VERIFY_ERRORS.iter().any(|p| err.starts_with(p)),
        "unexpected error {err:?}"
    );
    // No echo of unauthenticated input (the key is never part of a message).
    if public_hex.len() >= 4 {
        assert!(!err.contains(public_hex), "error echoes the key: {err:?}");
    }
}

fn kind() -> impl Strategy<Value = ListKind> {
    prop_oneof![
        Just(ListKind::Ads),
        Just(ListKind::Trackers),
        Just(ListKind::Phishing),
        Just(ListKind::Malware),
        Just(ListKind::Hashes),
        Just(ListKind::Stalkerware),
        Just(ListKind::Shorteners),
        Just(ListKind::Hosting),
        Just(ListKind::Psl),
    ]
}

/// Strings with the awkward characters for JSON and MUTF-8.
fn text() -> impl Strategy<Value = String> {
    prop_oneof![
        "\\PC{0,24}",
        Just(String::new()),
        Just("\"\\\u{0}\u{1f}\u{2028}\u{1F600}".to_owned()),
        any::<String>(),
    ]
}

fn timestamp() -> impl Strategy<Value = (String, i64)> {
    prop_oneof![
        Just(("0000-01-01T00:00:00Z".to_owned(), -62_167_219_200)),
        Just(("1969-12-31T23:59:59Z".to_owned(), -1)),
        Just(("1970-01-01T00:00:00Z".to_owned(), 0)),
        Just(("2024-02-29T12:34:56Z".to_owned(), 1_709_210_096)),
        Just(("2026-12-04T00:00:00Z".to_owned(), 1_796_342_400)),
        Just(("9999-12-31T23:59:59Z".to_owned(), 253_402_300_799)),
    ]
}

prop_compose! {
    fn list_entry(i: usize)(
        kind in kind(),
        stem in "[A-Za-z0-9_-][A-Za-z0-9._-]{0,100}",
        sha in "[0-9a-f]{64}",
        size in prop_oneof![any::<u64>(), Just(u64::MAX), Just(0u64)],
        sources in prop::collection::vec((text(), text(), text()), 0..3),
        id in text(),
    ) -> Value {
        // Index suffix: ids and file names are non-empty and unique.
        json!({
            "id": format!("{id}{i}"),
            "kind": kind,
            "file": format!("{stem}{i}"),
            "sha256": sha,
            "size": size,
            "sources": sources
                .into_iter()
                .map(|(name, url, license)| json!({"name": name, "url": url, "license": license}))
                .collect::<Vec<_>>(),
        })
    }
}

fn lists() -> impl Strategy<Value = Vec<Value>> {
    (0usize..=6).prop_flat_map(|n| (0..n).map(list_entry).collect::<Vec<_>>())
}

prop_compose! {
    /// A valid manifest, its bytes and the expected `generated_at_unix`.
    fn valid_manifest()(ts in timestamp(), lists in lists()) -> (Vec<u8>, i64, Vec<Value>) {
        let m = json!({"format": 1, "generated_at": ts.0, "lists": lists});
        (serde_json::to_vec(&m).expect("json"), ts.1, lists)
    }
}

fn signed(m: &[u8]) -> (String, [u8; 64]) {
    let (pk, sk) = keys();
    (hex::encode(pk), sign_manifest(m, sk).expect("sign"))
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 256, ..ProptestConfig::default() })]

    /// P1 + P3 (random part) + P5: arbitrary input never panics, never
    /// verifies and only produces the documented messages.
    #[test]
    fn p1_verify_never_panics(
        public_hex in prop_oneof![any::<String>(), "[0-9a-fA-F]{0,130}", "[0-9a-f]{64}"],
        sig in prop::collection::vec(any::<u8>(), 0..=130),
        manifest in prop::collection::vec(any::<u8>(), 0..=4096),
    ) {
        let err = verify_manifest(&[&public_hex], &sig, &manifest).expect_err("random input verified");
        assert_closed_verify_error(&err.message, &public_hex);
    }

    /// P2 + P6 + P7: every valid signed manifest is accepted, mirrored field
    /// by field, and its JSON output is clean and re-parses to the same values.
    #[test]
    fn p2_valid_manifest_round_trips((m, unix, lists) in valid_manifest()) {
        let (public, sig) = signed(&m);
        let info = verify_manifest(&[&public], &sig, &m).expect("valid manifest");
        prop_assert_eq!(info.generated_at_unix, unix);
        let out = serde_json::to_string(&info).expect("serialise");
        prop_assert!(out.bytes().all(|b| b >= 0x20), "raw control byte in {:?}", out);
        let v: Value = serde_json::from_str(&out).expect("re-parse");
        prop_assert_eq!(v["generated_at_unix"].as_i64(), Some(unix));
        prop_assert_eq!(v["lists"].as_array().expect("lists"), &lists);
        prop_assert_eq!(v["ignored"].as_u64(), Some(0));
        // P7: deterministic.
        prop_assert_eq!(verify_manifest(&[&public], &sig, &m), Ok(info));
    }

    /// P3: starting from a valid triple, any corruption is rejected.
    #[test]
    fn p3_corruption_is_rejected(
        (m, _, _) in valid_manifest(),
        sig_bit in 0usize..512,
        msg_bit in any::<prop::sample::Index>(),
        cut in any::<prop::sample::Index>(),
        tail in prop::collection::vec(any::<u8>(), 1..=64),
        key_byte in 0usize..32,
        key_flip in 1u8..=255,
    ) {
        let (public, sig) = signed(&m);

        let mut s = sig;
        s[sig_bit / 8] ^= 1 << (sig_bit % 8);
        prop_assert!(verify_manifest(&[&public], &s, &m).is_err());

        let mut mm = m.clone();
        let bit = msg_bit.index(mm.len() * 8);
        mm[bit / 8] ^= 1 << (bit % 8);
        prop_assert_eq!(verify_manifest(&[&public], &sig, &mm).unwrap_err(), "bad signature");

        let prefix = &m[..cut.index(m.len())];
        prop_assert!(verify_manifest(&[&public], &sig, prefix).is_err());

        let mut longer = m.clone();
        longer.extend_from_slice(&tail);
        prop_assert!(verify_manifest(&[&public], &sig, &longer).is_err());

        // Any change to the decoded key bytes.
        let mut key = hex::decode(&public).expect("hex");
        key[key_byte] ^= key_flip;
        let err = verify_manifest(&[hex::encode(key)], &sig, &m).unwrap_err();
        prop_assert!(err == "bad signature" || err == "bad public key", "{}", err);

        // Another valid key.
        let (other, _) = generate_keypair();
        prop_assert!(verify_manifest(&[hex::encode(other)], &sig, &m).is_err());
    }

    /// P4: the length gates run first, in a fixed order, whatever the rest is.
    #[test]
    fn p4_length_gates_win(
        public_hex in any::<String>(),
        sig in prop::collection::vec(any::<u8>(), 0..=130),
        extra in 1usize..=64,
        short in 0usize..=4096,
    ) {
        let big = vec![b' '; MAX_MANIFEST_BYTES + extra];
        prop_assert_eq!(
            verify_manifest(&[&public_hex], &sig, &big).unwrap_err(),
            "manifest larger than 1 MiB"
        );
        if sig.len() != 64 {
            prop_assert_eq!(
                verify_manifest(&[&public_hex], &sig, &big[..short]).unwrap_err(),
                "signature must be 64 bytes"
            );
        }
    }

    /// P8: arbitrary list-check input never panics and only produces the
    /// documented messages.
    #[test]
    fn p8_check_list_never_panics(
        sha in prop_oneof![any::<String>(), "[0-9a-fA-F]{0,70}", "[0-9a-f]{64}"],
        size in prop_oneof![any::<u64>(), 0u64..=4097, Just(u64::MAX)],
        bytes in prop::collection::vec(any::<u8>(), 0..=4096),
    ) {
        if let Err(e) = check_list_file(&sha, size, &bytes) {
            prop_assert!(LIST_ERRORS.contains(&e.message.as_str()), "unexpected error {:?}", e);
        }
    }

    /// P9 + P10: exact acceptance; any size or hash mismatch is rejected with
    /// its own message; a malformed hash wins over the size.
    #[test]
    fn p9_p10_list_check(
        bytes in prop::collection::vec(any::<u8>(), 0..=4096),
        nibble in 0usize..64,
        flip in any::<prop::sample::Index>(),
        delta in 1u64..=4096,
    ) {
        let sha = sha_hex(&bytes);
        let len = bytes.len() as u64;
        prop_assert_eq!(check_list_file(&sha, len, &bytes), Ok(()));

        for size in [len + delta, len.wrapping_sub(delta), (1 << 32) + len, u64::MAX] {
            if size == len {
                continue;
            }
            let err = check_list_file(&sha, size, &bytes).unwrap_err();
            let expected = if size > MAX_LIST_BYTES {
                "list file larger than 64 MiB"
            } else {
                "file size does not match manifest"
            };
            prop_assert_eq!(err, expected);
        }

        let mut bad = sha.clone().into_bytes();
        bad[nibble] = if bad[nibble] == b'0' { b'1' } else { b'0' };
        let bad = String::from_utf8(bad).expect("ascii");
        prop_assert_eq!(
            check_list_file(&bad, len, &bytes).unwrap_err(),
            "file hash does not match manifest"
        );

        if !bytes.is_empty() {
            let mut b = bytes.clone();
            let bit = flip.index(b.len() * 8);
            b[bit / 8] ^= 1 << (bit % 8);
            prop_assert_eq!(
                check_list_file(&sha, len, &b).unwrap_err(),
                "file hash does not match manifest"
            );
            prop_assert_eq!(
                check_list_file(&sha, len, &bytes[..bytes.len() - 1]).unwrap_err(),
                "file size does not match manifest"
            );
        }

        let upper = sha.to_uppercase();
        if upper != sha {
            prop_assert_eq!(
                check_list_file(&upper, len + 1, &bytes).unwrap_err(),
                "sha256 must be 64 lowercase hex characters"
            );
        }
    }

    /// P11: the jlong gate of `nativeCheckListFile`.
    #[test]
    fn p11_jlong_size_gate(
        size in prop_oneof![
            any::<i64>(),
            Just(i64::MIN), Just(-1i64), Just(0i64), Just(i64::MAX),
            Just(i64::try_from(MAX_LIST_BYTES).expect("cap")),
            Just(i64::try_from(MAX_LIST_BYTES).expect("cap") + 1),
            0i64..=4096,
        ],
        len in prop_oneof![any::<usize>(), 0usize..=4096],
    ) {
        let r = check_list_size(size, len);
        match u64::try_from(size) {
            Err(_) => prop_assert_eq!(r.unwrap_err(), "negative size"),
            Ok(s) if s > MAX_LIST_BYTES => {
                prop_assert_eq!(r.unwrap_err(), "list file larger than 64 MiB");
            }
            Ok(s) if u64::try_from(len) == Ok(s) => prop_assert_eq!(r, Ok(s)),
            Ok(_) => prop_assert_eq!(r.unwrap_err(), "file size does not match manifest"),
        }
        // The exact-length case is always accepted below the cap.
        if let Ok(s) = u64::try_from(size)
            && s <= MAX_LIST_BYTES
        {
            let exact = usize::try_from(s).expect("cap fits usize");
            prop_assert_eq!(check_list_size(size, exact), Ok(s));
        }
    }

    /// P12: the check reads at most `size + 1` bytes from an endless source,
    /// and nothing at all when the size is over the cap or the hash malformed.
    #[test]
    fn p12_bounded_read(size in prop_oneof![0u64..=200_000, Just(MAX_LIST_BYTES + 1), Just(u64::MAX)]) {
        let mut src = Counting { n: 0 };
        let sha = sha_hex(b"");
        let r = check_list_reader(&sha, size, &mut src);
        prop_assert!(r.is_err() || size == 0);
        if size > MAX_LIST_BYTES {
            prop_assert_eq!(src.n, 0);
        } else {
            prop_assert!(src.n <= size + 1, "read {} for size {}", src.n, size);
        }
        let mut src = Counting { n: 0 };
        prop_assert!(check_list_reader("XYZ", size, &mut src).is_err());
        prop_assert_eq!(src.n, 0);
    }
}

/// Every error `parse_filter_config` / `parse_upstream` may return starts
/// with one of these.
const CONFIG_ERRORS: &[&str] = &[
    "configJson larger than 1 MiB",
    "upstreamJson larger than 1 MiB",
    "invalid filter config: ",
    "invalid filter configuration: ",
    "more than one list for category ",
];

fn assert_closed_config_error(err: &str) {
    assert!(
        CONFIG_ERRORS.iter().any(|p| err.starts_with(p)),
        "unexpected error {err:?}"
    );
    // Bounded, whatever the input: the serde detail is truncated.
    assert!(err.len() <= 1024, "error of {} bytes", err.len());
}

/// JSON values of any shape, to plug into config fields.
fn any_json() -> impl Strategy<Value = Value> {
    let leaf = prop_oneof![
        Just(Value::Null),
        any::<bool>().prop_map(Value::from),
        any::<i64>().prop_map(Value::from),
        any::<f64>().prop_map(Value::from),
        text().prop_map(Value::from),
        prop_oneof![
            Just("zero"),
            Just("nxdomain"),
            Just("ads"),
            Just("hashes"),
            Just("9.9.9.9:53"),
            Just("[::1]:53"),
            Just("/data/x.kfl"),
            Just("x.kfl")
        ]
        .prop_map(Value::from),
    ];
    leaf.prop_recursive(3, 24, 6, |inner| {
        prop_oneof![
            prop::collection::vec(inner.clone(), 0..6).prop_map(Value::from),
            prop::collection::btree_map(
                prop_oneof![
                    Just("ads".to_owned()),
                    Just("trackers".to_owned()),
                    Just("phishing".to_owned()),
                    Just("malware".to_owned()),
                    Just("kind".to_owned()),
                    Just("path".to_owned()),
                    "[a-z_]{0,8}"
                ],
                inner,
                0..6
            )
            .prop_map(|m| Value::Object(m.into_iter().collect())),
        ]
    })
}

fn valid_config() -> Value {
    json!({
        "upstream": ["9.9.9.9:53"],
        "block_mode": "zero",
        "categories": {"ads": true, "trackers": true, "phishing": true, "malware": true},
        "paused": false,
        "lists": [{"kind": "ads", "path": "/data/ads.kfl"}],
        "allow": ["example.com"],
    })
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 512, ..ProptestConfig::default() })]

    /// C1: arbitrary text as `configJson` / `upstreamJson` never panics and
    /// only produces the documented errors.
    #[test]
    fn c1_config_text_never_panics(text in prop_oneof![any::<String>(), "[\\[\\]{}\":,0-9a-z ]{0,200}"]) {
        if let Err(e) = parse_filter_config(&text) {
            assert_closed_config_error(&e.message);
        }
        if let Err(e) = parse_upstream(&text) {
            assert_closed_config_error(&e.message);
        }
    }

    /// C2: a valid config with one field replaced by any JSON value (or
    /// removed, or an extra field added) is either accepted or rejected with
    /// a documented error; an accepted one honours the limits.
    #[test]
    fn c2_config_field_mutation(
        field in prop_oneof![
            Just("upstream"), Just("block_mode"), Just("categories"), Just("paused"),
            Just("lists"), Just("allow"), Just("extra")
        ],
        value in prop::option::of(any_json()),
    ) {
        let mut cfg = valid_config();
        let obj = cfg.as_object_mut().expect("object");
        let added_extra = field == "extra" && value.is_some();
        match value {
            Some(v) => { obj.insert(field.to_owned(), v); }
            None => { obj.remove(field); }
        }
        match parse_filter_config(&cfg.to_string()) {
            Ok(spec) => {
                prop_assert!(!added_extra, "unknown field accepted");
                prop_assert!((1..=4).contains(&spec.config.upstream.len()));
                prop_assert!(spec.config.upstream.iter().all(|a| a.port() == 53));
                prop_assert!(spec.lists.len() <= 4);
                prop_assert!(spec.lists.iter().all(|l| l.path.is_absolute()));
                prop_assert!(spec.allow.len() <= MAX_ALLOW_ENTRIES);
            }
            Err(e) => assert_closed_config_error(&e.message),
        }
    }

    /// C3: the size cap is checked first, whatever the content.
    #[test]
    fn c3_config_size_cap(extra in 1usize..=64) {
        let big = " ".repeat(MAX_CONFIG_BYTES + extra);
        prop_assert_eq!(parse_filter_config(&big).unwrap_err(), "configJson larger than 1 MiB");
        prop_assert_eq!(parse_upstream(&big).unwrap_err(), "upstreamJson larger than 1 MiB");
    }
}

/// An endless source of zero bytes that counts what was read.
struct Counting {
    n: u64,
}

impl Read for Counting {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        buf.fill(0);
        self.n += buf.len() as u64;
        Ok(buf.len())
    }
}

// ---------------------------------------------------------------------------
// App scan (Plan 5a): arbitrary `trackersJson` and `paths`
// ---------------------------------------------------------------------------

/// The scan registry holds at most four contexts: the cases open theirs one at a time.
fn scan_lock() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    LOCK.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

const TRACKERS: &str = r#"{"format":1,"license":"Apache-2.0","trackers":[{"id":"fake","name":"Fake","category":"ads","prefixes":["Lio/github/egt17baa/fake/"]}]}"#;

/// Directory of the absolute paths of S2. It is never created, so they
/// never reach a real file (`..` is removed from the generated part).
fn scan_dir() -> String {
    std::env::temp_dir()
        .join(format!("korin-jni-props-scan-{}", std::process::id()))
        .to_str()
        .expect("utf-8 temp path")
        .to_owned()
}

/// One path of S2: relative, inside [`scan_dir`], or over 4096 bytes.
fn scan_path() -> impl Strategy<Value = String> {
    (0..3u8, any::<String>()).prop_map(|(mode, s)| {
        let s = s.replace("..", "_");
        match mode {
            0 => s.trim_start_matches('/').to_owned(),
            1 => format!("{}/{s}", scan_dir()),
            _ => format!("{}/{}{s}", scan_dir(), "a".repeat(MAX_PATH_BYTES)),
        }
    })
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 256, ..ProptestConfig::default() })]

    /// S1: arbitrary `trackersJson` never panics; it opens a context or fails
    /// with `invalid trackers: ...`, its detail cut at 200 characters.
    #[test]
    fn s1_trackers_json_never_panics(
        text in prop_oneof![
            any::<String>(),
            any_json().prop_map(|v| v.to_string()),
            any_json().prop_map(|v| json!({"format": 1, "license": "Apache-2.0", "trackers": [v]}).to_string()),
            "[a-z-]{0,12}".prop_map(|id| TRACKERS.replace("fake", &id)),
        ]
    ) {
        let _g = scan_lock();
        match scan_open(&text, None) {
            Ok(id) => {
                prop_assert!(id > 0);
                prop_assert_eq!(scan_close(id), Ok(()));
            }
            Err(e) => {
                let detail = e.message.strip_prefix("invalid trackers: ");
                prop_assert!(detail.is_some(), "unexpected error {:?}", e);
                prop_assert!(detail.unwrap_or_default().chars().count() <= 200);
            }
        }
    }

    /// S2: arbitrary `paths` and budgets never panic; the first failing
    /// rule, in the documented order, is the error, and otherwise every path
    /// has a result and the JSON has no tracker field.
    #[test]
    fn s2_hash_paths_never_panic(
        paths in prop::collection::vec(scan_path(), 0..=MAX_SCAN_PATHS + 2),
        budget in prop_oneof![1..=MAX_BUDGET_MS, any::<i64>()],
    ) {
        let expected = if paths.is_empty() || paths.len() > MAX_SCAN_PATHS {
            Some("need 1 to 64 paths")
        } else {
            paths.iter().find_map(|p| {
                if p.len() > MAX_PATH_BYTES {
                    Some("path too long")
                } else if !p.starts_with('/') {
                    Some("path must be absolute")
                } else {
                    None
                }
            }).or((!(1..=MAX_BUDGET_MS).contains(&budget)).then_some("budget out of range"))
        };
        let _g = scan_lock();
        let id = scan_open(TRACKERS, None).expect("open");
        let r = hash_app(id, &paths, budget);
        scan_close(id).expect("close");
        match (expected, r) {
            (Some(msg), r) => prop_assert_eq!(r.map_err(|e| e.message), Err(msg.to_owned())),
            (None, Ok(json)) => {
                let v: Value = serde_json::from_str(&json).expect("json");
                prop_assert_eq!(v["files"].as_array().map(Vec::len), Some(paths.len()));
                let keys: Vec<&String> = v.as_object().expect("object").keys().collect();
                prop_assert_eq!(keys, vec!["files", "hashes"]);
            }
            (None, Err(e)) => prop_assert!(false, "unexpected error {:?}", e),
        }
    }

    /// R1: whatever the tracker step can return, its encoded reply
    /// validates to the same values, and `nativeParseAnalysis` gives back
    /// the very bytes the analyzer wrote.
    #[test]
    fn encode_then_parse_roundtrips(
        trackers in prop::collection::btree_set("[a-z0-9-]{1,64}", 0..=256),
        issues in prop::sample::subsequence(ScanIssue::ALL.to_vec(), 0..=ScanIssue::ALL.len())
            .prop_shuffle(),
        dex_bytes in prop_oneof![0..=MAX_REPLY_DEX_BYTES, Just(MAX_REPLY_DEX_BYTES)],
    ) {
        let t = AppTrackers {
            trackers: trackers.into_iter().collect(),
            issues,
            dex_bytes_read: dex_bytes,
        };
        let bytes = encode_app_reply(&t);
        let parsed = parse_reply(&bytes, ReplyKind::App);
        let Ok(Reply::App(r)) = parsed else {
            return Err(TestCaseError::fail(format!("{parsed:?}")));
        };
        prop_assert_eq!(&r.trackers, &t.trackers);
        let codes: Vec<&str> = t.issues.iter().map(|i| i.code()).collect();
        prop_assert_eq!(r.issues.iter().map(String::as_str).collect::<Vec<_>>(), codes);
        prop_assert_eq!(r.dex_bytes, t.dex_bytes_read);
        prop_assert_eq!(parse_analysis(&bytes, "app"), Ok(String::from_utf8(bytes).expect("utf-8")));
    }

    /// R2: arbitrary bytes (and mutations of a valid reply) never panic;
    /// what validates re-encodes to a reply that validates the same.
    #[test]
    fn arbitrary_replies_never_panic(
        bytes in prop_oneof![
            prop::collection::vec(any::<u8>(), 0..512),
            (any::<usize>(), any::<u8>()).prop_map(|(at, b)| {
                let mut v = br#"{"v":1,"kind":"app","analyzer":6,"trackers":["fake"],"issues":["ratio"],"dex_bytes":3}"#.to_vec();
                let i = at % v.len();
                v[i] = b;
                v
            }),
            any_json().prop_map(|v| v.to_string().into_bytes()),
        ]
    ) {
        for kind in [ReplyKind::App, ReplyKind::File] {
            if let Ok(r) = parse_reply(&bytes, kind) {
                let again = parse_reply(r.to_json().as_bytes(), kind);
                prop_assert_eq!(again, Ok(r));
            }
        }
    }
}

/// What [`encode_file_reply`](korin_core::scan::encode_file_reply) must
/// give back of one analysis (Plan 5b Task 11): the same values, except
/// what the reply's limits drop (a package or permission too long, entries
/// that do not fit in 256 KiB), and then `result_limit`.
fn file_analysis() -> impl Strategy<Value = korin_core::scan::FileAnalysis> {
    use korin_core::scan::{
        ApkFacts, FileAnalysis, FileFinding, FileFormat, FileIssue, FindingCode,
    };
    let formats = vec![
        FileFormat::Zip,
        FileFormat::Apk,
        FileFormat::OfficeOpenXml,
        FileFormat::Pdf,
        FileFormat::Elf,
        FileFormat::Pe,
        FileFormat::Rar,
        FileFormat::SevenZip,
        FileFormat::Gzip,
        FileFormat::Tar,
        FileFormat::Ole2,
        FileFormat::Image,
        FileFormat::Video,
        FileFormat::Sound,
        FileFormat::Font,
        FileFormat::Other,
    ];
    let finding = (
        prop::sample::select(FindingCode::ALL.to_vec()),
        "[a-zA-Z0-9/!.é\u{202e} ]{0,40}",
    )
        .prop_map(|(code, path)| FileFinding { code, path });
    let entry = ("[a-z0-9/!._\"\\\\]{0,60}", any::<[u8; 32]>());
    // Many entries with long paths, so that some replies do not fit.
    let bulk = (0usize..3_000, 0usize..=4_094).prop_map(|(n, len)| {
        (0..n)
            .map(|i| {
                (
                    format!("{i}/{}", "p".repeat(len.saturating_sub(8))),
                    [i as u8; 32],
                )
            })
            .collect::<Vec<_>>()
    });
    let apk = (
        prop::option::of("[a-z.]{0,300}"),
        prop::collection::btree_set("[a-zA-Z._]{1,300}", 0..20),
        any::<(bool, bool, bool)>(),
        prop::option::of(any::<bool>()),
        prop::collection::btree_set("[a-z0-9-]{1,64}", 0..20),
    )
        .prop_map(
            |(package, permissions, (a, n, d), launcher, trackers)| ApkFacts {
                package,
                permissions: permissions.into_iter().collect(),
                accessibility_service: a,
                notification_listener: n,
                device_admin: d,
                launcher,
                trackers: trackers.into_iter().collect(),
            },
        );
    (
        prop::sample::select(formats),
        prop::collection::vec(finding, 0..50),
        prop_oneof![prop::collection::vec(entry, 0..100), bulk],
        prop::option::of(apk),
        prop::sample::subsequence(FileIssue::ALL.to_vec(), 0..=FileIssue::ALL.len()).prop_shuffle(),
        // Not always as long as the entries: missing means not executable.
        prop::collection::vec(any::<bool>(), 0..3_000),
    )
        .prop_map(|(format, findings, entries, apk, mut issues, executable)| {
            // What `scan::file` guarantees (and the validator checks): APK
            // facts with the `apk` format only, an unknown launcher with
            // the issue that says why, and the formats told only by their
            // first bytes with the one that says that.
            let format = match (&apk, format) {
                (Some(_), _) => FileFormat::Apk,
                (None, FileFormat::Apk) => FileFormat::Zip,
                (None, other) => other,
            };
            let explained = issues.contains(&FileIssue::LauncherUnknown)
                || issues.contains(&FileIssue::Manifest);
            if apk.as_ref().is_some_and(|a| a.launcher.is_none()) && !explained {
                issues.push(FileIssue::LauncherUnknown);
            }
            if format.is_media() && !issues.contains(&FileIssue::HashOnlyFormat) {
                issues.push(FileIssue::HashOnlyFormat);
            }
            FileAnalysis {
                format,
                findings,
                entries,
                executable,
                apk,
                issues: issues.iter().map(|i| i.code().to_string()).collect(),
            }
        })
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 256, ..ProptestConfig::default() })]

    /// R3: whatever `scan::file` can return, its encoded reply is at most
    /// 256 KiB, validates, says `result_limit` exactly when something was
    /// left out, and `nativeParseAnalysis` gives back the very bytes.
    #[test]
    fn encode_then_parse_file_roundtrips(a in file_analysis()) {
        use korin_core::scan::encode_file_reply;
        use korin_core::scan::reply::MAX_REPLY_BYTES;
        let bytes = encode_file_reply(&a);
        prop_assert!(bytes.len() <= MAX_REPLY_BYTES);
        let parsed = parse_reply(&bytes, ReplyKind::File);
        let Ok(Reply::File(r)) = parsed else {
            return Err(TestCaseError::fail(format!("{parsed:?}")));
        };
        prop_assert_eq!(&r.format, a.format.code());
        // What the reply's per-item limits leave out (`result_limit`).
        let apk = a.apk.as_ref().map(|want| korin_core::scan::ReplyApk {
            package: want.package.clone().filter(|p| p.len() <= 256),
            permissions: want.permissions.iter().filter(|p| p.len() <= 256).cloned().collect(),
            accessibility_service: want.accessibility_service,
            notification_listener: want.notification_listener,
            device_admin: want.device_admin,
            launcher: want.launcher,
            trackers: want.trackers.clone(),
        });
        let item_limited = match (&a.apk, &apk) {
            (Some(want), Some(got)) => {
                got.package != want.package || got.permissions.len() < want.permissions.len()
            }
            _ => false,
        };
        let mut issues = a.issues.clone();
        if item_limited {
            issues.push("result_limit".to_string());
        }
        // The whole reply, before the 256 KiB fit.
        let whole = korin_core::scan::FileReply {
            format: a.format.code().to_string(),
            findings: a
                .findings
                .iter()
                .map(|f| ReplyFinding { code: f.code.code().to_string(), path: f.path.clone() })
                .collect(),
            entries: a
                .entries
                .iter()
                .map(|(path, sha)| ReplyEntry { path: path.clone(), sha256: hex::encode(sha) })
                .collect(),
            apk,
            issues,
        };
        if Reply::File(whole.clone()).to_json().len() <= MAX_REPLY_BYTES {
            // It fits: sent as it is.
            prop_assert_eq!(&r, &whole);
        } else {
            let mut issues = a.issues.clone();
            issues.push("result_limit".to_string());
            prop_assert_eq!(&r.issues, &issues);
            // A path is whole, or `…` and its end.
            let shortened = |got: &str, want: &str| {
                got == want
                    || got.strip_prefix('…').is_some_and(|end| end.len() < want.len() && want.ends_with(end))
            };
            prop_assert!(r.findings.len() <= whole.findings.len());
            prop_assert!(r.findings.len() >= whole.findings.len().min(1));
            for (got, want) in r.findings.iter().zip(&whole.findings) {
                prop_assert_eq!(&got.code, &want.code);
                prop_assert!(shortened(&got.path, &want.path), "{:?} {:?}", got.path, want.path);
            }
            // Every entry is one of the analysis's, each hash once; with
            // these few distinct hashes (at most ~360), every one is sent.
            let mut sent = std::collections::BTreeSet::new();
            for got in &r.entries {
                prop_assert!(sent.insert(got.sha256.clone()), "repeated {}", got.sha256);
                prop_assert!(
                    whole.entries.iter().any(|w| w.sha256 == got.sha256 && shortened(&got.path, &w.path)),
                    "{:?}", got.path
                );
            }
            let all: std::collections::BTreeSet<String> =
                whole.entries.iter().map(|e| e.sha256.clone()).collect();
            prop_assert_eq!(sent, all);
            match (&whole.apk, &r.apk) {
                (None, None) => {}
                (Some(want), Some(got)) => {
                    prop_assert_eq!(&got.package, &want.package);
                    prop_assert!(got.permissions.iter().all(|p| want.permissions.contains(p)));
                    prop_assert_eq!(got.accessibility_service, want.accessibility_service);
                    prop_assert_eq!(got.notification_listener, want.notification_listener);
                    prop_assert_eq!(got.device_admin, want.device_admin);
                    prop_assert_eq!(got.launcher, want.launcher);
                    prop_assert_eq!(&got.trackers, &want.trackers);
                }
                other => return Err(TestCaseError::fail(format!("apk {other:?}"))),
            }
        }
        prop_assert_eq!(
            parse_analysis(&bytes, "file"),
            Ok(String::from_utf8(bytes).expect("utf-8"))
        );
    }
}
