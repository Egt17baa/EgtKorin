// SPDX-License-Identifier: Apache-2.0
//! Tests for the safe API behind the JNI entry points.

use korin_core::manifest::{ListKind, SourceInfo, generate_keypair, sign_manifest};
use std::os::fd::OwnedFd;

use korin_core::dns::{BlockMode, Category};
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
    MAX_APP_FDS, MAX_BUDGET_MS, MAX_DEX_BUDGET_BYTES, MAX_MATCH_HASHES, MAX_PATH_BYTES,
    MAX_SCAN_CONTEXTS, MAX_SCAN_PATHS, MAX_TRACKERS_JSON_BYTES, analyze_app_fds, analyzer_version,
    check_list_path, check_raw_fds, check_reply_len, hash_app, match_hashes, parse_analysis,
    scan_close, scan_open,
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
    assert_eq!(spec.allow, vec!["example.com".to_owned()]);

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
    let err = parse_filter_config(&cfg.to_string()).unwrap_err().message;
    assert!(
        err.starts_with("invalid filter config: allow has more than 10000 entries"),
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
    let reply = analyze_app_fds(id, &fds, 1, 0).expect("zero dex budget");
    let Ok(Reply::App(r)) = parse_reply(&reply, ReplyKind::App) else {
        panic!("{}", String::from_utf8_lossy(&reply));
    };
    assert!(r.trackers.is_empty());
    assert_eq!(r.issues, vec!["dex_too_large"]);
    assert_eq!(r.dex_bytes, 1, "the probe byte");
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
            r#"{{"v":1,"kind":"app","analyzer":1,"trackers":["fake"],"issues":[],"dex_bytes":{dex_len}}}"#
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
    assert_eq!(ANALYZER_VERSION, 1);
}

// ---------------------------------------------------------------------------
// The analyzer's reply (`parse_reply`, `nativeParseAnalysis`)
// ---------------------------------------------------------------------------

/// A valid app reply with `fields` replaced or added (JSON fragments).
fn app_reply(fields: &[(&str, &str)]) -> Vec<u8> {
    let mut all: Vec<(String, String)> = [
        ("v", "1"),
        ("kind", r#""app""#),
        ("analyzer", "1"),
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
        "analyzer":1, "kind":"app", "v":1 } "#;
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
    let e = parse_err(br#"{"v":1,"kind":"app","analyzer":1,"trackers":[],"issues":[]}"#);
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
    // File replies arrive with Task 11.
    assert_eq!(
        parse_reply(&app_reply(&[("kind", r#""file""#)]), ReplyKind::File),
        Err(ReplyError::FileUnsupported)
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
    for v in ["0", "2", "4294967295"] {
        assert_eq!(
            parse_err(&app_reply(&[("analyzer", v)])),
            "analyzer version mismatch"
        );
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
