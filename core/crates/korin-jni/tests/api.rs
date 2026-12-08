// SPDX-License-Identifier: Apache-2.0
//! Tests for the safe API behind the JNI entry points.

use korin_core::manifest::{ListKind, SourceInfo, generate_keypair, sign_manifest};
use std::os::fd::OwnedFd;

use korin_core::dns::{BlockMode, Category};
use korin_core::tunnel::{EnabledCategories, FilterConfig};
use korin_jni::api::{
    ListInfo, MAX_ALLOW_ENTRIES, MAX_CONFIG_BYTES, MAX_LIST_BYTES, MAX_MANIFEST_BYTES,
    MAX_PUBLIC_KEYS, ManifestInfo, SIGNATURE_BYTES, check_list_file, check_list_reader,
    check_list_size, check_manifest_len, check_sha256_hex, check_sig_len, filter_poll_events,
    filter_start, filter_status, filter_stop, filter_update, parse_filter_config, parse_upstream,
    passthrough_start, validate_list_file, verify_manifest, version,
};

#[path = "support/filter.rs"]
mod support;
use support::*;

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
    let err = verify_manifest(&[&public], &sig, &m).unwrap_err();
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
    let err = check_list_reader(SHA_ABC, MAX_LIST_BYTES + 1, std::io::repeat(0)).unwrap_err();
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
        let err = parse_filter_config(&cfg.to_string()).unwrap_err();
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
        let err = parse_filter_config(&cfg.to_string()).unwrap_err();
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
        let err = parse_filter_config(&cfg.to_string()).unwrap_err();
        assert!(err.starts_with(expected), "{field}: {err}");
    }
    let err = parse_filter_config("not json").unwrap_err();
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
    let err = filter_update(id, &config_json(Some(&bad), &[])).unwrap_err();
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
    let err = filter_start(OwnedFd::from(tun), "{}").unwrap_err();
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
    let err = validate_list_file("ads", &cut).unwrap_err();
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
    let err = validate_list_file("hashes", &cut).unwrap_err();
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
    let err = validate_list_file("ads", missing.to_str().expect("utf-8")).unwrap_err();
    assert!(err.starts_with("cannot read list"), "{err}");
}
