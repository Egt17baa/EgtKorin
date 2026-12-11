// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
#![no_main]
//! `korin_jni::api::verify_manifest` (the JNI-free layer behind
//! `nativeVerifyManifest`): length gates, key hex, signature, JSON, summary.
use korin_core::manifest::{generate_keypair, sign_manifest};
use korin_jni::api::{ApiError, ErrorKind, verify_manifest};
use libfuzzer_sys::fuzz_target;
use std::sync::OnceLock;

const ERRORS: &[&str] = &[
    "manifest larger than 1 MiB",
    "signature must be 64 bytes",
    "need 1 to 8 public keys",
    "public key must be 64 lowercase hex characters",
    "bad signature",
    "bad public key",
    "invalid manifest JSON",
    "invalid manifest:",
];

fn check(r: Result<korin_jni::api::ManifestInfo, ApiError>) {
    match r {
        Ok(info) => {
            // The JSON handed to Kotlin is clean and re-parses.
            let out = serde_json::to_string(&info).expect("serialise");
            assert!(out.bytes().all(|b| b >= 0x20));
            let _: serde_json::Value = serde_json::from_str(&out).expect("re-parse");
        }
        Err(e) => {
            assert!(ERRORS.iter().any(|p| e.message.starts_with(p)), "{e:?}");
            // Nothing is read from disk or reserved beyond the 1 MiB gate.
            assert!(
                [ErrorKind::Content, ErrorKind::Limit, ErrorKind::Argument].contains(&e.kind),
                "{e:?}"
            );
        }
    }
}

// Input layout: 32-byte key | sig_len: u8 | sig | message. The message is
// also verified under a valid signature from a fixed-per-run key pair so the
// parser and the summary behind the signature check are reached.
fuzz_target!(|data: &[u8]| {
    static KEYS: OnceLock<([u8; 32], [u8; 32])> = OnceLock::new();
    let (pk, sk) = KEYS.get_or_init(generate_keypair);
    if let Ok(sig) = sign_manifest(data, sk) {
        check(verify_manifest(&[hex::encode(pk)], &sig, data));
    }

    let Some((key, rest)) = data.split_at_checked(32) else {
        return;
    };
    let Some((&sig_len, rest)) = rest.split_first() else {
        return;
    };
    let Some((sig, msg)) = rest.split_at_checked(usize::from(sig_len)) else {
        return;
    };
    let r = verify_manifest(&[hex::encode(key)], sig, msg);
    assert!(r.is_err(), "unsigned input verified");
    check(r);
});
