// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
#![no_main]
use korin_core::manifest::{generate_keypair, sign_manifest, verify_manifest};
use libfuzzer_sys::fuzz_target;
use std::sync::OnceLock;

// Input layout: 32-byte public key, 64-byte signature, rest is the message.
// The message is also verified under a valid signature from a fixed-per-run
// keypair, so the JSON parser and validator behind the signature check are
// reached.
fuzz_target!(|data: &[u8]| {
    static KEYS: OnceLock<([u8; 32], [u8; 32])> = OnceLock::new();
    let (pk, sk) = KEYS.get_or_init(generate_keypair);
    let Ok(sig) = sign_manifest(data, sk) else {
        return;
    };
    let _ = verify_manifest(data, &sig, pk);

    if data.len() < 96 {
        return;
    }
    let (key, rest) = data.split_at(32);
    let (sig, msg) = rest.split_at(64);
    let Ok(key) = <[u8; 32]>::try_from(key) else {
        return;
    };
    let _ = verify_manifest(msg, sig, &key);
});
