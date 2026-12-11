// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
//! Shared helpers for the filter bridge tests (`tests/api.rs`, `tests/jvm.rs`): a `socketpair`
//! standing in for the tun device, an IPv4/UDP DNS query builder, fabricated KFL2/KHS1 lists in a
//! temporary directory and `configJson` builders. All data is fabricated.
#![allow(dead_code)]

use std::os::unix::net::UnixDatagram;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use korin_core::filter::{DomainSet, MatchKind};
use korin_core::hashset::HashSet256;

pub const CLIENT_V4: [u8; 4] = [10, 0, 0, 2];
pub const DNS_V4: [u8; 4] = [10, 111, 222, 1];
pub const CLIENT_PORT: u16 = 40000;
pub const TYPE_A: u16 = 1;
/// Generous bound for a reply that needs no upstream round trip.
pub const PROMPT: Duration = Duration::from_secs(5);

/// `(tun end handed to the filter, peer end the test plays the kernel with)`.
pub fn tun_pair() -> (UnixDatagram, UnixDatagram) {
    UnixDatagram::pair().expect("socketpair")
}

/// IPv4/UDP DNS query `10.0.0.2:40000 -> 10.111.222.1:53` (checksums zero: the parser ignores them).
pub fn query_v4(name: &str, qtype: u16, id: u16) -> Vec<u8> {
    let mut d = Vec::new();
    d.extend_from_slice(&id.to_be_bytes());
    d.extend_from_slice(&0x0100u16.to_be_bytes()); // RD
    d.extend_from_slice(&1u16.to_be_bytes());
    d.extend_from_slice(&[0; 6]);
    for label in name.split('.') {
        d.push(u8::try_from(label.len()).expect("label"));
        d.extend_from_slice(label.as_bytes());
    }
    d.push(0);
    d.extend_from_slice(&qtype.to_be_bytes());
    d.extend_from_slice(&1u16.to_be_bytes());

    let mut u = Vec::new();
    u.extend_from_slice(&CLIENT_PORT.to_be_bytes());
    u.extend_from_slice(&53u16.to_be_bytes());
    u.extend_from_slice(&u16::try_from(8 + d.len()).expect("len").to_be_bytes());
    u.extend_from_slice(&[0, 0]);
    u.extend_from_slice(&d);

    let mut p = vec![0x45, 0];
    p.extend_from_slice(&u16::try_from(20 + u.len()).expect("len").to_be_bytes());
    p.extend_from_slice(&[0, 0, 0, 0, 64, 17, 0, 0]);
    p.extend_from_slice(&CLIENT_V4);
    p.extend_from_slice(&DNS_V4);
    p.extend_from_slice(&u);
    p
}

/// Reads one reply packet from the tun peer and returns `(dns id, rcode, last 4 bytes)`.
pub fn recv_reply(peer: &UnixDatagram) -> (u16, u8, [u8; 4]) {
    peer.set_read_timeout(Some(PROMPT)).expect("timeout");
    let mut buf = [0u8; 2048];
    let n = peer.recv(&mut buf).expect("reply from the filter");
    let p = &buf[..n];
    assert_eq!(p[0] >> 4, 4, "IPv4 reply");
    let dns = &p[28..];
    let tail: [u8; 4] = p[n - 4..].try_into().expect("tail");
    (u16::from_be_bytes([dns[0], dns[1]]), dns[3] & 0x0f, tail)
}

/// Fresh, empty directory under the system temp dir, removed on drop.
pub struct TempDir(pub PathBuf);

impl TempDir {
    pub fn new(tag: &str) -> TempDir {
        static N: AtomicUsize = AtomicUsize::new(0);
        let p = std::env::temp_dir().join(format!(
            "korin-jni-{tag}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).expect("temp dir");
        TempDir(p)
    }

    pub fn write(&self, name: &str, bytes: &[u8]) -> String {
        let p = self.0.join(name);
        std::fs::write(&p, bytes).expect("write list");
        p.to_str().expect("utf-8 temp path").to_owned()
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// KFL2 bytes blocking `entries` and their subdomains.
pub fn kfl(entries: &[&str]) -> Vec<u8> {
    DomainSet::build(entries.iter().map(|e| ((*e).to_owned(), MatchKind::Suffix)))
        .expect("rng")
        .to_bytes()
        .expect("kfl")
}

/// KHS1 bytes holding the SHA-256 of `items`.
pub fn khs(items: &[&[u8]]) -> Vec<u8> {
    HashSet256::build(
        items
            .iter()
            .map(|b| korin_core::hashset::sha256_reader(*b).expect("hash")),
    )
    .to_bytes()
    .expect("khs")
}

/// A valid `configJson` with one ads list at `ads_path` (or none) and the given allowlist.
pub fn config_json(ads_path: Option<&str>, allow: &[&str]) -> String {
    let lists: Vec<serde_json::Value> = ads_path
        .map(|p| serde_json::json!({"kind": "ads", "path": p}))
        .into_iter()
        .collect();
    serde_json::json!({
        "upstream": ["192.0.2.53:53"],
        "block_mode": "zero",
        "categories": {"ads": true, "trackers": true, "phishing": true, "malware": true},
        "paused": false,
        "lists": lists,
        "allow": allow,
    })
    .to_string()
}
