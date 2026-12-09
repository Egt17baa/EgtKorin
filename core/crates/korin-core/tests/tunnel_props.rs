// SPDX-License-Identifier: Apache-2.0
//! Properties: whatever bytes are written into the tun, the filter thread keeps running and sends
//! at most one reply per packet; and the upstream forwarder keeps its invariants under any
//! sequence of operations (`forwarder_ops`).
#![cfg(any(target_os = "linux", target_os = "android"))]

use std::time::Duration;

use korin_core::tunnel::{FilterStatus, Tuning, forwarder_ops, spawn_filter_tuned};
use proptest::prelude::*;

#[path = "support/tunnel.rs"]
mod support;
use support::*;

/// A packet: random bytes, or a valid query (IPv4 or IPv6, blocked or allowed name) mutated by
/// truncation and byte overwrites, or a query whose name is a DNS compression loop.
fn packet() -> impl Strategy<Value = Vec<u8>> {
    let valid = (
        any::<bool>(),
        prop::sample::select(vec![
            "ads.example.com",
            "x.ads.example.com",
            "c2.evil.example",
            "good.example.net",
            "a",
        ]),
        any::<u16>(),
        prop::sample::select(vec![TYPE_A, TYPE_AAAA, 16, 255]),
    )
        .prop_map(|(v6, name, id, qtype)| {
            if v6 {
                query_v6(name, qtype, id, CLIENT_PORT)
            } else {
                query_v4(name, qtype, id, CLIENT_PORT)
            }
        });
    let mutated = (
        valid.clone(),
        prop::collection::vec((any::<prop::sample::Index>(), any::<u8>()), 0..6),
        any::<prop::sample::Index>(),
        any::<bool>(),
    )
        .prop_map(|(mut p, edits, cut, truncate)| {
            for (at, byte) in edits {
                let i = at.index(p.len());
                p[i] = byte;
            }
            if truncate {
                p.truncate(cut.index(p.len() + 1));
            }
            p
        });
    let looped = any::<bool>().prop_map(|v6| {
        // QNAME = pointer to itself at offset 12.
        let mut p = if v6 {
            query_v6("a", TYPE_A, 1, CLIENT_PORT)
        } else {
            query_v4("a", TYPE_A, 1, CLIENT_PORT)
        };
        let dns = if v6 { 48 } else { 28 };
        p[dns + 12] = 0xC0;
        p[dns + 13] = 12;
        p
    });
    prop_oneof![
        3 => prop::collection::vec(any::<u8>(), 0..1600),
        5 => mutated,
        3 => valid,
        1 => looped,
    ]
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 32, ..ProptestConfig::default() })]

    #[test]
    fn arbitrary_packets_keep_running_and_reply_at_most_once(
        packets in prop::collection::vec(packet(), 1..24)
    ) {
        let fake = FakeDns::start(FakeMode::Silent);
        let (tun, peer) = tun_pair();
        // Short upstream timeout so every forwarded query is answered (SERVFAIL) within the case.
        let tuning = Tuning {
            any_upstream_port: true,
            timeout: Duration::from_millis(100),
            ..Tuning::default()
        };
        let h = spawn_filter_tuned(
            tun,
            engine(&["ads.example.com"], &["evil.example"], &["ok.ads.example.com"]),
            config(fake.addr),
            tuning,
        )
        .expect("spawn");
        for p in &packets {
            peer.send(p).expect("send");
        }
        let mut replies = 0;
        while recv(&peer, Duration::from_millis(400)).is_some() {
            replies += 1;
        }
        prop_assert!(replies <= packets.len(), "{replies} replies to {} packets", packets.len());
        prop_assert_eq!(h.status(), FilterStatus::Running);
        h.stop();
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 256, ..ProptestConfig::default() })]

    /// `forwarder_ops` asserts the forwarder's invariants after every operation (see its docs):
    /// pending table bound, `order` and in-flight bookkeeping, slot states, the retired-socket
    /// cap and conservation of queries.
    #[test]
    fn forwarder_invariants_hold(ops in prop::collection::vec(any::<u8>(), 0..512)) {
        forwarder_ops(&ops);
    }
}
