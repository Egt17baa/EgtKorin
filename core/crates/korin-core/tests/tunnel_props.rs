// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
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

/// `forwarder_ops` input that crosses the retired-socket cap (16) on every run: 24-entry table,
/// then 20 rounds of "forward one query, move the only resolver to the other listener". Each
/// move retires the socket that has that round's query in flight, so the 17th move fails the
/// oldest retired socket inside the driver, which then checks its invariants (at most 16 retired
/// sockets) and conservation.
///
/// Op encoding (see `forwarder_ops`): the first byte picks the table size (bit 0 set: 24).
/// `forward` is an op byte in 0..=5 followed by `flags` (low 3 bits: name length - 1; bits 6-7:
/// no OPT when 0), the client ID (2 bytes) and one letter byte per name character.
/// `set_upstreams` is op byte 10, then `n` (`n & 3` + 1 addresses), then one byte per address:
/// an index into [listener 0, listener 1, listener 2, closed port], taken modulo 4. The driver
/// starts on listener 0. No `expire` and no `fail_slot`, and never the closed port, so every
/// send succeeds and nothing times out.
fn cap_crossing_ops() -> Vec<u8> {
    const FORWARD: u8 = 0;
    const SET_UPSTREAMS: u8 = 10;
    let mut ops = vec![0x01];
    for round in 0..20u8 {
        // Query `<letter>.example`, no OPT, client ID = round.
        ops.extend_from_slice(&[FORWARD, 0x00, 0, round, round]);
        // One resolver: listener 1 on even rounds, listener 0 on odd ones.
        let listener = if round % 2 == 0 { 1 } else { 0 };
        ops.extend_from_slice(&[SET_UPSTREAMS, 0, listener]);
    }
    ops
}

#[test]
fn forwarder_ops_fixed_input_reaches_the_retired_cap() {
    forwarder_ops(&cap_crossing_ops());
}

/// The committed fuzz seed (`core/fuzz/seeds/forwarder_ops/`, passed to `cargo fuzz run
/// forwarder_ops` as a second corpus directory by `core.yml`) is exactly [`cap_crossing_ops`], so
/// the fuzzer's mutations start from a state past the retired-socket cap (Task 17 A3, Rust M2).
#[test]
fn forwarder_ops_fuzz_seed_is_the_cap_crossing_input() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fuzz/seeds/forwarder_ops/cap_crossing_ops"
    );
    let seed = std::fs::read(path).unwrap_or_else(|e| panic!("{path}: {e}"));
    assert_eq!(
        seed,
        cap_crossing_ops(),
        "{path} differs from cap_crossing_ops()"
    );
}
