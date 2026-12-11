// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
//! DNS filter loop over a fake tun (`socketpair`, `SOCK_DGRAM`) and a fake resolver on 127.0.0.1.
#![cfg(any(target_os = "linux", target_os = "android"))]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use korin_core::dns::{BlockMode, Category, Decision, DnsEngine, Outcome};
use korin_core::tunnel::{
    Action, BlockEvent, EVENT_CAPACITY, FilterHandle, FilterStatus, ListFile, MAX_LIST_BYTES,
    MAX_PENDING, Tuning, TunnelError, UPSTREAM_SOCKET_QUERIES, UPSTREAM_TIMEOUT, classify,
    load_engine, spawn_filter, spawn_filter_tuned, spawn_passthrough, spawn_passthrough_tuned,
};

#[path = "support/tunnel.rs"]
mod support;
use support::*;

/// Test tuning: production values, but the fake resolver listens on an ephemeral port, not 53.
fn tuning() -> Tuning {
    Tuning {
        any_upstream_port: true,
        ..Tuning::default()
    }
}

fn start(
    engine: korin_core::dns::DnsEngine,
    cfg: korin_core::tunnel::FilterConfig,
) -> (FilterHandle, std::os::unix::net::UnixDatagram) {
    let (tun, peer) = tun_pair();
    let h = spawn_filter_tuned(tun, engine, cfg, tuning()).expect("spawn filter");
    (h, peer)
}

fn v4(a: [u8; 4], port: u16) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::from(a)), port)
}

/// Fresh, empty directory under the system temp dir, removed on drop.
struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> TempDir {
        static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let p = std::env::temp_dir().join(format!(
            "korin-tunnel-{tag}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).expect("temp dir");
        TempDir(p)
    }
    fn write(&self, name: &str, bytes: &[u8]) -> PathBuf {
        let p = self.0.join(name);
        std::fs::write(&p, bytes).expect("write list");
        p
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn ads_list(dir: &TempDir, entries: &[&str]) -> ListFile {
    ListFile {
        category: Category::Ads,
        path: dir.write("ads.kfl", &set(entries).to_bytes().expect("kfl")),
    }
}

/// Category blocking `name` in `engine`, if any.
fn category_of(engine: &DnsEngine, name: &str) -> Option<Category> {
    match engine.decide_packet(&query_v4(name, TYPE_A, 1, CLIENT_PORT)) {
        Outcome::Reply {
            decision: Decision::Blocked(c),
            ..
        } => Some(c),
        _ => None,
    }
}

/// Asserts `r` is the fake resolver's answer to a query from the test client with `id`.
fn assert_forwarded_answer(r: &Reply, id: u16) {
    assert_eq!(r.id(), id, "original DNS ID restored");
    assert_eq!(r.rcode(), 0);
    assert_eq!(r.ancount(), 1);
    assert_eq!(
        r.tail(4),
        &[1, 2, 3, 4],
        "the upstream's answer is passed through"
    );
}

#[test]
fn blocked_query_answered_without_upstream() {
    let cfg = config(dead_upstream());
    let (h, peer) = start(engine(&["ads.example.com"], &[], &[]), cfg);
    let sent = Instant::now();
    peer.send(&query_v4("x.ads.example.com", TYPE_A, 0x4242, CLIENT_PORT))
        .unwrap();
    let r = recv_reply(&peer, PROMPT);
    assert!(sent.elapsed() < PROMPT);
    assert!(!r.v6);
    assert_eq!(
        (r.src.as_slice(), r.dst.as_slice()),
        (&DNS_V4[..], &CLIENT_V4[..])
    );
    assert_eq!((r.src_port, r.dst_port), (53, CLIENT_PORT));
    assert_eq!(r.id(), 0x4242);
    assert_eq!(r.rcode(), 0);
    assert_eq!(r.ancount(), 1);
    assert_eq!(r.tail(4), &[0, 0, 0, 0], "blocked A answered with 0.0.0.0");

    let (events, dropped) = h.drain_events(10);
    assert_eq!(dropped, 0);
    assert_eq!(events.len(), 1);
    let e: &BlockEvent = &events[0];
    assert_eq!(e.domain, "x.ads.example.com");
    assert_eq!(e.category, Category::Ads);
    assert_eq!(e.src, v4(CLIENT_V4, CLIENT_PORT));
    assert_eq!(e.dst, v4(DNS_V4, 53));
    assert!(e.unix_ms > 1_600_000_000_000, "wall-clock milliseconds");
    assert_eq!(h.status(), FilterStatus::Running);
    h.stop();
}

#[test]
fn allowed_query_forwarded_and_wrapped() {
    let fake = FakeDns::start(FakeMode::Answer);
    let (h, peer) = start(engine(&["ads.example.com"], &[], &[]), config(fake.addr));
    let q = query_v4("Good.Example.net", TYPE_A, 0x1111, 41000);
    peer.send(&q).unwrap();
    let r = recv_reply(&peer, PROMPT);
    assert_forwarded_answer(&r, 0x1111);
    assert_eq!(
        (r.src.as_slice(), r.dst.as_slice()),
        (&DNS_V4[..], &CLIENT_V4[..])
    );
    assert_eq!((r.src_port, r.dst_port), (53, 41000));
    // The resolver got the client's DNS payload, question untouched (only the ID differs, and
    // an OPT record is appended: see the EDNS0 tests).
    let seen = fake.seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 1);
    let client_dns = &q[28..];
    assert_eq!(&seen[0][2..10], &client_dns[2..10]);
    assert_eq!(&seen[0][12..client_dns.len()], &client_dns[12..]);
    // The question name keeps its original case in the reply.
    assert_eq!(&r.dns[12..12 + client_dns.len() - 12], &client_dns[12..]);
    assert_eq!(
        h.drain_events(10),
        (vec![], 0),
        "allowed queries make no events"
    );
    h.stop();
}

#[test]
fn timeout_yields_servfail() {
    assert_eq!(UPSTREAM_TIMEOUT, Duration::from_secs(3));
    let fake = FakeDns::start(FakeMode::Silent);
    let (h, peer) = start(engine(&[], &[], &[]), config(fake.addr));
    let sent = Instant::now();
    peer.send(&query_v4("slow.example.net", TYPE_A, 7, CLIENT_PORT))
        .unwrap();
    let r = recv_reply(&peer, Duration::from_secs(6));
    let waited = sent.elapsed();
    assert_eq!(r.id(), 7);
    assert_eq!(r.rcode(), 2, "SERVFAIL");
    assert!(
        waited >= Duration::from_millis(2900) && waited <= Duration::from_millis(3500),
        "SERVFAIL after the 3 s timeout, got {waited:?}"
    );
    assert!(wait_until(PROMPT, || fake.count.load(Ordering::Acquire) == 1));
    h.stop();
}

#[test]
fn pending_table_full_evicts_oldest_with_servfail() {
    assert_eq!(MAX_PENDING, 512);
    let fake = FakeDns::start(FakeMode::Silent);
    let (h, peer) = start(engine(&[], &[], &[]), config(fake.addr));
    let sent = Instant::now();
    for id in 1..=MAX_PENDING as u16 + 1 {
        peer.send(&query_v4(
            &format!("q{id}.example.net"),
            TYPE_A,
            id,
            CLIENT_PORT,
        ))
        .unwrap();
    }
    // The 513th query evicts the oldest, answered SERVFAIL long before its 3 s timeout.
    let r = recv_reply(&peer, PROMPT);
    assert!(sent.elapsed() < Duration::from_millis(2500));
    assert_eq!(r.id(), 1, "the oldest pending query is evicted");
    assert_eq!(r.rcode(), 2);
    assert!(
        recv(&peer, Duration::from_millis(300)).is_none(),
        "only one eviction"
    );
    // Not `== 513`: a burst of 513 datagrams can overflow the fake resolver's receive buffer
    // when the machine is busy, which says nothing about the filter.
    assert!(wait_until(PROMPT, || fake.count.load(Ordering::Acquire) > 0));
    h.stop();
}

#[test]
fn upstream_socket_error_is_recreated() {
    let fake = FakeDns::start(FakeMode::Answer);
    let addr = fake.addr;
    let (h, peer) = start(engine(&[], &[], &[]), config(addr));
    peer.send(&query_v4("a.example.net", TYPE_A, 1, CLIENT_PORT))
        .unwrap();
    assert_forwarded_answer(&recv_reply(&peer, PROMPT), 1);

    // Resolver gone: the kernel reports the ICMP port unreachable as a socket error, and the
    // pending query is failed at once instead of waiting for the timeout.
    fake.shutdown();
    let sent = Instant::now();
    peer.send(&query_v4("b.example.net", TYPE_A, 2, CLIENT_PORT))
        .unwrap();
    let r = recv_reply(&peer, Duration::from_secs(5));
    assert_eq!((r.id(), r.rcode()), (2, 2));
    assert!(
        sent.elapsed() < Duration::from_millis(2500),
        "socket error answered before the timeout: {:?}",
        sent.elapsed()
    );

    // Resolver back on the same port: forwarding works again on a fresh socket.
    let fake = FakeDns::bind(addr, FakeMode::Answer);
    peer.send(&query_v4("c.example.net", TYPE_A, 3, CLIENT_PORT))
        .unwrap();
    assert_forwarded_answer(&recv_reply(&peer, PROMPT), 3);
    assert_eq!(h.status(), FilterStatus::Running);
    h.stop();
    drop(fake);
}

#[test]
fn disabled_category_is_forwarded() {
    let dir = TempDir::new("disabled");
    let fake = FakeDns::start(FakeMode::Answer);
    let mut cfg = config(fake.addr);
    cfg.categories.ads = false;
    let lists = [ads_list(&dir, &["ads.example.com"])];
    let engine = load_engine(&lists, vec![], &cfg).expect("load engine");
    let (h, peer) = start(engine, cfg);
    peer.send(&query_v4("ads.example.com", TYPE_A, 9, CLIENT_PORT))
        .unwrap();
    assert_forwarded_answer(&recv_reply(&peer, PROMPT), 9);
    assert_eq!(h.drain_events(10), (vec![], 0));
    h.stop();
}

#[test]
fn allowlist_overrides_block() {
    let dir = TempDir::new("allow");
    let fake = FakeDns::start(FakeMode::Answer);
    let cfg = config(fake.addr);
    let lists = [ads_list(&dir, &["ads.example.com"])];
    let engine = load_engine(&lists, vec!["ads.example.com".into()], &cfg).expect("load engine");
    let (h, peer) = start(engine, cfg);
    peer.send(&query_v4("ads.example.com", TYPE_A, 10, CLIENT_PORT))
        .unwrap();
    assert_forwarded_answer(&recv_reply(&peer, PROMPT), 10);
    assert_eq!(h.drain_events(10), (vec![], 0));
    h.stop();
}

#[test]
fn paused_forwards_everything_without_events() {
    let fake = FakeDns::start(FakeMode::Answer);
    let mut cfg = config(fake.addr);
    cfg.paused = true;
    let (h, peer) = start(engine(&["ads.example.com"], &["evil.example"], &[]), cfg);
    peer.send(&query_v4("ads.example.com", TYPE_A, 11, CLIENT_PORT))
        .unwrap();
    assert_forwarded_answer(&recv_reply(&peer, PROMPT), 11);
    peer.send(&query_v4("c2.evil.example", TYPE_A, 12, CLIENT_PORT))
        .unwrap();
    assert_forwarded_answer(&recv_reply(&peer, PROMPT), 12);
    assert_eq!(h.drain_events(10), (vec![], 0));

    // Resuming is a config update: blocking applies again.
    let mut cfg = config(fake.addr);
    cfg.paused = false;
    drop(
        h.update(engine(&["ads.example.com"], &[], &[]), cfg)
            .expect("valid update"),
    );
    peer.send(&query_v4("ads.example.com", TYPE_A, 13, CLIENT_PORT))
        .unwrap();
    let r = recv_reply(&peer, PROMPT);
    assert_eq!((r.id(), r.tail(4)), (13, &[0u8, 0, 0, 0][..]));
    h.stop();
}

#[test]
fn update_swaps_lists_without_dropping_inflight() {
    let fake = FakeDns::start(FakeMode::Delay(Duration::from_millis(600)));
    let (h, peer) = start(engine(&[], &[], &[]), config(fake.addr));
    peer.send(&query_v4("slow.example.net", TYPE_A, 21, CLIENT_PORT))
        .unwrap();
    assert!(wait_until(PROMPT, || fake.count.load(Ordering::Acquire) == 1));

    // Hot reload while the first query is still at the resolver.
    drop(
        h.update(engine(&["new.example.com"], &[], &[]), config(fake.addr))
            .expect("valid update"),
    );
    let sent = Instant::now();
    peer.send(&query_v4("new.example.com", TYPE_A, 22, CLIENT_PORT))
        .unwrap();
    let blocked = recv_reply(&peer, PROMPT);
    assert_eq!(blocked.id(), 22, "the new lists apply to the next packet");
    assert_eq!(blocked.tail(4), &[0, 0, 0, 0]);
    assert!(
        sent.elapsed() < Duration::from_millis(500),
        "no wait behind the slow query"
    );

    let slow = recv_reply(&peer, PROMPT);
    assert_forwarded_answer(&slow, 21);
    let (events, _) = h.drain_events(10);
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].domain, "new.example.com");
    assert_eq!(h.status(), FilterStatus::Running);
    h.stop();
}

#[test]
fn event_queue_overflow_counts_dropped() {
    assert_eq!(EVENT_CAPACITY, 1024);
    let (h, peer) = start(
        engine(&["ads.example.com"], &[], &[]),
        config(dead_upstream()),
    );
    let total = EVENT_CAPACITY + 76;
    // Batches of 100, each fully answered before the next, so the peer's buffer never overflows.
    for batch in (0..total).collect::<Vec<_>>().chunks(100) {
        for &i in batch {
            peer.send(&query_v4(
                &format!("q{i}.ads.example.com"),
                TYPE_A,
                i as u16,
                CLIENT_PORT,
            ))
            .unwrap();
        }
        for _ in batch {
            recv_reply(&peer, PROMPT);
        }
    }
    let (first, dropped) = h.drain_events(10);
    assert_eq!(
        dropped, 76,
        "the oldest events beyond the capacity are counted"
    );
    assert_eq!(first.len(), 10);
    assert_eq!(
        first[0].domain, "q76.ads.example.com",
        "the oldest are the ones dropped"
    );
    let (rest, dropped) = h.drain_events(usize::MAX);
    assert_eq!(dropped, 0, "the counter resets on each drain");
    assert_eq!(rest.len(), EVENT_CAPACITY - 10);
    assert_eq!(
        rest.last().unwrap().domain,
        format!("q{}.ads.example.com", total - 1)
    );
    assert_eq!(h.drain_events(10), (vec![], 0));
    h.stop();
}

#[test]
fn stop_closes_tun_and_joins() {
    let (h, peer) = start(engine(&[], &[], &[]), config(dead_upstream()));
    assert_eq!(h.status(), FilterStatus::Running);
    let t = Instant::now();
    h.stop();
    assert!(
        t.elapsed() < PROMPT,
        "stop wakes the loop and joins promptly"
    );
    // The filter's end of the pair is closed: sending to it fails.
    let err = peer
        .send(&query_v4("a.example.net", TYPE_A, 1, CLIENT_PORT))
        .expect_err("tun closed");
    assert_eq!(err.kind(), std::io::ErrorKind::ConnectionRefused);
}

#[test]
fn passthrough_forwards_without_engine() {
    let fake = FakeDns::start(FakeMode::Answer);
    let (tun, peer) = tun_pair();
    let h = spawn_passthrough_tuned(tun, vec![fake.addr], tuning()).expect("spawn passthrough");
    peer.send(&query_v4("ads.example.com", TYPE_A, 31, CLIENT_PORT))
        .unwrap();
    assert_forwarded_answer(&recv_reply(&peer, PROMPT), 31);
    peer.send(&query_v6("ads.example.com", TYPE_A, 32, CLIENT_PORT))
        .unwrap();
    let r = recv_reply(&peer, PROMPT);
    assert!(r.v6);
    assert_forwarded_answer(&r, 32);
    assert_eq!(h.drain_events(10), (vec![], 0));
    assert_eq!(h.status(), FilterStatus::Running);
    h.stop();
}

#[test]
fn ipv6_query_blocked_with_unspecified() {
    let (h, peer) = start(engine(&[], &["evil.example"], &[]), config(dead_upstream()));
    peer.send(&query_v6("c2.evil.example", TYPE_AAAA, 0x6666, CLIENT_PORT))
        .unwrap();
    let r = recv_reply(&peer, PROMPT);
    assert!(r.v6);
    assert_eq!(
        (&r.src, &r.dst),
        (&dns_v6().to_vec(), &client_v6().to_vec())
    );
    assert_eq!((r.src_port, r.dst_port), (53, CLIENT_PORT));
    assert_eq!(r.id(), 0x6666);
    assert_eq!(r.ancount(), 1);
    assert_eq!(r.tail(16), &[0u8; 16], "blocked AAAA answered with ::");
    let (events, _) = h.drain_events(10);
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].category, Category::Malware);
    assert_eq!(
        events[0].src,
        SocketAddr::new(IpAddr::V6(Ipv6Addr::from(client_v6())), CLIENT_PORT)
    );
    assert_eq!(
        events[0].dst,
        SocketAddr::new(IpAddr::V6(Ipv6Addr::from(dns_v6())), 53)
    );
    h.stop();
}

// --- Configuration and list loading ---------------------------------------------------------

#[test]
fn spawn_rejects_invalid_upstream() {
    let ok: SocketAddr = "9.9.9.9:53".parse().unwrap();
    let cases: Vec<Vec<SocketAddr>> = [
        "9.9.9.9:5353",
        "0.0.0.0:53",
        "[::]:53",
        "255.255.255.255:53",
        "224.0.0.251:53",
        "[ff02::fb]:53",
        "127.0.0.1:53",
        "[::1]:53",
        "[fe80::1]:53",
    ]
    .iter()
    .map(|a| vec![a.parse().unwrap()])
    .chain([vec![], vec![ok; 5]])
    .collect();
    for upstream in cases {
        let mut cfg = config(ok);
        cfg.upstream = upstream.clone();
        let (tun, _peer) = tun_pair();
        assert!(
            matches!(
                spawn_filter(tun, engine(&[], &[], &[]), cfg),
                Err(TunnelError::InvalidConfig(_))
            ),
            "{upstream:?}"
        );
        let (tun, _peer) = tun_pair();
        assert!(
            matches!(
                spawn_passthrough(tun, upstream.clone()),
                Err(TunnelError::InvalidConfig(_))
            ),
            "{upstream:?}"
        );
    }
    // Up to four resolvers on port 53, IPv4 and IPv6, are accepted.
    let mut cfg = config(ok);
    // A scoped IPv6 link-local and an IPv4 link-local address are fine.
    cfg.upstream = vec![
        ok,
        "[2620:fe::fe]:53".parse().unwrap(),
        "[fe80::1%3]:53".parse().unwrap(),
        "169.254.1.1:53".parse().unwrap(),
    ];
    let (tun, _peer) = tun_pair();
    spawn_filter(tun, engine(&[], &[], &[]), cfg)
        .expect("valid config")
        .stop();
}

#[test]
fn load_engine_blocks_enabled_categories() {
    let dir = TempDir::new("load");
    let cfg = config(dead_upstream());
    let lists = [
        ads_list(&dir, &["ads.example.com"]),
        ListFile {
            category: Category::Phishing,
            path: dir.write("phishing.kfl", &set(&["phish.example"]).to_bytes().unwrap()),
        },
    ];
    let engine = load_engine(&lists, vec![], &cfg).expect("load");
    assert_eq!(
        category_of(&engine, "x.ads.example.com"),
        Some(Category::Ads)
    );
    assert_eq!(
        category_of(&engine, "login.phish.example"),
        Some(Category::Phishing)
    );
    assert_eq!(category_of(&engine, "example.org"), None);
}

#[test]
fn load_engine_rejects_oversized_invalid_or_duplicate_lists() {
    assert_eq!(MAX_LIST_BYTES, 64 * 1024 * 1024);
    let dir = TempDir::new("reject");
    let cfg = config(dead_upstream());

    let big = dir.0.join("big.kfl");
    std::fs::File::create(&big)
        .unwrap()
        .set_len(MAX_LIST_BYTES + 1)
        .unwrap();
    let r = load_engine(
        &[ListFile {
            category: Category::Ads,
            path: big,
        }],
        vec![],
        &cfg,
    );
    assert!(matches!(r, Err(TunnelError::ListTooLarge { .. })), "{r:?}");

    let bad = dir.write("bad.kfl", b"KFL2 but not really");
    let r = load_engine(
        &[ListFile {
            category: Category::Ads,
            path: bad,
        }],
        vec![],
        &cfg,
    );
    assert!(matches!(r, Err(TunnelError::InvalidList { .. })), "{r:?}");

    let missing = dir.0.join("missing.kfl");
    let r = load_engine(
        &[ListFile {
            category: Category::Ads,
            path: missing,
        }],
        vec![],
        &cfg,
    );
    assert!(matches!(r, Err(TunnelError::ListIo { .. })), "{r:?}");

    let a = ads_list(&dir, &["a.example"]);
    let r = load_engine(&[a.clone(), a], vec![], &cfg);
    assert!(
        matches!(r, Err(TunnelError::DuplicateList(Category::Ads))),
        "{r:?}"
    );

    // A disabled category is not even read: a broken file for it does not matter.
    let mut cfg = cfg;
    cfg.categories.ads = false;
    let bad = dir.write("bad2.kfl", b"junk");
    let engine = load_engine(
        &[ListFile {
            category: Category::Ads,
            path: bad,
        }],
        vec![],
        &cfg,
    )
    .expect("disabled category skipped");
    assert_eq!(category_of(&engine, "ads.example.com"), None);
}

#[test]
fn block_mode_nxdomain_is_honoured() {
    let mut cfg = config(dead_upstream());
    cfg.block_mode = BlockMode::NxDomain;
    let dir = TempDir::new("nx");
    let lists = [ads_list(&dir, &["ads.example.com"])];
    let engine = load_engine(&lists, vec![], &cfg).expect("load");
    let (h, peer) = start(engine, cfg);
    peer.send(&query_v4("ads.example.com", TYPE_A, 41, CLIENT_PORT))
        .unwrap();
    let r = recv_reply(&peer, PROMPT);
    assert_eq!((r.id(), r.rcode(), r.ancount()), (41, 3, 0));
    h.stop();
}

// --- EDNS0 (spec §6.3) ------------------------------------------------------------------------

#[test]
fn edns0_added_when_client_has_none() {
    let fake = FakeDns::start(FakeMode::Answer);
    let (h, peer) = start(engine(&[], &[], &[]), config(fake.addr));
    let q = query_v4("big.example.net", TYPE_A, 51, CLIENT_PORT);
    peer.send(&q).unwrap();
    assert_forwarded_answer(&recv_reply(&peer, PROMPT), 51);
    let sent = fake.seen.lock().unwrap()[0].clone();
    let client_dns = &q[28..];
    assert_eq!(&sent[10..12], &[0, 1], "ARCOUNT 1");
    assert_eq!(
        &sent[12..client_dns.len()],
        &client_dns[12..],
        "question untouched"
    );
    assert_eq!(
        &sent[client_dns.len()..],
        &FILTER_OPT,
        "OPT: payload 1232, DO=0, no options"
    );
    h.stop();
}

#[test]
fn edns0_stripped_from_reply_when_added() {
    let fake = FakeDns::start(FakeMode::Answer);
    let (h, peer) = start(engine(&[], &[], &[]), config(fake.addr));
    let q = query_v6("big.example.net", TYPE_A, 52, CLIENT_PORT);
    peer.send(&q).unwrap();
    let r = recv_reply(&peer, PROMPT);
    // The resolver echoed the OPT (ARCOUNT 1); the client gets exactly the reply it would have
    // got without EDNS0: ARCOUNT 0 and no OPT bytes.
    assert_eq!(r.dns, fake_reply(&q[48..]));
    assert_eq!(&r.dns[10..12], &[0, 0]);
    h.stop();
}

#[test]
fn client_opt_passed_through_unchanged() {
    let fake = FakeDns::start(FakeMode::Answer);
    let (h, peer) = start(engine(&[], &[], &[]), config(fake.addr));
    let client_dns = dns_payload_with_opt("big.example.net", TYPE_A, 53);
    peer.send(&ipv4_dns(&client_dns, CLIENT_PORT)).unwrap();
    let r = recv_reply(&peer, PROMPT);
    let sent = fake.seen.lock().unwrap()[0].clone();
    assert_eq!(
        &sent[2..],
        &client_dns[2..],
        "the client's own OPT is forwarded untouched"
    );
    // And the resolver's OPT reaches the client, which asked for EDNS0.
    assert_eq!(r.dns, fake_reply(&client_dns));
    assert_eq!(&r.dns[r.dns.len() - 11..], &CLIENT_OPT);
    h.stop();
}

/// A fake resolver's reply builder.
type ReplyFn = fn(&[u8]) -> Vec<u8>;

/// `fake_reply` with the echoed OPT moved into the answer section.
fn opt_in_answer(q: &[u8]) -> Vec<u8> {
    let qend = question_end(q);
    let mut r = q[..2].to_vec();
    r.extend_from_slice(&[0x81, 0x80, 0, 1, 0, 2, 0, 0, 0, 0]);
    r.extend_from_slice(&q[12..qend]);
    r.extend_from_slice(&q[qend..]);
    r.extend_from_slice(&FAKE_ANSWER);
    r
}

/// `fake_reply` with the OPT twice.
fn two_opts(q: &[u8]) -> Vec<u8> {
    let mut r = fake_reply(q);
    r[11] = 2;
    r.extend_from_slice(&FILTER_OPT);
    r
}

/// `fake_reply` whose OPT carries an extended RCODE (BADVERS), lost once the OPT is removed.
fn extended_rcode(q: &[u8]) -> Vec<u8> {
    let mut r = fake_reply(q);
    let n = r.len();
    r[n - 6] = 1;
    r
}

/// `fake_reply` whose OPT RDLENGTH runs past the end.
fn truncated_opt(q: &[u8]) -> Vec<u8> {
    let mut r = fake_reply(q);
    let n = r.len();
    r[n - 1] = 40;
    r
}

#[test]
fn malformed_upstream_opt_yields_servfail() {
    let bad: [ReplyFn; 4] = [opt_in_answer, two_opts, extended_rcode, truncated_opt];
    for (i, f) in bad.into_iter().enumerate() {
        let fake = FakeDns::start(FakeMode::With(f));
        let (h, peer) = start(engine(&[], &[], &[]), config(fake.addr));
        peer.send(&query_v4(
            "big.example.net",
            TYPE_A,
            60 + i as u16,
            CLIENT_PORT,
        ))
        .unwrap();
        let r = recv_reply(&peer, PROMPT);
        assert_eq!(
            (r.id(), r.rcode()),
            (60 + i as u16, 2),
            "case {i}: SERVFAIL"
        );
        assert_eq!(r.ancount(), 0, "case {i}: nothing of the bad reply leaks");
        assert_eq!(h.status(), FilterStatus::Running);
        h.stop();
    }
}

// --- Socket rotation, updates and lifecycle ---------------------------------------------------

#[test]
fn upstream_socket_rotates_after_n_queries() {
    assert_eq!(UPSTREAM_SOCKET_QUERIES, 100);
    let fake = FakeDns::start(FakeMode::Answer);
    let (h, peer) = start(engine(&[], &[], &[]), config(fake.addr));
    let n = UPSTREAM_SOCKET_QUERIES as u16;
    for id in 1..=n + 1 {
        peer.send(&query_v4("r.example.net", TYPE_A, id, CLIENT_PORT))
            .unwrap();
        assert_forwarded_answer(&recv_reply(&peer, PROMPT), id);
    }
    let peers = fake.peers.lock().unwrap().clone();
    assert_eq!(peers.len(), usize::from(n) + 1);
    assert!(
        peers[..usize::from(n)].iter().all(|p| *p == peers[0]),
        "one socket for the first {n} queries"
    );
    assert_ne!(
        peers[usize::from(n)].port(),
        peers[0].port(),
        "then a new source port"
    );
    h.stop();
}

#[test]
fn update_changes_upstream_with_queries_in_flight() {
    let slow = FakeDns::start(FakeMode::Delay(Duration::from_millis(600)));
    let fast = FakeDns::start(FakeMode::Answer);
    let (h, peer) = start(engine(&[], &[], &[]), config(slow.addr));
    peer.send(&query_v4("old.example.net", TYPE_A, 71, CLIENT_PORT))
        .unwrap();
    assert!(wait_until(PROMPT, || slow.count.load(Ordering::Acquire) == 1));
    drop(
        h.update(engine(&[], &[], &[]), config(fast.addr))
            .expect("valid update"),
    );
    peer.send(&query_v4("new.example.net", TYPE_A, 72, CLIENT_PORT))
        .unwrap();
    let first = recv_reply(&peer, PROMPT);
    assert_forwarded_answer(&first, 72);
    assert_eq!(
        fast.count.load(Ordering::Acquire),
        1,
        "new queries go to the new resolver"
    );
    // The query at the removed resolver is still answered, on its old socket.
    assert_forwarded_answer(&recv_reply(&peer, PROMPT), 71);
    assert_eq!(slow.count.load(Ordering::Acquire), 1);
    h.stop();
}

#[test]
fn update_rejects_invalid_config_and_keeps_filtering() {
    let (h, peer) = start(
        engine(&["ads.example.com"], &[], &[]),
        config(dead_upstream()),
    );
    let mut cfg = config(dead_upstream());
    cfg.upstream.clear();
    let r = h.update(engine(&[], &[], &[]), cfg);
    assert!(matches!(r, Err(TunnelError::InvalidConfig(_))), "{r:?}");
    // The previous engine is still in force.
    peer.send(&query_v4("ads.example.com", TYPE_A, 81, CLIENT_PORT))
        .unwrap();
    let r = recv_reply(&peer, PROMPT);
    assert_eq!((r.id(), r.tail(4)), (81, &[0u8, 0, 0, 0][..]));
    h.stop();
}

#[test]
fn tun_hangup_ends_failed_without_spinning() {
    use rustix::net::{AddressFamily, SocketFlags, SocketType, socketpair};
    let (tun, peer) = socketpair(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )
    .expect("seqpacket socketpair");
    let h = spawn_filter_tuned(
        tun,
        engine(&[], &[], &[]),
        config(dead_upstream()),
        tuning(),
    )
    .expect("spawn");
    assert_eq!(h.status(), FilterStatus::Running);
    drop(peer); // HUP on the filter's end, reads return 0 (end of file).
    assert!(
        wait_until(PROMPT, || h.status() == FilterStatus::Failed),
        "the loop ends instead of spinning on the hang-up"
    );
    h.stop();
}

#[test]
fn dropping_the_handle_stops_and_joins() {
    let (h, peer) = start(engine(&[], &[], &[]), config(dead_upstream()));
    let t = Instant::now();
    drop(h);
    assert!(t.elapsed() < PROMPT);
    let err = peer
        .send(&query_v4("a.example.net", TYPE_A, 1, CLIENT_PORT))
        .expect_err("tun closed");
    assert_eq!(err.kind(), std::io::ErrorKind::ConnectionRefused);
}

fn config2(a: SocketAddr, b: SocketAddr) -> korin_core::tunnel::FilterConfig {
    let mut c = config(a);
    c.upstream = vec![a, b];
    c
}

#[test]
fn silent_first_resolver_fails_over_to_the_second() {
    let mute = FakeDns::start(FakeMode::Silent);
    let good = FakeDns::start(FakeMode::Answer);
    let (h, peer) = start(engine(&[], &[], &[]), config2(mute.addr, good.addr));
    let sent = Instant::now();
    peer.send(&query_v4("a.example.net", TYPE_A, 11, CLIENT_PORT))
        .unwrap();
    let r = recv_reply(&peer, Duration::from_secs(6));
    assert_forwarded_answer(&r, 11);
    let waited = sent.elapsed();
    assert!(
        waited >= Duration::from_millis(1400) && waited <= Duration::from_millis(2500),
        "answered by the second resolver after one attempt window, got {waited:?}"
    );
    assert_eq!(mute.count.load(Ordering::Acquire), 1);
    assert_eq!(good.count.load(Ordering::Acquire), 1);

    // After two misses the mute resolver is tried last: later queries are answered at once.
    peer.send(&query_v4("b.example.net", TYPE_A, 12, CLIENT_PORT))
        .unwrap();
    assert_forwarded_answer(&recv_reply(&peer, Duration::from_secs(6)), 12);
    let sent = Instant::now();
    peer.send(&query_v4("c.example.net", TYPE_A, 13, CLIENT_PORT))
        .unwrap();
    assert_forwarded_answer(&recv_reply(&peer, PROMPT), 13);
    assert!(sent.elapsed() < Duration::from_millis(500), "demoted");
    assert_eq!(
        mute.count.load(Ordering::Acquire),
        2,
        "no more queries to it"
    );
    h.stop();
}

#[test]
fn all_resolvers_silent_gives_servfail_within_the_timeout() {
    let a = FakeDns::start(FakeMode::Silent);
    let b = FakeDns::start(FakeMode::Silent);
    let (h, peer) = start(engine(&[], &[], &[]), config2(a.addr, b.addr));
    let sent = Instant::now();
    peer.send(&query_v4("a.example.net", TYPE_A, 5, CLIENT_PORT))
        .unwrap();
    let r = recv_reply(&peer, Duration::from_secs(8));
    assert_eq!((r.id(), r.rcode()), (5, 2));
    let waited = sent.elapsed();
    assert!(
        waited >= Duration::from_millis(2900) && waited <= Duration::from_millis(3600),
        "SERVFAIL after two windows (the 3 s budget), got {waited:?}"
    );
    assert_eq!(a.count.load(Ordering::Acquire), 1);
    assert_eq!(b.count.load(Ordering::Acquire), 1);
    assert_eq!(h.status(), FilterStatus::Running);
    h.stop();
}

// --- Names outside [a-z0-9-_.] (audit M7: characterisation, no behaviour change) ---------------

/// The question section (name, QTYPE, QCLASS) of a DNS message built by `dns_payload`.
fn question(dns: &[u8]) -> &[u8] {
    &dns[12..question_end(dns)]
}

#[test]
fn non_ldh_names_are_refused() {
    let e = engine(&["ads.example.com"], &[], &[]);
    for name in ["*.example.com", "bad!.example.com", "ñandú.example.com"] {
        let q = query_v4(name, TYPE_A, 0x0505, CLIENT_PORT);
        match classify(Some(&e), &all_categories(), &q) {
            Action::Reply { packet, blocked } => {
                assert!(blocked.is_none(), "{name}: not a block");
                let r = Reply::parse(&packet);
                assert_eq!((r.id(), r.rcode()), (0x0505, 5), "{name}: REFUSED");
                assert_eq!(
                    question(&r.dns),
                    question(&q[28..]),
                    "{name}: question echoed"
                );
            }
            other => panic!("{name}: {other:?}"),
        }
    }
}

#[test]
fn underscore_label_is_accepted() {
    let q = query_v4("_dmarc.example.com", TYPE_A, 7, CLIENT_PORT);
    let open = engine(&[], &[], &[]);
    match classify(Some(&open), &all_categories(), &q) {
        Action::Forward(fq) => assert_eq!(fq.name(), "_dmarc.example.com"),
        other => panic!("forwarded expected: {other:?}"),
    }
    let listed = engine(&["_dmarc.example.com"], &[], &[]);
    match classify(Some(&listed), &all_categories(), &q) {
        Action::Reply {
            blocked: Some(b), ..
        } => assert_eq!(
            (b.domain.as_str(), b.category),
            ("_dmarc.example.com", Category::Ads)
        ),
        other => panic!("blocked expected: {other:?}"),
    }
}

#[test]
fn rejected_name_is_dropped_while_paused() {
    // Paused filter and pass-through both decide without an engine: a name the engine would
    // answer REFUSED is dropped (no reply, nothing forwarded).
    for name in ["*.example.com", "ñandú.example.com"] {
        let q = query_v4(name, TYPE_A, 9, CLIENT_PORT);
        assert!(
            matches!(classify(None, &all_categories(), &q), Action::Drop),
            "{name}"
        );
    }
}

// --- Resolvers that reject EDNS0 (audit M5) ---------------------------------------------------

/// Whether `q` carries an additional record (ARCOUNT 1): the filter's OPT or the client's.
fn has_opt(q: &[u8]) -> bool {
    q[10..12] == [0, 1]
}

/// Header-only error reply (QR, RD, RA, `rcode`, all counts 0), as old servers send FORMERR.
fn bare_error(q: &[u8], rcode: u8) -> Vec<u8> {
    let mut r = q[..2].to_vec();
    r.extend_from_slice(&[0x81, 0x80 | rcode, 0, 0, 0, 0, 0, 0, 0, 0]);
    r
}

/// Error reply echoing the question and the query's additional records.
fn echo_error(q: &[u8], rcode: u8) -> Vec<u8> {
    let qend = question_end(q);
    let mut r = q[..2].to_vec();
    r.extend_from_slice(&[0x81, 0x80 | rcode, 0, 1, 0, 0, 0, 0]);
    r.extend_from_slice(&q[10..12]);
    r.extend_from_slice(&q[12..]);
    debug_assert!(r.len() == q.len() && qend <= q.len());
    r
}

fn formerr_to_opt(q: &[u8]) -> Vec<u8> {
    if has_opt(q) {
        bare_error(q, 1)
    } else {
        fake_reply(q)
    }
}

fn notimp_to_opt(q: &[u8]) -> Vec<u8> {
    if has_opt(q) {
        bare_error(q, 4)
    } else {
        fake_reply(q)
    }
}

/// FORMERR to everything, with the question echoed and an OPT record always attached (a broken
/// resolver): what reaches the client shows whether the reply was passed as is.
fn formerr_always_with_opt(q: &[u8]) -> Vec<u8> {
    let qend = question_end(q);
    let mut r = q[..2].to_vec();
    r.extend_from_slice(&[0x81, 0x81, 0, 1, 0, 0, 0, 0, 0, 1]);
    r.extend_from_slice(&q[12..qend]);
    r.extend_from_slice(&FILTER_OPT);
    r
}

fn formerr_echo(q: &[u8]) -> Vec<u8> {
    echo_error(q, 1)
}

fn servfail_echo(q: &[u8]) -> Vec<u8> {
    echo_error(q, 2)
}

fn nxdomain_echo(q: &[u8]) -> Vec<u8> {
    echo_error(q, 3)
}

fn refused_echo(q: &[u8]) -> Vec<u8> {
    echo_error(q, 5)
}

#[test]
fn formerr_to_added_opt_retries_without_opt() {
    let modes: [(ReplyFn, &str); 2] = [(formerr_to_opt, "FORMERR"), (notimp_to_opt, "NOTIMP")];
    for (i, (f, what)) in modes.into_iter().enumerate() {
        let fake = FakeDns::start(FakeMode::With(f));
        let (h, peer) = start(engine(&[], &[], &[]), config(fake.addr));
        let id = 0x0900 + i as u16;
        let client_dns = dns_payload("old.example.net", TYPE_A, id);
        peer.send(&ipv4_dns(&client_dns, CLIENT_PORT)).unwrap();
        let r = recv_reply(&peer, PROMPT);
        assert_forwarded_answer(&r, id);
        assert_eq!(r.dns, fake_reply(&client_dns), "{what}: no OPT, ARCOUNT 0");
        let seen = fake.seen.lock().unwrap().clone();
        let peers = fake.peers.lock().unwrap().clone();
        assert_eq!(seen.len(), 2, "{what}: the query and one retry");
        assert!(has_opt(&seen[0]), "{what}: first with the filter's OPT");
        assert_eq!(seen[1][..2], seen[0][..2], "{what}: same upstream ID");
        assert_eq!(peers[1], peers[0], "{what}: same socket");
        assert_eq!(
            seen[1][2..],
            client_dns[2..],
            "{what}: the retry is the client's question, ARCOUNT 0"
        );
        h.stop();
    }
}

#[test]
fn formerr_twice_reaches_the_client_once() {
    let fake = FakeDns::start(FakeMode::With(formerr_always_with_opt));
    let (h, peer) = start(engine(&[], &[], &[]), config(fake.addr));
    let client_dns = dns_payload("old.example.net", TYPE_A, 0x0a0a);
    peer.send(&ipv4_dns(&client_dns, CLIENT_PORT)).unwrap();
    let r = recv_reply(&peer, PROMPT);
    assert_eq!((r.id(), r.rcode()), (0x0a0a, 1));
    // The client sent no OPT, so it never gets one: the resolver's OPT is stripped from the
    // reply to the resend too (RFC 6891 §7). What is left is the FORMERR with the question
    // echoed and ARCOUNT 0, 11 bytes shorter than what the resolver sent.
    let sent = formerr_always_with_opt(&client_dns);
    let mut want = sent[..sent.len() - FILTER_OPT.len()].to_vec();
    want[11] = 0;
    assert_eq!(r.dns, want);
    assert_eq!(r.dns.len(), sent.len() - 11);
    assert_eq!(question(&r.dns), question(&client_dns), "question echoed");
    assert!(
        recv(&peer, Duration::from_millis(300)).is_none(),
        "one reply"
    );
    assert_eq!(fake.count.load(Ordering::Acquire), 2, "exactly two queries");
    h.stop();
}

#[test]
fn formerr_to_client_opt_is_passed_through() {
    // The client's own OPT, and one identical to the filter's: neither is the filter's to
    // remove. Two resolvers, so the query is kept for a failover.
    let mut own_filter_opt = dns_payload("old.example.net", TYPE_A, 0x0b0b);
    own_filter_opt[11] = 1;
    own_filter_opt.extend_from_slice(&FILTER_OPT);
    let cases = [
        dns_payload_with_opt("old.example.net", TYPE_A, 0x0b0a),
        own_filter_opt,
    ];
    for client_dns in cases {
        let a = FakeDns::start(FakeMode::With(formerr_echo));
        let b = FakeDns::start(FakeMode::Silent);
        let (h, peer) = start(engine(&[], &[], &[]), config2(a.addr, b.addr));
        peer.send(&ipv4_dns(&client_dns, CLIENT_PORT)).unwrap();
        let r = recv_reply(&peer, PROMPT);
        assert_eq!(r.id(), u16::from_be_bytes([client_dns[0], client_dns[1]]));
        assert_eq!(r.rcode(), 1, "FORMERR passed to the client");
        assert_eq!(r.dns, echo_error(&client_dns, 1), "as is");
        assert_eq!(a.count.load(Ordering::Acquire), 1, "no retry");
        assert_eq!(b.count.load(Ordering::Acquire), 0);
        h.stop();
    }
}

#[test]
fn other_rcodes_do_not_retry() {
    let modes: [(ReplyFn, u8); 3] = [(servfail_echo, 2), (nxdomain_echo, 3), (refused_echo, 5)];
    for (f, rcode) in modes {
        let fake = FakeDns::start(FakeMode::With(f));
        let (h, peer) = start(engine(&[], &[], &[]), config(fake.addr));
        peer.send(&query_v4("old.example.net", TYPE_A, 0x0c00, CLIENT_PORT))
            .unwrap();
        let r = recv_reply(&peer, PROMPT);
        assert_eq!((r.id(), r.rcode()), (0x0c00, rcode));
        assert!(recv(&peer, Duration::from_millis(200)).is_none());
        assert_eq!(
            fake.count.load(Ordering::Acquire),
            1,
            "RCODE {rcode}: no retry"
        );
        h.stop();
    }
}

// --- Replaced engines leave the filter thread (final review M8, audit M10) ---------------------

#[test]
fn replaced_engine_is_not_dropped_on_filter_thread() {
    let fake = FakeDns::start(FakeMode::Answer);
    let (h, peer) = start(engine(&[], &[], &[]), config(fake.addr));
    let back = h
        .update(engine(&["new.example.com"], &[], &[]), config(fake.addr))
        .expect("valid update");
    // The loop may take the update before `update` reads `retired` (the replaced engine is then
    // in `back`) or after. A reply decided by the new engine shows it has taken it, and it hands
    // the old engine to `retired` before deciding that packet: only then is `retired` read here.
    peer.send(&query_v4("new.example.com", TYPE_A, 0x0d01, CLIENT_PORT))
        .unwrap();
    let r = recv_reply(&peer, PROMPT);
    assert_eq!((r.id(), r.tail(4)), (0x0d01, &[0u8, 0, 0, 0][..]));
    assert_eq!(
        back.len() + h.take_retired().len(),
        1,
        "the replaced engine comes back, once"
    );
    assert_eq!(h.take_retired().len(), 0, "taken, not copied");
    h.stop();

    // A pass-through handle gives back the update it ignores.
    let (tun, peer) = tun_pair();
    let h = spawn_passthrough_tuned(tun, vec![fake.addr], tuning()).expect("spawn passthrough");
    let back = h
        .update(engine(&[], &[], &[]), config(fake.addr))
        .expect("valid update");
    // The same order: the loop takes the update before it decides the next packet, so once that
    // packet is answered the ignored update is in `back` or in `retired`.
    peer.send(&query_v4("a.example.net", TYPE_A, 0x0d02, CLIENT_PORT))
        .unwrap();
    assert_forwarded_answer(&recv_reply(&peer, PROMPT), 0x0d02);
    assert_eq!(
        back.len() + h.take_retired().len(),
        1,
        "the ignored update comes back, once"
    );
    assert_eq!(h.take_retired().len(), 0);
    h.stop();
}

#[test]
fn second_update_returns_the_first_engine() {
    let fake = FakeDns::start(FakeMode::Answer);
    let (h, peer) = start(engine(&["one.example.com"], &[], &[]), config(fake.addr));
    let first = h
        .update(engine(&["two.example.com"], &[], &[]), config(fake.addr))
        .expect("valid update");
    // A reply decided by the first update's engine shows the loop has taken that update, and
    // with it handed the engine the filter started with to `retired` (unless `update` had
    // already read `retired` after the loop took it: then that engine is in `first`).
    peer.send(&query_v4("two.example.com", TYPE_A, 0x0e01, CLIENT_PORT))
        .unwrap();
    assert_eq!(recv_reply(&peer, PROMPT).tail(4), &[0, 0, 0, 0]);
    assert!(first.len() <= 1);
    // So the second update returns the starting engine if `first` did not. It may also return
    // the first update's engine, if the loop takes this update before `update` reads `retired`.
    let second = h
        .update(engine(&["three.example.com"], &[], &[]), config(fake.addr))
        .expect("valid update");
    let by_second = first.len() + second.len();
    assert!(
        (1..=2).contains(&by_second),
        "the starting engine is back by the second update: {by_second}"
    );
    drop((first, second));
    peer.send(&query_v4("three.example.com", TYPE_A, 0x0e02, CLIENT_PORT))
        .unwrap();
    assert_eq!(recv_reply(&peer, PROMPT).tail(4), &[0, 0, 0, 0]);
    // The loop has taken the second update too: both replaced engines are back, each once.
    assert_eq!(
        by_second + h.take_retired().len(),
        2,
        "the first update's engine, if the second update did not return it"
    );
    assert_eq!(h.take_retired().len(), 0);
    h.stop();
}
