// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
//! Test harness for `korin_core::tunnel`: a `socketpair` standing in for the tun device, IP/UDP DNS
//! query builders with chosen ID and source port, reply parsers and a fake upstream resolver on
//! `127.0.0.1`.
#![allow(dead_code)]

use std::net::{SocketAddr, UdpSocket};
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixDatagram;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use korin_core::dns::{BlockMode, Category, DnsEngine};
use korin_core::filter::{DomainSet, MatchKind};
use korin_core::tunnel::{EnabledCategories, FilterConfig};

pub const TYPE_A: u16 = 1;
pub const TYPE_AAAA: u16 = 28;
pub const CLIENT_V4: [u8; 4] = [10, 0, 0, 2];
pub const DNS_V4: [u8; 4] = [10, 111, 222, 1];
pub const CLIENT_PORT: u16 = 40000;

/// Generous bound for anything that should happen "at once" (no upstream round trip, no timeout).
pub const PROMPT: Duration = Duration::from_secs(2);

pub fn client_v6() -> [u8; 16] {
    let mut a = [0u8; 16];
    a[0] = 0xfd;
    a[15] = 2;
    a
}

pub fn dns_v6() -> [u8; 16] {
    let mut a = client_v6();
    a[15] = 1;
    a
}

/// `(tun end handed to the filter, peer end the test plays the kernel with)`.
pub fn tun_pair() -> (OwnedFd, UnixDatagram) {
    let (tun, peer) = UnixDatagram::pair().expect("socketpair");
    (OwnedFd::from(tun), peer)
}

pub fn dns_payload(name: &str, qtype: u16, id: u16) -> Vec<u8> {
    let mut d = Vec::new();
    d.extend_from_slice(&id.to_be_bytes());
    d.extend_from_slice(&0x0100u16.to_be_bytes()); // RD
    d.extend_from_slice(&1u16.to_be_bytes());
    d.extend_from_slice(&[0; 6]);
    for label in name.split('.') {
        d.push(label.len() as u8);
        d.extend_from_slice(label.as_bytes());
    }
    d.push(0);
    d.extend_from_slice(&qtype.to_be_bytes());
    d.extend_from_slice(&1u16.to_be_bytes());
    d
}

fn udp(src_port: u16, dns: &[u8]) -> Vec<u8> {
    let mut u = Vec::new();
    u.extend_from_slice(&src_port.to_be_bytes());
    u.extend_from_slice(&53u16.to_be_bytes());
    u.extend_from_slice(&((8 + dns.len()) as u16).to_be_bytes());
    u.extend_from_slice(&[0, 0]);
    u.extend_from_slice(dns);
    u
}

/// IPv4 query `10.0.0.2:src_port -> 10.111.222.1:53` (checksums zero: the parser ignores them).
pub fn query_v4(name: &str, qtype: u16, id: u16, src_port: u16) -> Vec<u8> {
    ipv4_dns(&dns_payload(name, qtype, id), src_port)
}

/// The OPT record a client might send itself: payload 4096, DO=1.
pub const CLIENT_OPT: [u8; 11] = [0, 0, 41, 0x10, 0, 0, 0, 0x80, 0, 0, 0];
/// The OPT record the filter adds: payload 1232, DO=0, no options.
pub const FILTER_OPT: [u8; 11] = [0, 0, 41, 0x04, 0xD0, 0, 0, 0, 0, 0, 0];

/// DNS query payload carrying the client's own OPT record (ARCOUNT 1).
pub fn dns_payload_with_opt(name: &str, qtype: u16, id: u16) -> Vec<u8> {
    let mut d = dns_payload(name, qtype, id);
    d[11] = 1;
    d.extend_from_slice(&CLIENT_OPT);
    d
}

/// IPv4 packet `10.0.0.2:src_port -> 10.111.222.1:53` carrying `dns`.
pub fn ipv4_dns(dns: &[u8], src_port: u16) -> Vec<u8> {
    let u = udp(src_port, dns);
    let mut p = vec![0x45, 0];
    p.extend_from_slice(&((20 + u.len()) as u16).to_be_bytes());
    p.extend_from_slice(&[0, 0, 0, 0, 64, 17, 0, 0]);
    p.extend_from_slice(&CLIENT_V4);
    p.extend_from_slice(&DNS_V4);
    p.extend_from_slice(&u);
    p
}

/// IPv6 query `[fd00::2]:src_port -> [fd00::1]:53`.
pub fn query_v6(name: &str, qtype: u16, id: u16, src_port: u16) -> Vec<u8> {
    let u = udp(src_port, &dns_payload(name, qtype, id));
    let mut p = vec![0x60, 0, 0, 0];
    p.extend_from_slice(&(u.len() as u16).to_be_bytes());
    p.extend_from_slice(&[17, 64]);
    p.extend_from_slice(&client_v6());
    p.extend_from_slice(&dns_v6());
    p.extend_from_slice(&u);
    p
}

/// A reply packet read back from the tun, split into its parts.
#[derive(Debug)]
pub struct Reply {
    pub v6: bool,
    pub src: Vec<u8>,
    pub dst: Vec<u8>,
    pub src_port: u16,
    pub dst_port: u16,
    pub dns: Vec<u8>,
}

impl Reply {
    pub fn parse(p: &[u8]) -> Reply {
        let v6 = p[0] >> 4 == 6;
        let (ihl, src, dst) = if v6 {
            (40, p[8..24].to_vec(), p[24..40].to_vec())
        } else {
            (
                usize::from(p[0] & 0x0f) * 4,
                p[12..16].to_vec(),
                p[16..20].to_vec(),
            )
        };
        let u = &p[ihl..];
        Reply {
            v6,
            src,
            dst,
            src_port: u16::from_be_bytes([u[0], u[1]]),
            dst_port: u16::from_be_bytes([u[2], u[3]]),
            dns: u[8..].to_vec(),
        }
    }
    pub fn id(&self) -> u16 {
        u16::from_be_bytes([self.dns[0], self.dns[1]])
    }
    pub fn rcode(&self) -> u8 {
        self.dns[3] & 0x0f
    }
    pub fn ancount(&self) -> u16 {
        u16::from_be_bytes([self.dns[6], self.dns[7]])
    }
    /// RDATA of the last answer: its trailing `len` bytes.
    pub fn tail(&self, len: usize) -> &[u8] {
        &self.dns[self.dns.len() - len..]
    }
}

/// Receives one datagram from the tun peer, or `None` after `timeout`.
pub fn recv(peer: &UnixDatagram, timeout: Duration) -> Option<Vec<u8>> {
    peer.set_read_timeout(Some(timeout)).expect("timeout");
    let mut buf = vec![0u8; 65536];
    match peer.recv(&mut buf) {
        Ok(n) => {
            buf.truncate(n);
            Some(buf)
        }
        Err(_) => None,
    }
}

pub fn recv_reply(peer: &UnixDatagram, timeout: Duration) -> Reply {
    Reply::parse(&recv(peer, timeout).expect("a reply on the tun"))
}

/// Answer the fake upstream puts after the echoed question: one A record `1.2.3.4`.
pub const FAKE_ANSWER: [u8; 16] = [0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1, 2, 3, 4];

#[derive(Clone, Copy)]
pub enum FakeMode {
    /// Answers every query at once with [`fake_reply`].
    Answer,
    /// Answers every query at once with `f(query)`.
    With(fn(&[u8]) -> Vec<u8>),
    /// Answers every query after the delay.
    Delay(Duration),
    /// Reads queries but never answers.
    Silent,
}

/// Fake upstream resolver on `127.0.0.1`.
pub struct FakeDns {
    pub addr: SocketAddr,
    pub seen: Arc<Mutex<Vec<Vec<u8>>>>,
    /// Source address of each query (the filter's upstream socket).
    pub peers: Arc<Mutex<Vec<SocketAddr>>>,
    pub count: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl FakeDns {
    pub fn start(mode: FakeMode) -> FakeDns {
        FakeDns::bind("127.0.0.1:0".parse().expect("addr"), mode)
    }

    pub fn bind(addr: SocketAddr, mode: FakeMode) -> FakeDns {
        let sock = UdpSocket::bind(addr).expect("bind fake upstream");
        sock.set_read_timeout(Some(Duration::from_millis(20)))
            .expect("timeout");
        let addr = sock.local_addr().expect("local addr");
        let seen = Arc::new(Mutex::new(Vec::new()));
        let peers = Arc::new(Mutex::new(Vec::new()));
        let count = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let (s2, p2, c2, st2) = (seen.clone(), peers.clone(), count.clone(), stop.clone());
        let thread = std::thread::spawn(move || {
            let mut buf = [0u8; 65536];
            while !st2.load(Ordering::Acquire) {
                let Ok((n, from)) = sock.recv_from(&mut buf) else {
                    continue;
                };
                let q = buf[..n].to_vec();
                s2.lock().unwrap().push(q.clone());
                p2.lock().unwrap().push(from);
                c2.fetch_add(1, Ordering::AcqRel);
                let reply = fake_reply(&q);
                match mode {
                    FakeMode::Silent => {}
                    FakeMode::Answer => {
                        let _ = sock.send_to(&reply, from);
                    }
                    FakeMode::With(f) => {
                        let _ = sock.send_to(&f(&q), from);
                    }
                    FakeMode::Delay(d) => {
                        std::thread::sleep(d);
                        let _ = sock.send_to(&reply, from);
                    }
                }
            }
        });
        FakeDns {
            addr,
            seen,
            peers,
            count,
            stop,
            thread: Some(thread),
        }
    }

    /// Stops the server and closes its socket (the port then answers ICMP port unreachable).
    pub fn shutdown(mut self) {
        self.halt();
    }

    fn halt(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(t) = self.thread.take() {
            t.join().expect("fake upstream thread");
        }
    }
}

impl Drop for FakeDns {
    fn drop(&mut self) {
        self.halt();
    }
}

/// Offset just after the (uncompressed) question of a DNS message.
pub fn question_end(dns: &[u8]) -> usize {
    let mut pos = 12;
    while dns[pos] != 0 {
        pos += 1 + usize::from(dns[pos]);
    }
    pos + 1 + 4
}

/// The fake upstream's reply to `query`: same ID, QR+RD+RA, the question echoed, one A answer,
/// then the query's additional records (its OPT, like an EDNS-aware resolver) echoed.
pub fn fake_reply(query: &[u8]) -> Vec<u8> {
    let qend = question_end(query);
    let mut r = query[..2].to_vec();
    r.extend_from_slice(&[0x81, 0x80, 0, 1, 0, 1, 0, 0]);
    r.extend_from_slice(&query[10..12]);
    r.extend_from_slice(&query[12..qend]);
    r.extend_from_slice(&FAKE_ANSWER);
    r.extend_from_slice(&query[qend..]);
    r
}

/// A port on `127.0.0.1` with nothing listening (the resolver is "stopped").
pub fn dead_upstream() -> SocketAddr {
    let s = UdpSocket::bind("127.0.0.1:0").expect("bind");
    s.local_addr().expect("addr")
}

pub fn set(entries: &[&str]) -> DomainSet {
    // Fixed key: deterministic tests. Production sets use a random key.
    DomainSet::build_with_key(
        [7; 16],
        entries.iter().map(|d| (d.to_string(), MatchKind::Suffix)),
    )
}

/// Engine blocking `ads` as ads and `malware` as malware, with `allow` as allowlist.
pub fn engine(ads: &[&str], malware: &[&str], allow: &[&str]) -> DnsEngine {
    let mut e = DnsEngine::new(BlockMode::NullIp);
    e.set_list(Category::Ads, set(ads));
    e.set_list(Category::Malware, set(malware));
    e.set_allowlist(allow.iter().map(|s| s.to_string()).collect());
    e
}

pub fn all_categories() -> EnabledCategories {
    EnabledCategories {
        ads: true,
        trackers: true,
        phishing: true,
        malware: true,
    }
}

pub fn config(upstream: SocketAddr) -> FilterConfig {
    FilterConfig {
        upstream: vec![upstream],
        block_mode: BlockMode::NullIp,
        categories: all_categories(),
        paused: false,
    }
}

/// Polls `cond` every 10 ms until it holds or `limit` passes.
pub fn wait_until(limit: Duration, mut cond: impl FnMut() -> bool) -> bool {
    let start = Instant::now();
    while start.elapsed() < limit {
        if cond() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    cond()
}
