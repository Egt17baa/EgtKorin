// SPDX-License-Identifier: Apache-2.0
//! Non-blocking UDP forwarding to the upstream resolvers with a bounded pending-query table.
//!
//! Invariants (relied on by the loop's per-packet `catch_unwind`, see `loop_.rs`):
//! - Every live [`Pending`] entry has exactly one `(id, seq)` in `order`; `order` may also hold
//!   stale pairs (answered or failed entries), which are skipped. A new entry is pushed to `order`
//!   **before** it is inserted into `pending`, so an unwind between the two leaves only a stale
//!   pair, never an entry that can neither expire nor be evicted.
//! - `order` is in insertion order and the timeout is fixed per forwarder, so it is also in
//!   deadline order: the front holds the next deadline.
//! - `Slot::inflight` counts the live entries of a slot; it only guides when a retired socket is
//!   closed, so an unwind that leaves it off by one delays or hastens that close, nothing else.

use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::os::fd::{AsFd, BorrowedFd};
use std::time::{Duration, Instant};

use super::{Tuning, upstream_answer, upstream_query};
use crate::dns::{ReplyCtx, servfail_ctx};
use crate::siphash::siphash24;

/// Largest UDP payload; replies are read whole into one buffer of this size.
const MAX_DATAGRAM: usize = 65_536;
/// Replies read from one socket per wake-up, so one busy resolver cannot starve the tun.
const RECV_BATCH: usize = 64;
/// Attempts at drawing an upstream ID not in use. With at most 512 of 65 536 IDs taken, a draw
/// collides with probability below 1/128, so 64 failures in a row do not happen in practice.
const ID_DRAWS: usize = 64;

/// One upstream resolver and its connected socket (created on demand).
#[derive(Debug)]
struct Slot {
    addr: SocketAddr,
    sock: Option<UdpSocket>,
    /// In the current upstream list. A retired slot keeps its socket until its in-flight queries
    /// are answered or time out.
    active: bool,
    inflight: usize,
}

#[derive(Debug)]
struct Pending {
    ctx: ReplyCtx,
    slot: usize,
    deadline: Instant,
    seq: u64,
}

#[derive(Debug)]
pub(crate) struct Forwarder {
    slots: Vec<Slot>,
    /// Slots for new queries, in configuration order.
    active: Vec<usize>,
    /// Keyed by the DNS ID used upstream.
    pending: HashMap<u16, Pending>,
    order: VecDeque<(u16, u64)>,
    seq: u64,
    /// Secret key and counter for upstream IDs: unpredictable to an off-path spoofer.
    id_key: [u8; 16],
    id_ctr: u64,
    timeout: Duration,
    max_pending: usize,
    buf: Vec<u8>,
}

fn connect(addr: SocketAddr) -> io::Result<UdpSocket> {
    let local: SocketAddr = if addr.is_ipv4() {
        (Ipv4Addr::UNSPECIFIED, 0).into()
    } else {
        (Ipv6Addr::UNSPECIFIED, 0).into()
    };
    let sock = UdpSocket::bind(local)?;
    // Connected: the kernel drops datagrams from any other source and reports ICMP errors.
    sock.connect(addr)?;
    sock.set_nonblocking(true)?;
    Ok(sock)
}

fn would_block(e: &io::Error) -> bool {
    e.kind() == io::ErrorKind::WouldBlock
}

impl Forwarder {
    pub(crate) fn new(upstream: &[SocketAddr], tuning: &Tuning) -> io::Result<Forwarder> {
        let mut id_key = [0u8; 16];
        getrandom::fill(&mut id_key).map_err(|_| io::Error::other("random number generator"))?;
        let mut f = Forwarder {
            slots: Vec::new(),
            active: Vec::new(),
            pending: HashMap::with_capacity(tuning.max_pending.min(1024)),
            order: VecDeque::new(),
            seq: 0,
            id_key,
            id_ctr: 0,
            timeout: tuning.timeout,
            max_pending: tuning.max_pending.max(1),
            buf: vec![0; MAX_DATAGRAM],
        };
        f.set_upstreams(upstream);
        Ok(f)
    }

    /// Replaces the resolver list for new queries. Sockets of resolvers still listed are kept;
    /// those of removed resolvers close once their in-flight queries are done.
    pub(crate) fn set_upstreams(&mut self, upstream: &[SocketAddr]) {
        // Keep the slots of resolvers still listed first, so a new resolver never takes over
        // (and closes) the socket of one that stays.
        for s in &mut self.slots {
            s.active = upstream.contains(&s.addr);
        }
        self.active.clear();
        for &addr in upstream {
            let i = if let Some(i) = self.slots.iter().position(|s| s.addr == addr) {
                i
            } else {
                let slot = Slot {
                    addr,
                    sock: None,
                    active: true,
                    inflight: 0,
                };
                if let Some(i) = self.slots.iter().position(|s| !s.active && s.inflight == 0) {
                    self.slots[i] = slot;
                    i
                } else {
                    self.slots.push(slot);
                    self.slots.len() - 1
                }
            };
            if !self.active.contains(&i) {
                self.active.push(i);
            }
        }
        for s in &mut self.slots {
            if !s.active && s.inflight == 0 {
                s.sock = None;
            }
        }
    }

    /// Open upstream sockets, with their slot index, to poll for replies and errors.
    pub(crate) fn sockets(&self) -> impl Iterator<Item = (usize, BorrowedFd<'_>)> {
        self.slots
            .iter()
            .enumerate()
            .filter_map(|(i, s)| s.sock.as_ref().map(|sock| (i, sock.as_fd())))
    }

    /// Earliest deadline of a pending query.
    pub(crate) fn next_deadline(&mut self) -> Option<Instant> {
        while let Some(&(id, seq)) = self.order.front() {
            match self.pending.get(&id) {
                Some(p) if p.seq == seq => return Some(p.deadline),
                _ => {
                    self.order.pop_front();
                }
            }
        }
        None
    }

    #[cfg(test)]
    pub(crate) fn pending_len(&self) -> usize {
        self.pending.len()
    }

    /// Sends the query `dns` (answered later through `ctx`) to the first resolver that accepts
    /// it. If the table is full the oldest query is evicted first (SERVFAIL); if no resolver
    /// accepts it, the client gets SERVFAIL at once. Replies for the tun are pushed to `out`.
    pub(crate) fn forward(
        &mut self,
        ctx: ReplyCtx,
        dns: &[u8],
        now: Instant,
        out: &mut Vec<Vec<u8>>,
    ) {
        if self.pending.len() >= self.max_pending {
            self.evict_oldest(out);
        }
        let Some(id) = self.draw_id() else {
            out.extend(servfail_ctx(&ctx));
            return;
        };
        let payload = upstream_query(dns, id);
        for k in 0..self.active.len() {
            let Some(&slot) = self.active.get(k) else {
                break;
            };
            if self.send_on(slot, &payload, out) {
                self.register(id, ctx, slot, now);
                return;
            }
        }
        out.extend(servfail_ctx(&ctx));
    }

    /// Sends on `slot`, creating its socket if needed. A hard send error fails the slot (its
    /// pending queries get SERVFAIL and the socket is dropped, to be recreated on next use).
    fn send_on(&mut self, slot: usize, payload: &[u8], out: &mut Vec<Vec<u8>>) -> bool {
        let Some(s) = self.slots.get_mut(slot) else {
            return false;
        };
        if s.sock.is_none() {
            match connect(s.addr) {
                Ok(sock) => s.sock = Some(sock),
                Err(_) => return false,
            }
        }
        let Some(sock) = s.sock.as_ref() else {
            return false;
        };
        match sock.send(payload) {
            Ok(_) => true,
            // Socket buffer full: this query is lost (the client retries), the socket is fine.
            Err(e) if would_block(&e) => false,
            Err(_) => {
                self.fail_slot(slot, out);
                false
            }
        }
    }

    fn draw_id(&mut self) -> Option<u16> {
        for _ in 0..ID_DRAWS {
            self.id_ctr = self.id_ctr.wrapping_add(1);
            // Truncation intended: any 16 bits of the keyed hash are uniformly distributed.
            let id = siphash24(&self.id_key, &self.id_ctr.to_le_bytes()) as u16;
            if !self.pending.contains_key(&id) {
                return Some(id);
            }
        }
        None
    }

    fn register(&mut self, id: u16, ctx: ReplyCtx, slot: usize, now: Instant) {
        self.seq = self.seq.wrapping_add(1);
        let seq = self.seq;
        // `order` first: see the module invariants.
        self.order.push_back((id, seq));
        self.pending.insert(
            id,
            Pending {
                ctx,
                slot,
                deadline: now + self.timeout,
                seq,
            },
        );
        if let Some(s) = self.slots.get_mut(slot) {
            s.inflight += 1;
        }
        // Answered entries leave stale pairs behind a long-lived front; drop them before the
        // queue grows past a small multiple of the table.
        if self.order.len() > 2 * self.max_pending + 64 {
            let pending = &self.pending;
            self.order
                .retain(|(id, seq)| pending.get(id).is_some_and(|p| p.seq == *seq));
        }
    }

    /// Removes a live entry and updates its slot's in-flight count.
    fn take(&mut self, id: u16) -> Option<Pending> {
        let p = self.pending.remove(&id)?;
        if let Some(s) = self.slots.get_mut(p.slot) {
            s.inflight = s.inflight.saturating_sub(1);
            if !s.active && s.inflight == 0 {
                s.sock = None;
            }
        }
        Some(p)
    }

    fn evict_oldest(&mut self, out: &mut Vec<Vec<u8>>) {
        while let Some((id, seq)) = self.order.pop_front() {
            if self.pending.get(&id).is_some_and(|p| p.seq == seq) {
                if let Some(p) = self.take(id) {
                    out.extend(servfail_ctx(&p.ctx));
                }
                return;
            }
        }
        // `order` held no live entry although the table is full: only possible after an unwind
        // broke an invariant. Fail everything rather than leave entries that never expire.
        let ids: Vec<u16> = self.pending.keys().copied().collect();
        for id in ids {
            if let Some(p) = self.take(id) {
                out.extend(servfail_ctx(&p.ctx));
            }
        }
    }

    /// Answers SERVFAIL to every query whose deadline is at or before `now`.
    pub(crate) fn expire(&mut self, now: Instant, out: &mut Vec<Vec<u8>>) {
        while let Some(deadline) = self.next_deadline() {
            if deadline > now {
                break;
            }
            if let Some((id, _)) = self.order.pop_front()
                && let Some(p) = self.take(id)
            {
                out.extend(servfail_ctx(&p.ctx));
            }
        }
    }

    /// Fails `slot`: SERVFAIL to its pending queries and its socket dropped (recreated on next
    /// use). Their `order` pairs become stale.
    fn fail_slot(&mut self, slot: usize, out: &mut Vec<Vec<u8>>) {
        if let Some(s) = self.slots.get_mut(slot) {
            s.sock = None;
        }
        let ids: Vec<u16> = self
            .pending
            .iter()
            .filter(|(_, p)| p.slot == slot)
            .map(|(&id, _)| id)
            .collect();
        for id in ids {
            if let Some(p) = self.take(id) {
                out.extend(servfail_ctx(&p.ctx));
            }
        }
    }

    /// Reads the replies waiting on `slot` (at most [`RECV_BATCH`]) and answers their clients.
    /// A socket error (such as `ECONNREFUSED` from an ICMP port unreachable) fails the slot.
    pub(crate) fn on_readable(&mut self, slot: usize, out: &mut Vec<Vec<u8>>) {
        let mut buf = std::mem::take(&mut self.buf);
        if buf.len() < MAX_DATAGRAM {
            buf.resize(MAX_DATAGRAM, 0);
        }
        for _ in 0..RECV_BATCH {
            let Some(sock) = self.slots.get(slot).and_then(|s| s.sock.as_ref()) else {
                break;
            };
            match sock.recv(&mut buf) {
                Ok(n) => {
                    if let Some(reply) = buf.get(..n) {
                        self.on_reply(slot, reply, out);
                    }
                }
                Err(e) if would_block(&e) => break,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(_) => {
                    self.fail_slot(slot, out);
                    break;
                }
            }
        }
        self.buf = buf;
    }

    fn on_reply(&mut self, slot: usize, reply: &[u8], out: &mut Vec<Vec<u8>>) {
        let Some(&[hi, lo]) = reply.first_chunk::<2>() else {
            return;
        };
        let id = u16::from_be_bytes([hi, lo]);
        // A late reply (after timeout or eviction) or one for another resolver is ignored.
        if self.pending.get(&id).is_none_or(|p| p.slot != slot) {
            return;
        }
        if let Some(p) = self.take(id) {
            out.extend(upstream_answer(&p.ctx, reply));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tunnel::UPSTREAM_TIMEOUT;

    fn tuning(max_pending: usize) -> Tuning {
        Tuning {
            max_pending,
            ..Tuning::default()
        }
    }

    #[test]
    fn set_upstreams_reuses_and_retires_slots() {
        let a: SocketAddr = "127.0.0.1:53".parse().unwrap();
        let b: SocketAddr = "127.0.0.2:53".parse().unwrap();
        let mut f = Forwarder::new(&[a, a, b], &tuning(4)).unwrap();
        assert_eq!(f.active, vec![0, 1]);
        f.set_upstreams(&[b]);
        assert_eq!(f.active, vec![1]);
        assert!(!f.slots[0].active);
        // A retired, idle slot is reused for a new resolver, never the slot of one that stays
        // (even when the new one comes first).
        let c: SocketAddr = "127.0.0.3:53".parse().unwrap();
        f.set_upstreams(&[c, b]);
        assert_eq!(f.active, vec![0, 1]);
        assert_eq!((f.slots[0].addr, f.slots[1].addr), (c, b));
        assert_eq!(f.slots.len(), 2);
        // Both busy: a third resolver gets a new slot.
        f.slots[0].inflight = 1;
        f.slots[1].inflight = 1;
        f.set_upstreams(&[a]);
        assert_eq!((f.active.clone(), f.slots.len()), (vec![2], 3));
    }

    #[test]
    fn draw_id_avoids_ids_in_use() {
        let mut f = Forwarder::new(&["127.0.0.1:53".parse().unwrap()], &tuning(4)).unwrap();
        let mut seen = std::collections::HashSet::new();
        for _ in 0..1000 {
            let id = f.draw_id().unwrap();
            assert!(!f.pending.contains_key(&id));
            seen.insert(id);
        }
        assert!(seen.len() > 900, "IDs are spread out");
    }

    /// Reply context of an IPv4 query for `a.example` with DNS ID `id`.
    fn ctx(id: u16) -> ReplyCtx {
        let mut dns = id.to_be_bytes().to_vec();
        dns.extend_from_slice(&[1, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
        dns.extend_from_slice(b"\x01a\x07example\x00\x00\x01\x00\x01");
        let mut p = vec![0x45, 0];
        p.extend_from_slice(&(28 + dns.len() as u16).to_be_bytes());
        p.extend_from_slice(&[0, 0, 0, 0, 64, 17, 0, 0, 10, 0, 0, 2, 10, 0, 0, 1]);
        p.extend_from_slice(&40000u16.to_be_bytes());
        p.extend_from_slice(&53u16.to_be_bytes());
        p.extend_from_slice(&(8 + dns.len() as u16).to_be_bytes());
        p.extend_from_slice(&[0, 0]);
        p.extend_from_slice(&dns);
        crate::dns::parse_query(&p)
            .expect("valid query")
            .reply_ctx()
    }

    #[test]
    fn stale_pairs_are_skipped_and_compacted() {
        let mut f = Forwarder::new(&["127.0.0.1:53".parse().unwrap()], &tuning(2)).unwrap();
        let now = Instant::now();
        // Two live entries, then many answered ones behind them.
        f.register(1, ctx(1), 0, now);
        f.register(2, ctx(2), 0, now);
        for i in 3..200u16 {
            f.register(i, ctx(i), 0, now);
            assert!(f.take(i).is_some());
        }
        assert!(
            f.order.len() <= 2 * 2 + 64 + 1,
            "order compacted: {}",
            f.order.len()
        );
        assert_eq!(f.next_deadline(), Some(now + UPSTREAM_TIMEOUT));
        let mut out = Vec::new();
        f.expire(now + UPSTREAM_TIMEOUT, &mut out);
        assert_eq!(out.len(), 2, "both live entries time out with SERVFAIL");
        assert_eq!(f.pending_len(), 0);
        assert_eq!(f.next_deadline(), None);
        assert_eq!(f.slots[0].inflight, 0);
    }

    #[test]
    fn eviction_answers_the_oldest() {
        let mut f = Forwarder::new(&["127.0.0.1:53".parse().unwrap()], &tuning(2)).unwrap();
        let now = Instant::now();
        f.register(10, ctx(10), 0, now);
        f.register(11, ctx(11), 0, now);
        assert!(f.take(10).is_some());
        f.register(12, ctx(12), 0, now);
        let mut out = Vec::new();
        f.evict_oldest(&mut out);
        assert_eq!(out.len(), 1);
        assert!(!f.pending.contains_key(&11), "11 is the oldest live entry");
        assert!(f.pending.contains_key(&12));
    }
}
