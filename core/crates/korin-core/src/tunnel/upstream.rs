// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
//! Non-blocking UDP forwarding to the upstream resolvers with a bounded pending-query table.
//!
//! A *slot* is one connected socket to one resolver. Each resolver in the configuration has one
//! active slot; a slot is retired when the resolver leaves the configuration or when its socket
//! is rotated (every [`UPSTREAM_SOCKET_QUERIES`] queries or [`UPSTREAM_SOCKET_LIFETIME`]), and a
//! retired slot keeps its socket until its in-flight queries are answered or time out. At most
//! [`MAX_RETIRED_SLOTS`] retired slots hold a socket: retiring one more first fails the oldest
//! retired slot (SERVFAIL to its queries, socket closed), so a filter holds at most
//! `MAX_UPSTREAMS + MAX_RETIRED_SLOTS` (20) upstream sockets.
//!
//! Failover: with two or more distinct resolvers the timeout is split in two attempt windows.
//! A query that gets no answer in the first window is sent once more, to the next resolver, and
//! gets SERVFAIL only when the second window also passes. A resolver that misses
//! [`DEMOTE_AFTER`] windows in a row without any answer is tried last for [`DEMOTE_FOR`]; after
//! that it is tried first again, which is the recovery probe. A reply resets its count.
//!
//! EDNS0 fallback: a FORMERR or NOTIMP reply to a query that had an OPT record added by the
//! filter is not passed on; the query is sent once more without the OPT, on the same socket
//! with the same upstream ID, and its entry is kept as it is (same deadline); the resolver's OPT
//! is still removed from every reply to it, since the client sent none. A query is kept
//! for these resends only while it is at most [`RETRY_PAYLOAD_MAX`] bytes, so the memory held is
//! bounded by the table size times that; a query is sent at most three times.
//!
//! Invariants (relied on by the loop's per-unit `catch_unwind`, see `loop_.rs`, and checked
//! after every step by `forwarder_ops`):
//! - Every live [`Pending`] entry has exactly one `(id, seq)` in `order`; `order` may also hold
//!   stale pairs (answered or failed entries), which are skipped. A new entry is pushed to `order`
//!   **before** it is inserted into `pending`, so an unwind between the two leaves only a stale
//!   pair, never an entry that can neither expire nor be evicted.
//! - `order` is in insertion order and the timeout is fixed per forwarder, so it is also in
//!   deadline order: the front holds the next deadline. The EDNS0 resend keeps the entry's
//!   `seq` and deadline, so it does not change this.
//! - `Pending::deadline` is `sent + window()`, with `window()` the same for every entry, so the
//!   deadline order is the send order; [`Forwarder::set_upstreams`] recomputes the deadlines when
//!   the window changes.
//! - `Slot::inflight` counts the live entries of a slot; it only guides when a retired socket is
//!   closed, so an unwind that leaves it off by one delays or hastens that close, nothing else.
//! - A slot is active exactly when it is listed in `active`; a retired slot with no query in
//!   flight has no socket; at most [`MAX_RETIRED_SLOTS`] retired slots have one, so `slots`
//!   never grows past `MAX_RETIRED_SLOTS + 2 * MAX_UPSTREAMS`.

use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::os::fd::{AsFd, BorrowedFd};
use std::time::{Duration, Instant};

#[cfg(any(test, feature = "test-tuning"))]
use super::config::MAX_UPSTREAMS;
use super::config::{MAX_RETIRED_SLOTS, UPSTREAM_SOCKET_LIFETIME, UPSTREAM_SOCKET_QUERIES};
use super::edns::{rejects_edns, without_opt};
use super::{Tuning, upstream_answer, upstream_query};
use crate::dns::{DnsQuery, ReplyCtx, servfail_ctx};
use crate::siphash::siphash24;

/// Largest UDP payload; replies are read whole into one buffer of this size.
const MAX_DATAGRAM: usize = 65_536;
/// Replies read from one socket per wake-up, so one busy resolver cannot starve the tun.
const RECV_BATCH: usize = 64;
/// Attempts at drawing an upstream ID not in use. With at most 512 of 65 536 IDs taken, a draw
/// collides with probability below 1/128, so 64 failures in a row do not happen in practice.
const ID_DRAWS: usize = 64;
/// Consecutive attempt windows without any answer after which a resolver is tried last.
const DEMOTE_AFTER: u32 = 2;
/// How long a resolver that stopped answering is tried last.
const DEMOTE_FOR: Duration = Duration::from_secs(30);
/// Largest upstream query kept for a resend (DNS over UDP fits in far less).
const RETRY_PAYLOAD_MAX: usize = 1280;

/// One connected socket to one resolver (the socket is created on first use).
#[derive(Debug)]
struct Slot {
    addr: SocketAddr,
    sock: Option<UdpSocket>,
    /// The socket new queries to `addr` use. A retired slot only waits for its in-flight queries.
    active: bool,
    inflight: usize,
    /// Queries sent on the current socket and when it was opened (for rotation).
    sent: u32,
    born: Instant,
    /// Attempt windows in a row that passed without any reply on this resolver.
    misses: u32,
    /// While in the future and `misses >= DEMOTE_AFTER`, the resolver is tried last.
    demoted_until: Option<Instant>,
    /// When the slot was retired (a `Forwarder::retirements` value; 0 while active): the
    /// smallest is the oldest retired slot, the one failed at the cap.
    retired_at: u64,
}

impl Slot {
    fn new(addr: SocketAddr, now: Instant) -> Slot {
        Slot {
            addr,
            sock: None,
            active: true,
            inflight: 0,
            sent: 0,
            born: now,
            misses: 0,
            demoted_until: None,
            retired_at: 0,
        }
    }
}

/// What may still be sent again for one pending query.
#[derive(Debug, Default)]
struct Attempt {
    /// The filter added an OPT record to this query, so the client sent none: the resolver's
    /// OPT is removed from (and checked in) every reply to it, whichever send the reply
    /// answers. Set once when the query is first sent and never cleared.
    opt_added: bool,
    /// One resend without the OPT is still allowed if the resolver rejects it (FORMERR or
    /// NOTIMP). Starts equal to `opt_added`, is cleared by that resend and is kept as it is
    /// across a failover; nothing sets it again.
    edns_retry: bool,
    /// The upstream query as last sent, kept for the resends still possible.
    payload: Option<Vec<u8>>,
    /// The query may still be sent once to the next resolver when its window passes.
    failover: bool,
}

#[derive(Debug)]
struct Pending {
    ctx: ReplyCtx,
    slot: usize,
    deadline: Instant,
    /// When this attempt was sent (`deadline = sent + window()`).
    sent: Instant,
    seq: u64,
    attempt: Attempt,
}

#[derive(Debug)]
pub(crate) struct Forwarder {
    slots: Vec<Slot>,
    /// Active slot of each configured resolver, in configuration order.
    active: Vec<usize>,
    /// Keyed by the DNS ID used upstream.
    pending: HashMap<u16, Pending>,
    order: VecDeque<(u16, u64)>,
    seq: u64,
    /// Slots retired so far (stamps `Slot::retired_at`).
    retirements: u64,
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
    // Port 0: the kernel picks a random ephemeral source port for every new socket.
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
        Ok(Forwarder::with_key(
            upstream,
            tuning,
            id_key,
            Instant::now(),
        ))
    }

    /// [`Forwarder::new`] with a given ID key and clock (deterministic for `forwarder_ops`).
    fn with_key(
        upstream: &[SocketAddr],
        tuning: &Tuning,
        id_key: [u8; 16],
        now: Instant,
    ) -> Forwarder {
        let mut f = Forwarder {
            slots: Vec::new(),
            active: Vec::new(),
            pending: HashMap::with_capacity(tuning.max_pending.min(1024)),
            order: VecDeque::new(),
            seq: 0,
            retirements: 0,
            id_key,
            id_ctr: 0,
            timeout: tuning.timeout,
            max_pending: tuning.max_pending.max(1),
            buf: vec![0; MAX_DATAGRAM],
        };
        // No slot exists yet, so nothing can be retired or failed: `out` stays empty.
        f.set_upstreams(upstream, now, &mut Vec::new());
        f
    }

    /// A new active slot for `addr`: an idle retired slot is reused, else one is appended.
    fn alloc_slot(&mut self, addr: SocketAddr, now: Instant) -> usize {
        let slot = Slot::new(addr, now);
        if let Some(i) = self.slots.iter().position(|s| !s.active && s.inflight == 0) {
            self.slots[i] = slot;
            i
        } else {
            self.slots.push(slot);
            self.slots.len() - 1
        }
    }

    /// Marks slot `i` retired (stamped, for the cap); its socket closes now if it is idle.
    fn retire(&mut self, i: usize) {
        self.retirements = self.retirements.wrapping_add(1);
        if let Some(s) = self.slots.get_mut(i) {
            s.active = false;
            s.retired_at = self.retirements;
            if s.inflight == 0 {
                s.sock = None;
            }
        }
    }

    /// Fails the oldest retired slots holding a socket until at most [`MAX_RETIRED_SLOTS`] do.
    /// Active slots are never failed here.
    fn cap_retired(&mut self, out: &mut Vec<Vec<u8>>) {
        loop {
            let mut open = 0usize;
            let mut oldest: Option<(u64, usize)> = None;
            for (i, s) in self.slots.iter().enumerate() {
                if !s.active && s.sock.is_some() {
                    open += 1;
                    if oldest.is_none_or(|(t, _)| s.retired_at < t) {
                        oldest = Some((s.retired_at, i));
                    }
                }
            }
            match oldest {
                Some((_, victim)) if open > MAX_RETIRED_SLOTS => self.fail_slot(victim, out),
                _ => return,
            }
        }
    }

    /// Replaces the resolver list for new queries. The active sockets of resolvers still listed
    /// are kept; those of removed resolvers are retired and close once their in-flight queries
    /// are done (or at once, failing those queries, when the retired-slot cap is reached).
    pub(crate) fn set_upstreams(
        &mut self,
        upstream: &[SocketAddr],
        now: Instant,
        out: &mut Vec<Vec<u8>>,
    ) {
        let old = std::mem::take(&mut self.active);
        // Keep the slots of resolvers still listed first, so a new resolver never takes over
        // (and closes) the socket of one that stays.
        let mut wanted: Vec<(SocketAddr, Option<usize>)> = Vec::with_capacity(upstream.len());
        for &addr in upstream {
            if wanted.iter().any(|&(a, _)| a == addr) {
                continue;
            }
            let kept = old
                .iter()
                .copied()
                .find(|&i| self.slots.get(i).is_some_and(|s| s.addr == addr));
            wanted.push((addr, kept));
        }
        for i in 0..self.slots.len() {
            let stays = wanted.iter().any(|&(_, kept)| kept == Some(i));
            if self.slots[i].active && !stays {
                self.retire(i);
            }
        }
        for s in &mut self.slots {
            if !s.active && s.inflight == 0 {
                s.sock = None;
            }
        }
        // Before allocating, so a slot freed by the cap is reused.
        self.cap_retired(out);
        for (addr, kept) in wanted {
            let i = match kept {
                Some(i) => i,
                None => self.alloc_slot(addr, now),
            };
            self.active.push(i);
        }
        // The window may have changed (one resolver <-> several): keep deadline = sent + window.
        let window = self.window();
        for p in self.pending.values_mut() {
            p.deadline = p.sent.checked_add(window).unwrap_or(p.sent);
        }
    }

    /// Active slot of the `k`-th resolver, after rotating its socket if it is due. A rotation at
    /// the retired-slot cap fails the oldest retired slot first (replies pushed to `out`).
    fn current(&mut self, k: usize, now: Instant, out: &mut Vec<Vec<u8>>) -> Option<usize> {
        let i = *self.active.get(k)?;
        let s = self.slots.get(i)?;
        let due = s.sock.is_some()
            && (s.sent >= UPSTREAM_SOCKET_QUERIES
                || now.saturating_duration_since(s.born) >= UPSTREAM_SOCKET_LIFETIME);
        if !due {
            return Some(i);
        }
        let (addr, misses, demoted_until) = (s.addr, s.misses, s.demoted_until);
        self.retire(i);
        // Before allocating, so the slot the cap frees is the one reused.
        self.cap_retired(out);
        let j = self.alloc_slot(addr, now);
        // The resolver's health survives the change of socket.
        if let Some(n) = self.slots.get_mut(j) {
            n.misses = misses;
            n.demoted_until = demoted_until;
        }
        *self.active.get_mut(k)? = j;
        Some(j)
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

    /// Sends `q` to the first resolver that accepts it (with an OPT record added when it has
    /// none, see `edns.rs`). If the table is full the oldest query is evicted first (SERVFAIL);
    /// if no resolver accepts it, the client gets SERVFAIL at once. Replies for the tun are
    /// pushed to `out`.
    pub(crate) fn forward(&mut self, q: &DnsQuery<'_>, now: Instant, out: &mut Vec<Vec<u8>>) {
        let ctx = q.reply_ctx();
        if self.pending.len() >= self.max_pending {
            self.evict_oldest(out);
        }
        let Some(id) = self.draw_id() else {
            out.extend(servfail_ctx(&ctx));
            return;
        };
        let (payload, opt_added) = upstream_query(q, id);
        for k in self.resolver_order(now) {
            let Some(slot) = self.current(k, now, out) else {
                continue;
            };
            if self.send_on(slot, &payload, now, out) {
                let attempt = self.first_attempt(payload, opt_added);
                self.register(id, ctx, slot, attempt, now);
                return;
            }
        }
        out.extend(servfail_ctx(&ctx));
    }

    /// Whether at least two distinct resolvers are configured (failover is possible).
    fn has_alternative(&self) -> bool {
        let mut addrs = self
            .active
            .iter()
            .filter_map(|&i| self.slots.get(i).map(|s| s.addr));
        addrs.next().is_some_and(|first| addrs.any(|a| a != first))
    }

    /// Time one attempt has: half the timeout when a second resolver can take the retry.
    fn window(&self) -> Duration {
        if self.has_alternative() {
            self.timeout / 2
        } else {
            self.timeout
        }
    }

    /// The resends a query just sent may still get: the EDNS0 fallback if the filter added the
    /// OPT, a failover if there is another resolver; the payload is kept only if one of them is
    /// possible and it is small enough.
    fn first_attempt(&self, payload: Vec<u8>, opt_added: bool) -> Attempt {
        let alternative = self.has_alternative();
        let edns_retry = opt_added;
        let keep = (alternative || edns_retry) && payload.len() <= RETRY_PAYLOAD_MAX;
        Attempt {
            opt_added,
            edns_retry,
            payload: keep.then_some(payload),
            failover: alternative && keep,
        }
    }

    fn is_demoted(&self, i: usize, now: Instant) -> bool {
        self.slots
            .get(i)
            .is_some_and(|s| s.misses >= DEMOTE_AFTER && s.demoted_until.is_some_and(|t| now < t))
    }

    /// Positions in `active`, in the order resolvers are tried: configuration order, with the
    /// demoted ones last.
    fn resolver_order(&self, now: Instant) -> Vec<usize> {
        let (mut healthy, demoted): (Vec<usize>, Vec<usize>) = (0..self.active.len())
            .partition(|&k| self.active.get(k).is_none_or(|&i| !self.is_demoted(i, now)));
        healthy.extend(demoted);
        healthy
    }

    /// Resends `p` to the next resolver after its attempt window passed, as a new entry with
    /// a new window. The resolver that missed the window is counted (and demoted when due).
    /// `opt_added` and `edns_retry` carry over unchanged (so the resolver's OPT is still stripped
    /// from the reply); the payload is kept after this only if the EDNS0 resend is still allowed.
    fn retry(&mut self, id: u16, p: Pending, now: Instant, out: &mut Vec<Vec<u8>>) {
        let failed_addr = self.slots.get(p.slot).map(|s| s.addr);
        self.miss(p.slot, now);
        let Pending {
            ctx,
            attempt:
                Attempt {
                    opt_added,
                    edns_retry,
                    payload,
                    failover,
                },
            ..
        } = p;
        let Some(payload) = payload.filter(|_| failover) else {
            out.extend(servfail_ctx(&ctx));
            return;
        };
        for k in self.resolver_order(now) {
            let Some(slot) = self.current(k, now, out) else {
                continue;
            };
            if self.slots.get(slot).map(|s| s.addr) == failed_addr {
                continue;
            }
            if self.send_on(slot, &payload, now, out) {
                let attempt = Attempt {
                    opt_added,
                    edns_retry,
                    payload: edns_retry.then_some(payload),
                    failover: false,
                };
                self.register(id, ctx, slot, attempt, now);
                return;
            }
        }
        out.extend(servfail_ctx(&ctx));
    }

    /// Sends on `slot`, creating its socket if needed. A hard send error fails the slot (its
    /// pending queries get SERVFAIL and the socket is dropped, to be recreated on next use).
    fn send_on(
        &mut self,
        slot: usize,
        payload: &[u8],
        now: Instant,
        out: &mut Vec<Vec<u8>>,
    ) -> bool {
        let Some(s) = self.slots.get_mut(slot) else {
            return false;
        };
        if s.sock.is_none() {
            match connect(s.addr) {
                Ok(sock) => {
                    s.sock = Some(sock);
                    s.sent = 0;
                    s.born = now;
                }
                Err(_) => return false,
            }
        }
        let Some(sock) = s.sock.as_ref() else {
            return false;
        };
        match sock.send(payload) {
            Ok(_) => {
                s.sent = s.sent.saturating_add(1);
                true
            }
            // Socket buffer full: the socket is fine, but this query was not sent; `forward`
            // tries the next resolver and, if none takes it, answers SERVFAIL at once.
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

    fn register(&mut self, id: u16, ctx: ReplyCtx, slot: usize, attempt: Attempt, now: Instant) {
        self.seq = self.seq.wrapping_add(1);
        let seq = self.seq;
        // `order` first: see the module invariants.
        self.order.push_back((id, seq));
        self.pending.insert(
            id,
            Pending {
                ctx,
                slot,
                // An unrepresentable deadline (only with a test timeout near `Duration::MAX`)
                // expires at once rather than never.
                deadline: now.checked_add(self.window()).unwrap_or(now),
                sent: now,
                seq,
                attempt,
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

    /// Answers SERVFAIL to the oldest pending query and forgets it. Also the loop's recovery
    /// after a panic in [`Forwarder::expire`], so a broken front entry cannot keep the poll
    /// timeout at zero.
    pub(crate) fn evict_oldest(&mut self, out: &mut Vec<Vec<u8>>) {
        while let Some((id, seq)) = self.order.pop_front() {
            if self.pending.get(&id).is_some_and(|p| p.seq == seq) {
                if let Some(p) = self.take(id) {
                    out.extend(servfail_ctx(&p.ctx));
                }
                return;
            }
        }
        // `order` held no live entry although entries exist: only possible after an unwind
        // broke an invariant. Fail everything rather than leave entries that never expire.
        let ids: Vec<u16> = self.pending.keys().copied().collect();
        for id in ids {
            if let Some(p) = self.take(id) {
                out.extend(servfail_ctx(&p.ctx));
            }
        }
    }

    /// Handles every query whose deadline is at or before `now`: the first time (with a second
    /// resolver available) it is sent to the next resolver, otherwise it is answered SERVFAIL.
    pub(crate) fn expire(&mut self, now: Instant, out: &mut Vec<Vec<u8>>) {
        while let Some(deadline) = self.next_deadline() {
            if deadline > now {
                break;
            }
            if let Some((id, _)) = self.order.pop_front()
                && let Some(p) = self.take(id)
            {
                // `failover` is set at most once per query, so this cannot loop.
                if p.attempt.failover && self.has_alternative() {
                    self.retry(id, p, now, out);
                } else {
                    self.miss(p.slot, now);
                    out.extend(servfail_ctx(&p.ctx));
                }
            }
        }
    }

    /// Counts an attempt window that passed without a reply on `slot`.
    fn miss(&mut self, slot: usize, now: Instant) {
        if let Some(s) = self.slots.get_mut(slot) {
            s.misses = s.misses.saturating_add(1);
            if s.misses >= DEMOTE_AFTER {
                s.demoted_until = now.checked_add(DEMOTE_FOR);
            }
        }
    }

    /// Fails `slot`: SERVFAIL to its pending queries and its socket dropped (recreated on next
    /// use). Their `order` pairs become stale. Also the loop's recovery after a panic while
    /// reading `slot`, so a socket left readable cannot make `poll` return at once forever.
    pub(crate) fn fail_slot(&mut self, slot: usize, out: &mut Vec<Vec<u8>>) {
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
        // A late reply (after timeout or eviction) or one for another socket is ignored.
        if self.pending.get(&id).is_none_or(|p| p.slot != slot) {
            return;
        }
        if let Some(s) = self.slots.get_mut(slot) {
            s.misses = 0;
            s.demoted_until = None;
        }
        if rejects_edns(reply) && self.resend_without_opt(id, slot) {
            return;
        }
        if let Some(p) = self.take(id) {
            out.extend(upstream_answer(&p.ctx, reply, p.attempt.opt_added));
        }
    }

    /// The EDNS0 fallback, after a FORMERR or NOTIMP to entry `id` on `slot`: if the filter
    /// added the OPT and kept the query, sends it once more without the OPT, on the same socket
    /// with the same upstream ID, and updates the entry in place (same `seq`, deadline and slot,
    /// so the client never waits longer than the timeout; `edns_retry` cleared, so it cannot
    /// happen twice; `opt_added` kept, so the reply to the resend, or a late reply to the first
    /// send, is still stripped of the resolver's OPT and checked). `false` (pass the reply on,
    /// stripped likewise) if any of that is not possible, including a failed send, which does
    /// not fail the socket here.
    fn resend_without_opt(&mut self, id: u16, slot: usize) -> bool {
        let Some(p) = self.pending.get_mut(&id) else {
            return false;
        };
        if !p.attempt.edns_retry {
            return false;
        }
        let Some(bare) = p.attempt.payload.as_deref().and_then(without_opt) else {
            return false;
        };
        let Some(s) = self.slots.get_mut(slot) else {
            return false;
        };
        let Some(sock) = s.sock.as_ref() else {
            return false;
        };
        if sock.send(&bare).is_err() {
            return false;
        }
        s.sent = s.sent.saturating_add(1);
        p.attempt.edns_retry = false;
        // Kept only for a failover still to come, which then sends it without the OPT too.
        p.attempt.payload = p.attempt.failover.then_some(bare);
        true
    }
}

#[cfg(any(test, feature = "test-tuning"))]
impl Forwarder {
    /// Panics if an invariant of the module docs does not hold (`forwarder_ops`, tests).
    fn assert_invariants(&self) {
        assert!(
            self.pending.len() <= self.max_pending,
            "pending table bound"
        );
        let mut per_slot = vec![0usize; self.slots.len()];
        for (&id, p) in &self.pending {
            let pairs = self
                .order
                .iter()
                .filter(|&&(i, s)| i == id && s == p.seq)
                .count();
            assert_eq!(pairs, 1, "entry {id} has exactly one order pair");
            assert!(p.slot < self.slots.len(), "entry {id} names a slot");
            per_slot[p.slot] += 1;
        }
        let inflight: usize = self.slots.iter().map(|s| s.inflight).sum();
        assert_eq!(inflight, self.pending.len(), "in-flight total");
        for (i, s) in self.slots.iter().enumerate() {
            assert_eq!(s.inflight, per_slot[i], "in-flight of slot {i}");
            if !s.active && s.inflight == 0 {
                assert!(s.sock.is_none(), "idle retired slot {i} has no socket");
            }
        }
        for (k, &i) in self.active.iter().enumerate() {
            assert!(self.slots.get(i).is_some_and(|s| s.active), "active[{k}]");
            assert!(!self.active[..k].contains(&i), "active[{k}] distinct");
        }
        let marked = self.slots.iter().filter(|s| s.active).count();
        assert_eq!(marked, self.active.len(), "active flag matches `active`");
        let retired = self
            .slots
            .iter()
            .filter(|s| !s.active && s.sock.is_some())
            .count();
        assert!(retired <= MAX_RETIRED_SLOTS, "retired sockets: {retired}");
        assert!(self.slots.len() <= MAX_RETIRED_SLOTS + 2 * MAX_UPSTREAMS);
        assert!(self.order.len() <= 2 * self.max_pending + 64 + 1);
    }
}

/// Fuzzing and property-test driver of [`Forwarder`] (`test-tuning` feature only): interprets
/// `ops` as a sequence of `forward`, `reply`, `expire`, `set_upstreams` and `fail_slot` calls on
/// a forwarder with real non-blocking sockets to loopback (three listeners that are never read,
/// and one closed port, for the hard send error), a virtual clock and a fixed ID key, and checks
/// the module invariants after every call, plus conservation: every forwarded query is either
/// still pending or has had exactly one reply pushed for the tun. Replies are injected by calling
/// `on_reply`, not through the sockets. Input past 4096 bytes is ignored.
///
/// The first byte chooses the table size: 8 entries, or 24 (bit 0 set), which is the only way
/// to reach the retired-socket cap: each retired socket holds at least one pending query.
///
/// # Panics
/// When an invariant does not hold (that is the point).
#[cfg(feature = "test-tuning")]
#[doc(hidden)]
pub fn forwarder_ops(ops: &[u8]) {
    let ops = ops.get(..4096).unwrap_or(ops);
    let Some((&first, mut ops)) = ops.split_first() else {
        return;
    };
    let listeners: Vec<UdpSocket> = (0..3)
        .filter_map(|_| UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).ok()) // no-listener-ok: loopback stand-in resolvers of the test-tuning fuzz harness, never in product builds (release.yml forbids the feature)
        .collect();
    let closed = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).and_then(|s| s.local_addr()); // no-listener-ok: same harness, a closed loopback port
    let mut addrs: Vec<SocketAddr> = listeners
        .iter()
        .filter_map(|l| l.local_addr().ok())
        .collect();
    let (Ok(closed), 3) = (closed, addrs.len()) else {
        // Out of local ports: nothing to check.
        return;
    };
    addrs.push(closed);
    let tuning = Tuning {
        timeout: Duration::from_millis(300),
        max_pending: if first & 1 == 0 { 8 } else { 24 },
        ..Tuning::default()
    };
    let base = Instant::now();
    let mut elapsed = Duration::ZERO;
    let mut f = Forwarder::with_key(&addrs[..1], &tuning, [0x5a; 16], base);
    let mut out: Vec<Vec<u8>> = Vec::new();
    let (mut forwarded, mut replied) = (0usize, 0usize);
    let mut next = || -> Option<u8> {
        let (&b, rest) = ops.split_first()?;
        ops = rest;
        Some(b)
    };
    while let Some(op) = next() {
        let now = base + elapsed;
        // Weighted so the table fills up between expiries: 6/16 forward, 3/16 reply, 1/16 each
        // expire, set_upstreams and fail_slot; the rest is skipped.
        match op % 16 {
            0..=5 => {
                let Some(packet) = ops_query(&mut next) else {
                    break;
                };
                if let Some(q) = crate::dns::parse_query(&packet) {
                    forwarded += 1;
                    f.forward(&q, now, &mut out);
                }
            }
            6..=8 => {
                let Some(reply) = ops_reply(&f, &mut next) else {
                    break;
                };
                let (slot, bytes) = reply;
                f.on_reply(slot, &bytes, &mut out);
            }
            9 => {
                let Some(d) = next() else { break };
                // Up to 127 ms (the timeout is 300 ms), or up to about 10 minutes (socket
                // lifetime).
                elapsed += if d & 0x80 == 0 {
                    Duration::from_millis(u64::from(d))
                } else {
                    Duration::from_secs(5 * u64::from(d & 0x7f))
                };
                f.expire(base + elapsed, &mut out);
            }
            10 => {
                let Some(n) = next() else { break };
                let mut list = Vec::new();
                for _ in 0..=(n & 3) {
                    let Some(i) = next() else { break };
                    list.push(addrs[usize::from(i) % addrs.len()]);
                }
                if list.is_empty() {
                    break;
                }
                f.set_upstreams(&list, now, &mut out);
            }
            11 => {
                let Some(i) = next() else { break };
                f.fail_slot(usize::from(i) % (f.slots.len() + 2), &mut out);
            }
            _ => {}
        }
        replied += out.len();
        out.clear();
        f.assert_invariants();
        assert_eq!(forwarded, replied + f.pending.len(), "conservation");
    }
}

/// An IPv4 query to port 53 from the next op bytes: client ID, a name of 1 to 8 letters under
/// `example`, and (by flag) the client's own OPT or one identical to the filter's.
#[cfg(feature = "test-tuning")]
fn ops_query(next: &mut impl FnMut() -> Option<u8>) -> Option<Vec<u8>> {
    let flags = next()?;
    let id = u16::from_be_bytes([next()?, next()?]);
    let mut dns = id.to_be_bytes().to_vec();
    dns.extend_from_slice(&[1, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    let len = usize::from(flags & 7) + 1;
    dns.push(len as u8);
    for _ in 0..len {
        dns.push(b'a' + next()? % 26);
    }
    dns.extend_from_slice(b"\x07example\x00\x00\x01\x00\x01");
    let opt: Option<[u8; 11]> = match flags >> 6 {
        1 => Some([0, 0, 41, 0x10, 0, 0, 0, 0x80, 0, 0, 0]),
        2 => Some([0, 0, 41, 0x04, 0xD0, 0, 0, 0, 0, 0, 0]),
        _ => None,
    };
    if let Some(opt) = opt {
        dns[11] = 1;
        dns.extend_from_slice(&opt);
    }
    let udp_len = u16::try_from(8 + dns.len()).ok()?;
    let mut p = vec![0x45, 0];
    p.extend_from_slice(&(20 + udp_len).to_be_bytes());
    p.extend_from_slice(&[0, 0, 0, 0, 64, 17, 0, 0, 10, 0, 0, 2, 10, 0, 0, 1]);
    p.extend_from_slice(&40000u16.to_be_bytes());
    p.extend_from_slice(&53u16.to_be_bytes());
    p.extend_from_slice(&udp_len.to_be_bytes());
    p.extend_from_slice(&[0, 0]);
    p.extend_from_slice(&dns);
    Some(p)
}

/// A reply `(slot, bytes)` from the next op bytes. The target is a pending entry by rank of
/// sorted upstream ID (or an unknown ID), on its own slot or another; the body echoes the kept
/// query (a well-formed answer) or is op bytes, with RCODE 0, 1 (FORMERR), 2, 3, 4 (NOTIMP) or 5.
#[cfg(feature = "test-tuning")]
fn ops_reply(f: &Forwarder, next: &mut impl FnMut() -> Option<u8>) -> Option<(usize, Vec<u8>)> {
    let mode = next()?;
    let pick = next()?;
    let mut ids: Vec<u16> = f.pending.keys().copied().collect();
    ids.sort_unstable();
    let target = ids
        .get(usize::from(pick) % ids.len().max(1))
        .and_then(|id| f.pending.get(id).map(|p| (*id, p)));
    let rcode = [0u8, 1, 4, 2, 3, 5][usize::from(mode >> 2) % 6];
    let (id, slot, echo) = match (mode & 3, target) {
        (0 | 3, Some((id, p))) => (id, p.slot, p.attempt.payload.clone()),
        (1, Some((id, p))) => (id, p.slot.wrapping_add(1 + usize::from(pick >> 4)), None),
        _ => (
            u16::from_be_bytes([pick, next()?]),
            usize::from(mode >> 5),
            None,
        ),
    };
    let mut reply = match echo.filter(|_| mode & 3 == 0) {
        Some(q) => q,
        None => {
            let len = usize::from(next()? % 48);
            let mut r = vec![0u8; 4];
            for _ in 0..len {
                r.push(next()?);
            }
            r
        }
    };
    let id_bytes = id.to_be_bytes();
    reply.get_mut(..2)?.copy_from_slice(&id_bytes);
    *reply.get_mut(2)? |= 0x80;
    let flags = reply.get_mut(3)?;
    *flags = (*flags & 0xf0) | rcode;
    Some((slot, reply))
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
        f.set_upstreams(&[b], Instant::now(), &mut Vec::new());
        assert_eq!(f.active, vec![1]);
        assert!(!f.slots[0].active);
        // A retired, idle slot is reused for a new resolver, never the slot of one that stays
        // (even when the new one comes first).
        let c: SocketAddr = "127.0.0.3:53".parse().unwrap();
        f.set_upstreams(&[c, b], Instant::now(), &mut Vec::new());
        assert_eq!(f.active, vec![0, 1]);
        assert_eq!((f.slots[0].addr, f.slots[1].addr), (c, b));
        assert_eq!(f.slots.len(), 2);
        // Both busy: a third resolver gets a new slot.
        f.slots[0].inflight = 1;
        f.slots[1].inflight = 1;
        f.set_upstreams(&[a], Instant::now(), &mut Vec::new());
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
        f.register(1, ctx(1), 0, Attempt::default(), now);
        f.register(2, ctx(2), 0, Attempt::default(), now);
        for i in 3..200u16 {
            f.register(i, ctx(i), 0, Attempt::default(), now);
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
        f.register(10, ctx(10), 0, Attempt::default(), now);
        f.register(11, ctx(11), 0, Attempt::default(), now);
        assert!(f.take(10).is_some());
        f.register(12, ctx(12), 0, Attempt::default(), now);
        let mut out = Vec::new();
        f.evict_oldest(&mut out);
        assert_eq!(out.len(), 1);
        assert!(!f.pending.contains_key(&11), "11 is the oldest live entry");
        assert!(f.pending.contains_key(&12));
    }

    #[test]
    fn huge_timeout_does_not_overflow() {
        let t = Tuning {
            timeout: Duration::MAX,
            ..tuning(2)
        };
        let mut f = Forwarder::new(&["127.0.0.1:53".parse().unwrap()], &t).unwrap();
        let now = Instant::now();
        f.register(1, ctx(1), 0, Attempt::default(), now);
        assert_eq!(
            f.next_deadline(),
            Some(now),
            "expires at once instead of never"
        );
    }

    #[test]
    fn rotation_retires_the_socket_and_keeps_it_while_in_flight() {
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = server.local_addr().unwrap();
        let mut f = Forwarder::new(&[addr], &tuning(1024)).unwrap();
        let now = Instant::now();
        let mut out = Vec::new();
        assert!(f.send_on(0, b"x", now, &mut out));
        f.register(1, ctx(1), 0, Attempt::default(), now);
        // Past the lifetime: the next query goes to a fresh slot, the old one stays open for
        // its in-flight query.
        let later = now + UPSTREAM_SOCKET_LIFETIME;
        let fresh = f.current(0, later, &mut out).unwrap();
        assert_ne!(fresh, 0);
        assert!(f.slots[0].sock.is_some() && !f.slots[0].active);
        assert!(f.take(1).is_some());
        assert!(f.slots[0].sock.is_none(), "closed once idle");
        // The idle retired slot is reused by the next rotation.
        assert!(f.send_on(fresh, b"x", later, &mut out));
        f.slots[fresh].sent = UPSTREAM_SOCKET_QUERIES;
        assert_eq!(f.current(0, later, &mut out), Some(0));
        assert!(out.is_empty());
    }

    // --- Retired-slot cap (audit M2) ----------------------------------------------------------

    /// A listener that is never answered from (only read by the EDNS tests).
    fn listener() -> (UdpSocket, SocketAddr) {
        let s = UdpSocket::bind("127.0.0.1:0").unwrap();
        s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let a = s.local_addr().unwrap();
        (s, a)
    }

    /// Client DNS ID of a SERVFAIL (or any reply) packet built for `ctx`: IPv4, 20 + 8 bytes
    /// of headers.
    fn client_id(packet: &[u8]) -> u16 {
        u16::from_be_bytes([packet[28], packet[29]])
    }

    fn retired_sockets(f: &Forwarder) -> usize {
        f.slots
            .iter()
            .filter(|s| !s.active && s.sock.is_some())
            .count()
    }

    /// Registers client `id` on the `k`-th resolver's current slot, then marks that socket due
    /// for rotation, so the next `current(k)` retires it with one query in flight.
    fn in_flight_then_due(
        f: &mut Forwarder,
        k: usize,
        id: u16,
        now: Instant,
        out: &mut Vec<Vec<u8>>,
    ) {
        let slot = f.current(k, now, out).unwrap();
        assert!(f.send_on(slot, b"x", now, out));
        f.register(id, ctx(id), slot, Attempt::default(), now);
        f.slots[slot].sent = UPSTREAM_SOCKET_QUERIES;
    }

    #[test]
    fn retired_slots_are_capped() {
        assert_eq!(MAX_RETIRED_SLOTS, 16);
        let (_l, addr) = listener();
        let mut f = Forwarder::new(&[addr], &tuning(64)).unwrap();
        let now = Instant::now();
        let mut out = Vec::new();
        for id in 0..18u16 {
            in_flight_then_due(&mut f, 0, id, now, &mut out);
        }
        // The 18th rotation: 18 retired sockets would be open.
        f.current(0, now, &mut out).unwrap();
        assert_eq!(retired_sockets(&f), 16);
        let failed: Vec<u16> = out.iter().map(|p| client_id(p)).collect();
        assert_eq!(failed, vec![0, 1], "the two oldest get SERVFAIL, in order");
        for id in 2..18u16 {
            assert!(f.pending.contains_key(&id), "{id} still pending");
        }
        assert_eq!(f.pending_len(), 16);
        assert!(f.slots.len() <= MAX_RETIRED_SLOTS + 2 * MAX_UPSTREAMS);
        f.assert_invariants();
    }

    #[test]
    fn set_upstreams_retirement_respects_the_cap() {
        let (_la, a) = listener();
        let (_lb, b) = listener();
        let (_lc, c) = listener();
        let mut f = Forwarder::new(&[a, b], &tuning(64)).unwrap();
        let now = Instant::now();
        let mut out = Vec::new();
        // 16 retired sockets of `a`, each with one query (ids 0..16), plus one on the active
        // socket of `a` (id 16) and one on `b` (id 100), which stays.
        for id in 0..16u16 {
            in_flight_then_due(&mut f, 0, id, now, &mut out);
        }
        let a_slot = f.current(0, now, &mut out).unwrap();
        assert!(f.send_on(a_slot, b"x", now, &mut out));
        f.register(16, ctx(16), a_slot, Attempt::default(), now);
        let b_slot = f.current(1, now, &mut out).unwrap();
        assert!(f.send_on(b_slot, b"x", now, &mut out));
        f.register(100, ctx(100), b_slot, Attempt::default(), now);
        assert_eq!(retired_sockets(&f), 16);
        assert!(out.is_empty());

        f.set_upstreams(&[b, c], now, &mut out);
        assert_eq!(retired_sockets(&f), 16, "still at the cap");
        let failed: Vec<u16> = out.iter().map(|p| client_id(p)).collect();
        assert_eq!(failed, vec![0], "only the oldest retired socket is failed");
        assert!(
            f.pending.contains_key(&16),
            "a's last socket is retired, not failed"
        );
        assert!(f.pending.contains_key(&100), "b stays and is never failed");
        assert!(f.slots[b_slot].active && f.slots[b_slot].sock.is_some());
        assert_eq!(f.active[0], b_slot);
        f.assert_invariants();
    }

    #[test]
    fn a_failed_retired_slot_is_reused() {
        let (_l, addr) = listener();
        let mut f = Forwarder::new(&[addr], &tuning(64)).unwrap();
        let now = Instant::now();
        let mut out = Vec::new();
        // 18 rounds, 17 rotations: the last one hits the cap.
        for id in 0..18u16 {
            in_flight_then_due(&mut f, 0, id, now, &mut out);
        }
        assert_eq!(retired_sockets(&f), 16);
        assert_eq!(out.len(), 1, "the cap fired once");
        let len = f.slots.len();
        for id in 18..21u16 {
            in_flight_then_due(&mut f, 0, id, now, &mut out);
            assert_eq!(
                f.slots.len(),
                len,
                "the failed slot is reused, not a new one"
            );
        }
        assert_eq!(out.len(), 4);
        f.assert_invariants();
    }

    // --- One retry without OPT (audit M5) -----------------------------------------------------

    /// The IPv4 packet `ctx(id)` is built from.
    fn query(id: u16) -> Vec<u8> {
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
        p
    }

    fn forward(f: &mut Forwarder, id: u16, now: Instant, out: &mut Vec<Vec<u8>>) -> u16 {
        let p = query(id);
        f.forward(&crate::dns::parse_query(&p).unwrap(), now, out);
        assert!(out.is_empty());
        *f.pending.keys().next().unwrap()
    }

    fn recv(l: &UdpSocket) -> Vec<u8> {
        let mut buf = [0u8; 2048];
        let n = l.recv(&mut buf).unwrap();
        buf[..n].to_vec()
    }

    /// FORMERR echoing the question of `sent` (the upstream query).
    fn formerr(sent: &[u8]) -> Vec<u8> {
        let mut r = sent[..2].to_vec();
        r.extend_from_slice(&[0x81, 0x81, 0, 1, 0, 0, 0, 0, 0, 0]);
        r.extend_from_slice(b"\x01a\x07example\x00\x00\x01\x00\x01");
        r
    }

    #[test]
    fn edns_retry_keeps_seq_deadline_and_slot() {
        let (l, addr) = listener();
        let mut f = Forwarder::new(&[addr], &tuning(8)).unwrap();
        let now = Instant::now();
        let mut out = Vec::new();
        let up = forward(&mut f, 7, now, &mut out);
        let first = recv(&l);
        assert_eq!(&first[10..12], &[0, 1], "sent with the filter's OPT");
        let (seq, deadline, slot) = {
            let p = &f.pending[&up];
            (p.seq, p.deadline, p.slot)
        };
        let sent_before = f.slots[slot].sent;
        let order_before = f.order.clone();
        f.on_reply(slot, &formerr(&first), &mut out);
        assert!(out.is_empty(), "the client is not answered yet");
        let second = recv(&l);
        assert_eq!(
            Some(second.clone()),
            super::super::edns::without_opt(&first)
        );
        let p = &f.pending[&up];
        assert_eq!(
            (p.seq, p.deadline, p.slot),
            (seq, deadline, slot),
            "in place"
        );
        assert!(p.attempt.opt_added && !p.attempt.edns_retry);
        assert_eq!(p.attempt.payload, None, "one resolver: nothing kept");
        assert_eq!(f.slots[slot].inflight, 1);
        assert_eq!(f.slots[slot].sent, sent_before + 1);
        assert_eq!(f.order, order_before, "not re-registered");
        // A second FORMERR is the answer.
        f.on_reply(slot, &formerr(&second), &mut out);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0][28 + 3] & 0x0f, 1, "FORMERR to the client");
        assert_eq!(f.pending_len(), 0);
        f.assert_invariants();
    }

    #[test]
    fn edns_retry_send_failure_passes_the_reply_through() {
        let (l, addr) = listener();
        let mut f = Forwarder::new(&[addr], &tuning(8)).unwrap();
        let now = Instant::now();
        let mut out = Vec::new();
        let up = forward(&mut f, 8, now, &mut out);
        let first = recv(&l);
        let slot = f.pending[&up].slot;
        // An unconnected socket: `send` fails (no destination).
        let broken = UdpSocket::bind("127.0.0.1:0").unwrap();
        broken.set_nonblocking(true).unwrap();
        f.slots[slot].sock = Some(broken);
        f.on_reply(slot, &formerr(&first), &mut out);
        assert_eq!(out.len(), 1, "the FORMERR reaches the client");
        assert_eq!(client_id(&out[0]), 8);
        assert_eq!(out[0][28 + 3] & 0x0f, 1);
        assert_eq!(f.pending_len(), 0);
        assert!(f.slots[slot].sock.is_some(), "the slot is not failed");
        f.assert_invariants();
    }

    #[test]
    fn failover_after_edns_retry_sends_without_opt() {
        let (la, a) = listener();
        let (lb, b) = listener();
        let mut f = Forwarder::new(&[a, b], &tuning(8)).unwrap();
        let now = Instant::now();
        let mut out = Vec::new();
        let up = forward(&mut f, 9, now, &mut out);
        let first = recv(&la);
        let slot = f.pending[&up].slot;
        f.on_reply(slot, &formerr(&first), &mut out);
        let bare = recv(&la);
        assert_eq!(&bare[10..12], &[0, 0]);
        assert_eq!(f.pending[&up].attempt.payload.as_deref(), Some(&bare[..]));
        // The window passes: the failover sends the query without OPT to `b`.
        let deadline = f.pending[&up].deadline;
        f.expire(deadline, &mut out);
        assert!(out.is_empty());
        assert_eq!(recv(&lb), bare);
        let p = &f.pending[&up];
        assert!(p.attempt.opt_added && !p.attempt.edns_retry && !p.attempt.failover);
        assert_eq!(p.attempt.payload, None);
        // And it ends there: SERVFAIL at the next deadline.
        let deadline = p.deadline;
        f.expire(deadline, &mut out);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0][28 + 3] & 0x0f, 2);
        f.assert_invariants();
    }

    #[test]
    fn edns_retry_after_failover_still_works() {
        let (la, a) = listener();
        let (lb, b) = listener();
        let mut f = Forwarder::new(&[a, b], &tuning(8)).unwrap();
        let now = Instant::now();
        let mut out = Vec::new();
        let up = forward(&mut f, 10, now, &mut out);
        let first = recv(&la);
        let deadline = f.pending[&up].deadline;
        f.expire(deadline, &mut out);
        assert!(out.is_empty());
        let to_b = recv(&lb);
        assert_eq!(to_b, first, "failover with the OPT");
        let p = &f.pending[&up];
        assert!(p.attempt.opt_added && p.attempt.edns_retry && !p.attempt.failover);
        assert_eq!(
            p.attempt.payload.as_deref(),
            Some(&first[..]),
            "kept for the EDNS retry"
        );
        let slot = p.slot;
        f.on_reply(slot, &formerr(&to_b), &mut out);
        assert!(out.is_empty());
        let bare = recv(&lb);
        assert_eq!(Some(bare.clone()), super::super::edns::without_opt(&first));
        assert_eq!(f.pending[&up].attempt.payload, None);
        // The answer to the bare query reaches the client unstripped.
        let mut answer = formerr(&bare);
        answer[3] = 0x80;
        f.on_reply(slot, &answer, &mut out);
        assert_eq!(out.len(), 1);
        assert_eq!((client_id(&out[0]), out[0][28 + 3] & 0x0f), (10, 0));
        f.assert_invariants();
    }

    /// The filter's OPT record (payload 1232, DO=0, no options), as a resolver echoes it.
    const ECHOED_OPT: [u8; 11] = [0, 0, 41, 0x04, 0xD0, 0, 0, 0, 0, 0, 0];

    /// A NOERROR answer to `query` (question echoed, no answer records) carrying `opts` copies
    /// of the filter's OPT in the additional section.
    fn answer_with_opt(query: &[u8], opts: u16) -> Vec<u8> {
        let mut r = query[..12].to_vec();
        r[2] |= 0x80;
        r[3] = 0x80;
        r[4..12].copy_from_slice(&[0, 1, 0, 0, 0, 0, 0, 0]);
        r[10..12].copy_from_slice(&opts.to_be_bytes());
        r.extend_from_slice(b"\x01a\x07example\x00\x00\x01\x00\x01");
        for _ in 0..opts {
            r.extend_from_slice(&ECHOED_OPT);
        }
        r
    }

    /// The DNS part of a reply packet for the tun (IPv4, 20 + 8 bytes of headers).
    fn dns_of(packet: &[u8]) -> &[u8] {
        &packet[28..]
    }

    #[test]
    fn late_answer_with_opt_after_the_edns_retry_is_stripped() {
        let (l, addr) = listener();
        let mut f = Forwarder::new(&[addr], &tuning(8)).unwrap();
        let now = Instant::now();
        let mut out = Vec::new();
        let up = forward(&mut f, 11, now, &mut out);
        let first = recv(&l);
        let slot = f.pending[&up].slot;
        f.on_reply(slot, &formerr(&first), &mut out);
        let _bare = recv(&l);
        assert!(out.is_empty());
        // The late answer to the first, OPT-carrying send arrives after the resend.
        let late = answer_with_opt(&first, 1);
        f.on_reply(slot, &late, &mut out);
        assert_eq!(out.len(), 1, "one reply for the client");
        let dns = dns_of(&out[0]);
        assert_eq!(client_id(&out[0]), 11);
        assert_eq!(dns[3] & 0x0f, 0, "NOERROR");
        assert_eq!(&dns[10..12], &[0, 0], "ARCOUNT 0");
        assert_eq!(dns.len(), late.len() - ECHOED_OPT.len(), "no OPT bytes");
        assert!(!dns.ends_with(&ECHOED_OPT));
        assert_eq!(f.pending_len(), 0, "nothing pending");
        f.assert_invariants();
    }

    #[test]
    fn failover_after_edns_retry_still_strips_the_opt() {
        let (la, a) = listener();
        let (lb, b) = listener();
        let mut f = Forwarder::new(&[a, b], &tuning(8)).unwrap();
        let now = Instant::now();
        let mut out = Vec::new();
        let up = forward(&mut f, 12, now, &mut out);
        let first = recv(&la);
        let slot = f.pending[&up].slot;
        f.on_reply(slot, &formerr(&first), &mut out);
        let bare = recv(&la);
        let deadline = f.pending[&up].deadline;
        f.expire(deadline, &mut out);
        assert!(out.is_empty());
        assert_eq!(recv(&lb), bare, "failover without the OPT");
        let p = &f.pending[&up];
        assert!(p.attempt.opt_added && !p.attempt.edns_retry && !p.attempt.failover);
        let b_slot = p.slot;
        // `b` answers with an OPT anyway: the client, which sent none, gets none.
        let answer = answer_with_opt(&bare, 1);
        f.on_reply(b_slot, &answer, &mut out);
        assert_eq!(out.len(), 1);
        let dns = dns_of(&out[0]);
        assert_eq!((client_id(&out[0]), dns[3] & 0x0f), (12, 0));
        assert_eq!(&dns[10..12], &[0, 0], "ARCOUNT 0");
        assert_eq!(dns.len(), answer.len() - ECHOED_OPT.len(), "no OPT bytes");
        f.assert_invariants();
    }

    #[test]
    fn malformed_opt_after_the_edns_retry_is_servfail() {
        let (l, addr) = listener();
        let mut f = Forwarder::new(&[addr], &tuning(8)).unwrap();
        let now = Instant::now();
        let mut out = Vec::new();
        let up = forward(&mut f, 13, now, &mut out);
        let first = recv(&l);
        let slot = f.pending[&up].slot;
        f.on_reply(slot, &formerr(&first), &mut out);
        let bare = recv(&l);
        // Two OPT records: rejected by `edns::strip_opt`, as on the first send.
        f.on_reply(slot, &answer_with_opt(&bare, 2), &mut out);
        assert_eq!(out.len(), 1);
        let dns = dns_of(&out[0]);
        assert_eq!((client_id(&out[0]), dns[3] & 0x0f), (13, 2), "SERVFAIL");
        assert_eq!(&dns[6..8], &[0, 0], "nothing of the bad reply leaks");
        assert_eq!(f.pending_len(), 0);
        f.assert_invariants();
    }
}
