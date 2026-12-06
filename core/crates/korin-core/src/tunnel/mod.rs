// SPDX-License-Identifier: Apache-2.0
//! DNS filter loop over a tun file descriptor.
//!
//! [`spawn_filter`] starts one thread that owns the tun descriptor. It reads IP packets, decides
//! each DNS query with a [`DnsEngine`], answers blocked queries at once (without waiting for the
//! resolver) and forwards the rest over non-blocking UDP to the upstream resolver, then wraps the
//! resolver's answer back into an IP packet for the client. The thread never blocks on anything
//! but `poll(2)`: one slow resolver never delays other queries or blocks.
//!
//! - **Forwarding:** one connected UDP socket per resolver; queries get a fresh, unpredictable
//!   DNS ID upstream (restored before answering the client). At most [`MAX_PENDING`] queries wait
//!   for an answer; a new one evicts the oldest (SERVFAIL). After [`UPSTREAM_TIMEOUT`] the client
//!   gets SERVFAIL. A socket error (for example an ICMP port unreachable) fails that socket's
//!   pending queries with SERVFAIL and the socket is recreated on the next query.
//! - **Hot reload:** [`FilterHandle::update`] hands a new engine and configuration to the thread,
//!   which swaps them in before the next packet. Queries already at the resolver are unaffected.
//! - **Events:** only [`Decision::Blocked`](crate::dns::Decision::Blocked) produces a
//!   [`BlockEvent`], kept in a queue of [`EVENT_CAPACITY`] (oldest dropped and counted). The thread
//!   never calls into the app: the app polls [`FilterHandle::drain_events`].
//! - **Pause:** with [`FilterConfig::paused`] every query is forwarded unfiltered, without events.
//! - **Panics:** processing one packet (or one batch of resolver replies, or one timeout sweep)
//!   runs under `catch_unwind`: a panic drops that packet and the loop goes on. A panic anywhere
//!   else ends the thread with [`FilterStatus::Failed`] (the tun descriptor is closed), never the
//!   process. This relies on `panic = "unwind"`, pinned in the workspace release profile.
//! - **Fallback:** [`spawn_passthrough`] is a separate minimal loop that forwards every query
//!   without an engine, for when the filter thread keeps failing.
//!
//! IPv4 and IPv6 are supported. DNS over TCP to the virtual address is not answered.
//!
//! The decision and reply-building steps ([`classify`], [`upstream_query`], [`upstream_answer`])
//! are platform-neutral; the loop itself (`poll`, `eventfd`) is Linux/Android only.

mod config;
mod events;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod loop_;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod passthrough;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod upstream;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

pub use config::{
    EVENT_CAPACITY, EnabledCategories, FilterConfig, ListFile, MAX_LIST_BYTES, MAX_PENDING,
    MAX_UPSTREAMS, TunnelError, UPSTREAM_TIMEOUT, load_engine,
};
pub use events::BlockEvent;
#[cfg(any(target_os = "linux", target_os = "android"))]
pub use loop_::{FilterHandle, spawn_filter, spawn_filter_tuned};
#[cfg(any(target_os = "linux", target_os = "android"))]
pub use passthrough::{spawn_passthrough, spawn_passthrough_tuned};

use crate::dns::{
    Category, DnsEngine, DnsQuery, IpAddrPair, Outcome, ReplyCtx, parse_query, servfail_ctx,
    wrap_upstream_ctx,
};

/// State of a filter thread.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilterStatus {
    /// The loop is serving packets.
    Running,
    /// The loop ended because it was asked to stop.
    Stopped,
    /// The loop ended abnormally: a panic outside per-packet processing or an unrecoverable I/O
    /// error on the tun descriptor or the wake-up descriptor. The tun descriptor is closed.
    Failed,
}

/// Loop limits. The defaults are the production values; changing them is for tests (short
/// timeouts, an upstream on an ephemeral port).
#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tuning {
    pub timeout: Duration,
    pub max_pending: usize,
    pub event_capacity: usize,
    /// Accept upstream resolvers on any non-zero port, not only 53.
    pub any_upstream_port: bool,
}

impl Default for Tuning {
    fn default() -> Tuning {
        Tuning {
            timeout: UPSTREAM_TIMEOUT,
            max_pending: MAX_PENDING,
            event_capacity: EVENT_CAPACITY,
            any_upstream_port: false,
        }
    }
}

/// What the loop does with one packet read from the tun.
#[doc(hidden)]
#[derive(Debug)]
pub enum Action<'a> {
    /// Write `packet` back into the tun; `blocked` describes a block to report as an event.
    Reply {
        packet: Vec<u8>,
        blocked: Option<Blocked>,
    },
    /// Forward the query to the upstream resolver.
    Forward(DnsQuery<'a>),
    /// Not an answerable DNS query: drop it.
    Drop,
}

/// A block decision with the addressing of the query, for a [`BlockEvent`].
#[doc(hidden)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Blocked {
    pub domain: String,
    pub category: Category,
    pub src: SocketAddr,
    pub dst: SocketAddr,
}

fn socket_addrs(q: &DnsQuery<'_>) -> (SocketAddr, SocketAddr) {
    let (src, dst) = match q.ip() {
        IpAddrPair::V4 { src, dst } => (
            IpAddr::V4(Ipv4Addr::from(src)),
            IpAddr::V4(Ipv4Addr::from(dst)),
        ),
        IpAddrPair::V6 { src, dst } => (
            IpAddr::V6(Ipv6Addr::from(src)),
            IpAddr::V6(Ipv6Addr::from(dst)),
        ),
    };
    (
        SocketAddr::new(src, q.src_port()),
        SocketAddr::new(dst, q.dst_port()),
    )
}

fn forward_or_drop(packet: &[u8]) -> Action<'_> {
    match parse_query(packet) {
        Some(q) => Action::Forward(q),
        None => Action::Drop,
    }
}

/// Decides one packet without I/O. `engine = None` is pass-through (pause or fallback): every
/// valid query is forwarded and everything else dropped. With an engine, a block in a category
/// that `categories` disables is forwarded instead.
#[doc(hidden)]
pub fn classify<'a>(
    engine: Option<&DnsEngine>,
    categories: &EnabledCategories,
    packet: &'a [u8],
) -> Action<'a> {
    let Some(engine) = engine else {
        return forward_or_drop(packet);
    };
    match engine.decide_packet(packet) {
        Outcome::Reply {
            packet: reply,
            decision: crate::dns::Decision::Blocked(category),
            domain,
        } => {
            if !categories.is_enabled(category) {
                return forward_or_drop(packet);
            }
            // A block reply exists only for a parsed query, so this parse succeeds; the second
            // parse is the price of not widening `Outcome` and only happens for blocks.
            let blocked = parse_query(packet).map(|q| {
                let (src, dst) = socket_addrs(&q);
                Blocked {
                    domain: domain.unwrap_or_else(|| q.name().to_owned()),
                    category,
                    src,
                    dst,
                }
            });
            Action::Reply {
                packet: reply,
                blocked,
            }
        }
        Outcome::Reply { packet, .. } => Action::Reply {
            packet,
            blocked: None,
        },
        Outcome::Forward { query, .. } => Action::Forward(query),
        Outcome::Drop => Action::Drop,
    }
}

/// The DNS payload sent upstream: the client's payload with its ID replaced by `upstream_id`.
#[doc(hidden)]
pub fn upstream_query(dns: &[u8], upstream_id: u16) -> Vec<u8> {
    let mut out = dns.to_vec();
    if let Some(id) = out.get_mut(..2) {
        id.copy_from_slice(&upstream_id.to_be_bytes());
    }
    out
}

/// The IP packet answering the client from an upstream reply: the client's ID is restored, then
/// the reply is checked and wrapped by [`wrap_upstream_ctx`]; a reply that fails the checks
/// becomes SERVFAIL. `None` only if not even SERVFAIL can be packed.
#[doc(hidden)]
pub fn upstream_answer(ctx: &ReplyCtx, reply: &[u8]) -> Option<Vec<u8>> {
    let mut reply = reply.to_vec();
    if let Some(id) = reply.get_mut(..2) {
        id.copy_from_slice(&ctx.id().to_be_bytes());
    }
    wrap_upstream_ctx(ctx, &reply).or_else(|| servfail_ctx(ctx))
}
