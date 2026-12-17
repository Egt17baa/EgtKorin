// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
//! Filter configuration, list loading and errors. Platform-neutral.

use std::io::Read;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::time::Duration;

use crate::dns::{AllowEntry, BlockMode, Category, DnsEngine};
use crate::filter::{DomainSet, FilterError};

/// Largest list file [`load_engine`] reads (64 MiB).
pub const MAX_LIST_BYTES: u64 = 64 * 1024 * 1024;
/// Largest total of the list files [`load_engine`] reads for one engine (128 MiB). Peak memory
/// while loading is the parsed sets so far (at most this much) plus the raw bytes and the parsed
/// set of the list being read (each at most [`MAX_LIST_BYTES`]), so about 256 MiB at the very
/// worst, on top of the engine being replaced; real lists are a few MiB.
pub const MAX_TOTAL_LIST_BYTES: u64 = 128 * 1024 * 1024;
/// Most upstream resolvers a [`FilterConfig`] may name.
pub const MAX_UPSTREAMS: usize = 4;
/// Time an upstream resolver has to answer before the client gets SERVFAIL.
pub const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(3);
/// Most queries waiting for the upstream resolver; a new one beyond this evicts the oldest, which
/// is answered SERVFAIL.
pub const MAX_PENDING: usize = 512;
/// Queries sent on one upstream socket before it is replaced by a fresh one (new random source
/// port), so an off-path spoofer must guess more than the 16-bit DNS ID. Only sends that
/// succeed count; a send that fails (buffer full, or an error that fails the socket) does not.
pub const UPSTREAM_SOCKET_QUERIES: u32 = 100;
/// Longest life of one upstream socket before it is replaced (whichever comes first with
/// [`UPSTREAM_SOCKET_QUERIES`]). The old socket stays open until its in-flight queries end.
/// The age is checked only when a query is forwarded, so an idle socket does not rotate: the
/// next query after a quiet spell rotates it first.
pub const UPSTREAM_SOCKET_LIFETIME: Duration = Duration::from_mins(5);
/// Most retired upstream sockets (replaced by a rotation or a resolver change, still open for
/// their in-flight queries) one filter keeps. When one more would be retired, the oldest retired
/// socket is closed first and its queries get SERVFAIL at once. With [`MAX_UPSTREAMS`] active
/// sockets, a filter holds at most 20 upstream sockets.
pub const MAX_RETIRED_SLOTS: usize = 16;
/// Most block events kept until [`FilterHandle::drain_events`](super::FilterHandle::drain_events);
/// beyond this the oldest are dropped and counted.
pub const EVENT_CAPACITY: usize = 1024;

/// Loop limits. The defaults are the production values. Changing them (short timeouts, an
/// upstream resolver on an ephemeral port) is for this crate's tests only: the type is public only
/// with the `test-tuning` feature.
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

/// Which block categories are applied. A disabled category is forwarded as if it were not listed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EnabledCategories {
    pub ads: bool,
    pub trackers: bool,
    pub phishing: bool,
    pub malware: bool,
}

impl EnabledCategories {
    /// Whether `cat` is applied.
    #[must_use]
    pub fn is_enabled(&self, cat: Category) -> bool {
        match cat {
            Category::Ads => self.ads,
            Category::Trackers => self.trackers,
            Category::Phishing => self.phishing,
            Category::Malware => self.malware,
        }
    }
}

/// Runtime configuration of the filter loop.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FilterConfig {
    /// Upstream resolvers, 1..=4, port 53 (see `validate_upstream` for the rejected addresses).
    /// Queries go to the first one; the next ones are tried when sending to a previous one fails
    /// and, with two or more distinct resolvers, when it does not answer in half the timeout; a
    /// resolver that keeps not answering is tried last for a while.
    pub upstream: Vec<SocketAddr>,
    /// How blocked names are answered (applied by [`load_engine`] when it builds the engine).
    pub block_mode: BlockMode,
    pub categories: EnabledCategories,
    /// Pass-through: forward every query unfiltered and record no events.
    pub paused: bool,
}

/// One compiled list (KFL2) for one category.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListFile {
    pub category: Category,
    pub path: PathBuf,
}

/// Errors of the filter: configuration, list loading and thread setup.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum TunnelError {
    #[error("invalid filter configuration: {0}")]
    InvalidConfig(&'static str),
    #[error("list {path:?} is larger than {MAX_LIST_BYTES} bytes")]
    ListTooLarge { path: PathBuf },
    #[error("cannot read list {path:?}: {source}")]
    ListIo {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("invalid list {path:?}: {source}")]
    InvalidList {
        path: PathBuf,
        #[source]
        source: FilterError,
    },
    #[error("more than one list for category {0:?}")]
    DuplicateList(Category),
    #[error("the filter is not running")]
    NotRunning,
    #[error("filter setup failed: {0}")]
    Io(#[from] std::io::Error),
}

/// Checks an upstream list: 1..=[`MAX_UPSTREAMS`] unicast addresses on port 53. Rejected: the
/// unspecified address (`0.0.0.0`/`::`), IPv4 broadcast, multicast, loopback (the filter would
/// query itself or the device, never a resolver) and an IPv6 link-local address without a scope
/// id (`fe80::/10` needs the interface to be routable; with a scope id such as `fe80::1%3` it is
/// accepted; IPv4 link-local `169.254/16` needs none and is accepted).
///
/// `test_tuning` (only [`Tuning::any_upstream_port`], which exists for this crate's tests) lifts
/// the port rule and the loopback rule, because the tests' fake resolvers listen on
/// `127.0.0.1:<ephemeral>`.
pub(crate) fn validate_upstream(
    upstream: &[SocketAddr],
    test_tuning: bool,
) -> Result<(), TunnelError> {
    if upstream.is_empty() || upstream.len() > MAX_UPSTREAMS {
        return Err(TunnelError::InvalidConfig(
            "upstream needs 1 to 4 resolvers",
        ));
    }
    for a in upstream {
        let ip = a.ip();
        let v4_broadcast = matches!(ip, IpAddr::V4(v4) if v4.is_broadcast());
        let v6_link_local_unscoped = match a {
            SocketAddr::V6(v6) => v6.ip().segments()[0] & 0xffc0 == 0xfe80 && v6.scope_id() == 0,
            SocketAddr::V4(_) => false,
        };
        if ip.is_unspecified()
            || ip.is_multicast()
            || v4_broadcast
            || (ip.is_loopback() && !test_tuning)
            || v6_link_local_unscoped
        {
            return Err(TunnelError::InvalidConfig(
                "upstream address is not a usable unicast host",
            ));
        }
        if a.port() == 0 || (!test_tuning && a.port() != 53) {
            return Err(TunnelError::InvalidConfig("upstream port must be 53"));
        }
    }
    Ok(())
}

impl FilterConfig {
    /// Checks the configuration: 1..=4 upstream resolvers, each a usable unicast address (not
    /// loopback, broadcast or an unscoped IPv6 link-local) on port 53.
    pub fn validate(&self) -> Result<(), TunnelError> {
        validate_upstream(&self.upstream, false)
    }
}

/// Reads at most `limit` bytes (and at most [`MAX_LIST_BYTES`]) from `path`. The buffer is
/// reserved fallibly and exactly, so an allocation failure is an error, not an abort, and a file
/// that grows while it is read cannot make the buffer grow (that is reported as an error).
fn read_list(path: &PathBuf, limit: u64) -> Result<Vec<u8>, TunnelError> {
    let io = |source| TunnelError::ListIo {
        path: path.clone(),
        source,
    };
    let file = std::fs::File::open(path).map_err(io)?;
    let hint = file.metadata().map_err(io)?.len();
    if hint > MAX_LIST_BYTES || hint > limit {
        return Err(TunnelError::ListTooLarge { path: path.clone() });
    }
    let mut bytes: Vec<u8> = Vec::new();
    // One spare byte so a read of exactly `hint` bytes never has to grow the buffer.
    let cap =
        usize::try_from(hint + 1).map_err(|_| TunnelError::ListTooLarge { path: path.clone() })?;
    bytes
        .try_reserve_exact(cap)
        .map_err(|_| io(std::io::ErrorKind::OutOfMemory.into()))?;
    file.take(hint + 1).read_to_end(&mut bytes).map_err(io)?;
    if bytes.len() as u64 > hint {
        return Err(io(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "list changed while it was read",
        )));
    }
    Ok(bytes)
}

/// Builds the engine the filter runs: each enabled category's KFL2 list, the user allowlist
/// `allow` and `cfg.block_mode`.
///
/// A disabled category gets an empty set and its file is not read. At most one list per
/// category. Fails on a file larger than [`MAX_LIST_BYTES`], lists totalling more than
/// [`MAX_TOTAL_LIST_BYTES`], memory that cannot be reserved, an unreadable file or invalid KFL2;
/// the process never aborts for these and the caller's running engine is untouched.
/// Runs off the filter thread (it reads files); publish the result with
/// [`FilterHandle::update`](super::FilterHandle::update).
pub fn load_engine(
    lists: &[ListFile],
    allow: Vec<AllowEntry>,
    cfg: &FilterConfig,
) -> Result<DnsEngine, TunnelError> {
    load_engine_capped(lists, allow, cfg, MAX_TOTAL_LIST_BYTES)
}

/// [`load_engine`] with the total-size cap as a parameter (tests use a small one).
pub(crate) fn load_engine_capped(
    lists: &[ListFile],
    allow: Vec<AllowEntry>,
    cfg: &FilterConfig,
    total_cap: u64,
) -> Result<DnsEngine, TunnelError> {
    let mut total: u64 = 0;
    let mut engine = DnsEngine::new(cfg.block_mode);
    let mut seen: Vec<Category> = Vec::with_capacity(4);
    for list in lists {
        if seen.contains(&list.category) {
            return Err(TunnelError::DuplicateList(list.category));
        }
        seen.push(list.category);
        if !cfg.categories.is_enabled(list.category) {
            continue;
        }
        let bytes = read_list(&list.path, total_cap.saturating_sub(total))?;
        total += bytes.len() as u64;
        let set = DomainSet::from_bytes(&bytes).map_err(|source| TunnelError::InvalidList {
            path: list.path.clone(),
            source,
        })?;
        engine.set_list(list.category, set);
    }
    engine.set_allow_entries(allow);
    Ok(engine)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::{BlockMode, Category};
    use crate::filter::DomainSet;

    fn cfg() -> FilterConfig {
        FilterConfig {
            upstream: vec!["9.9.9.9:53".parse().unwrap()],
            block_mode: BlockMode::NullIp,
            categories: EnabledCategories {
                ads: true,
                trackers: true,
                phishing: true,
                malware: true,
            },
            paused: false,
        }
    }

    fn write_list(dir: &std::path::Path, name: &str, domains: &[&str]) -> PathBuf {
        let set = DomainSet::build(
            domains
                .iter()
                .map(|d| (d.to_string(), crate::filter::MatchKind::Exact)),
        )
        .unwrap();
        let p = dir.join(name);
        std::fs::write(&p, set.to_bytes().unwrap()).unwrap();
        p
    }

    #[test]
    fn total_size_of_lists_is_capped() {
        let dir = std::env::temp_dir().join(format!("korin-cap-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let a = write_list(&dir, "a", &["a.example", "b.example", "c.example"]);
        let b = write_list(&dir, "b", &["d.example", "e.example", "f.example"]);
        let size = std::fs::metadata(&a).unwrap().len();
        let lists = [
            ListFile {
                category: Category::Ads,
                path: a,
            },
            ListFile {
                category: Category::Trackers,
                path: b,
            },
        ];
        assert!(load_engine_capped(&lists, vec![], &cfg(), 2 * size).is_ok());
        assert!(matches!(
            load_engine_capped(&lists, vec![], &cfg(), 2 * size - 1),
            Err(TunnelError::ListTooLarge { .. })
        ));
        assert!(matches!(
            load_engine_capped(&lists, vec![], &cfg(), size - 1),
            Err(TunnelError::ListTooLarge { .. })
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
