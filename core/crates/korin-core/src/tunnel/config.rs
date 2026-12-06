// SPDX-License-Identifier: Apache-2.0
//! Filter configuration, list loading and errors. Platform-neutral.

use std::io::Read;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use crate::dns::{BlockMode, Category, DnsEngine};
use crate::filter::{DomainSet, FilterError};

/// Largest list file [`load_engine`] reads (64 MiB).
pub const MAX_LIST_BYTES: u64 = 64 * 1024 * 1024;
/// Most upstream resolvers a [`FilterConfig`] may name.
pub const MAX_UPSTREAMS: usize = 4;
/// Time an upstream resolver has to answer before the client gets SERVFAIL.
pub const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(3);
/// Most queries waiting for the upstream resolver; a new one beyond this evicts the oldest, which
/// is answered SERVFAIL.
pub const MAX_PENDING: usize = 512;
/// Queries sent on one upstream socket before it is replaced by a fresh one (new random source
/// port), so an off-path spoofer must guess more than the 16-bit DNS ID.
pub const UPSTREAM_SOCKET_QUERIES: u32 = 100;
/// Longest life of one upstream socket before it is replaced (whichever comes first with
/// [`UPSTREAM_SOCKET_QUERIES`]). The old socket stays open until its in-flight queries end.
pub const UPSTREAM_SOCKET_LIFETIME: Duration = Duration::from_mins(5);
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
    /// Upstream resolvers, 1..=4, port 53. Queries go to the first one; the next ones are tried
    /// only when sending to the previous ones fails.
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
    #[error("filter setup failed: {0}")]
    Io(#[from] std::io::Error),
}

/// Checks an upstream list: 1..=[`MAX_UPSTREAMS`] specified (not `0.0.0.0`/`::`) addresses on port
/// 53 (`any_port` lifts the port rule for tests that run a resolver on an ephemeral port).
pub(crate) fn validate_upstream(
    upstream: &[SocketAddr],
    any_port: bool,
) -> Result<(), TunnelError> {
    if upstream.is_empty() || upstream.len() > MAX_UPSTREAMS {
        return Err(TunnelError::InvalidConfig(
            "upstream needs 1 to 4 resolvers",
        ));
    }
    for a in upstream {
        if a.ip().is_unspecified() || a.ip().is_multicast() {
            return Err(TunnelError::InvalidConfig(
                "upstream address is not a unicast host",
            ));
        }
        if a.port() == 0 || (!any_port && a.port() != 53) {
            return Err(TunnelError::InvalidConfig("upstream port must be 53"));
        }
    }
    Ok(())
}

impl FilterConfig {
    /// Checks the configuration: 1..=4 upstream resolvers, each a unicast address on port 53.
    pub fn validate(&self) -> Result<(), TunnelError> {
        validate_upstream(&self.upstream, false)
    }
}

/// Reads at most [`MAX_LIST_BYTES`] from `path` (the limit is enforced on the bytes read, not on
/// the size reported beforehand, so a file growing while it is read cannot exceed it).
fn read_list(path: &PathBuf) -> Result<Vec<u8>, TunnelError> {
    let io = |source| TunnelError::ListIo {
        path: path.clone(),
        source,
    };
    let file = std::fs::File::open(path).map_err(io)?;
    let hint = file.metadata().map_err(io)?.len();
    if hint > MAX_LIST_BYTES {
        return Err(TunnelError::ListTooLarge { path: path.clone() });
    }
    let mut bytes = Vec::with_capacity(usize::try_from(hint).unwrap_or(0));
    file.take(MAX_LIST_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(io)?;
    if bytes.len() as u64 > MAX_LIST_BYTES {
        return Err(TunnelError::ListTooLarge { path: path.clone() });
    }
    Ok(bytes)
}

/// Builds the engine the filter runs: each enabled category's KFL2 list, the user allowlist
/// `allow` and `cfg.block_mode`.
///
/// A disabled category gets an empty set and its file is not read. At most one list per
/// category. Fails on a file larger than [`MAX_LIST_BYTES`], an unreadable file or invalid KFL2.
/// Runs off the filter thread (it reads files); publish the result with
/// [`FilterHandle::update`](super::FilterHandle::update).
pub fn load_engine(
    lists: &[ListFile],
    allow: Vec<String>,
    cfg: &FilterConfig,
) -> Result<DnsEngine, TunnelError> {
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
        let bytes = read_list(&list.path)?;
        let set = DomainSet::from_bytes(&bytes).map_err(|source| TunnelError::InvalidList {
            path: list.path.clone(),
            source,
        })?;
        engine.set_list(list.category, set);
    }
    engine.set_allowlist(allow);
    Ok(engine)
}
