// SPDX-License-Identifier: Apache-2.0
//! DNS decision engine: allowlist, category blocklists and upstream forwarding.
//!
//! Precedence: categories are checked in priority order (malware, phishing, trackers, ads). A
//! user allowlist entry allows its name and all subdomains. It overrides a tracker or ad block
//! whenever it matches, but a malware or phishing block only when the allowlist entry is at least
//! as specific (has at least as many labels) as the blocking entry: allowing `example.com` does not
//! unblock `c2.example.com` listed as malware, while allowing `c2.example.com` does.

use std::collections::HashSet;

use crate::dns::packet::parse_query;
use crate::dns::response::{BlockMode, block_response, servfail_response, wrap_upstream};
use crate::domain::{name_and_parents, normalize};
use crate::filter::DomainSet;

/// Blocklist category.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Category {
    Malware,
    Phishing,
    Trackers,
    Ads,
}

/// Block priority order (first match wins).
const PRIORITY: [Category; 4] = [
    Category::Malware,
    Category::Phishing,
    Category::Trackers,
    Category::Ads,
];

fn idx(cat: Category) -> usize {
    match cat {
        Category::Malware => 0,
        Category::Phishing => 1,
        Category::Trackers => 2,
        Category::Ads => 3,
    }
}

/// Resolver used for non-blocked queries.
pub trait Upstream {
    /// Sends the full DNS payload; `None` means timeout or error.
    fn query(&self, dns: &[u8]) -> Option<Vec<u8>>;
}

/// Outcome of handling one packet.
#[derive(Debug, PartialEq)]
pub enum Decision {
    Blocked(Category),
    Allowed,
    AllowedByUser,
    Invalid,
}

/// Result of [`DnsEngine::handle`].
#[derive(Debug, PartialEq)]
#[non_exhaustive]
pub struct HandleResult {
    /// Full IP packet to send back to the client; `None` means drop silently.
    pub response: Option<Vec<u8>>,
    pub decision: Decision,
    /// Normalised query name; `None` for invalid packets.
    pub domain: Option<String>,
}

/// Decides block/allow for DNS query packets.
///
/// The engine is immutable while it serves queries (every query method takes `&self`) and is
/// `Send + Sync`. To apply list or allowlist updates at runtime, build a new `DnsEngine` off the
/// hot path and publish it by swapping an `Arc<DnsEngine>` (for example behind a
/// `Mutex<Arc<DnsEngine>>` whose `Arc` each worker clones per batch). Readers never block on an
/// update and every query sees one consistent set of lists.
#[derive(Debug)]
pub struct DnsEngine {
    sets: [DomainSet; 4],
    /// Normalised user allowlist entries (suffix semantics). Kept as strings: the list is small,
    /// local and must not be subject to hash collisions.
    allow: HashSet<Box<str>>,
    mode: BlockMode,
}

impl DnsEngine {
    pub fn new(mode: BlockMode) -> Self {
        DnsEngine {
            sets: Default::default(),
            allow: HashSet::new(),
            mode,
        }
    }

    /// Replaces the set of one category.
    pub fn set_list(&mut self, cat: Category, set: DomainSet) {
        self.sets[idx(cat)] = set;
    }

    /// Replaces the user allowlist; invalid entries are dropped.
    pub fn set_allowlist(&mut self, domains: Vec<String>) {
        self.allow = domains
            .iter()
            .filter_map(|d| normalize(d))
            .map(String::into_boxed_str)
            .collect();
    }

    /// Label count of the most specific allowlist entry equal to `name` or to a parent of it with at
    /// least two labels.
    fn allow_depth(&self, name: &str) -> Option<u8> {
        if self.allow.is_empty() {
            return None;
        }
        name_and_parents(name)
            .find(|(p, _)| self.allow.contains(*p))
            .map(|(_, n)| u8::try_from(n).unwrap_or(u8::MAX))
    }

    /// Decision for a normalised query name.
    fn decide(&self, name: &str) -> Decision {
        let allow = self.allow_depth(name);
        for cat in PRIORITY {
            let Some(block) = self.sets[idx(cat)].matches_normalized(name) else {
                continue;
            };
            let overridden = match (allow, cat) {
                (None, _) => false,
                (Some(a), Category::Malware | Category::Phishing) => a >= block,
                (Some(_), Category::Trackers | Category::Ads) => true,
            };
            if !overridden {
                return Decision::Blocked(cat);
            }
        }
        if allow.is_some() {
            Decision::AllowedByUser
        } else {
            Decision::Allowed
        }
    }

    /// Handles one raw IP packet carrying a DNS query.
    pub fn handle(&self, packet: &[u8], upstream: &dyn Upstream) -> HandleResult {
        let Some(q) = parse_query(packet) else {
            return HandleResult {
                response: None,
                decision: Decision::Invalid,
                domain: None,
            };
        };
        // `parse_query` yields a normalised name, so it is matched without re-normalising.
        debug_assert_eq!(normalize(q.name()).as_deref(), Some(q.name()));
        let decision = self.decide(q.name());
        let response = match decision {
            Decision::Blocked(_) => block_response(&q, self.mode),
            _ => upstream
                .query(q.dns())
                .and_then(|reply| wrap_upstream(&q, &reply)),
        }
        .or_else(|| servfail_response(&q));
        HandleResult {
            response,
            decision,
            domain: Some(q.into_name()),
        }
    }
}
