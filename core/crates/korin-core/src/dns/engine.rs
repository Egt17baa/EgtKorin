// SPDX-License-Identifier: Apache-2.0
//! DNS decision engine: allowlist, category blocklists and upstream forwarding.

use crate::dns::packet::{DnsQuery, parse_query};
use crate::dns::response::{BlockMode, block_response, servfail_response, wrap_upstream};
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
pub struct HandleResult {
    /// Full IP packet to send back to the client, if any.
    pub response: Option<Vec<u8>>,
    pub decision: Decision,
    /// Normalised query name; `None` for invalid packets.
    pub domain: Option<String>,
}

/// Decides block/allow for DNS query packets.
#[derive(Debug)]
pub struct DnsEngine {
    sets: [DomainSet; 4],
    allow: DomainSet,
    mode: BlockMode,
}

impl DnsEngine {
    pub fn new(mode: BlockMode) -> Self {
        DnsEngine {
            sets: Default::default(),
            allow: DomainSet::default(),
            mode,
        }
    }

    /// Replaces the set of one category.
    pub fn set_list(&mut self, cat: Category, set: DomainSet) {
        self.sets[idx(cat)] = set;
    }

    /// Replaces the user allowlist; invalid entries are dropped.
    pub fn set_allowlist(&mut self, domains: Vec<String>) {
        self.allow = DomainSet::build(domains);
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
        let domain = Some(q.name.clone());
        if self.allow.matches(&q.name) {
            return HandleResult {
                response: Some(forward(&q, upstream)),
                decision: Decision::AllowedByUser,
                domain,
            };
        }
        if let Some(cat) = PRIORITY
            .into_iter()
            .find(|&c| self.sets[idx(c)].matches(&q.name))
        {
            return HandleResult {
                response: Some(block_response(&q, self.mode)),
                decision: Decision::Blocked(cat),
                domain,
            };
        }
        HandleResult {
            response: Some(forward(&q, upstream)),
            decision: Decision::Allowed,
            domain,
        }
    }
}

fn forward(q: &DnsQuery, upstream: &dyn Upstream) -> Vec<u8> {
    upstream
        .query(q.dns)
        .and_then(|reply| wrap_upstream(q, &reply))
        .unwrap_or_else(|| servfail_response(q))
}
