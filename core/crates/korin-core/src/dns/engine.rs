// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
//! DNS decision engine: allowlist, category blocklists and upstream forwarding.
//!
//! Precedence: categories are checked in priority order (malware, phishing, trackers, ads). A
//! user allowlist entry allows its name and all subdomains, **only for the categories it was
//! granted for** (audit stale-trust M5): an exception added while a name was only an ad does not
//! allow it once a malware or phishing list names it. A plain entry (no categories given) is
//! granted for trackers and ads only. An entry overrides a tracker or ad block it is granted for
//! whenever it matches, but a malware or phishing block it is granted for only when it is at least
//! as specific (has at least as many labels) as the blocking entry: allowing `example.com` does not
//! unblock `c2.example.com` listed as malware, while allowing `c2.example.com` does.
//!
//! In the malware and phishing lists, a name and the same name with one `www.` before it are one
//! site ([`www_pair`](crate::filter::www_pair)): an entry for one also blocks the other, but none of
//! its other subdomains. Such a block is as specific as the name without `www.`, so allowing that
//! name allows both. Trackers and ads have no pairs.

use std::collections::HashMap;

use crate::dns::packet::{DnsQuery, Parsed, parse_packet};
use crate::dns::response::{
    BlockMode, block_response, refused_response, servfail_response, wrap_upstream,
};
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

/// A list of dangerous names, where a name and the same with `www.` are one site.
fn is_danger(cat: Category) -> bool {
    matches!(cat, Category::Malware | Category::Phishing)
}

fn idx(cat: Category) -> usize {
    match cat {
        Category::Malware => 0,
        Category::Phishing => 1,
        Category::Trackers => 2,
        Category::Ads => 3,
    }
}

/// The bit of `cat` in a grant mask.
fn bit(cat: Category) -> u8 {
    1 << idx(cat)
}

/// One user exception: a name (with its subdomains) and the categories it was granted for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllowEntry {
    pub domain: String,
    /// The categories whose blocks it may override; empty: none.
    pub categories: Vec<Category>,
}

impl AllowEntry {
    pub fn new(domain: &str, categories: &[Category]) -> Self {
        AllowEntry {
            domain: domain.to_string(),
            categories: categories.to_vec(),
        }
    }

    fn grant(&self) -> u8 {
        self.categories.iter().fold(0, |m, &c| m | bit(c))
    }
}

/// A plain entry: granted for trackers and ads only. Overriding a malware or phishing block
/// needs an entry granted for that category.
impl From<String> for AllowEntry {
    fn from(domain: String) -> Self {
        AllowEntry {
            domain,
            categories: vec![Category::Trackers, Category::Ads],
        }
    }
}

impl From<&str> for AllowEntry {
    fn from(domain: &str) -> Self {
        AllowEntry::from(domain.to_string())
    }
}

/// Synchronous resolver used by [`DnsEngine::handle`] for non-blocked queries.
///
/// For non-blocking forwarding use [`DnsEngine::decide_packet`] and send
/// [`DnsQuery::dns`] yourself. An implementation shared between threads must also be
/// `Send + Sync`; the trait does not require it so that single-threaded callers and tests may
/// use interior mutability.
pub trait Upstream {
    /// Sends the full DNS payload; `None` means timeout or error.
    fn query(&self, dns: &[u8]) -> Option<Vec<u8>>;
}

/// Outcome of handling one packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Blocked(Category),
    Allowed,
    AllowedByUser,
    Invalid,
}

/// What to do with one packet, decided without any I/O by [`DnsEngine::decide_packet`].
///
/// Exhaustive on purpose: the JNI layer matches every variant, so a new one must be a compile
/// error there rather than fall into a wildcard arm.
#[derive(Debug)]
#[must_use = "dropping an Outcome leaves the client waiting for its DNS timeout"]
pub enum Outcome<'a> {
    /// Write `packet` back into the TUN device: a block reply, or REFUSED for a query whose
    /// question was rejected (`decision` is then [`Decision::Invalid`] and `domain` is `None`;
    /// the question is echoed whenever it can be delimited).
    Reply {
        packet: Vec<u8>,
        decision: Decision,
        domain: Option<String>,
    },
    /// Send [`DnsQuery::dns`] to the upstream resolver, then answer with
    /// [`wrap_upstream`](crate::dns::wrap_upstream) (or, after
    /// [`DnsQuery::reply_ctx`], [`wrap_upstream_ctx`](crate::dns::wrap_upstream_ctx)); on timeout or
    /// error answer with [`servfail_response`] / [`servfail_ctx`](crate::dns::servfail_ctx).
    /// `decision` is [`Decision::Allowed`] or [`Decision::AllowedByUser`].
    Forward {
        query: DnsQuery<'a>,
        decision: Decision,
    },
    /// Not an IP/UDP DNS query that can be answered: drop it without a reply.
    Drop,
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
    /// Normalised user allowlist entries (suffix semantics) and the categories each was granted
    /// for (a bit per [`idx`]). Kept as strings: the list is small, local and must not be subject
    /// to hash collisions.
    allow: HashMap<Box<str>, u8>,
    /// Label count of the deepest allowlist entry: deeper parents of a query cannot match and are
    /// never hashed.
    allow_max_labels: usize,
    mode: BlockMode,
}

impl DnsEngine {
    pub fn new(mode: BlockMode) -> Self {
        DnsEngine {
            sets: Default::default(),
            allow: HashMap::new(),
            allow_max_labels: 0,
            mode,
        }
    }

    /// Replaces the set of one category.
    pub fn set_list(&mut self, cat: Category, set: DomainSet) {
        self.sets[idx(cat)] = set;
    }

    /// Replaces the user allowlist with plain entries, each granted for trackers and ads only
    /// (see [`AllowEntry`]); invalid entries are dropped.
    pub fn set_allowlist(&mut self, domains: Vec<String>) {
        self.set_allow_entries(domains.into_iter().map(AllowEntry::from).collect());
    }

    /// Replaces the user allowlist; invalid names are dropped, and a name given twice is granted
    /// the union of its categories.
    pub fn set_allow_entries(&mut self, entries: Vec<AllowEntry>) {
        let mut allow: HashMap<Box<str>, u8> = HashMap::with_capacity(entries.len());
        for e in &entries {
            if let Some(d) = normalize(&e.domain) {
                *allow.entry(d.into_boxed_str()).or_default() |= e.grant();
            }
        }
        self.allow = allow;
        self.allow_max_labels = self
            .allow
            .keys()
            .map(|d| d.bytes().filter(|&b| b == b'.').count() + 1)
            .max()
            .unwrap_or(0);
    }

    /// Label count of the most specific allowlist entry equal to `name` or to a parent of it with at
    /// least two labels whose grant has a bit of `mask`.
    fn allow_depth(&self, name: &str, mask: u8) -> Option<u8> {
        if self.allow.is_empty() {
            return None;
        }
        name_and_parents(name)
            .skip_while(|&(_, n)| n > self.allow_max_labels)
            .find(|(p, _)| self.allow.get(*p).is_some_and(|g| g & mask != 0))
            .map(|(_, n)| u8::try_from(n).unwrap_or(u8::MAX))
    }

    /// The label count of the most specific allowlist entry granted for `cat` that is equal to the
    /// normalised `name` or to a parent of it with at least two labels (the entry that may override
    /// a block of `cat`, see the module documentation). `None` if there is none.
    pub fn allow_depth_for(&self, name: &str, cat: Category) -> Option<u8> {
        self.allow_depth(name, bit(cat))
    }

    /// Every block of the normalised name `name` that no allowlist entry overrides, in priority
    /// order (malware, phishing, trackers, ads): each category whose list matches `name`, with the
    /// label count of the most specific matching entry of that list (for one that matches as the
    /// `www.` pair of `name`, of the name of the two without `www.`), unless an entry granted for that
    /// category overrides it (see the module documentation). Empty if the filter lets `name`
    /// through. A name that is not normalised gives an unspecified result (never a panic).
    ///
    /// The link checker needs all of them: a user's exception lets a name through the filter only
    /// if it overrides every one (spec 5c §11 bis.3).
    pub fn blocking_entries<'a>(
        &'a self,
        name: &'a str,
    ) -> impl Iterator<Item = (Category, u8)> + 'a {
        PRIORITY.into_iter().filter_map(move |cat| {
            let set = &self.sets[idx(cat)];
            let own = set.matches_normalized(name);
            let pair = is_danger(cat).then(|| set.matches_www_pair(name)).flatten();
            // The most specific of both: a pair never makes a block easier to override.
            let block = own.max(pair)?;
            // Only an entry granted for this category may override its block.
            let allow = self.allow_depth(name, bit(cat));
            let overridden = allow.is_some_and(|a| !is_danger(cat) || a >= block);
            (!overridden).then_some((cat, block))
        })
    }

    /// The block the filter applies to the normalised name `name`: the first of
    /// [`DnsEngine::blocking_entries`], the first category in priority order whose list matches
    /// `name` and whose block no allowlist entry overrides. `None` if the filter lets `name`
    /// through.
    ///
    /// The DNS filter's own rule ([`DnsEngine::decide_packet`] blocks exactly these names), so
    /// the link checker can never contradict it (spec 5c §11 bis.2). A name that is not normalised
    /// gives an unspecified result (never a panic).
    pub fn blocking_entry(&self, name: &str) -> Option<(Category, u8)> {
        self.blocking_entries(name).next()
    }

    /// Decision for a normalised query name.
    fn decide(&self, name: &str) -> Decision {
        if let Some((cat, _)) = self.blocking_entry(name) {
            return Decision::Blocked(cat);
        }
        if self.allow_depth(name, u8::MAX).is_some() {
            Decision::AllowedByUser
        } else {
            Decision::Allowed
        }
    }

    /// Decides what to do with one raw IP packet, without any I/O.
    ///
    /// Unparsable IP/UDP, non-53 ports and DNS responses are dropped. A query whose IP/UDP and
    /// DNS headers parse but whose question is rejected (opcode not QUERY, QDCOUNT not 1, invalid
    /// name) is answered with REFUSED. A blocked name is answered locally; anything else is
    /// forwarded by the caller.
    pub fn decide_packet<'a>(&self, packet: &'a [u8]) -> Outcome<'a> {
        let q = match parse_packet(packet) {
            Parsed::Query(q) => q,
            Parsed::Rejected(hdr, question) => {
                return match refused_response(&hdr, question) {
                    Some(packet) => Outcome::Reply {
                        packet,
                        decision: Decision::Invalid,
                        domain: None,
                    },
                    None => Outcome::Drop,
                };
            }
            Parsed::Unparsable => return Outcome::Drop,
        };
        // `parse_packet` yields a normalised name, so it is matched without re-normalising.
        debug_assert_eq!(normalize(q.name()).as_deref(), Some(q.name()));
        let decision = self.decide(q.name());
        if !matches!(decision, Decision::Blocked(_)) {
            return Outcome::Forward { query: q, decision };
        }
        match block_response(&q, self.mode).or_else(|| servfail_response(&q)) {
            Some(packet) => Outcome::Reply {
                packet,
                decision,
                domain: Some(q.into_name()),
            },
            None => Outcome::Drop,
        }
    }

    /// Handles one raw IP packet carrying a DNS query, forwarding allowed queries synchronously
    /// through `upstream`. Convenience wrapper over [`DnsEngine::decide_packet`]; on the TUN
    /// reader thread prefer `decide_packet` with asynchronous forwarding, so one slow upstream
    /// does not stall every other query.
    pub fn handle(&self, packet: &[u8], upstream: &dyn Upstream) -> HandleResult {
        match self.decide_packet(packet) {
            Outcome::Reply {
                packet,
                decision,
                domain,
            } => HandleResult {
                response: Some(packet),
                decision,
                domain,
            },
            Outcome::Forward { query, decision } => {
                let response = upstream
                    .query(query.dns())
                    .and_then(|reply| wrap_upstream(&query, &reply))
                    .or_else(|| servfail_response(&query));
                HandleResult {
                    response,
                    decision,
                    domain: Some(query.into_name()),
                }
            }
            Outcome::Drop => HandleResult {
                response: None,
                decision: Decision::Invalid,
                domain: None,
            },
        }
    }
}
