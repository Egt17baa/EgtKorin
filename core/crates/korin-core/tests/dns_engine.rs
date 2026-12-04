// SPDX-License-Identifier: Apache-2.0
use std::cell::{Cell, RefCell};

use korin_core::dns::{BlockMode, Category, Decision, DnsEngine, Upstream};
use korin_core::filter::{DomainSet, MatchKind};

#[path = "support/dns.rs"]
mod dns_support;
use dns_support::{build_query_v4, build_query_v6};

/// Replies with a fixed DNS payload whose ID is `id`; records calls.
struct Fake {
    calls: Cell<usize>,
    seen: RefCell<Vec<Vec<u8>>>,
    reply: Option<Vec<u8>>,
}

fn reply_with_id(id: u16) -> Vec<u8> {
    let mut r = id.to_be_bytes().to_vec();
    r.extend_from_slice(&[0x81, 0x80, 0, 0, 0, 0, 0, 0, 0, 0]);
    r.extend_from_slice(b"fixed-reply");
    r
}

impl Fake {
    fn ok() -> Fake {
        Fake::with(Some(reply_with_id(0x1234)))
    }
    fn with(reply: Option<Vec<u8>>) -> Fake {
        Fake {
            calls: Cell::new(0),
            seen: RefCell::new(Vec::new()),
            reply,
        }
    }
}

impl Upstream for Fake {
    fn query(&self, dns: &[u8]) -> Option<Vec<u8>> {
        self.calls.set(self.calls.get() + 1);
        self.seen.borrow_mut().push(dns.to_vec());
        self.reply.clone()
    }
}

/// Suffix entries (adblock semantics).
fn set(domains: &[&str]) -> DomainSet {
    DomainSet::build(domains.iter().map(|s| (s.to_string(), MatchKind::Suffix))).unwrap()
}

/// Exact entries (hosts semantics).
fn exact(domains: &[&str]) -> DomainSet {
    DomainSet::build(domains.iter().map(|s| (s.to_string(), MatchKind::Exact))).unwrap()
}

fn dns_of(resp: &[u8]) -> &[u8] {
    if resp[0] >> 4 == 4 {
        &resp[28..]
    } else {
        &resp[48..]
    }
}

fn rcode(resp: &[u8]) -> u8 {
    dns_of(resp)[3] & 0x0F
}

fn engine() -> DnsEngine {
    DnsEngine::new(BlockMode::NullIp)
}

#[test]
fn ads_only_is_blocked_without_upstream() {
    let mut e = engine();
    e.set_list(Category::Ads, set(&["ads.example.com"]));
    let up = Fake::ok();
    let r = e.handle(&build_query_v4("ads.example.com", 1), &up);
    assert_eq!(r.decision, Decision::Blocked(Category::Ads));
    assert_eq!(r.domain.as_deref(), Some("ads.example.com"));
    assert!(r.response.is_some());
    assert_eq!(up.calls.get(), 0);
}

#[test]
fn priority_malware_phishing_trackers_ads() {
    let mut e = engine();
    e.set_list(Category::Ads, set(&["x.com"]));
    e.set_list(Category::Phishing, set(&["x.com"]));
    let up = Fake::ok();
    let pkt = build_query_v4("x.com", 1);
    assert_eq!(
        e.handle(&pkt, &up).decision,
        Decision::Blocked(Category::Phishing)
    );
    e.set_list(Category::Trackers, set(&["x.com"]));
    assert_eq!(
        e.handle(&pkt, &up).decision,
        Decision::Blocked(Category::Phishing)
    );
    e.set_list(Category::Malware, set(&["x.com"]));
    assert_eq!(
        e.handle(&pkt, &up).decision,
        Decision::Blocked(Category::Malware)
    );
    e.set_list(Category::Malware, DomainSet::default());
    e.set_list(Category::Phishing, DomainSet::default());
    assert_eq!(
        e.handle(&pkt, &up).decision,
        Decision::Blocked(Category::Trackers)
    );
    assert_eq!(up.calls.get(), 0);
}

#[test]
fn allowlist_overrides_block() {
    let mut e = engine();
    e.set_list(Category::Ads, set(&["x.ok.com"]));
    e.set_allowlist(vec!["ok.com".to_string()]);
    let up = Fake::ok();
    let r = e.handle(&build_query_v4("x.ok.com", 1), &up);
    assert_eq!(r.decision, Decision::AllowedByUser);
    assert_eq!(r.domain.as_deref(), Some("x.ok.com"));
    assert_eq!(up.calls.get(), 1);
    assert!(r.response.is_some());
}

#[test]
fn clean_domain_is_allowed_and_wrapped() {
    let e = engine();
    let up = Fake::ok();
    let pkt = build_query_v4("clean.example.org", 1);
    let r = e.handle(&pkt, &up);
    assert_eq!(r.decision, Decision::Allowed);
    assert_eq!(up.calls.get(), 1);
    let resp = r.response.unwrap();
    assert_eq!(dns_of(&resp), reply_with_id(0x1234).as_slice());
    // Upstream received the original DNS payload unchanged.
    assert_eq!(up.seen.borrow()[0], pkt[28..].to_vec());
}

#[test]
fn upstream_none_gives_servfail() {
    let e = engine();
    let up = Fake::with(None);
    let r = e.handle(&build_query_v4("clean.example.org", 1), &up);
    assert_eq!(r.decision, Decision::Allowed);
    assert_eq!(rcode(&r.response.unwrap()), 2);
}

#[test]
fn upstream_id_mismatch_gives_servfail() {
    let e = engine();
    let up = Fake::with(Some(reply_with_id(0x9999)));
    let r = e.handle(&build_query_v4("clean.example.org", 1), &up);
    assert_eq!(r.decision, Decision::Allowed);
    assert_eq!(rcode(&r.response.unwrap()), 2);
}

#[test]
fn upstream_none_with_user_allow_keeps_decision() {
    let mut e = engine();
    e.set_allowlist(vec!["ok.com".to_string()]);
    let up = Fake::with(None);
    let r = e.handle(&build_query_v4("ok.com", 1), &up);
    assert_eq!(r.decision, Decision::AllowedByUser);
    assert_eq!(rcode(&r.response.unwrap()), 2);
}

#[test]
fn garbage_is_invalid() {
    let e = engine();
    let up = Fake::ok();
    let r = e.handle(&[1, 2, 3], &up);
    assert_eq!(r.decision, Decision::Invalid);
    assert!(r.response.is_none());
    assert!(r.domain.is_none());
    assert_eq!(up.calls.get(), 0);
}

#[test]
fn nxdomain_mode_blocks_with_rcode_3() {
    let mut e = DnsEngine::new(BlockMode::NxDomain);
    e.set_list(Category::Malware, set(&["evil.com"]));
    let up = Fake::ok();
    let r = e.handle(&build_query_v4("evil.com", 1), &up);
    assert_eq!(r.decision, Decision::Blocked(Category::Malware));
    assert_eq!(rcode(&r.response.unwrap()), 3);
}

#[test]
fn empty_engine_allows_everything() {
    let e = engine();
    let up = Fake::ok();
    for name in ["a.com", "b.example.org", "deep.sub.domain.net"] {
        assert_eq!(
            e.handle(&build_query_v4(name, 1), &up).decision,
            Decision::Allowed
        );
    }
    assert_eq!(up.calls.get(), 3);
}

#[test]
fn allowlist_does_not_match_bare_parent() {
    let mut e = engine();
    e.set_list(Category::Ads, set(&["ok.com"]));
    e.set_allowlist(vec!["x.ok.com".to_string()]);
    let up = Fake::ok();
    let r = e.handle(&build_query_v4("ok.com", 1), &up);
    assert_eq!(r.decision, Decision::Blocked(Category::Ads));
    assert_eq!(up.calls.get(), 0);
}

#[test]
fn allowlist_replaced_and_invalid_dropped() {
    let mut e = engine();
    e.set_list(Category::Ads, set(&["ok.com"]));
    e.set_allowlist(vec!["ok.com".to_string(), "bad..entry".to_string()]);
    let up = Fake::ok();
    let pkt = build_query_v4("ok.com", 1);
    assert_eq!(e.handle(&pkt, &up).decision, Decision::AllowedByUser);
    e.set_allowlist(vec!["other.org".to_string()]);
    assert_eq!(
        e.handle(&pkt, &up).decision,
        Decision::Blocked(Category::Ads)
    );
}

#[test]
fn set_list_replaces_category() {
    let mut e = engine();
    e.set_list(Category::Ads, set(&["a.com"]));
    e.set_list(Category::Ads, set(&["b.com"]));
    let up = Fake::ok();
    assert_eq!(
        e.handle(&build_query_v4("a.com", 1), &up).decision,
        Decision::Allowed
    );
    assert_eq!(
        e.handle(&build_query_v4("b.com", 1), &up).decision,
        Decision::Blocked(Category::Ads)
    );
}

#[test]
fn uppercase_names_match() {
    let mut e = engine();
    e.set_list(Category::Trackers, set(&["track.example.com"]));
    let up = Fake::ok();
    let r = e.handle(&build_query_v4("TRACK.Example.COM", 1), &up);
    assert_eq!(r.decision, Decision::Blocked(Category::Trackers));
    assert_eq!(r.domain.as_deref(), Some("track.example.com"));
}

#[test]
fn ipv6_query_works() {
    let mut e = engine();
    e.set_list(Category::Ads, set(&["ads.example.com"]));
    let up = Fake::ok();
    let r = e.handle(&build_query_v6("ads.example.com", 28), &up);
    assert_eq!(r.decision, Decision::Blocked(Category::Ads));
    assert_eq!(r.response.unwrap()[0] >> 4, 6);
    let r = e.handle(&build_query_v6("fine.example.com", 28), &up);
    assert_eq!(r.decision, Decision::Allowed);
    assert_eq!(r.response.unwrap()[0] >> 4, 6);
}

#[test]
fn suffix_allow_overrides_ads_on_subdomain() {
    let mut e = engine();
    e.set_list(Category::Ads, exact(&["x.ok.com"]));
    e.set_allowlist(vec!["ok.com".to_string()]);
    let r = e.handle(&build_query_v4("x.ok.com", 1), &Fake::ok());
    assert_eq!(r.decision, Decision::AllowedByUser);
}

#[test]
fn suffix_allow_does_not_override_more_specific_malware() {
    let mut e = engine();
    e.set_list(Category::Malware, exact(&["c2.example.com"]));
    e.set_allowlist(vec!["example.com".to_string()]);
    let up = Fake::ok();
    let r = e.handle(&build_query_v4("c2.example.com", 1), &up);
    assert_eq!(r.decision, Decision::Blocked(Category::Malware));
    assert_eq!(up.calls.get(), 0);
    // Other names under the allowed suffix stay allowed.
    let r = e.handle(&build_query_v4("www.example.com", 1), &up);
    assert_eq!(r.decision, Decision::AllowedByUser);
}

#[test]
fn equally_specific_allow_overrides_malware() {
    let mut e = engine();
    e.set_list(Category::Malware, exact(&["c2.example.com"]));
    e.set_allowlist(vec!["c2.example.com".to_string()]);
    let up = Fake::ok();
    let r = e.handle(&build_query_v4("c2.example.com", 1), &up);
    assert_eq!(r.decision, Decision::AllowedByUser);
    assert_eq!(up.calls.get(), 1);
}

#[test]
fn more_specific_allow_overrides_phishing_suffix() {
    let mut e = engine();
    e.set_list(Category::Phishing, set(&["example.com"]));
    e.set_allowlist(vec!["safe.example.com".to_string()]);
    let up = Fake::ok();
    assert_eq!(
        e.handle(&build_query_v4("a.safe.example.com", 1), &up)
            .decision,
        Decision::AllowedByUser
    );
    assert_eq!(
        e.handle(&build_query_v4("bad.example.com", 1), &up)
            .decision,
        Decision::Blocked(Category::Phishing)
    );
}

#[test]
fn overridden_malware_still_checks_deeper_phishing() {
    let mut e = engine();
    e.set_list(Category::Malware, set(&["example.com"]));
    e.set_list(Category::Phishing, exact(&["login.a.example.com"]));
    e.set_allowlist(vec!["a.example.com".to_string()]);
    let up = Fake::ok();
    assert_eq!(
        e.handle(&build_query_v4("login.a.example.com", 1), &up)
            .decision,
        Decision::Blocked(Category::Phishing)
    );
    assert_eq!(
        e.handle(&build_query_v4("x.a.example.com", 1), &up)
            .decision,
        Decision::AllowedByUser
    );
}

#[test]
fn hosts_entry_does_not_block_tenants() {
    let mut e = engine();
    e.set_list(Category::Malware, exact(&["github.io"]));
    let up = Fake::ok();
    assert_eq!(
        e.handle(&build_query_v4("user.github.io", 1), &up).decision,
        Decision::Allowed
    );
    assert_eq!(
        e.handle(&build_query_v4("github.io", 1), &up).decision,
        Decision::Blocked(Category::Malware)
    );
}

#[test]
fn engine_is_send_and_sync() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<DnsEngine>();
}
