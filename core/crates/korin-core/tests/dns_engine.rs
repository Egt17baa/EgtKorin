// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
use std::cell::{Cell, RefCell};

use korin_core::dns::{
    BlockMode, Category, Decision, DnsEngine, Outcome, ReplyCtx, Upstream, parse_query,
    servfail_ctx, servfail_response, wrap_upstream, wrap_upstream_ctx,
};
use korin_core::filter::{DomainSet, MatchKind};
use proptest::prelude::*;

#[path = "support/dns.rs"]
mod dns_support;
use dns_support::{build_query_v4, build_query_v6};

/// Answers with ID `reply_id` (or not at all), echoing the question; records calls.
struct Fake {
    calls: Cell<usize>,
    seen: RefCell<Vec<Vec<u8>>>,
    reply_id: Option<u16>,
}

/// A NOERROR reply to `query` (a DNS payload without EDNS) with ID `id`: the question is echoed
/// and followed by fixed bytes.
fn reply_for(query: &[u8], id: u16) -> Vec<u8> {
    let mut r = id.to_be_bytes().to_vec();
    r.extend_from_slice(&[0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0]);
    r.extend_from_slice(&query[12..]);
    r.extend_from_slice(b"fixed-reply");
    r
}

impl Fake {
    fn ok() -> Fake {
        Fake::with(Some(0x1234))
    }
    fn with(reply_id: Option<u16>) -> Fake {
        Fake {
            calls: Cell::new(0),
            seen: RefCell::new(Vec::new()),
            reply_id,
        }
    }
}

impl Upstream for Fake {
    fn query(&self, dns: &[u8]) -> Option<Vec<u8>> {
        self.calls.set(self.calls.get() + 1);
        self.seen.borrow_mut().push(dns.to_vec());
        self.reply_id.map(|id| reply_for(dns, id))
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

/// Exceptions granted for every category.
fn granted(domains: &[&str]) -> Vec<korin_core::dns::AllowEntry> {
    let all = [
        Category::Malware,
        Category::Phishing,
        Category::Trackers,
        Category::Ads,
    ];
    domains
        .iter()
        .map(|d| korin_core::dns::AllowEntry::new(d, &all))
        .collect()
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
    assert_eq!(dns_of(&resp), reply_for(&pkt[28..], 0x1234).as_slice());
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
    let up = Fake::with(Some(0x9999));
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
    e.set_allow_entries(granted(&["c2.example.com"]));
    let up = Fake::ok();
    let r = e.handle(&build_query_v4("c2.example.com", 1), &up);
    assert_eq!(r.decision, Decision::AllowedByUser);
    assert_eq!(up.calls.get(), 1);
}

#[test]
fn more_specific_allow_overrides_phishing_suffix() {
    let mut e = engine();
    e.set_list(Category::Phishing, set(&["example.com"]));
    e.set_allow_entries(granted(&["safe.example.com"]));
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
    e.set_allow_entries(granted(&["a.example.com"]));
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
fn decide_blocked_is_a_local_reply() {
    let mut e = engine();
    e.set_list(Category::Ads, set(&["ads.example.com"]));
    let pkt = build_query_v4("ads.example.com", 1);
    match e.decide_packet(&pkt) {
        Outcome::Reply {
            packet,
            decision,
            domain,
        } => {
            assert_eq!(decision, Decision::Blocked(Category::Ads));
            assert_eq!(domain.as_deref(), Some("ads.example.com"));
            assert_eq!(packet, e.handle(&pkt, &Fake::ok()).response.unwrap());
        }
        other => panic!("expected Reply, got {other:?}"),
    }
}

#[test]
fn decide_allowed_is_forward_without_io() {
    let mut e = engine();
    e.set_allowlist(vec!["ok.com".to_string()]);
    for (name, want) in [
        ("clean.example.org", Decision::Allowed),
        ("x.ok.com", Decision::AllowedByUser),
    ] {
        let pkt = build_query_v4(name, 1);
        match e.decide_packet(&pkt) {
            Outcome::Forward { query, decision } => {
                assert_eq!(decision, want);
                assert_eq!(query.name(), name);
                assert_eq!(query.dns(), &pkt[28..]);
            }
            other => panic!("expected Forward, got {other:?}"),
        }
    }
}

#[test]
fn decide_unparsable_drops() {
    let e = engine();
    let good = build_query_v4("a.example.com", 1);
    let mut wrong_port = good.clone();
    wrong_port[22..24].copy_from_slice(&80u16.to_be_bytes());
    let mut response = good.clone();
    response[28 + 2] |= 0x80; // QR=1: never answer a response
    let mut short_udp = good.clone();
    short_udp[24..26].copy_from_slice(&19u16.to_be_bytes()); // no room for a DNS header
    for p in [
        &[1u8, 2, 3][..],
        &[],
        &wrong_port,
        &response,
        &short_udp,
        &good[..30],
    ] {
        assert!(matches!(e.decide_packet(p), Outcome::Drop), "{p:?}");
    }
}

/// Well-formed IP/UDP/DNS headers whose question is rejected.
fn rejected_questions() -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    for build in [build_query_v4, build_query_v6] {
        let off = if build("a.b", 1)[0] >> 4 == 4 { 28 } else { 48 };
        out.push(build("", 1)); // root name
        let mut p = build("a.example.com", 1);
        p[off + 13] = b'*'; // character outside the hostname set
        out.push(p);
        let mut p = build("a.example.com", 1);
        p[off + 5] = 2; // QDCOUNT 2
        out.push(p);
        let mut p = build("a.example.com", 1);
        p[off + 5] = 0; // QDCOUNT 0
        out.push(p);
        let mut p = build("a.example.com", 1);
        p[off + 2] |= 0x08; // opcode 1
        out.push(p);
        let mut p = build("a.example.com", 1);
        p[off + 12] = 0xC0; // compression pointer
        out.push(p);
        out.push(build(&vec!["a".repeat(60); 5].join("."), 1)); // name over 255 bytes
    }
    out
}

#[test]
fn rejected_question_is_refused_not_dropped() {
    let e = engine();
    for pkt in rejected_questions() {
        match e.decide_packet(&pkt) {
            Outcome::Reply {
                packet,
                decision,
                domain,
            } => {
                assert_eq!(decision, Decision::Invalid);
                assert_eq!(domain, None);
                assert_eq!(rcode(&packet), 5, "REFUSED");
            }
            other => panic!("expected REFUSED, got {other:?}"),
        }
    }
}

#[test]
fn handle_answers_rejected_question_with_refused() {
    let e = engine();
    let up = Fake::ok();
    for pkt in rejected_questions() {
        let r = e.handle(&pkt, &up);
        assert_eq!(r.decision, Decision::Invalid);
        assert_eq!(r.domain, None);
        assert_eq!(rcode(&r.response.expect("REFUSED reply")), 5);
    }
    assert_eq!(up.calls.get(), 0);
}

#[test]
fn owned_reply_ctx_matches_borrowed_path() {
    for build in [build_query_v4, build_query_v6] {
        let pkt = build("clean.example.org", 1);
        let q = parse_query(&pkt).unwrap();
        let reply = Fake::ok().query(q.dns()).unwrap();
        let (sf, wrapped) = (servfail_response(&q), wrap_upstream(&q, &reply));
        let ctx: ReplyCtx = q.reply_ctx();
        drop(q);
        drop(pkt); // the context owns everything it needs
        assert_eq!(ctx.id(), 0x1234);
        assert_eq!(ctx.key(), (ctx.ip(), 40000, 0x1234));
        assert_eq!(ctx.src_port(), 40000);
        assert_eq!(ctx.dst_port(), 53);
        assert_eq!(servfail_ctx(&ctx), sf);
        assert_eq!(wrap_upstream_ctx(&ctx, &reply), wrapped);
        assert!(wrapped.is_some());
    }
}

#[test]
fn reply_ctx_can_cross_threads() {
    fn assert_owned<T: Send + Sync + 'static>() {}
    assert_owned::<ReplyCtx>();
    let ctx = parse_query(&build_query_v4("a.example.com", 1))
        .unwrap()
        .reply_ctx();
    let sf = std::thread::spawn(move || servfail_ctx(&ctx))
        .join()
        .unwrap();
    assert_eq!(rcode(&sf.unwrap()), 2);
}

#[test]
fn upstream_reply_with_wrong_question_gives_servfail() {
    struct Other;
    impl Upstream for Other {
        fn query(&self, _dns: &[u8]) -> Option<Vec<u8>> {
            // A well-formed reply for a different name (spoofed or misrouted).
            let other = build_query_v4("evil.example.net", 1);
            Some(reply_for(&other[28..], 0x1234))
        }
    }
    let r = engine().handle(&build_query_v4("clean.example.org", 1), &Other);
    assert_eq!(r.decision, Decision::Allowed);
    assert_eq!(rcode(&r.response.unwrap()), 2);
}

/// N5 guard: the allowlist lookup skips parents deeper than its deepest entry;
/// entries at that exact depth and shallower must still match deep names.
#[test]
fn allowlist_depth_bound_keeps_matches() {
    let deep_name = format!("{}.d.c.b.a.org", vec!["x"; 120].join("."));
    let mut e = engine();
    e.set_list(Category::Ads, set(&["a.org"]));
    e.set_allow_entries(granted(&["a.org", "d.c.b.a.org"]));
    let up = Fake::ok();
    for q in [deep_name.as_str(), "d.c.b.a.org", "c.b.a.org", "a.org"] {
        assert_eq!(
            e.handle(&build_query_v4(q, 1), &up).decision,
            Decision::AllowedByUser,
            "{q}"
        );
    }
    // A malware block at depth 5 is only overridden by the 5-label entry.
    e.set_list(Category::Malware, set(&["d.c.b.a.org"]));
    assert_eq!(
        e.handle(&build_query_v4(&deep_name, 1), &up).decision,
        Decision::AllowedByUser
    );
    // Replacing the allowlist with a shallower one recomputes the bound.
    e.set_allow_entries(granted(&["b.a.org"]));
    assert_eq!(
        e.handle(&build_query_v4(&deep_name, 1), &up).decision,
        Decision::Blocked(Category::Malware)
    );
    e.set_list(Category::Malware, DomainSet::default());
    assert_eq!(
        e.handle(&build_query_v4(&deep_name, 1), &up).decision,
        Decision::AllowedByUser
    );
    e.set_allowlist(Vec::new());
    assert_eq!(
        e.handle(&build_query_v4(&deep_name, 1), &up).decision,
        Decision::Blocked(Category::Ads)
    );
}

/// Replies with fixed bytes, whatever the query; records what it was sent.
struct Canned {
    reply: Vec<u8>,
    seen: RefCell<Vec<Vec<u8>>>,
}

impl Upstream for Canned {
    fn query(&self, dns: &[u8]) -> Option<Vec<u8>> {
        self.seen.borrow_mut().push(dns.to_vec());
        Some(self.reply.clone())
    }
}

/// Appends `extra` to the DNS payload of a test query, sets ARCOUNT and fixes the IP and UDP
/// length fields.
fn with_additional(mut p: Vec<u8>, arcount: u16, extra: &[u8]) -> Vec<u8> {
    let v4 = p[0] >> 4 == 4;
    let ip = if v4 { 20 } else { 40 };
    p[ip + 8 + 10..ip + 8 + 12].copy_from_slice(&arcount.to_be_bytes());
    p.extend_from_slice(extra);
    let udp_len = (p.len() - ip) as u16;
    p[ip + 4..ip + 6].copy_from_slice(&udp_len.to_be_bytes());
    if v4 {
        let total = p.len() as u16;
        p[2..4].copy_from_slice(&total.to_be_bytes());
    } else {
        p[4..6].copy_from_slice(&udp_len.to_be_bytes());
    }
    p
}

/// Checks the IP and UDP length fields of a reply built by the engine.
fn check_lengths(resp: &[u8]) {
    let be16 = |o: usize| usize::from(u16::from_be_bytes([resp[o], resp[o + 1]]));
    if resp[0] >> 4 == 4 {
        assert_eq!(be16(2), resp.len(), "IPv4 total length");
        assert_eq!(be16(24), resp.len() - 20, "UDP length");
    } else {
        assert_eq!(be16(4), resp.len() - 40, "IPv6 payload length");
        assert_eq!(be16(44), resp.len() - 40, "UDP length");
    }
}

/// T8: an upstream "reply" shorter than a DNS header is answered with SERVFAIL through the
/// engine, never wrapped or dropped.
#[test]
fn upstream_reply_shorter_than_a_header_gives_servfail() {
    let e = engine();
    for build in [build_query_v4, build_query_v6] {
        let pkt = build("clean.example.org", 1);
        let full = reply_for(dns_of(&pkt), 0x1234);
        for n in 0..12 {
            let up = Canned {
                reply: full[..n].to_vec(),
                seen: RefCell::new(Vec::new()),
            };
            let r = e.handle(&pkt, &up);
            assert_eq!(r.decision, Decision::Allowed);
            assert_eq!(up.seen.borrow().len(), 1);
            let resp = r.response.expect("SERVFAIL, not a drop");
            check_lengths(&resp);
            assert_eq!(rcode(&resp), 2, "{n} bytes");
        }
    }
}

/// T8: an EDNS query (OPT record in the additional section) reaches the upstream byte for byte,
/// and the upstream's EDNS reply reaches the client byte for byte, with correct IPv4 and IPv6
/// length fields.
#[test]
fn edns_query_and_reply_pass_through_byte_identical() {
    // OPT: root name, TYPE 41, UDP payload 1232, extended RCODE/flags (DO), one cookie option.
    let mut opt = vec![0, 0, 41, 0x04, 0xD0, 0, 0, 0x80, 0, 0, 12, 0, 10, 0, 8];
    opt.extend_from_slice(b"cookie!!");
    let e = engine();
    for build in [build_query_v4, build_query_v6] {
        let pkt = with_additional(build("clean.example.org", 1), 1, &opt);
        let question = parse_query(&pkt).unwrap().question().to_vec();
        // NOERROR, one A answer, then the server's own OPT record.
        let mut reply = 0x1234u16.to_be_bytes().to_vec();
        reply.extend_from_slice(&[0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 1]);
        reply.extend_from_slice(&question);
        reply.extend_from_slice(&[0xC0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 7]);
        reply.extend_from_slice(&opt);
        let up = Canned {
            reply: reply.clone(),
            seen: RefCell::new(Vec::new()),
        };
        let r = e.handle(&pkt, &up);
        assert_eq!(r.decision, Decision::Allowed);
        assert_eq!(up.seen.borrow().as_slice(), [dns_of(&pkt).to_vec()]);
        let resp = r.response.unwrap();
        check_lengths(&resp);
        assert_eq!(dns_of(&resp), reply.as_slice());
    }
}

/// T8: the IPv6 payload length of every kind of engine reply (forwarded, blocked, SERVFAIL,
/// REFUSED) matches the bytes that follow the IPv6 header.
#[test]
fn ipv6_reply_payload_lengths() {
    let mut e = engine();
    e.set_list(Category::Ads, set(&["ads.example.com"]));
    let fwd = e.handle(&build_query_v6("fine.example.com", 28), &Fake::ok());
    let blocked = e.handle(&build_query_v6("ads.example.com", 28), &Fake::ok());
    let servfail = e.handle(&build_query_v6("fine.example.com", 28), &Fake::with(None));
    let refused = e.handle(&build_query_v6("", 1), &Fake::ok());
    for (r, rc) in [(fwd, 0), (blocked, 0), (servfail, 2), (refused, 5)] {
        let resp = r.response.unwrap();
        assert_eq!(resp[0] >> 4, 6);
        check_lengths(&resp);
        assert_eq!(rcode(&resp), rc);
    }
}

/// Audit stale-trust M5: an exception covers only the categories it was
/// granted for. One added while the name was only an ad (a plain allowlist
/// entry, or an entry granted for ads) no longer allows it once a malware or
/// phishing list names it; an entry granted for that category does.
#[test]
fn exception_covers_only_its_granted_categories() {
    use korin_core::dns::AllowEntry;
    let up = Fake::ok();
    let q = build_query_v4("x.ok.com", 1);
    for (cat, other) in [
        (Category::Malware, Category::Phishing),
        (Category::Phishing, Category::Malware),
    ] {
        let mut e = engine();
        e.set_list(Category::Ads, exact(&["x.ok.com"]));
        // Granted while the name was only an ad: allowed.
        e.set_allowlist(vec!["x.ok.com".to_string()]);
        assert_eq!(e.handle(&q, &up).decision, Decision::AllowedByUser);
        e.set_allow_entries(vec![AllowEntry::new("x.ok.com", &[Category::Ads])]);
        assert_eq!(e.handle(&q, &up).decision, Decision::AllowedByUser);
        // A later list names it as malware or phishing: blocked again.
        e.set_list(cat, exact(&["x.ok.com"]));
        e.set_allowlist(vec!["x.ok.com".to_string()]);
        assert_eq!(e.handle(&q, &up).decision, Decision::Blocked(cat));
        e.set_allow_entries(vec![AllowEntry::new(
            "x.ok.com",
            &[Category::Ads, Category::Trackers, other],
        )]);
        assert_eq!(e.handle(&q, &up).decision, Decision::Blocked(cat));
        // Re-allowed knowingly, for that category: allowed.
        e.set_allow_entries(vec![AllowEntry::new("x.ok.com", &[Category::Ads, cat])]);
        assert_eq!(e.handle(&q, &up).decision, Decision::AllowedByUser);
        // A grant for malware or phishing alone does not cover the ad.
        e.set_allow_entries(vec![AllowEntry::new("x.ok.com", &[cat])]);
        assert_eq!(e.handle(&q, &up).decision, Decision::Blocked(Category::Ads));
    }
}

// ---------------------------------------------------------------------------
// A name and the same name with one `www.` before it are one site in the danger lists
// ---------------------------------------------------------------------------

const DANGER: [Category; 2] = [Category::Malware, Category::Phishing];

/// An engine with these exact entries in the list of `cat`.
fn with_exact(cat: Category, entries: &[&str]) -> DnsEngine {
    let mut e = engine();
    e.set_list(cat, exact(entries));
    e
}

#[test]
fn a_danger_entry_covers_its_www_pair_both_ways() {
    for cat in DANGER {
        // The depth is the one of the name without `www.`.
        let e = with_exact(cat, &["phish.test"]);
        assert_eq!(e.blocking_entry("phish.test"), Some((cat, 2)));
        assert_eq!(e.blocking_entry("www.phish.test"), Some((cat, 2)));
        let e = with_exact(cat, &["www.phish.test"]);
        assert_eq!(e.blocking_entry("www.phish.test"), Some((cat, 3)));
        assert_eq!(e.blocking_entry("phish.test"), Some((cat, 2)));
        let up = Fake::ok();
        let r = e.handle(&build_query_v4("phish.test", 1), &up);
        assert_eq!((r.decision, up.calls.get()), (Decision::Blocked(cat), 0));
        // No other subdomain.
        for e in [
            with_exact(cat, &["phish.test"]),
            with_exact(cat, &["www.phish.test"]),
        ] {
            for other in ["mail.phish.test", "www2.phish.test", "a.www.phish.test"] {
                assert_eq!(e.blocking_entry(other), None, "{other}");
            }
        }
    }
    // A suffix entry has its pair too, and only the name itself of it.
    let mut e = engine();
    e.set_list(Category::Phishing, set(&["www.phish.test"]));
    let phishing = |depth| Some((Category::Phishing, depth));
    assert_eq!(e.blocking_entry("phish.test"), phishing(2));
    assert_eq!(e.blocking_entry("a.www.phish.test"), phishing(3));
    assert_eq!(e.blocking_entry("a.phish.test"), None);
}

#[test]
fn the_www_pair_takes_one_www_and_leaves_two_labels() {
    let entry = |entry, name| with_exact(Category::Phishing, &[entry]).blocking_entry(name);
    // Two `www.` are another name, both ways.
    assert_eq!(entry("phish.test", "www.www.phish.test"), None);
    assert_eq!(entry("www.phish.test", "www.www.phish.test"), None);
    assert_eq!(entry("www.www.phish.test", "www.phish.test"), None);
    assert_eq!(entry("www.www.phish.test", "phish.test"), None);
    // `www.com` is a site called `www`, not `com` with `www.`.
    assert_eq!(entry("com", "www.com"), None);
    assert_eq!(entry("www.com", "com"), None);
    let www = Some((Category::Phishing, 2));
    assert_eq!(entry("www.com", "www.www.com"), www);
    assert_eq!(entry("www.www.com", "www.com"), www);
    // Only a whole label.
    assert_eq!(entry("phish.test", "wwwphish.test"), None);
    assert_eq!(entry("phish.test", "www-phish.test"), None);
}

#[test]
fn trackers_and_ads_have_no_www_pair() {
    for cat in [Category::Trackers, Category::Ads] {
        let e = with_exact(cat, &["ads.test"]);
        assert_eq!(e.blocking_entry("ads.test"), Some((cat, 2)));
        assert_eq!(e.blocking_entry("www.ads.test"), None);
        let e = with_exact(cat, &["www.ads.test"]);
        assert_eq!(e.blocking_entry("ads.test"), None);
    }
}

#[test]
fn an_exception_works_on_the_www_pair() {
    let blocked = |entry: &str, allowed: &str, name: &str| {
        let mut e = with_exact(Category::Phishing, &[entry]);
        e.set_allow_entries(granted(&[allowed]));
        e.blocking_entry(name).is_some()
    };
    // The name without `www.`, for both.
    assert!(!blocked("phish.test", "phish.test", "phish.test"));
    assert!(!blocked("phish.test", "phish.test", "www.phish.test"));
    // `www.` alone: the other one stays as it was.
    assert!(!blocked("phish.test", "www.phish.test", "www.phish.test"));
    assert!(blocked("phish.test", "www.phish.test", "phish.test"));
    // The name that only its pair blocks. The entry itself is deeper, so it stays, as before.
    assert!(!blocked("www.phish.test", "phish.test", "phish.test"));
    assert!(blocked("www.phish.test", "phish.test", "www.phish.test"));
    // A parent is not enough, and neither is one that was not granted for the list.
    assert!(blocked("a.phish.test", "phish.test", "www.a.phish.test"));
    let mut e = with_exact(Category::Phishing, &["phish.test"]);
    e.set_allowlist(vec!["phish.test".to_string()]);
    assert!(e.blocking_entry("www.phish.test").is_some());
}

proptest! {
    /// The rule written from its definition, over names of few letters so that they meet: a pair is
    /// blocked, nothing else changes, and no name passes that its own entry blocked.
    #[test]
    fn the_www_pair_agrees_with_its_definition(
        entries in prop::collection::vec(("(www\\.){0,2}[ab](\\.[ab]){0,2}", any::<bool>()), 0..5),
        allowed in prop::collection::vec("(www\\.){0,2}[ab](\\.[ab]){1,2}", 0..3),
        name in "(www\\.){0,3}[ab](\\.[ab]){0,3}",
    ) {
        let labels = |n: &str| n.split('.').count();
        let is_under = |n: &str, parent: &str| {
            n == parent || (labels(parent) > 1 && n.ends_with(&format!(".{parent}")))
        };
        let is_pair = |long: &str, short: &str| {
            let twice = short.strip_prefix("www.").is_some_and(|rest| labels(rest) > 1);
            long == format!("www.{short}") && labels(short) > 1 && !twice
        };
        let own = entries.iter().filter(|(e, suffix)| name == *e || (*suffix && is_under(&name, e)));
        let own = own.map(|(e, _)| labels(e)).max();
        let pair = entries.iter().filter(|(e, _)| is_pair(&name, e) || is_pair(e, &name));
        let pair = pair.map(|(e, _)| labels(e).min(labels(&name))).max();
        let allow = allowed.iter().filter(|a| is_under(&name, a)).map(|a| labels(a)).max();
        let blocked = |depth: Option<usize>| depth.filter(|&d| allow.is_none_or(|a| a < d));

        let kind = |suffix: &bool| if *suffix { MatchKind::Suffix } else { MatchKind::Exact };
        let list = DomainSet::build(entries.iter().map(|(e, s)| (e.clone(), kind(s)))).unwrap();
        let mut e = engine();
        e.set_list(Category::Phishing, list.clone());
        let allowed: Vec<&str> = allowed.iter().map(String::as_str).collect();
        e.set_allow_entries(granted(&allowed));
        let got = e.blocking_entry(&name).map(|(_, depth)| usize::from(depth));
        prop_assert_eq!(got, blocked(own.max(pair)), "{}", name);
        prop_assert!(blocked(own).is_none() || got.is_some());

        let mut e = engine();
        e.set_list(Category::Trackers, list);
        let got = e.blocking_entry(&name).map(|(_, depth)| usize::from(depth));
        prop_assert_eq!(got, own, "{}", name);
    }
}
