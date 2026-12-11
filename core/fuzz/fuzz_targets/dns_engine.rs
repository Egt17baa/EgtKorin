// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
#![no_main]
use korin_core::dns::{
    BlockMode, Category, Decision, DnsEngine, Outcome, Upstream, wrap_upstream, wrap_upstream_ctx,
};
use korin_core::filter::{DomainSet, MatchKind};
use libfuzzer_sys::fuzz_target;

struct NoUpstream;

impl Upstream for NoUpstream {
    fn query(&self, _dns: &[u8]) -> Option<Vec<u8>> {
        None
    }
}

/// Echoes the query back as its own "reply" with QR set: exercises reply validation.
struct Echo;

impl Upstream for Echo {
    fn query(&self, dns: &[u8]) -> Option<Vec<u8>> {
        let mut r = dns.to_vec();
        *r.get_mut(2)? |= 0x80;
        Some(r)
    }
}

fn set(entries: &[(&str, MatchKind)]) -> DomainSet {
    // Fixed key: deterministic and reproducible; production builds use a random key.
    DomainSet::build_with_key([7; 16], entries.iter().map(|(d, k)| (d.to_string(), *k)))
}

fuzz_target!(|data: &[u8]| {
    let mut engine = DnsEngine::new(BlockMode::NullIp);
    engine.set_list(
        Category::Ads,
        set(&[
            ("ads.example.com", MatchKind::Suffix),
            ("example.org", MatchKind::Exact),
        ]),
    );
    engine.set_list(
        Category::Malware,
        set(&[("c2.example.com", MatchKind::Exact)]),
    );
    engine.set_allowlist(vec![
        "example.com".to_string(),
        "ok.ads.example.com".to_string(),
    ]);
    let r = engine.handle(data, &NoUpstream);
    // Only a dropped packet has no response, even with a failing upstream.
    assert_eq!(
        r.response.is_none(),
        matches!(engine.decide_packet(data), Outcome::Drop)
    );
    let _ = engine.handle(data, &Echo);
    match engine.decide_packet(data) {
        Outcome::Forward { query, decision } => {
            assert!(matches!(
                decision,
                Decision::Allowed | Decision::AllowedByUser
            ));
            let reply = Echo.query(query.dns());
            if let Some(reply) = reply {
                assert_eq!(
                    wrap_upstream(&query, &reply),
                    wrap_upstream_ctx(&query.reply_ctx(), &reply)
                );
            }
        }
        Outcome::Reply {
            decision, domain, ..
        } => {
            assert_eq!(decision == Decision::Invalid, domain.is_none());
        }
        Outcome::Drop => {}
    }
});
