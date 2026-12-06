// SPDX-License-Identifier: Apache-2.0
#![no_main]
//! One arbitrary tun packet through the filter loop's decision and reply-building path, plus an
//! upstream reply derived from the same bytes. No threads or sockets: the same functions the loop
//! calls per packet.
use korin_core::dns::{BlockMode, Category, DnsEngine, parse_query, servfail_ctx};
use korin_core::filter::{DomainSet, MatchKind};
use korin_core::tunnel::{Action, EnabledCategories, classify, upstream_answer, upstream_query};
use libfuzzer_sys::fuzz_target;

fn set(entries: &[&str]) -> DomainSet {
    // Fixed key: deterministic and reproducible; production builds use a random key.
    DomainSet::build_with_key(
        [7; 16],
        entries.iter().map(|d| (d.to_string(), MatchKind::Suffix)),
    )
}

fn engine() -> DnsEngine {
    let mut e = DnsEngine::new(BlockMode::NullIp);
    e.set_list(Category::Ads, set(&["ads.example.com"]));
    e.set_list(Category::Malware, set(&["evil.example"]));
    e.set_allowlist(vec!["ok.ads.example.com".to_string()]);
    e
}

fuzz_target!(|data: &[u8]| {
    let engine = engine();
    // Categories from the first byte, the packet is the rest.
    let Some((&flags, packet)) = data.split_first() else {
        return;
    };
    let categories = EnabledCategories {
        ads: flags & 1 != 0,
        trackers: flags & 2 != 0,
        phishing: flags & 4 != 0,
        malware: flags & 8 != 0,
    };
    let paused = flags & 16 != 0;
    let action = classify((!paused).then_some(&engine), &categories, packet);
    match action {
        Action::Reply { packet: reply, blocked } => {
            assert!(!paused, "pass-through never answers by itself");
            assert!(!reply.is_empty());
            if let Some(b) = blocked {
                assert!(categories.is_enabled(b.category));
                assert_eq!(parse_query(packet).map(|q| q.name().to_owned()), Some(b.domain));
            }
        }
        Action::Forward(q) => {
            let ctx = q.reply_ctx();
            let upstream_id = u16::from(flags) << 8 | 0x5a;
            let sent = upstream_query(q.dns(), upstream_id);
            assert_eq!(sent.len(), q.dns().len());
            assert_eq!(&sent[2..], &q.dns()[2..]);
            // A well-formed echo reply (QR set) and the raw bytes as a hostile reply: both must
            // yield a packet (the answer or SERVFAIL), never a panic.
            let mut echo = sent.clone();
            echo[2] |= 0x80;
            assert!(upstream_answer(&ctx, &echo).is_some());
            assert!(upstream_answer(&ctx, packet).is_some());
            assert!(servfail_ctx(&ctx).is_some());
        }
        Action::Drop => {
            if paused {
                assert!(parse_query(packet).is_none());
            }
        }
    }
});
