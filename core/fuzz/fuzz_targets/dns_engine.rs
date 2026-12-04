// SPDX-License-Identifier: Apache-2.0
#![no_main]
use korin_core::dns::{BlockMode, Category, DnsEngine, Upstream};
use korin_core::filter::{DomainSet, MatchKind};
use libfuzzer_sys::fuzz_target;

struct NoUpstream;

impl Upstream for NoUpstream {
    fn query(&self, _dns: &[u8]) -> Option<Vec<u8>> {
        None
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
    let _ = engine.handle(data, &NoUpstream);
});
