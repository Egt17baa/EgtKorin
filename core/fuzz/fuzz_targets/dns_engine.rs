// SPDX-License-Identifier: Apache-2.0
#![no_main]
use korin_core::dns::{BlockMode, Category, DnsEngine, Upstream};
use korin_core::filter::DomainSet;
use libfuzzer_sys::fuzz_target;

struct NoUpstream;

impl Upstream for NoUpstream {
    fn query(&self, _dns: &[u8]) -> Option<Vec<u8>> {
        None
    }
}

fuzz_target!(|data: &[u8]| {
    let mut engine = DnsEngine::new(BlockMode::NullIp);
    engine.set_list(
        Category::Ads,
        DomainSet::build(["ads.example.com".to_string(), "example.org".to_string()]),
    );
    let _ = engine.handle(data, &NoUpstream);
});
