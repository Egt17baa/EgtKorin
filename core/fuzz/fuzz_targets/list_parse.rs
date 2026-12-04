// SPDX-License-Identifier: Apache-2.0
#![no_main]
use korin_core::filter::DomainSet;
use korin_core::lists::{ListFormat, parse_list};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        for format in [ListFormat::Hosts, ListFormat::Domains, ListFormat::Adblock] {
            let report = parse_list(text, format);
            // Fixed key: deterministic and reproducible; production builds use a random key.
            let set = DomainSet::build_with_key([7; 16], report.domains.iter().cloned());
            for (name, _) in &report.domains {
                assert!(set.matches_normalized(name).is_some(), "{name}");
            }
        }
    }
});
