// SPDX-License-Identifier: Apache-2.0
#![no_main]
use korin_core::filter::DomainSet;
use korin_core::hashset::HashSet256;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(set) = DomainSet::from_bytes(data) {
        let _ = set.matches("a.example.com");
    }
    let _ = HashSet256::from_bytes(data);
});
