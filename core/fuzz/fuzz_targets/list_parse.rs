// SPDX-License-Identifier: Apache-2.0
#![no_main]
use korin_core::lists::{ListFormat, parse_list};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        for format in [ListFormat::Hosts, ListFormat::Domains, ListFormat::Adblock] {
            let _ = parse_list(text, format);
        }
    }
});
