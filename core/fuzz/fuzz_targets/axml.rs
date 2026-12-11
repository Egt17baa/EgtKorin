// SPDX-License-Identifier: Apache-2.0
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Some(info) = korin_core::scan::parse_axml(data) {
        // The launcher is unknown exactly when the manifest was not read
        // whole and no launcher was found before that.
        match info.launcher {
            None => assert!(info.truncated),
            Some(false) => assert!(!info.truncated),
            Some(true) => {}
        }
        assert!(info.permissions.len() <= 1024);
    }
});
