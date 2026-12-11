// SPDX-License-Identifier: Apache-2.0
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Some(info) = korin_core::scan::parse_axml(data) {
        // "No launcher" is said only of a manifest read whole. The launcher
        // is also unknown (`None`) when the manifest was read whole but the
        // only launchers have an `android:enabled` the device must resolve.
        if info.launcher == Some(false) {
            assert!(!info.truncated);
        }
        assert!(info.permissions.len() <= 1024);
    }
});
