// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let types = korin_core::scan::dex_types(data);
    // Audit M2: a list with a skipped descriptor is never given as whole.
    let whole = types.filter(|t| !t.skipped).map(|t| t.names);
    assert_eq!(korin_core::scan::dex_type_names(data), whole);
});
