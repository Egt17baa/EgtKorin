// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Some(q) = korin_core::dns::parse_query(data) {
        // Getters are consistent with each other and the owned context round-trips.
        assert_eq!(q.dns().get(12..q.question_end()), Some(q.question()));
        let ctx = q.reply_ctx();
        assert_eq!(ctx.question(), q.question());
        assert_eq!(
            korin_core::dns::servfail_ctx(&ctx),
            korin_core::dns::servfail_response(&q)
        );
        assert!(korin_core::dns::servfail_response(&q).is_some());
    }
});
