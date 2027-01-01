// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
#![no_main]
//! `validate_manifest_json`: what it takes keeps the rules of a manifest, and
//! says the same once written and read again.
use korin_core::manifest::{ListKind, Manifest, validate_manifest_json};
use libfuzzer_sys::fuzz_target;

fn times(m: &Manifest, kind: ListKind) -> (usize, usize, usize, usize) {
    (
        m.lists.iter().filter(|l| l.kind == kind).count(),
        m.withheld.iter().filter(|k| **k == kind).count(),
        m.incomplete.iter().filter(|k| **k == kind).count(),
        m.carried.iter().filter(|c| c.kind == kind).count(),
    )
}

fuzz_target!(|data: &[u8]| {
    let Ok(mut m) = validate_manifest_json(data) else {
        return;
    };
    let at = m.generated_at_unix().expect("a date");
    for kind in &m.withheld {
        assert!(matches!(times(&m, *kind), (0, 1, 0, 0)));
    }
    for kind in &m.incomplete {
        assert!(matches!(times(&m, *kind), (1.., 0, 1, 0 | 1)));
    }
    for c in &m.carried {
        assert!(matches!(times(&m, c.kind), (1.., 0, 0 | 1, 1)));
        // Never as new as the manifest, nor over 7 days older.
        let older = at - c.generated_at_unix().expect("a date");
        assert!((1..=7 * 24 * 3600).contains(&older), "{older}");
    }
    let json = serde_json::to_vec(&m).expect("json");
    (m.ignored, m.incomplete_ignored, m.carried_ignored) = (0, 0, 0);
    assert_eq!(validate_manifest_json(&json), Ok(m));
});
