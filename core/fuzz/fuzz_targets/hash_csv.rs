// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
#![no_main]
//! `parse_hash_csv_column` (Plan 5b Task 7c). The first byte picks the column, the rest is the text.
use korin_core::hashset::parse_hash_csv_column;
use libfuzzer_sys::fuzz_target;

const COLUMNS: [&str; 3] = ["SHA256", "a", "x"];

fn lower_hex(h: &[u8; 32]) -> String {
    h.iter().map(|b| format!("{b:02x}")).collect()
}

fuzz_target!(|data: &[u8]| {
    let Some((&pick, rest)) = data.split_first() else {
        return;
    };
    let Ok(text) = std::str::from_utf8(rest) else {
        return;
    };
    let column = COLUMNS[usize::from(pick) % COLUMNS.len()];
    let result = parse_hash_csv_column(text, column);
    // The column name must be in the text for the header to name it.
    if !text.contains(column) {
        assert!(result.is_err(), "{column:?} absent but Ok");
    }
    let Ok((hashes, skipped)) = result else {
        return;
    };
    // At most one hash or skip per non-blank line after the header (a `#` row there counts as
    // skipped, CORE-P28); the header is not a data line.
    let body = text.strip_prefix('\u{feff}').unwrap_or(text);
    let data_lines = body.lines().filter(|l| !l.trim().is_empty()).count();
    assert!(hashes.len() + skipped < data_lines.max(1));
    // Each hash is 64 hex characters present in the input.
    let lowered = text.to_ascii_lowercase();
    for h in &hashes {
        let hex = lower_hex(h);
        assert!(lowered.contains(&hex), "{hex}");
    }
});
