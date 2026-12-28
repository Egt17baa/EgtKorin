// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
#![no_main]
//! `parse_hash_csv_column` (Plan 5b Task 7c) and `parse_stalkerware_csv`. The first byte picks the
//! column of the former, the rest is the text.
use std::collections::HashSet;

use korin_core::hashset::{
    CsvHashError, ExcludedApps, StalkerwareColumns, StalkerwareRules, app_name_hash,
    package_certificate_value, parse_hash_csv_column, parse_stalkerware_csv,
    stalkerware_excluded_values,
};
use libfuzzer_sys::fuzz_target;

const TEST_CERTIFICATE: &str = "0123456789abcdef0123456789abcdef01234567";

/// Nothing of a row taken out comes out, nor the pair of one with a public test certificate.
fn stalkerware(text: &str) {
    let columns = StalkerwareColumns {
        hash: "SHA256",
        package: "Package Name",
        certificate: "Certificate",
        app: "App",
    };
    let set = |names: &[&str]| {
        names
            .iter()
            .map(|n| (*n).to_owned())
            .collect::<HashSet<_>>()
    };
    let hashes = |names: &[&str]| {
        names
            .iter()
            .map(|n| app_name_hash(n))
            .collect::<HashSet<_>>()
    };
    let rules = StalkerwareRules {
        reviewed: &hashes(&["One", "Two", "Three", "Five"]),
        apps: &ExcludedApps {
            names: set(&["watch"]),
            hashes: hashes(&["Exact"]),
        },
        packages: &set(&["com.example.watch"]),
        certificates: &set(&[TEST_CERTIFICATE]),
    };
    let rows = parse_stalkerware_csv(text, &columns, &rules);
    let taken_out = stalkerware_excluded_values(text, &columns, &rules);
    let (Ok(rows), Ok(taken_out)) = (&rows, &taken_out) else {
        // Only a rejected row that names something taken out is an error of the first reading alone.
        let rejected = matches!(rows, Err(CsvHashError::ExcludedRowRejected));
        assert_eq!(rejected, taken_out.is_ok());
        return;
    };
    assert!(
        rows.hashes
            .iter()
            .chain(&rows.pairs)
            .all(|v| !taken_out.contains(v))
    );
    // Without any reviewed name nothing enters, and the rest is read in the same way.
    let nobody = StalkerwareRules {
        reviewed: &HashSet::new(),
        ..rules
    };
    let none = parse_stalkerware_csv(text, &columns, &nobody).expect("the same rows");
    assert!(none.hashes.is_empty() && none.pairs.is_empty());
    assert_eq!(none.skipped, rows.skipped);
    assert!(rows.names_not_reviewed <= rows.not_reviewed && rows.not_reviewed <= none.not_reviewed);
    let lines = text.lines().count();
    assert!(rows.hashes.len() + rows.skipped + rows.not_reviewed < lines);
    assert!(rows.pairs.len() + rows.bad_pairs + rows.excluded_certificates < lines);
    for package in ["com.example.test", "com.example.one", "com.example.five"] {
        let test = package_certificate_value(package, TEST_CERTIFICATE).expect("a valid pair");
        assert!(!rows.pairs.contains(&test));
    }
}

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
    stalkerware(text);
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
