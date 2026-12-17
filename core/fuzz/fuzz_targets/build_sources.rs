// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
#![no_main]
//! The source parsers of `korin lists build` (general audit M6): `sources.json`,
//! an excluded source in each format and the previous build's source lines,
//! with their invariants (`build::fuzz_parsers`). The CLI module is included
//! as it is; `korin-cli` has no library target.
use libfuzzer_sys::fuzz_target;

#[allow(dead_code)]
#[path = "../../crates/korin-cli/src/build.rs"]
mod build;

/// The CLI's `write_atomic`, which the build module calls when it writes
/// its output: never reached here.
#[allow(dead_code)]
fn write_atomic(_dest: &str, _data: &[u8]) -> Result<(), String> {
    Err("not in the fuzz target".into())
}

fuzz_target!(|data: &[u8]| {
    build::fuzz_parsers(data);
});
