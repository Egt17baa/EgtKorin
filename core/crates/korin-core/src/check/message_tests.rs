// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
//! The clock of the context of a message.

use std::time::Instant;

use super::super::extract::extract_with_spans;
use super::super::lists::{CheckListsInput, ListInput};
use super::*;

const BRANDS: &[u8] = br#"{"version":1,"brands":[{"id":"ejemplo","tokens":["ejemplo"],"domains":["ejemplo.test"],"names":["Ejemplo"]}]}"#;

fn lists() -> CheckLists {
    CheckLists::load(CheckListsInput {
        phishing: ListInput::NotGiven,
        malware: ListInput::NotGiven,
        shorteners: ListInput::NotGiven,
        hosting: ListInput::NotGiven,
        psl: ListInput::Bytes(b"KPS1\ntest\n"),
        brands: ListInput::Bytes(BRANDS),
        params: ListInput::NotGiven,
        allow: Vec::new(),
        never_block: Vec::new(),
    })
}

/// Once the time is over there is no context, wherever it ends: in the words, in the names or before an item.
#[test]
fn a_context_that_runs_out_of_time_is_none() {
    let (lists, limits) = (lists(), CheckLimits::default());
    let context = |text: &str, clock: &mut Clock| {
        let scan = extract_with_spans(text, lists.psl(), &limits, &mut Clock::endless());
        context_of(text, &scan, &lists, &limits, clock)
    };
    for text in [
        "Ejemplo ".repeat(2_000),
        // Fewer words than the steps between two looks at the clock: it ends in the names.
        "Ejemplo ".repeat(200),
        "ejemplo.test".to_string(),
    ] {
        let whole = context(&text, &mut Clock::endless()).expect("there is no deadline");
        assert_eq!(whole.named_brands(), [0]);
        let mut late = Clock::until(Instant::now());
        assert_eq!(context(&text, &mut late), None);
        assert!(late.is_late());
    }
}
