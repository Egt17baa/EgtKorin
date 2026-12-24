// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
//! The forms of a QR code say the same as their model (`tests/support/qr_form.rs`), which is written
//! apart from them, in every text of `tests/support/qr_cards.rs`.

use std::time::{Duration, Instant};

use super::{Declared, declared_addresses, is_never_complete, linked_addresses};
use crate::check::gate::tests::{in_parallel, lists};
use crate::check::net::tests::breaks_of_a_code;
use crate::check::qr::{QrKind, classify_qr};
use crate::check::{CheckLimits, QrRead, check_qr};
use crate::filter::MatchKind;

#[allow(
    dead_code,
    reason = "what the readers have of a text is for its other users"
)]
#[path = "../../tests/support/qr_cards.rs"]
mod qr_cards;
#[path = "../../tests/support/qr_form.rs"]
pub(in crate::check) mod qr_form;

use qr_cards::{Family, PROBES, axes, card, combinations};

/// What the model says of `text`.
fn has_a_form(text: &str) -> bool {
    [
        qr_form::cuts_an_escape,
        qr_form::names_quoted_printable,
        qr_form::has_a_strange_head,
        qr_form::has_an_escaped_name,
        qr_form::declares_a_charset,
        qr_form::has_a_card_that_does_not_start_it,
        qr_form::is_a_place_in_lines,
        qr_form::declares_base64,
    ]
    .iter()
    .any(|has| has(text))
}

fn sorted<T: Ord>(all: impl IntoIterator<Item = T>) -> Vec<T> {
    let mut all: Vec<T> = all.into_iter().collect();
    all.sort();
    all.dedup();
    all
}

/// The engine and the model differ about `text`.
fn differ(text: &str) -> bool {
    let of_model = |declared: qr_form::Declared| {
        let (in_card, is_mail) = (declared.in_card, declared.is_mail);
        (declared.address, in_card, is_mail)
    };
    let of_engine = |declared: Declared| (declared.address, declared.in_card, declared.is_mail);
    is_never_complete(text) != has_a_form(text)
        || sorted(declared_addresses(text).into_iter().map(of_engine))
            != sorted(qr_form::declared_addresses(text).into_iter().map(of_model))
        || sorted(linked_addresses(text)) != sorted(qr_form::linked_addresses(text))
}

/// For `text` with a card in view, the engine read it as one, or the report is not complete: no text is
/// between what this module takes for a card and what `check::qr` does.
fn is_read_as_a_card(text: &str) -> bool {
    let limits = CheckLimits::default();
    let Ok(summary) = classify_qr(text, None, &limits) else {
        return true;
    };
    // The one with a CR at the end of every line is a text here, and a card for its other readers.
    let is_read = summary.kind == QrKind::Contact
        || !summary.folded.is_empty()
        || summary
            .values
            .iter()
            .any(|value| value.read == QrRead::Whole);
    is_read || {
        let deadline = Instant::now() + Duration::from_secs(60);
        let report = check_qr(
            &lists(&["phish.test"], MatchKind::Suffix),
            text,
            deadline,
            &limits,
        );
        !report.expect("a short text").complete()
    }
}

/// `text` is one that the engine and the model say the same of, and is read as the card that it is.
fn assert_same(text: &str) {
    assert!(!differ(text), "{:?} {text:?}", is_never_complete(text));
    if qr_form::is_card(text) {
        assert!(is_read_as_a_card(text), "{text:?}");
    }
}

/// The texts of `family`, with `size` values that are not the plain ones.
fn every_text(family: Family, size: usize) {
    let axes = axes(family);
    let sizes: Vec<usize> = axes.iter().map(|axis| axis.values.len()).collect();
    let mut all = Vec::new();
    combinations(&sizes, size, &mut |at| all.push(at.to_vec()));
    in_parallel(&all, |at| {
        for probe in &PROBES {
            assert_same(&card(family, &axes, at, probe));
        }
    });
}

#[test]
fn the_forms_are_the_ones_of_the_model() {
    for family in [Family::Contact, Family::Event, Family::Other] {
        every_text(family, 2);
    }
    for (in_escapes, is_dense) in [(false, false), (true, false), (false, true), (true, true)] {
        let blocks: Vec<u64> = (0..100).collect();
        in_parallel(&blocks, |block| {
            for text in breaks_of_a_code(*block, in_escapes, is_dense) {
                assert_same(&text);
            }
        });
    }
}

#[test]
#[ignore = "takes minutes: run in release"]
fn the_forms_are_the_ones_of_the_model_in_every_text() {
    for family in [Family::Contact, Family::Event, Family::Other] {
        every_text(family, 3);
    }
}

/// The time does not go up with the square of the size.
#[test]
fn a_long_text_with_a_form_takes_no_long() {
    let start = Instant::now();
    for part in [
        "=", "=\n", "=3D", "= ", "=\\", "%25", "=\n\n", "\n ", "=0D", "FN:\n", "BEGIN:V", "\n :",
        "\n URL:", "N:",
    ] {
        for end in ["", "g", "BEGIN:VCARD"] {
            let text = part.repeat(4096 / part.len()) + end;
            let _ = (is_never_complete(&text), declared_addresses(&text));
            let _ = linked_addresses(&text);
        }
    }
    assert!(
        start.elapsed() < Duration::from_secs(5),
        "{:?}",
        start.elapsed()
    );
}
