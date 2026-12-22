// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
#![no_main]
//! The message signals (Task 10b) over arbitrary text (bytes read as lossy UTF-8). The input is
//! `<marcas.json>\0<message>` when the part before the first NUL is a `marcas.json` that
//! `parse_brands` accepts, otherwise the whole input is the message and the brands are two
//! invented ones. `check_text` never panics; the item spans are in order, without overlapping, on
//! character boundaries and inside the text; a message signal is only on a link or domain item
//! (never an e-mail), never on a host official of a brand the message names for that item
//! (review m-4, director §108.1),
//! at most one of each code per item; every `part` within `part_bytes`.
//!
//! And the oracle of `check_oracle`, shared with the sweep `check_run_oracle.rs`: about a name
//! made from the input, bad news comes from any reading and good news only from the whole.
use std::sync::LazyLock;
use std::time::{Duration, Instant};

use korin_core::check::{
    CheckLimits, CheckLists, CheckListsInput, ItemSource, ListInput, SignalCode, check_text,
    extract, item_spans, message_context, parse_brands,
};
use korin_core::filter::{DomainSet, MatchKind};
use libfuzzer_sys::fuzz_target;

#[path = "../../crates/korin-core/tests/support/check_oracle.rs"]
mod check_oracle;

const KPS1: &str = "KPS1\nco.uk\ncom\nes\nexample\ntest\nuk\n";
const BRANDS: &str = r#"{"version":1,"brands":[{"id":"paquetix","tokens":["paquetix","pqx"],"domains":["paquetix.test"],"homonyms":["paquetix-ciudad.test"],"names":["Paquetix","Ejem"]},{"id":"ejemplo","tokens":["ejemplo"],"domains":["ejemplo.test"],"names_cased":["Ejemplo","EJM"]}]}"#;
const MESSAGE_CODES: [SignalCode; 3] = [
    SignalCode::BrandNamedElsewhere,
    SignalCode::BrandInPath,
    SignalCode::AsksAction,
];

fn kfl(entries: &[(&str, MatchKind)]) -> Vec<u8> {
    DomainSet::build_with_key([7; 16], entries.iter().map(|(n, k)| (n.to_string(), *k)))
        .to_bytes()
        .expect("serialises")
}

static SHORTENERS: LazyLock<Vec<u8>> = LazyLock::new(|| {
    kfl(&[
        ("corto.test", MatchKind::Exact),
        ("ir.paquetix.test", MatchKind::Exact),
    ])
});
static HOSTING: LazyLock<Vec<u8>> = LazyLock::new(|| {
    kfl(&[
        ("alojado.test", MatchKind::Suffix),
        ("sitios.ejemplo.test", MatchKind::Exact),
    ])
});
static EMPTY: LazyLock<Vec<u8>> = LazyLock::new(|| kfl(&[]));

fuzz_target!(|data: &[u8]| {
    let input = String::from_utf8_lossy(data);
    let (brands, text) = match input.split_once('\0') {
        Some((json, text)) if parse_brands(json).is_ok() => (json, text),
        _ => (BRANDS, input.as_ref()),
    };
    check_oracle::assert_agrees(text);
    let lists = CheckLists::load(CheckListsInput {
        phishing: ListInput::Bytes(&EMPTY),
        malware: ListInput::Bytes(&EMPTY),
        shorteners: ListInput::Bytes(&SHORTENERS),
        hosting: ListInput::Bytes(&HOSTING),
        psl: ListInput::Bytes(KPS1.as_bytes()),
        brands: ListInput::Bytes(brands.as_bytes()),
        params: ListInput::Bytes(b"utm_*\n"),
        allow: Vec::new(),
        never_block: Vec::new(),
    });
    let limits = CheckLimits::default();
    if text.len() > limits.text_bytes {
        return;
    }
    let spans = item_spans(text, lists.psl(), &limits);
    for s in &spans {
        assert!(s.start < s.end && s.end <= text.len());
        assert!(text.is_char_boundary(s.start) && text.is_char_boundary(s.end));
    }
    assert!(spans.windows(2).all(|w| w[0].end < w[1].start));
    let msg = message_context(text, &lists, &limits);
    let report = check_text(
        &lists,
        text,
        Instant::now() + Duration::from_secs(3600),
        &limits,
    );
    // The report leaves out some items (a part of one that cannot be read) and adds others (a name
    // with a symbol that a list names), so its items are found by their text.
    let found = extract(text, lists.psl(), &limits);
    for item in &report.items {
        let index = found.items.iter().position(|i| i.text == item.text);
        let Some(index) = index else {
            continue;
        };
        // The message as this item reads it, without the name it gives itself (§108.1).
        let own = msg.for_item(index);
        for code in MESSAGE_CODES {
            let n = item.signals.iter().filter(|s| s.code == code).count();
            assert!(n <= 1, "{code:?} twice");
            if n == 1 {
                assert!(matches!(item.source, ItemSource::Link | ItemSource::Domain));
                match code {
                    SignalCode::BrandNamedElsewhere => assert!(!own.named_brands().is_empty()),
                    SignalCode::AsksAction => assert!(!own.asks().is_empty()),
                    _ => {}
                }
            }
        }
        assert!(
            item.signals
                .iter()
                .all(|s| s.part.len() <= limits.part_bytes)
        );
        if let Some(host) = &item.host
            && own.is_official_of_named(host, &lists)
        {
            assert!(
                !item.signals.iter().any(|s| MESSAGE_CODES.contains(&s.code)),
                "a message signal on an official host of a named brand: {host}"
            );
        }
    }
});
