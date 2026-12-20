// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
#![no_main]
//! `check::classify_qr` over arbitrary text (bytes read as lossy UTF-8), with the default limits
//! and with small ones: never a panic; more than `qr_bytes` is `TooLarge` and nothing else; every
//! field and signal part within `part_bytes`; signals unique, at most `signals_per_item`, QR
//! signals only and only on their kinds; a `Text` has no field or signal; the text for links is
//! never longer than the content. And the same text around a wifi password segment (`P:` and
//! its near misses), first, after the text, or after a `WIFI` marker (spaces and invisible
//! characters included) embedded in any form: the password appears nowhere in the summary's
//! `Debug` output; and a password holding a link (one that starts its own segment) raises
//! `wifi_password_holds_address`, so the level is never `nomatch`.
use korin_core::check::{
    CheckLimits, IssueCode, Level, QrError, QrKind, SignalCode, classify_qr, level_of,
};
use libfuzzer_sys::fuzz_target;

const SENTINEL: &str = "Qx7SENTINELpw";

fn check(payload: &str, limits: &CheckLimits) {
    let Ok(s) = classify_qr(payload, None, limits) else {
        assert!(payload.len() > limits.qr_bytes);
        assert_eq!(
            classify_qr(payload, None, limits),
            Err(QrError::TooLarge),
            "the only error"
        );
        return;
    };
    assert!(payload.len() <= limits.qr_bytes);
    assert!(s.fields.iter().all(|(_, v)| v.len() <= limits.part_bytes));
    assert!(s.signals.iter().all(|x| x.part.len() <= limits.part_bytes));
    assert!(s.signals.len() <= limits.signals_per_item);
    for (i, x) in s.signals.iter().enumerate() {
        assert!(!s.signals[..i].contains(x));
        match x.code {
            SignalCode::QrWifiOpen | SignalCode::QrWifiWeak => assert_eq!(s.kind, QrKind::Wifi),
            SignalCode::QrPremiumNumber => assert!(matches!(
                s.kind,
                QrKind::Tel | QrKind::Sms | QrKind::Contact
            )),
            other => panic!("not a QR signal: {other:?}"),
        }
    }
    if s.kind == QrKind::Text {
        assert!(s.fields.is_empty() && s.signals.is_empty());
    }
    if s.kind == QrKind::Url {
        assert!(payload.contains(s.text_for_links.as_str()));
        assert!(!s.text_for_links.chars().any(char::is_whitespace));
    }
    assert!(s.text_for_links.len() <= payload.len());
    assert!(s.issues.is_empty() || s.issues == [IssueCode::WifiPasswordHoldsAddress]);
}

fn no_password(payload: &str) {
    let s = classify_qr(payload, None, &CheckLimits::default()).expect("within the limit");
    let debug = format!("{s:?}");
    assert!(!debug.contains(SENTINEL), "{payload:?} leaked: {debug}");
}

/// A password that is a link: never shown, and never a clean result.
fn hidden_link(payload: &str) {
    let s = classify_qr(payload, None, &CheckLimits::default()).expect("within the limit");
    let debug = format!("{s:?}");
    assert!(!debug.contains(SENTINEL), "{payload:?} leaked: {debug}");
    assert_eq!(
        s.issues,
        [IssueCode::WifiPasswordHoldsAddress],
        "{payload:?}: {debug}"
    );
    assert_ne!(level_of(&s.signals, &s.issues, 1), Level::NoMatch);
}

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    check(&text, &CheckLimits::default());
    let small = CheckLimits {
        part_bytes: 7,
        signals_per_item: 1,
        qr_bytes: 512,
        ..CheckLimits::default()
    };
    check(&text, &small);

    // The password must come from the segment we add, never from the text itself (nor from an
    // escape or a percent-escape of it: `%` is dropped).
    let text: String = text.chars().filter(|&c| c != '%').collect();
    // Backslashes and white space are dropped to check, as escapes and unfolded vCard lines are.
    let bare: String = text
        .chars()
        .filter(|&c| c != '\\' && !c.is_whitespace())
        .collect();
    if text.len() > 1000 || bare.contains(SENTINEL) {
        return;
    }
    let pick = |i: usize, options: &[&'static str]| {
        let b = data.get(i).copied().unwrap_or_default();
        options[usize::from(b) % options.len()]
    };
    let key = pick(
        0,
        &["P:", "p:", "\\P:", "P\\:", "XP:", " P :", "\u{200b}P:"],
    );
    no_password(&format!("WIFI:{key}{SENTINEL};{text}"));
    let before = text.trim_end_matches('\\');
    no_password(&format!("WIFI:{before};{key}{SENTINEL};{before}"));
    no_password(&format!("WIFI:{before};{key}{SENTINEL}"));

    // A `WIFI` marker embedded in any form, the password segment somewhere after it.
    let prefix = pick(
        1,
        &[
            "",
            "MECARD:N:x;URL:",
            "BEGIN:VCARD\nURL:",
            "SMSTO:600111222:",
            "sms:600111222?body=",
            "mailto:a@b.example?subject=",
            "geo:1,2?q=",
            "bitcoin:bc1q?label=",
            "https://a.example/?",
            "Wifi del bar: ",
        ],
    );
    let marker = pick(
        2,
        &[
            "WIFI:",
            "wifi:",
            "WIFI :",
            "\u{200b}WIFI:",
            "W\u{200b}IFI:",
            "WIFI\\:",
            "Wi\u{feff}Fi\u{2060}:",
        ],
    );
    let cut = data.get(3).map_or(0, |&b| usize::from(b));
    let mut at = cut.min(text.len());
    while !text.is_char_boundary(at) {
        at -= 1;
    }
    let (a, b) = text.split_at(at);
    let b = b.trim_end_matches('\\');
    no_password(&format!("{prefix}{a}{marker}{b};{key}{SENTINEL};{a}"));
    hidden_link(&format!(
        "{prefix}{a}{marker}{b};{key}https://{SENTINEL}.example/x;{a}"
    ));
    no_password(&format!("{prefix}{marker}{b}{key}{SENTINEL}"));
});
