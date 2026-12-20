// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
#![no_main]
//! `check::classify_qr` over arbitrary text (bytes read as lossy UTF-8), with the default limits
//! and with small ones: never a panic; more than `qr_bytes` is `TooLarge` and nothing else; every
//! field and signal part within `part_bytes`; signals unique, at most `signals_per_item`, QR
//! signals only and only on their kinds; a `Text` has no field or signal; the text for links is
//! never longer than the content. And the same text around a wifi password segment (`P:` or
//! `p:`, first or after the text): the password appears nowhere in the summary's `Debug` output.
use korin_core::check::{CheckLimits, QrError, QrKind, SignalCode, classify_qr};
use libfuzzer_sys::fuzz_target;

const SENTINEL: &str = "Qx7SENTINELpw";

fn check(payload: &str, limits: &CheckLimits) {
    let Ok(s) = classify_qr(payload, limits) else {
        assert!(payload.len() > limits.qr_bytes);
        assert_eq!(
            classify_qr(payload, limits),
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
}

fn no_password(payload: &str) {
    let s = classify_qr(payload, &CheckLimits::default()).expect("within the limit");
    let debug = format!("{s:?}");
    assert!(!debug.contains(SENTINEL), "{payload:?} leaked: {debug}");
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

    // The password must come from the segment we add, never from the text itself.
    if text.len() > 2000 || text.replace('\\', "").contains(SENTINEL) {
        return;
    }
    let key = if data.first().is_some_and(|b| b & 1 == 1) {
        "p"
    } else {
        "P"
    };
    no_password(&format!("WIFI:{key}:{SENTINEL};{text}"));
    let before = text.trim_end_matches('\\');
    no_password(&format!("WIFI:{before};{key}:{SENTINEL};{before}"));
    no_password(&format!("WIFI:{before};{key}:{SENTINEL}"));
});
