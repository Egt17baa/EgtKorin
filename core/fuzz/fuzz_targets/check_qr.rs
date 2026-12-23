// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
#![no_main]
//! `check::classify_qr` over arbitrary text (bytes read as lossy UTF-8), with the default limits
//! and with small ones: never a panic; more than `qr_bytes` is `TooLarge` and nothing else; every
//! field and signal part within `part_bytes`; signals unique, at most `signals_per_item`, QR
//! signals only and only on their kinds; a `Text` has no field or signal; the text for links is
//! never longer than the content. And the same text around a wifi password segment (`P:` and
//! its near misses; plain, and with an escaped `;` in the middle), first, after the text, or after
//! a `WIFI` marker (spaces and invisible characters included) embedded in any form, with and
//! without a PSL: no byte of the password appears in the summary's `Debug` output; a password
//! holding a link raises `wifi_password_holds_address`, so the level is never `nomatch`; a
//! premium-rate phone in a vCard that mentions wifi keeps its signal; a link whose user info
//! looks like a wifi key stays whole in the text for links; and a listed domain (`evil.shop`, in
//! any letter case, with a port, a path, a `P:` right after it or after `APP:`) written after a
//! wifi mention either reaches the list check (`extract` finds it in the text for links) or
//! raises the issue: never «Sin coincidencias».
use korin_core::check::{
    CheckLimits, IssueCode, Level, PublicSuffixes, QrError, QrKind, QrSummary, SignalCode,
    classify_qr, extract, level_of,
};
use libfuzzer_sys::fuzz_target;

const SENTINEL: &str = "Qx7SENTINELpw";
/// The sentinel with an escaped `;` in the middle, and its two halves.
const ESCAPED: &str = r"Qx7SEN\;TINELpw";
const HALVES: [&str; 2] = ["Qx7SEN", "TINELpw"];
const KPS1: &str = "KPS1\nco.uk\ncom\nes\nexample\nshop\ntest\nuk\nxn--p1ai\n";
const LINK: &str = "https://wifi:p:@evil.example:8080/login";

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
        // The link, unless a wifi password segment was cut out of it.
        let link = s.text_for_links();
        let head = link.get(..4).unwrap_or_default();
        assert!(head.eq_ignore_ascii_case("http"));
        assert!(!s.text_for_links().chars().any(char::is_whitespace));
    }
    // A card that is read as a text is read without its escapes too.
    assert!(s.text_for_links().len() <= 3 * payload.len() + 1);
    let expected = [IssueCode::Unparsable, IssueCode::WifiPasswordHoldsAddress];
    assert!(s.issues.iter().all(|issue| expected.contains(issue)));
    // The check screen shows the raw content only when `redacted` is false (Task 22, C-1).
    if s.kind == QrKind::Wifi || !s.issues.is_empty() {
        assert!(s.redacted, "{payload:?}: {s:?}");
    }
}

fn no_password(payload: &str, psl: Option<&PublicSuffixes>) {
    let s = classify_qr(payload, psl, &CheckLimits::default()).expect("within the limit");
    let debug = format!("{s:?}");
    for half in HALVES {
        assert!(!debug.contains(half), "{payload:?} leaked: {debug}");
    }
    assert!(s.redacted, "{payload:?}: {debug}");
}

/// Whether a listed `evil.shop` can never come out «Sin coincidencias»: the issue is raised, or the
/// text for links still shows it to the list check.
fn reaches_the_lists(s: &QrSummary, psl: &PublicSuffixes) -> bool {
    let found = extract(&s.text_for_links(), Some(psl), &CheckLimits::default());
    !s.issues.is_empty()
        || found.more > 0
        || found
            .items
            .iter()
            .any(|i| i.text.to_ascii_lowercase().contains("evil.shop"))
}

/// A password that is a link: never shown, and never a clean result.
fn hidden_link(payload: &str, psl: Option<&PublicSuffixes>) {
    let s = classify_qr(payload, psl, &CheckLimits::default()).expect("within the limit");
    let debug = format!("{s:?}");
    assert!(!debug.contains(SENTINEL), "{payload:?} leaked: {debug}");
    assert!(
        s.issues.contains(&IssueCode::WifiPasswordHoldsAddress),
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
    if text.len() > 1000 || HALVES.iter().any(|h| bare.contains(h)) {
        return;
    }
    let shop = PublicSuffixes::from_kps1(KPS1.as_bytes()).expect("the fuzz KPS1 loads");
    let psl = &shop;
    let pick = |i: usize, options: &[&'static str]| {
        let b = data.get(i).copied().unwrap_or_default();
        options[usize::from(b) % options.len()]
    };
    let with_psl = data.get(4).is_some_and(|b| b % 2 == 1);
    let psl = with_psl.then_some(psl);
    let key = pick(
        0,
        &["P:", "p:", "\\P:", "P\\:", "XP:", " P :", "\u{200b}P:"],
    );
    // A `P` right before its `:` is a key anywhere inside a wifi text (from a marker, with a wifi
    // key, up to `;;` or a line break; a whole `WIFI:` content ZXing reads as a wifi); any
    // spelling where a segment starts. `XP:` starts no segment.
    let literal = key.contains("P:");
    let head = if key == "XP:" { "S:x;" } else { "" };
    let secret = if data.get(5).is_some_and(|b| b % 2 == 1) {
        ESCAPED
    } else {
        SENTINEL
    };
    no_password(&format!("WIFI:{head}{key}{secret};{text}"), psl);
    let before = text.trim_end_matches('\\');
    no_password(&format!("WIFI:{head}{before};{key}{secret};{before}"), psl);
    no_password(&format!("WIFI:{head}{before};{key}{secret}"), psl);

    // A `WIFI` marker embedded in any form, the password segment somewhere after it.
    let (prefix, suffix) = [
        ("", ""),
        ("MECARD:N:x;URL:", ""),
        ("BEGIN:VCARD\nURL:", ""),
        ("BEGIN:VCARD\nURL:", "\nEND:VCARD"),
        ("SMSTO:600111222:", ""),
        ("sms:600111222?body=", ""),
        ("mailto:a@b.example?subject=", ""),
        ("geo:1,2?q=", ""),
        ("bitcoin:bc1q?label=", ""),
        ("https://a.example/?", ""),
        ("Wifi del bar: ", ""),
    ][usize::from(data.get(1).copied().unwrap_or_default()) % 11];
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
    // In a vCard the password stays in the URL's line: a line of its own is another property,
    // whose head follows the vCard's rules (`TYPE=voip` is no key).
    let text = if prefix.starts_with("BEGIN:VCARD") {
        text.replace(['\n', '\r'], " ")
    } else {
        text
    };
    let cut = data.get(3).map_or(0, |&b| usize::from(b));
    let mut at = cut.min(text.len());
    while !text.is_char_boundary(at) {
        at -= 1;
    }
    let (a, b) = text.split_at(at);
    let b = b.trim_end_matches('\\');
    // `b` inside a wifi text: no `;` or line break to end it.
    let run_b: String = b
        .chars()
        .filter(|c| !matches!(c, ';' | '\n' | '\r'))
        .collect();
    let lead = if key == "XP:" {
        format!("{marker}S:x;{run_b}")
    } else {
        format!("{marker}{b};")
    };
    no_password(&format!("{prefix}{a}{lead}{key}{secret};{a}{suffix}"), psl);
    hidden_link(
        &format!("{prefix}{a}{lead}{key}https://{SENTINEL}.example/x;{a}{suffix}"),
        psl,
    );
    let glued = if literal {
        format!("{marker}S:x;{run_b}")
    } else {
        format!("{marker}{b};")
    };
    no_password(&format!("{prefix}{glued}{key}{secret}{suffix}"), psl);

    // No lost signal: a premium-rate phone in a vCard that mentions wifi.
    let line = |t: &str| t.replace(['\n', '\r'], " ");
    let param = pick(
        6,
        &[
            "TYPE=voip",
            "TYPE=VOIP",
            "TYPE=cell,voip",
            "VOIP",
            "P",
            "CELL",
        ],
    );
    let card = format!(
        "BEGIN:VCARD\nNOTE:{}{marker}{}\nTEL;{param}:+34806123456\nEND:VCARD",
        line(a),
        line(b)
    );
    let s = classify_qr(&card, psl, &CheckLimits::default()).expect("within the limit");
    assert_eq!(s.kind, QrKind::Contact, "{card:?}");
    assert!(
        s.signals
            .iter()
            .any(|x| x.code == SignalCode::QrPremiumNumber),
        "{card:?}: {s:?}"
    );

    // No link hidden: a link whose user info looks like a wifi key, after a text with no key.
    let plain = |t: &str| -> String {
        t.chars()
            .filter(|c| !matches!(c, 'p' | 'P' | '\\'))
            .collect()
    };
    let note = format!("Mira {}{marker}{}; {LINK}", plain(a), plain(b));
    let s = classify_qr(&note, psl, &CheckLimits::default()).expect("within the limit");
    assert!(s.text_for_links().contains(LINK), "{note:?}: {s:?}");
    assert!(s.issues.is_empty(), "{note:?}: {s:?}");

    // No listed domain below the list check: written after a wifi mention, in any shape.
    let listed = pick(
        7,
        &[
            "EVIL.SHOP",
            "evil.shop",
            "EVIL.SHOP:443",
            "WWW.EVIL.SHOP:8080/LOGIN",
            "EVIL.SHOP: entra ya",
            "EVIL.SHOP:x",
            "APP: https://evil.shop/app",
            "HTTPS://EVIL.SHOP:443/X",
        ],
    );
    for payload in [
        format!("Wifi del bar: {a}{marker}{b} {listed}"),
        format!("Hola {marker}S:x;{run_b} {listed}"),
    ] {
        let s = classify_qr(&payload, Some(&shop), &CheckLimits::default()).expect("within");
        assert!(reaches_the_lists(&s, &shop), "{payload:?}: {s:?}");
    }
});
