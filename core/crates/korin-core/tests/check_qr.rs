// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
//! The content of a QR code once read (`check::qr`): what it is, the fields worth showing, the
//! signals of an open or weak wifi and of a Spanish premium-rate number, and the text whose links
//! the checker analyzes. The wifi password is never returned; anything malformed is `Text`.

use korin_core::check::{
    CheckLimits, IssueCode, Level, PublicSuffixes, QrError, QrKind, QrSummary, Signal, SignalCode,
    classify_qr, extract, level_of,
};
use proptest::prelude::*;

fn qr(payload: &str) -> QrSummary {
    classify_qr(payload, None, &CheckLimits::default()).expect("within the limit")
}

fn field<'a>(s: &'a QrSummary, key: &str) -> Option<&'a str> {
    s.fields
        .iter()
        .find(|(k, _)| *k == key)
        .map(|(_, v)| v.as_str())
}

fn all<'a>(s: &'a QrSummary, key: &str) -> Vec<&'a str> {
    s.fields
        .iter()
        .filter(|(k, _)| *k == key)
        .map(|(_, v)| v.as_str())
        .collect()
}

fn codes(s: &QrSummary) -> Vec<SignalCode> {
    s.signals.iter().map(|x| x.code).collect()
}

/// Neither the Debug output of the summary (every field, signal and the text for links) nor any
/// of its strings holds `secret`.
fn assert_no_secret(s: &QrSummary, secret: &str) {
    let debug = format!("{s:?}");
    assert!(!debug.contains(secret), "{secret:?} leaked: {debug}");
    assert!(!s.text_for_links().contains(secret));
    for (_, v) in &s.fields {
        assert!(!v.contains(secret));
    }
    for sig in &s.signals {
        assert!(!sig.part.contains(secret));
    }
}

// --- The tests of the plan --------------------------------------------------------------------

#[test]
fn wifi_open_network_is_caution() {
    let s = qr("WIFI:T:nopass;S:Cafe Libre;;");
    assert_eq!(s.kind, QrKind::Wifi);
    assert_eq!(field(&s, "ssid"), Some("Cafe Libre"));
    assert_eq!(
        s.signals,
        vec![Signal::new(SignalCode::QrWifiOpen, "Cafe Libre")]
    );
    // Without `T` the network is open too.
    let s = qr("WIFI:S:Cafe Libre;;");
    assert_eq!(s.kind, QrKind::Wifi);
    assert_eq!(codes(&s), vec![SignalCode::QrWifiOpen]);
    // An empty `T` as well.
    assert_eq!(codes(&qr("WIFI:T:;S:Cafe;;")), vec![SignalCode::QrWifiOpen]);
}

#[test]
fn wifi_password_never_returned() {
    let secret = "Hunter2-Zq9!x";
    for payload in [
        format!("WIFI:T:WPA;S:Home;P:{secret};;"),
        format!("WIFI:P:{secret};S:Home;T:WPA;H:true;;"),
        format!("WIFI:S:Home;T:nopass;P:{secret};;"),
        format!("WIFI:S:Home;T:WEP;p:{secret};;"),
        format!("wifi:s:Home;t:WPA;P:{secret}"),
    ] {
        let s = qr(&payload);
        assert_eq!(s.kind, QrKind::Wifi, "{payload}");
        assert_no_secret(&s, secret);
    }
}

#[test]
fn wifi_escapes_are_read() {
    let s = qr(r"WIFI:T:WPA;S:a\;b\,c\:d\\e;P:x\;y;;");
    assert_eq!(s.kind, QrKind::Wifi);
    assert_eq!(field(&s, "ssid"), Some(r"a;b,c:d\e"));
    assert_eq!(field(&s, "security"), Some("WPA"));
    assert!(s.signals.is_empty());
    assert_no_secret(&s, "x;y");
    assert_no_secret(&s, r"x\;y");
}

#[test]
fn premium_806_with_plus34_is_caution() {
    let s = qr("tel:+34806123456");
    assert_eq!(s.kind, QrKind::Tel);
    assert_eq!(field(&s, "number"), Some("+34806123456"));
    assert_eq!(
        s.signals,
        vec![Signal::new(SignalCode::QrPremiumNumber, "+34806123456")]
    );
}

#[test]
fn ordinary_mobile_number_is_not_premium() {
    for payload in [
        "tel:+34600123456",
        "tel:600123456",
        "SMSTO:+34612345678:hola",
        "sms:0034712345678",
    ] {
        let s = qr(payload);
        assert!(matches!(s.kind, QrKind::Tel | QrKind::Sms), "{payload}");
        assert!(s.signals.is_empty(), "{payload}: {:?}", s.signals);
    }
}

#[test]
fn vcard_urls_go_to_links() {
    let s = qr("BEGIN:VCARD\r\n\
                VERSION:3.0\r\n\
                FN:Ana Pérez\r\n\
                N:Pérez;Ana;;;\r\n\
                TEL;TYPE=cell:+34 600 11 22 33\r\n\
                EMAIL:ana@correo.example\r\n\
                URL:https://shop.example/oferta\r\n\
                NOTE:llama ya\r\n\
                END:VCARD\r\n");
    assert_eq!(s.kind, QrKind::Contact);
    assert_eq!(field(&s, "name"), Some("Ana Pérez"));
    assert_eq!(all(&s, "tel"), vec!["+34600112233"]);
    assert_eq!(all(&s, "email"), vec!["ana@correo.example"]);
    assert_eq!(all(&s, "url"), vec!["https://shop.example/oferta"]);
    assert!(s.text_for_links().contains("https://shop.example/oferta"));
    assert!(s.text_for_links().contains("ana@correo.example"));
    // Only the name, phones, e-mails and URLs are fields: the note is only read.
    assert!(!format!("{:?}", s.fields).contains("llama ya"));
    assert!(s.text_for_links().contains("llama ya"));
    assert!(s.signals.is_empty());
}

#[test]
fn sepa_payment_names_recipient() {
    let s = qr(
        "BCD\n002\n1\nSCT\nBANKESMMXXX\nAsociación Ejemplo\nES9121000418450200051332\n\
                EUR12.50\n\n\nCuota de diciembre\n",
    );
    assert_eq!(s.kind, QrKind::Payment);
    assert_eq!(field(&s, "method"), Some("sepa"));
    assert_eq!(field(&s, "recipient"), Some("Asociación Ejemplo"));
    assert_eq!(field(&s, "account"), Some("ES9121000418450200051332"));
    // Only what it is and who receives it: no amount.
    assert!(!format!("{:?}", s.fields).contains("12.50"));
    assert!(s.signals.is_empty());
}

#[test]
fn over_4096_bytes_is_too_large() {
    let limits = CheckLimits::default();
    assert_eq!(limits.qr_bytes, 4096);
    let at = "a".repeat(4096);
    assert_eq!(
        classify_qr(&at, None, &limits).map(|s| s.kind),
        Ok(QrKind::Text)
    );
    let over = "a".repeat(4097);
    assert_eq!(classify_qr(&over, None, &limits), Err(QrError::TooLarge));
    // Even when the rest would be a wifi with a password, the error says nothing of it.
    let wifi = format!("WIFI:S:x;P:{};;", "s".repeat(4096));
    let err = classify_qr(&wifi, None, &limits).unwrap_err();
    assert_eq!(err, QrError::TooLarge);
    assert!(!format!("{err} {err:?}").contains("sss"));
}

#[test]
fn plain_text_is_text() {
    let text = "Hola, mira esto: https://ejemplo.example/x y responde\n";
    let s = qr(text);
    assert_eq!(s.kind, QrKind::Text);
    assert!(s.fields.is_empty());
    assert!(s.signals.is_empty());
    assert_eq!(s.text_for_links(), text);
}

// --- Kinds and codes --------------------------------------------------------------------------

#[test]
fn kind_codes_are_snake_case_and_distinct() {
    let got: Vec<&str> = QrKind::ALL.iter().map(|k| k.code()).collect();
    assert_eq!(
        got,
        vec![
            "url", "wifi", "contact", "sms", "tel", "email", "geo", "payment", "text"
        ]
    );
}

#[test]
fn qr_error_text_is_fixed() {
    assert_eq!(
        QrError::TooLarge.to_string(),
        "QR content longer than the limit"
    );
}

// --- Wifi -------------------------------------------------------------------------------------

#[test]
fn wifi_wep_is_weak() {
    let s = qr("WIFI:T:WEP;S:Vecino;P:abcde;;");
    assert_eq!(s.kind, QrKind::Wifi);
    assert_eq!(field(&s, "security"), Some("WEP"));
    assert_eq!(
        s.signals,
        vec![Signal::new(SignalCode::QrWifiWeak, "Vecino")]
    );
    assert_eq!(codes(&qr("WIFI:t:wep;s:V;;")), vec![SignalCode::QrWifiWeak]);
}

#[test]
fn wifi_wpa_has_no_signal_and_hidden_is_a_field() {
    let s = qr("WIFI:T:WPA2;S:Casa;P:pw;H:true;;");
    assert_eq!(s.kind, QrKind::Wifi);
    assert!(s.signals.is_empty());
    assert_eq!(field(&s, "hidden"), Some("true"));
    assert_eq!(
        s.fields.iter().map(|(k, _)| *k).collect::<Vec<_>>(),
        vec!["ssid", "security", "hidden"]
    );
    // The SSID goes to the links (a network named after a site); nothing else of the wifi does.
    assert_eq!(s.text_for_links(), "Casa");
}

/// The WPA2-Enterprise and WPA3 values (`E A I PH2 R K`) are no fields, but they go to the links:
/// none is a password, and a link there is analyzed like any other.
#[test]
fn wifi_eap_values_go_to_links() {
    let s = qr("WIFI:T:WPA2-EAP;S:Uni;E:PEAP;PH2:MSCHAPV2;A:anon;I:alumno;P:pw-eap-1;;");
    assert_eq!(s.kind, QrKind::Wifi);
    assert_eq!(
        s.fields.iter().map(|(k, _)| *k).collect::<Vec<_>>(),
        vec!["ssid", "security"]
    );
    assert_eq!(s.text_for_links(), "Uni\nPEAP\nMSCHAPV2\nanon\nalumno");
    assert_no_secret(&s, "pw-eap-1");
    let s = qr("WIFI:S:n;T:WPA2-EAP;I:https://evil.example/login;;");
    assert_eq!(s.kind, QrKind::Wifi);
    assert!(s.text_for_links().contains("https://evil.example/login"));
    assert!(s.issues.is_empty());
}

#[test]
fn wifi_without_ssid_is_text_without_password() {
    let s = qr("WIFI:P:secret;");
    assert_eq!(s.kind, QrKind::Text);
    assert_no_secret(&s, "secret");
    let s = qr("WIFI:T:WPA;P:Sup3rSecret;;");
    assert_eq!(s.kind, QrKind::Text);
    assert_no_secret(&s, "Sup3rSecret");
    assert!(s.text_for_links().contains("WPA"));
}

#[test]
fn malformed_wifi_never_leaks_the_password() {
    let secret = "Tr0ub4dor-k3y";
    for payload in [
        // Duplicate key.
        format!("WIFI:S:a;S:b;P:{secret};;"),
        // A segment that is not KEY:VALUE.
        format!("WIFI:S:a;garbage;P:{secret};;"),
        format!("WIFI:garbage;P:{secret};S:x;S:y;;"),
        // An unescaped `;` in the password: what follows it may be the password too.
        format!("WIFI:P:{secret};{secret};;"),
        format!("WIFI:S:a;S:b;P:x;{secret};T:WPA;;"),
        // Spaces around the key.
        format!("WIFI:S:a;S:b; P :{secret};;"),
        // Empty SSID.
        format!("WIFI:S:;P:{secret};;"),
        // A trailing backslash.
        format!("WIFI:S:a;S:b;P:{secret}\\"),
    ] {
        let s = qr(&payload);
        // A text; or, when ZXing would read an open network in it (an `S:`, no `T:`), a wifi with
        // no field and only that signal, with no part.
        match s.kind {
            QrKind::Text => {}
            QrKind::Wifi => {
                assert!(s.fields.is_empty(), "{payload}");
                assert_eq!(
                    s.signals,
                    vec![Signal::new(SignalCode::QrWifiOpen, "")],
                    "{payload}"
                );
            }
            other => panic!("{payload}: {other:?}"),
        }
        assert_no_secret(&s, secret);
    }
}

#[test]
fn malformed_wifi_keeps_what_comes_before_the_password() {
    let s = qr("WIFI:S:visit login.example;garbage;P:pw;S:later.example;;");
    // ZXing reads an open network here (`S:` and no `T:`).
    assert_eq!(s.kind, QrKind::Wifi);
    assert!(s.fields.is_empty());
    assert!(s.text_for_links().contains("login.example"));
    // After the password nothing is kept: it may be part of the password.
    assert!(!s.text_for_links().contains("later.example"));
}

#[test]
fn wifi_prefix_is_found_after_spaces_and_a_bom() {
    let s = qr("\u{feff}  WIFI:S:Casa;T:WPA;P:hidden-pw;;\n");
    assert_eq!(s.kind, QrKind::Wifi);
    assert_no_secret(&s, "hidden-pw");
}

#[test]
fn wifi_with_unescaped_password_after_valid_fields_never_shows_the_rest() {
    // `P:pq7;rs8` written without escaping: `rs8` is not a KEY:VALUE segment, so this is
    // malformed.
    let s = qr("WIFI:S:Casa;T:WPA;P:pq7;rs8;;");
    assert_eq!(s.kind, QrKind::Text);
    assert_no_secret(&s, "pq7");
    assert_no_secret(&s, "rs8");
}

// --- Phones and SMS ---------------------------------------------------------------------------

#[test]
fn premium_ranges_of_the_plan() {
    for n in [
        "tel:803123456",
        "tel:806123456",
        "tel:807123456",
        "tel:905123456",
        "tel:11822",
        "tel:+3411888",
        "tel:0034807000000",
        "tel:+34 (806) 12-34.56",
        "TEL:+34905123456;ext=12",
    ] {
        assert_eq!(codes(&qr(n)), vec![SignalCode::QrPremiumNumber], "{n}");
    }
}

#[test]
fn not_premium_outside_the_plan() {
    for n in [
        // Wrong length for the range.
        "tel:80612345",
        "tel:8061234567",
        "tel:118221",
        "tel:1182",
        // Another country.
        "tel:+44806123456",
        "tel:0044806123456",
        // Free and shared-cost numbers are not premium-rate numbers.
        "tel:900123456",
        "tel:901123456",
        "tel:+34912345678",
    ] {
        let s = qr(n);
        assert_eq!(s.kind, QrKind::Tel, "{n}");
        assert!(s.signals.is_empty(), "{n}");
    }
}

#[test]
fn sms_forms_are_read() {
    let s = qr("SMSTO:+34806111222:Gana un premio en https://premio.example");
    assert_eq!(s.kind, QrKind::Sms);
    assert_eq!(field(&s, "number"), Some("+34806111222"));
    assert_eq!(
        field(&s, "message"),
        Some("Gana un premio en https://premio.example")
    );
    assert_eq!(codes(&s), vec![SignalCode::QrPremiumNumber]);
    assert!(s.text_for_links().contains("https://premio.example"));

    let s = qr("sms:905123456,+34600111222?body=Vota%20ya%20en%20vota.example");
    assert_eq!(s.kind, QrKind::Sms);
    assert_eq!(all(&s, "number"), vec!["905123456", "+34600111222"]);
    assert_eq!(field(&s, "message"), Some("Vota ya en vota.example"));
    assert_eq!(codes(&s), vec![SignalCode::QrPremiumNumber]);
    assert!(s.text_for_links().contains("vota.example"));

    let s = qr("smsto:600111222");
    assert_eq!(s.kind, QrKind::Sms);
    assert_eq!(field(&s, "message"), None);
}

#[test]
fn bad_numbers_are_text() {
    for payload in [
        "tel:",
        "tel:abc",
        "tel:+",
        "tel:*21*806123456#",
        "SMSTO::hola",
        "sms:",
    ] {
        let s = qr(payload);
        assert_eq!(s.kind, QrKind::Text, "{payload}");
        assert_eq!(s.text_for_links(), payload);
    }
}

#[test]
fn contact_premium_phone_is_caution() {
    let s = qr("MECARD:N:Soporte;TEL:+34806000111;;");
    assert_eq!(s.kind, QrKind::Contact);
    assert_eq!(codes(&s), vec![SignalCode::QrPremiumNumber]);
}

// --- Contacts ---------------------------------------------------------------------------------

#[test]
fn mecard_is_a_contact() {
    let s =
        qr(r"MECARD:N:Pérez\,Ana;TEL:600112233;EMAIL:ana@correo.example;URL:shop.example;NOTE:x;;");
    assert_eq!(s.kind, QrKind::Contact);
    assert_eq!(field(&s, "name"), Some("Pérez,Ana"));
    assert_eq!(all(&s, "tel"), vec!["600112233"]);
    assert_eq!(all(&s, "email"), vec!["ana@correo.example"]);
    assert_eq!(all(&s, "url"), vec!["shop.example"]);
    assert!(s.text_for_links().contains("shop.example"));
    assert!(s.text_for_links().contains("ana@correo.example"));
    assert!(!s.text_for_links().contains("600112233"));
}

#[test]
fn vcard_folded_lines_groups_and_n_are_read() {
    let s = qr(
        "BEGIN:VCARD\nVERSION:4.0\nN:Pérez;Ana;;;\nitem1.URL:https://lar\n ga.example/x\n\
                TEL;VALUE=uri:tel:+34-806-123-456\nEND:VCARD",
    );
    assert_eq!(s.kind, QrKind::Contact);
    assert_eq!(field(&s, "name"), Some("Pérez Ana"));
    assert_eq!(all(&s, "url"), vec!["https://larga.example/x"]);
    assert_eq!(all(&s, "tel"), vec!["+34806123456"]);
    assert_eq!(codes(&s), vec![SignalCode::QrPremiumNumber]);
}

#[test]
fn contact_without_name_phone_mail_or_url_is_text() {
    for payload in [
        "MECARD:NOTE:hola;;",
        "BEGIN:VCARD\nNOTE:x\nEND:VCARD",
        "BEGIN:VCARD\nFN:Ana\n",
    ] {
        let s = qr(payload);
        assert_eq!(s.kind, QrKind::Text, "{payload:?}");
        assert!(s.text_for_links().ends_with(payload));
    }
}

#[test]
fn repeated_fields_are_capped() {
    let mut card = String::from("MECARD:N:X;");
    for i in 0..20 {
        card.push_str(&format!("URL:https://s{i}.example;"));
    }
    card.push(';');
    let s = qr(&card);
    assert_eq!(
        all(&s, "url").len(),
        korin_core::check::qr::MAX_REPEATED_FIELD
    );
    // Every URL still goes to the links.
    assert!(s.text_for_links().contains("https://s19.example"));
}

/// Plan Step 1: the first five values of a repeated key are kept, in order; the sixth is not.
#[test]
fn repeated_qr_fields_keep_every_value() {
    let mut card = String::from("BEGIN:VCARD\nFN:x\n");
    for i in 1..=6 {
        card.push_str(&format!("TEL:+3460000000{i}\n"));
    }
    card.push_str("END:VCARD");
    let s = qr(&card);
    assert_eq!(s.kind, QrKind::Contact);
    assert_eq!(
        all(&s, "tel"),
        vec![
            "+34600000001",
            "+34600000002",
            "+34600000003",
            "+34600000004",
            "+34600000005"
        ]
    );
}

// --- E-mail, geo, payments, URL ---------------------------------------------------------------

#[test]
fn mailto_is_email() {
    let s = qr(
        "mailto:soporte@banco.example?subject=Urgente&body=Entra%20en%20https%3A%2F%2Fbanco.example.test%2F",
    );
    assert_eq!(s.kind, QrKind::Email);
    assert_eq!(field(&s, "to"), Some("soporte@banco.example"));
    assert_eq!(field(&s, "subject"), Some("Urgente"));
    assert!(s.text_for_links().contains("soporte@banco.example"));
    assert!(s.text_for_links().contains("https://banco.example.test/"));
    assert_eq!(qr("mailto:").kind, QrKind::Text);
    assert_eq!(qr("mailto:?to=a%40b.example").kind, QrKind::Email);
}

#[test]
fn geo_is_read_and_checked() {
    let s = qr("geo:40.4168,-3.7038;u=35?q=Puerta%20del%20Sol");
    assert_eq!(s.kind, QrKind::Geo);
    assert_eq!(field(&s, "coordinates"), Some("40.4168,-3.7038"));
    assert_eq!(field(&s, "query"), Some("Puerta del Sol"));
    for bad in [
        "geo:",
        "geo:91,0",
        "geo:0,181",
        "geo:a,b",
        "geo:1",
        "geo:1,2,3,4",
        "geo:1.,2",
    ] {
        assert_eq!(qr(bad).kind, QrKind::Text, "{bad}");
    }
    assert_eq!(qr("GEO:-90,180,12.5").kind, QrKind::Geo);
}

#[test]
fn crypto_payments_name_the_recipient() {
    let s = qr(
        "bitcoin:bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh?amount=0.5&label=Hacienda&r=https%3A%2F%2Fpay.example%2Fi",
    );
    assert_eq!(s.kind, QrKind::Payment);
    assert_eq!(field(&s, "method"), Some("bitcoin"));
    assert_eq!(
        field(&s, "recipient"),
        Some("bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh")
    );
    assert_eq!(s.fields.len(), 2);
    assert!(s.text_for_links().contains("https://pay.example/i"));

    let s = qr("ethereum:pay-0xfb6916095ca1df60bb79Ce92ce3ea74c37c5d359@1?value=2.014e18");
    assert_eq!(s.kind, QrKind::Payment);
    assert_eq!(field(&s, "method"), Some("ethereum"));
    assert_eq!(
        field(&s, "recipient"),
        Some("0xfb6916095ca1df60bb79Ce92ce3ea74c37c5d359")
    );
    // An ERC-20 transfer: the recipient is the `address` parameter, not the token contract.
    let s = qr(
        "ethereum:0x89205a3a3b2a69de6dbf7f01ed13b2108b2c43e7/transfer?address=0x8e23ee67d1332ad560396262c48ffbb01f93d052&uint256=1",
    );
    assert_eq!(
        field(&s, "recipient"),
        Some("0x8e23ee67d1332ad560396262c48ffbb01f93d052")
    );
    assert_eq!(qr("bitcoin:").kind, QrKind::Text);
    assert_eq!(qr("bitcoin:not an address").kind, QrKind::Text);
}

#[test]
fn malformed_sepa_is_text() {
    for bad in [
        "BCD\n002\n1\nSCT\n\n\nES91\n",
        "BCD\n003\n1\nSCT\nBIC\nName\nES91\n",
        "BCD\n002\n1\nXXX\nBIC\nName\nES91\n",
        "BCD\n002\n1\nSCT\nBIC\nName\n",
        "BCD",
    ] {
        assert_eq!(qr(bad).kind, QrKind::Text, "{bad:?}");
    }
    let s = qr("BCD\r\n001\r\n1\r\nSCT\r\nBIC\r\nName\r\nES91\r\n");
    assert_eq!(s.kind, QrKind::Payment);
    assert_eq!(field(&s, "recipient"), Some("Name"));
}

#[test]
fn http_links_are_url() {
    let s = qr("  HTTPS://banco.example.test/login \n");
    assert_eq!(s.kind, QrKind::Url);
    assert!(s.fields.is_empty());
    assert_eq!(s.text_for_links(), "HTTPS://banco.example.test/login");
    assert_eq!(qr("http://a.example").kind, QrKind::Url);
    // A link followed by more text is a text with a link in it.
    let t = "https://a.example y más";
    assert_eq!(qr(t).kind, QrKind::Text);
    assert_eq!(qr(t).text_for_links(), t);
    assert_eq!(qr("www.a.example").kind, QrKind::Text);
}

// --- Bounds -----------------------------------------------------------------------------------

#[test]
fn fields_and_parts_are_cut_to_part_bytes() {
    let limits = CheckLimits {
        part_bytes: 5,
        ..CheckLimits::default()
    };
    let s = classify_qr("WIFI:S:ñññññ;T:nopass;;", None, &limits).expect("within the limit");
    assert_eq!(field(&s, "ssid"), Some("ññ"));
    assert_eq!(s.signals[0].part, "ññ");
    let s = classify_qr("tel:+34806123456", None, &limits).expect("within the limit");
    assert_eq!(s.signals[0].part, "+3480");
}

#[test]
fn signals_are_unique_and_capped() {
    let limits = CheckLimits {
        signals_per_item: 2,
        ..CheckLimits::default()
    };
    let s = classify_qr(
        "MECARD:N:X;TEL:806000001;TEL:806000001;TEL:806000002;TEL:806000003;;",
        None,
        &limits,
    )
    .expect("within the limit");
    assert_eq!(
        s.signals,
        vec![
            Signal::new(SignalCode::QrPremiumNumber, "806000001"),
            Signal::new(SignalCode::QrPremiumNumber, "806000002"),
        ]
    );
}

// --- Fix round 1: a wifi password inside any other form ----------------------------------------

/// C1: a `WIFI:` text carried by another form never brings its password out.
#[test]
fn wifi_password_redacted_in_every_form() {
    let secret = "secret.example";
    for payload in [
        // vCard URL.
        "BEGIN:VCARD\nVERSION:3.0\nFN:x\nURL:WIFI:S:net;T:WPA;P:secret.example;;\nEND:VCARD",
        // MECARD URL, escaped.
        r"MECARD:N:x;URL:WIFI\:S\:n\;T\:WPA\;P\:secret.example\;\;;;",
        // SMS bodies.
        "sms:+34806123456?body=WIFI:S:n;P:secret.example;;",
        "sms:600111222?body=WIFI%3AS%3An%3BP%3Asecret.example%3B%3B",
        "SMSTO:600111222:WIFI:S:n;T:WPA;P:secret.example;;",
        // mailto subject and body.
        "mailto:a@b.example?subject=WIFI:S:n;P:secret.example;;",
        "mailto:a@b.example?body=WIFI%3AS%3An%3BP%3Asecret.example",
        // geo `q`.
        "geo:1,2?q=WIFI:S:n;P:secret.example;;",
        // A payment's query values.
        "bitcoin:bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh?label=WIFI:S:n;P:secret.example;;",
        // Text: an invisible character first, a space before the colon, words first.
        "\u{200b}WIFI:S:net;T:WPA;P:secret.example;;",
        "W\u{200b}IFI:S:net;T:WPA;P:secret.example;;",
        "WIFI :S:net;T:WPA;P:secret.example;;",
        "Wifi del bar: WIFI:S:net;T:WPA;P:secret.example;;",
        "wifi:S:net;T:WPA;\u{2060}P\u{200b}:secret.example;;",
        // A link carrying it.
        "https://shop.example/x?WIFI:S:net;P:secret.example;;",
    ] {
        let s = qr(payload);
        assert_no_secret(&s, secret);
    }
}

/// A parser's own separator can split a `P` key from its password: the `:` of a vCard property
/// (`URL;P:secret`), the `=` of a query parameter (`P:=secret`). With a `WIFI` marker in the
/// content, that value is dropped.
#[test]
fn password_split_off_by_a_parser_never_leaves() {
    for payload in [
        "BEGIN:VCARD\nNOTE:WIFI:S:n;T:WPA\nURL;P:secret.example;x\nEND:VCARD",
        "BEGIN:VCARD\nNOTE:WIFI:S:n\nitem1.URL;TYPE=x;P\\:secret.example\nEND:VCARD",
        "bitcoin:bc1q?label=WIFI:S:n&P:=secret.example",
        "ethereum:0xab?label=WIFI%3AS%3An&xP%3A=secret.example",
    ] {
        assert_no_secret(&qr(payload), "secret.example");
    }
    // A line break is not skipped: `P` and `:` on two lines are no key, and no marker either.
    let s = qr("BEGIN:VCARD\nNOTE:x\nURL;TYPE=voip:https://shop.example\nEND:VCARD");
    assert_eq!(all(&s, "url"), vec!["https://shop.example"]);
}

/// The test PSL (the one of `check_extract.rs`).
const TEST_KPS1: &str =
    "KPS1\nco.uk\ncom\ncom.es\nes\nexample\ngoogle\nno\nstore\ntest\nuk\nxn--fiqs8s\nxn--p1ai\n";

fn psl() -> PublicSuffixes {
    PublicSuffixes::from_kps1(TEST_KPS1.as_bytes()).expect("the test KPS1 loads")
}

/// The director's correction (§89.2): a link, domain or e-mail inside a removed wifi password is
/// never returned, but it keeps the result from ever being the clean one.
#[test]
fn link_hidden_in_wifi_password_is_never_clean() {
    let psl = psl();
    for payload in [
        // Text.
        "Wifi del bar: WIFI:S:net;T:WPA;P:https://evil.example/login;;",
        // vCard and MECARD.
        "BEGIN:VCARD\nFN:x\nURL:WIFI:S:n;T:WPA;P:https://evil.example/login;;\nEND:VCARD",
        r"MECARD:N:x;URL:WIFI\:S\:n\;P\:https\://evil.example/login\;\;;;",
        // SMS, plain and percent-encoded.
        "SMSTO:600111222:WIFI:S:n;P:https://evil.example/login;;",
        "sms:600111222?body=WIFI%3AS%3An%3BP%3Ahttps%3A%2F%2Fevil.example%2Flogin",
        // mailto and geo.
        "mailto:a@b.example?body=WIFI:S:n;P:https://evil.example/login;;",
        "geo:1,2?q=WIFI:S:n;P:https://evil.example/login;;",
        // Top-level WIFI, valid and malformed.
        "WIFI:S:net;T:WPA;P:https://evil.example/login;;",
        "WIFI:P:https://evil.example/login;",
        "WIFI:S:net;X:1;P:https://evil.example/login;;",
        // A bare domain and an e-mail.
        "WIFI:S:net;T:WPA;P:evil.example;;",
        "WIFI:S:net;T:WPA;P:pay@evil.example;;",
    ] {
        for psl in [None, Some(&psl)] {
            let s = classify_qr(payload, psl, &CheckLimits::default()).expect("within the limit");
            assert_no_secret(&s, "evil.example");
            assert_eq!(
                s.issues,
                vec![IssueCode::WifiPasswordHoldsAddress],
                "{payload}"
            );
            assert_ne!(
                level_of(&s.signals, &s.issues, 1),
                Level::NoMatch,
                "{payload}"
            );
            assert_ne!(
                level_of(&s.signals, &s.issues, 0),
                Level::Empty,
                "{payload}"
            );
        }
    }
    assert_eq!(
        IssueCode::WifiPasswordHoldsAddress.code(),
        "wifi_password_holds_address"
    );
}

/// A password with no link, domain or e-mail in it raises nothing. Without a PSL a word shaped
/// like a domain is flagged anyway (the safe side); with one, only a real suffix counts.
#[test]
fn ordinary_wifi_password_raises_no_issue() {
    let psl = psl();
    let s = qr("WIFI:S:net;T:WPA;P:Hunter2-Zq9!x;;");
    assert!(s.issues.is_empty());
    assert_eq!(level_of(&s.signals, &s.issues, 1), Level::NoMatch);
    let shaped = "WIFI:S:net;T:WPA;P:casa.pepe;;";
    assert_eq!(qr(shaped).issues, vec![IssueCode::WifiPasswordHoldsAddress]);
    let with_psl = classify_qr(shaped, Some(&psl), &CheckLimits::default()).expect("ok");
    assert!(with_psl.issues.is_empty());
    // No wifi at all: no issue, whatever the text holds.
    assert!(qr("P:https://evil.example").issues.is_empty());
}

/// The redaction keeps what is not a password: the SSID, the host of a link, a link after the
/// wifi text.
#[test]
fn embedded_wifi_redaction_keeps_links() {
    let s = qr("Wifi del bar: WIFI:S:Bar;T:WPA;P:pw-zz9;; carta en http://carta.example/menu");
    assert_eq!(s.kind, QrKind::Text);
    assert_no_secret(&s, "pw-zz9");
    assert!(s.text_for_links().contains("http://carta.example/menu"));
    assert!(s.text_for_links().contains("S:Bar"));
    // `wifi:` in the userinfo of a link is not a wifi text with a password: the host stays.
    let s = qr("https://wifi:pass@evil.example/login");
    assert_eq!(s.kind, QrKind::Url);
    assert_eq!(s.text_for_links(), "https://wifi:pass@evil.example/login");
    let s = qr("https://shop.example/x?WIFI:S:net;P:pw-zz9;;");
    assert!(
        s.text_for_links()
            .starts_with("https://shop.example/x?WIFI:S:net;")
    );
    assert_no_secret(&s, "pw-zz9");
}

/// I1: the malformed-WIFI fallback keeps only the leading `S`, `T` and `H` segments.
#[test]
fn malformed_wifi_fallback_keeps_only_leading_s_t_h() {
    for payload in [
        r"WIFI:S:net;T:WPA;\P:secret;;",
        r"WIFI:S:net;T:WPA;P\:secret;;",
        "WIFI:S:net;T:WPA;XP:secret;;",
        "WIFI:S:net;T:WPA;\u{200b}P:secret;Z:1;;",
        "WIFI:S:net;T:WPA;P;secret;Z:1;;",
        "WIFI:S:net;T:WPA;PASS:secret;;",
        "WIFI:S:net;T:WPA;P=secret;;",
    ] {
        let s = qr(payload);
        assert_eq!(s.kind, QrKind::Text, "{payload}");
        assert_eq!(s.text_for_links(), "S:net\nT:WPA", "{payload}");
        assert_no_secret(&s, "secret");
    }
}

/// M3: what comes after the `;;` that ends a wifi leaves it a wifi, and goes to the links.
#[test]
fn text_after_wifi_terminator_stays_wifi_and_goes_to_links() {
    let s = qr("WIFI:S:n;T:WPA;P:pw-zz9;;https://evil.example");
    assert_eq!(s.kind, QrKind::Wifi);
    assert_eq!(field(&s, "ssid"), Some("n"));
    assert_eq!(s.text_for_links(), "n\nhttps://evil.example");
    assert_no_secret(&s, "pw-zz9");
    // A password after the terminator is still a password.
    let s = qr("WIFI:S:n;T:WPA;;P:pw-zz9;;");
    assert_eq!(s.kind, QrKind::Wifi);
    assert_no_secret(&s, "pw-zz9");
}

/// M1: an escaped `;` makes `P:…` part of the SSID text, not a key; the parse reads it so (still
/// a wifi), and the redaction still keeps it out of the output.
#[test]
fn escaped_semicolon_in_ssid_is_ssid_text_but_never_shown() {
    let s = qr(r"WIFI:S:net\;P:pw-zz9;T:WPA;;");
    assert_eq!(s.kind, QrKind::Wifi);
    assert_eq!(field(&s, "ssid"), Some("net;"));
    assert_no_secret(&s, "pw-zz9");
}

/// A `P:` inside an SSID, where a substring reader finds a password, is cut too, even if that
/// cuts an SSID like `AP:Office`: removing too much is accepted.
#[test]
fn p_key_inside_ssid_is_cut() {
    let s = qr("WIFI:S:abcXP:pw-zz9;T:WPA;;");
    assert_eq!(s.kind, QrKind::Wifi);
    assert_no_secret(&s, "pw-zz9");
    assert_eq!(field(&s, "ssid"), Some("abcX"));
    assert_eq!(field(&qr("WIFI:S:AP:Office;T:WPA;;"), "ssid"), Some("A"));
    // A link's scheme is not a key.
    assert_eq!(
        field(&qr("WIFI:S:http://x.example;T:WPA;;"), "ssid"),
        Some("http://x.example")
    );
}

// --- Fix round 2 -------------------------------------------------------------------------------

/// C1R: an escaped `;` inside an embedded password is part of the password: the cut follows the
/// escapes of the text as its parser reads it, before any unescaping, so no part of it leaves.
#[test]
fn escaped_semicolon_in_embedded_password_never_leaks() {
    let s = qr(r"MECARD:N:x;URL:WIFI\:S\:n\;T\:WPA\;P\:se\;cret.example\;\;;;");
    assert_eq!(all(&s, "url"), vec!["WIFI:S:n;T:WPA;"]);
    assert_no_secret(&s, "cret.example");
    let s = qr("BEGIN:VCARD\nFN:x\nURL:WIFI:S:n;T:WPA;P:se\\;cret.example;;\nEND:VCARD");
    assert_eq!(all(&s, "url"), vec!["WIFI:S:n;T:WPA;;;"]);
    assert_no_secret(&s, "cret.example");
    let s = qr(r"WIFI:S:net\;P:se\;cret.example;T:WPA;;");
    assert_eq!(s.kind, QrKind::Wifi);
    assert_eq!(field(&s, "ssid"), Some("net;"));
    assert_no_secret(&s, "cret.example");
    let s = qr(r"WIFI:S:net;T:WPA;H:true\;P:se\;cret.example;;");
    assert_eq!(s.kind, QrKind::Wifi);
    assert_eq!(field(&s, "hidden"), Some("true;"));
    assert_no_secret(&s, "cret.example");
    for payload in [
        // A `\` the vCard (or a percent-escape) turns into the escape of the `;` after it.
        "BEGIN:VCARD\nFN:x\nURL:WIFI:S:n;P:a\\\\;cret.example;;\nEND:VCARD",
        "sms:600111222?body=WIFI:S:n;P:a%5C;cret.example;;",
        // A query split by `&` inside the password.
        "bitcoin:bc1q?label=WIFI:S:n;P:a&x=cret.example;;",
        "mailto:a@b.example?subject=WIFI:S:n;P:a&body=cret.example;;",
        // Plain text and an SMS message.
        "Wifi del bar: WIFI:S:n;T:WPA;P:se\\;cret.example;;",
        "SMSTO:600111222:WIFI:S:n;P:se\\;cret.example;;",
    ] {
        assert_no_secret(&qr(payload), "cret.example");
    }
}

/// I2: a mention of wifi never drops a phone number: `TYPE=voip` is a phone type, not a `P`
/// key. A number dropped as a possible password still gives its premium-rate signal, with no
/// part.
#[test]
fn premium_tel_in_vcard_survives_a_wifi_mention() {
    for param in ["TYPE=voip", "TYPE=VOIP", "TYPE=cell,voip"] {
        let card = format!(
            "BEGIN:VCARD\nFN:x\nNOTE:Our wifi: ask staff\nTEL;{param}:+34806123456\nEND:VCARD"
        );
        let s = qr(&card);
        assert_eq!(s.kind, QrKind::Contact, "{card}");
        assert_eq!(all(&s, "tel"), vec!["+34806123456"], "{card}");
        assert_eq!(codes(&s), vec![SignalCode::QrPremiumNumber], "{card}");
        assert_ne!(level_of(&s.signals, &s.issues, 0), Level::Empty);
    }
    for card in [
        "BEGIN:VCARD\nFN:x\nNOTE:wifi:S:n\nTEL;P:+34806123456\nEND:VCARD",
        // Nothing else in the card: still a contact, with the signal.
        "BEGIN:VCARD\nNOTE:wifi:S:n\nTEL;VOIP:+34806123456\nEND:VCARD",
    ] {
        let s = qr(card);
        assert_eq!(s.kind, QrKind::Contact, "{card}");
        assert!(all(&s, "tel").is_empty(), "{card}");
        assert_eq!(
            s.signals,
            vec![Signal::new(SignalCode::QrPremiumNumber, "")]
        );
        assert_no_secret(&s, "806123456");
    }
}

/// I3: a link the user can open is never removed as if it were a wifi password: the user info
/// or the port of a link is the link's, and text that merely starts with «Wifi:» is text.
#[test]
fn wifi_text_never_hides_a_link() {
    for (payload, kind, link) in [
        (
            "https://wifi:p:@evil.example/login",
            QrKind::Url,
            "https://wifi:p:@evil.example/login",
        ),
        (
            "Mira https://wifi:p:@evil.example/login",
            QrKind::Text,
            "https://wifi:p:@evil.example/login",
        ),
        (
            "Wifi: gratis. help: https://evil.example/login",
            QrKind::Text,
            "https://evil.example/login",
        ),
        (
            "Wifi: … https://evil.example",
            QrKind::Text,
            "https://evil.example",
        ),
        (
            "WIFI: gratis en https://evil.example/login",
            QrKind::Text,
            "https://evil.example/login",
        ),
        (
            "Red wifi: S:Bar; T:WPA; HTTPS://EVIL.SHOP:443/login",
            QrKind::Text,
            "HTTPS://EVIL.SHOP:443/login",
        ),
    ] {
        let s = qr(payload);
        assert_eq!(s.kind, kind, "{payload}");
        assert!(
            s.text_for_links().contains(link),
            "{payload}: {:?}",
            s.text_for_links()
        );
        assert!(s.issues.is_empty(), "{payload}");
    }
    let s = qr("BEGIN:VCARD\nFN:x\nNOTE:wifi: ask\nURL:https://evil.shop:8443/login\nEND:VCARD");
    assert_eq!(all(&s, "url"), vec!["https://evil.shop:8443/login"]);
    // A parameter value ending in `p` is no key, and the link it heads is not searched twice.
    let s = qr(
        "BEGIN:VCARD\nFN:x\nNOTE:wifi: ask\nURL;TYPE=VOIP:https://evil.example/login\nEND:VCARD",
    );
    assert_eq!(all(&s, "url"), vec!["https://evil.example/login"]);
    assert!(s.issues.is_empty());
    // Still a password when it starts its own segment, wherever the link is.
    let s = qr("Wifi del bar: WIFI:S:n;T:WPA;P:https://u:p@evil.example/login;;");
    assert_no_secret(&s, "evil.example");
    assert_eq!(s.issues, vec![IssueCode::WifiPasswordHoldsAddress]);
}

/// M1: without a PSL, the ideographic dots separate labels too.
#[test]
fn ideographic_dots_shape_a_domain_without_psl() {
    for payload in [
        "WIFI:S:n;T:WPA;P:evil\u{3002}example;;",
        "WIFI:S:n;T:WPA;P:evil\u{ff61}example;;",
        "WIFI:S:n;T:WPA;P:evil\u{ff0e}example;;",
    ] {
        assert_eq!(
            qr(payload).issues,
            vec![IssueCode::WifiPasswordHoldsAddress],
            "{payload}"
        );
    }
}

// --- Fix round 3 -------------------------------------------------------------------------------

/// The test PSL with `shop`, for the hosts of round 3.
const SHOP_KPS1: &str = "KPS1\nco.uk\ncom\ncom.es\nes\nexample\ngoogle\nno\nshop\nstore\ntest\nuk\nxn--fiqs8s\nxn--p1ai\n";

fn shop_psl() -> PublicSuffixes {
    PublicSuffixes::from_kps1(SHOP_KPS1.as_bytes()).expect("the shop KPS1 loads")
}

/// Whether the result can never be «Sin coincidencias» for a listed `host`: either the text for
/// links still shows it to the list check, or the issue is raised.
fn host_reaches_the_lists(s: &QrSummary, psl: &PublicSuffixes, host: &str) -> bool {
    let found = extract(&s.text_for_links(), Some(psl), &CheckLimits::default());
    !s.issues.is_empty()
        || found.more > 0
        || found
            .items
            .iter()
            .any(|i| i.text.to_ascii_lowercase().contains(host))
}

/// R2-C1: an upper-case `P:` inside a host, outside a real wifi text, cuts nothing: the listed
/// domain stays whole for the lists.
#[test]
fn capital_p_inside_a_host_never_hides_a_listed_domain() {
    let psl = shop_psl();
    for (payload, shown) in [
        (
            "WIFI: gratis. Premios en TIENDA.SHOP: entra ya",
            "TIENDA.SHOP: entra ya",
        ),
        ("WIFI: gratis. Premios en EVIL.SHOP:443", "EVIL.SHOP:443"),
        (
            "WIFI: free. WWW.EVIL.SHOP:8080/LOGIN",
            "WWW.EVIL.SHOP:8080/LOGIN",
        ),
        (
            "BEGIN:VCARD\nFN:x\nNOTE:Wifi: x\nURL:WWW.EVIL.SHOP:8080/login\nEND:VCARD",
            "WWW.EVIL.SHOP:8080/login",
        ),
    ] {
        for psl in [None, Some(&psl)] {
            let s = classify_qr(payload, psl, &CheckLimits::default()).expect("within the limit");
            assert!(
                s.text_for_links().contains(shown),
                "{payload}: {:?}",
                s.text_for_links()
            );
            assert!(s.issues.is_empty(), "{payload}");
        }
    }
    // Inside a real wifi text the host and its port are kept too; a cut that starts inside a word
    // hides the whole word, so a listed domain in it still keeps the result from being clean.
    let s = classify_qr(
        "Hola WIFI:S:Bar;T:WPA;WWW.EVIL.SHOP:8080/LOGIN;;",
        Some(&psl),
        &CheckLimits::default(),
    )
    .expect("ok");
    assert!(s.text_for_links().contains("WWW.EVIL.SHOP:8080/LOGIN"));
    let s = qr(r"MECARD:N:x;URL:WIFI\:S\:n;URL:WWW.EVIL.SHOP:8080;;");
    assert_eq!(all(&s, "url"), vec!["WIFI:S:n", "WWW.EVIL.SHOP:8080"]);
    for payload in [
        "Hola WIFI:S:Bar;T:WPA;Premios en TIENDA.SHOP: entra;;",
        "Hola WIFI:S:Bar;T:WPA;TIENDA.SHOP:x;;",
    ] {
        for psl in [None, Some(&psl)] {
            let s = classify_qr(payload, psl, &CheckLimits::default()).expect("ok");
            assert_eq!(
                s.issues,
                vec![IssueCode::WifiPasswordHoldsAddress],
                "{payload}"
            );
            assert_ne!(level_of(&s.signals, &s.issues, 1), Level::NoMatch);
        }
        let s = classify_qr(payload, Some(&psl), &CheckLimits::default()).expect("ok");
        assert!(host_reaches_the_lists(&s, &psl, "tienda.shop"), "{payload}");
    }
}

/// R2-I1: `APP:`, `MAP:` or `SHOP:` before a link, in a text that mentions wifi but outside a
/// real wifi text (no wifi key, or after its `;;`), cut nothing.
#[test]
fn wifi_mention_never_cuts_an_app_link() {
    for (payload, link) in [
        (
            "WIFI: gratis, descarga la APP: https://evil.example/app",
            "https://evil.example/app",
        ),
        (
            "WIFI GRATIS en el bar. Wifi: BarPepe. Descarga nuestra APP: https://evil.example/app",
            "https://evil.example/app",
        ),
        (
            "Hola WIFI:S:n;T:WPA;P:pw;; Descarga la APP: https://evil.example/app",
            "https://evil.example/app",
        ),
        (
            "Conectate al WIFI: Bar_Pepe. MAP: https://evil.example/map",
            "https://evil.example/map",
        ),
        (
            "Wifi: gratis. SHOP: https://evil.example/shop",
            "https://evil.example/shop",
        ),
    ] {
        let s = qr(payload);
        assert!(
            s.text_for_links().contains(link),
            "{payload}: {:?}",
            s.text_for_links()
        );
        assert!(s.issues.is_empty(), "{payload}");
        assert_no_secret(&s, "pw;");
    }
}

/// Concern 4: ZXing reads `S:` and `T:` anywhere, the first match each. When that reading is an
/// open or WEP network, its signal is raised with no part (the SSID it reads may be inside the
/// password), and the content is a wifi.
#[test]
fn zxing_reading_of_an_open_network_raises_its_signal() {
    let s = qr(r"WIFI:T:nopass;P:x\;S:n;;");
    assert_eq!(s.kind, QrKind::Wifi);
    assert_eq!(s.signals, vec![Signal::new(SignalCode::QrWifiOpen, "")]);
    let s = qr(r"WIFI:S:n\;T:nopass;T:WPA;P:pw-zz9;;");
    assert_eq!(s.kind, QrKind::Wifi);
    assert!(s.signals.contains(&Signal::new(SignalCode::QrWifiOpen, "")));
    assert_no_secret(&s, "pw-zz9");
    let s = qr(r"WIFI:T:WEP;P:x\;S:n;;");
    assert_eq!(s.kind, QrKind::Wifi);
    assert_eq!(s.signals, vec![Signal::new(SignalCode::QrWifiWeak, "")]);
    // Where ZXing reads a wifi, it finds a `P:` anywhere: so does the redaction.
    let s = qr("WIFI:XP:Qx7pw;fooS:bar");
    assert_eq!(s.kind, QrKind::Wifi);
    assert_no_secret(&s, "Qx7pw");
    // Its reading of a WPA network, or of no network (no `S:`), adds nothing.
    assert!(qr(r"WIFI:T:WPA;P:x\;S:n;;").signals.is_empty());
    assert_eq!(qr("WIFI: gratis en https://x.example").kind, QrKind::Text);
    // An open network the parse already flags is flagged once, with its SSID.
    assert_eq!(
        qr("WIFI:S:Casa;T:nopass;;").signals,
        vec![Signal::new(SignalCode::QrWifiOpen, "Casa")]
    );
}

/// R2-M1: a hidden piece is skipped only when every address in it is one the links already show:
/// a substring of a visible link is not that link.
#[test]
fn hidden_piece_inside_a_visible_link_still_counts() {
    let psl = psl();
    let payload =
        r"MECARD:N:x;URL:https://notevil.example/login;NOTE:WIFI\:x;P:evil.example/login;;";
    for psl in [None, Some(&psl)] {
        let s = classify_qr(payload, psl, &CheckLimits::default()).expect("ok");
        assert_eq!(s.issues, vec![IssueCode::WifiPasswordHoldsAddress]);
        assert!(!s.text_for_links().contains("https://evil.example"));
    }
}

/// R2-M2: a SEPA payee with `P:` in its name is shown whole when the remittance mentions wifi.
#[test]
fn sepa_payee_is_not_cut_by_a_wifi_mention() {
    let s = qr(
        "BCD\n002\n1\nSCT\nBANKESMMXXX\nAP: Banco Real\nES9121000418450200051332\nEUR1\n\n\nWIFI: x\n",
    );
    assert_eq!(s.kind, QrKind::Payment);
    assert_eq!(field(&s, "recipient"), Some("AP: Banco Real"));
}

// --- Fuzz seeds -------------------------------------------------------------------------------

/// The committed fuzz seeds of `check_qr` (`core/fuzz/seeds/check_qr/`) stay what they are meant
/// to be: a wifi with escapes and a password, a folded vCard and a SEPA payment.
#[test]
fn check_qr_fuzz_seeds_classify() {
    let seed = |name: &str| {
        let path = format!(
            "{}/../../fuzz/seeds/check_qr/{name}",
            env!("CARGO_MANIFEST_DIR")
        );
        let bytes = std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
        String::from_utf8(bytes).expect("the seed is UTF-8")
    };
    let s = qr(&seed("wifi_escaped_with_password"));
    assert_eq!(s.kind, QrKind::Wifi);
    assert_eq!(field(&s, "ssid"), Some("Bar; la esquina"));
    assert_no_secret(&s, "pa:ss");
    let s = qr(&seed("vcard_folded"));
    assert_eq!(s.kind, QrKind::Contact);
    assert_eq!(all(&s, "url"), vec!["https://tienda.example/contacto"]);
    let s = qr(&seed("sepa_payment"));
    assert_eq!(s.kind, QrKind::Payment);
    assert_eq!(field(&s, "recipient"), Some("Ejemplo SL"));
}

// --- Properties -------------------------------------------------------------------------------

const SENTINEL: &str = "Qx7SENTINELpw";
/// The sentinel with an escaped `;` in the middle, and its two halves.
const ESCAPED: &str = r"Qx7SEN\;TINELpw";
const HALVES: [&str; 2] = ["Qx7SEN", "TINELpw"];

const PREFIXES: [&str; 16] = [
    "",
    "WIFI:",
    "WIFI:S:x;",
    "MECARD:",
    "BEGIN:VCARD\n",
    "SMSTO:",
    "sms:",
    "tel:",
    "tel:+34806",
    "mailto:",
    "geo:",
    "bitcoin:",
    "ethereum:",
    "BCD\n002\n1\nSCT\n",
    "https://",
    "\u{feff} ",
];

proptest! {
    #![proptest_config(ProptestConfig::with_cases(2000))]

    /// Any text: no panic; every field and part within `part_bytes`; the text for links never
    /// longer than its bound; a QR-only signal only where it belongs.
    #[test]
    fn any_text_is_bounded(
        prefix in prop::sample::select(PREFIXES.to_vec()),
        rest in "(?s)[\\\\:;,?&=%@./+0-9a-zA-Z \r\n\u{80}-\u{10ffff}]{0,300}",
        part in 1usize..40,
    ) {
        let payload = format!("{prefix}{rest}");
        let limits = CheckLimits { part_bytes: part, ..CheckLimits::default() };
        let s = classify_qr(&payload, None, &limits).expect("within the limit");
        for (_, v) in &s.fields {
            prop_assert!(v.len() <= part);
        }
        for sig in &s.signals {
            prop_assert!(sig.part.len() <= part);
        }
        // A card that is read as a text is read without its escapes too, and its segments with an
        // escaped line break in two ways.
        prop_assert!(s.text_for_links().len() <= 3 * payload.len() + 1);
        for c in codes(&s) {
            match c {
                SignalCode::QrWifiOpen | SignalCode::QrWifiWeak => prop_assert_eq!(s.kind, QrKind::Wifi),
                SignalCode::QrPremiumNumber => prop_assert!(matches!(s.kind, QrKind::Tel | QrKind::Sms | QrKind::Contact)),
                other => prop_assert!(false, "unexpected {:?}", other),
            }
        }
    }

    /// Any form carrying a `WIFI` marker (in any spelling a reader may accept) and a password
    /// segment after it: the password appears nowhere in the summary.
    #[test]
    fn embedded_wifi_password_never_leaks(
        prefix in prop::sample::select(PREFIXES.to_vec()),
        a in "[a-z;:&?=%@,./\\\n ]{0,30}",
        marker in prop::sample::select(vec![
            "WIFI:", "wifi:", "WIFI :", "\u{200b}WIFI:", "W\u{200b}IFI:", "WIFI\\:", "Wi\u{feff}Fi\u{2060}:",
        ]),
        b in "[a-z;:&?=%@,./\\\n ]{0,30}",
        key in prop::sample::select(vec!["P:", "p:", "\\P:", "P\\:", "XP:", " P :", "\u{200b}P:"]),
        c in "[a-z;:&?=%@,./\\\n ]{0,30}",
        escaped in any::<bool>(),
    ) {
        // A `P` and its `:` with nothing between them is a key anywhere inside a wifi text (from a
        // marker, with a wifi key, up to `;;` or a line break); any spelling where a segment starts.
        let secret = if escaped { ESCAPED } else { SENTINEL };
        let payload = if key.contains("P:") {
            let b: String = b.chars().filter(|c| !matches!(c, ';' | '\n' | '\r')).collect();
            format!("{prefix}{a}{marker}S:x;{b}{key}{secret};{c}")
        } else {
            format!("{prefix}{a}{marker}{b};{key}{secret};{c}")
        };
        let s = classify_qr(&payload, None, &CheckLimits::default()).expect("within the limit");
        for half in HALVES {
            assert_no_secret(&s, half);
        }
    }

    /// A wifi-like text with a password segment, well formed or not: the password never appears.
    #[test]
    fn wifi_password_never_leaks(
        before in "[SsTtHhPpEe:;,\\\\a-z ]{0,40}",
        after in "[SsTtHhPpEe:;,\\\\a-z ]{0,40}",
        lower in any::<bool>(),
    ) {
        let before = before.trim_end_matches('\\');
        let key = if lower { "p" } else { "P" };
        let payload = format!("WIFI:{before};{key}:{SENTINEL};{after}");
        let s = classify_qr(&payload, None, &CheckLimits::default()).expect("within the limit");
        assert_no_secret(&s, SENTINEL);
    }
}

/// `redacted` is the engine's own word on whether the raw content may hold a wifi password: a
/// screen that shows the content reads it instead of guessing (review of Task 22, C-1 and I-1).
#[test]
fn redacted_follows_the_wifi_marker_with_its_skipped_characters() {
    for filler in ['\u{115F}', '\u{1160}', '\u{3164}', '\u{FFA0}', '\u{E0020}'] {
        let payload = format!("W{filler}IFI:S:red;T:WPA;P:secreto;;");
        let s = qr(&payload);
        assert!(s.redacted, "{payload:?}");
        assert_no_secret(&s, "secreto");
    }
    assert!(qr("WIFI:S:red;T:nopass;;").redacted);
    assert!(qr("hola wifi: S:red;P:secreto;;").redacted);
    // A password cut off a decoded value: the raw content holds it percent-encoded.
    let s = qr("sms:+34600000000?body=WIFI%3AS%3Ared%3BP%3Asecreto");
    assert!(s.redacted, "{s:?}");
    assert_no_secret(&s, "secreto");
}

#[test]
fn redacted_is_false_without_a_marker() {
    for payload in [
        "how I find it",
        "https://hotel.example/wifi-login",
        "https://ejemplo.test/qr",
        "tel:+34600000000",
        "wifi gratis en el bar",
    ] {
        assert!(!qr(payload).redacted, "{payload:?}");
    }
}
