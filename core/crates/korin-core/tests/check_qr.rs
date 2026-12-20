// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
//! The content of a QR code once read (`check::qr`): what it is, the fields worth showing, the
//! signals of an open or weak wifi and of a Spanish premium-rate number, and the text whose links
//! the checker analyzes. The wifi password is never returned; anything malformed is `Text`.

use korin_core::check::{CheckLimits, QrError, QrKind, QrSummary, Signal, SignalCode, classify_qr};
use proptest::prelude::*;

fn qr(payload: &str) -> QrSummary {
    classify_qr(payload, &CheckLimits::default()).expect("within the limit")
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
    assert!(!s.text_for_links.contains(secret));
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
    assert!(s.text_for_links.contains("https://shop.example/oferta"));
    assert!(s.text_for_links.contains("ana@correo.example"));
    // Only the name, phones, e-mails and URLs: the note is not a field.
    assert!(!format!("{s:?}").contains("llama ya"));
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
    assert_eq!(classify_qr(&at, &limits).map(|s| s.kind), Ok(QrKind::Text));
    let over = "a".repeat(4097);
    assert_eq!(classify_qr(&over, &limits), Err(QrError::TooLarge));
    // Even when the rest would be a wifi with a password, the error says nothing of it.
    let wifi = format!("WIFI:S:x;P:{};;", "s".repeat(4096));
    let err = classify_qr(&wifi, &limits).unwrap_err();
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
    assert_eq!(s.text_for_links, text);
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
    assert_eq!(s.text_for_links, "Casa");
}

#[test]
fn wifi_eap_keys_are_ignored() {
    let s = qr("WIFI:T:WPA2-EAP;S:Uni;E:PEAP;PH2:MSCHAPV2;A:anon;I:alumno;P:pw-eap-1;;");
    assert_eq!(s.kind, QrKind::Wifi);
    assert_eq!(
        s.fields.iter().map(|(k, _)| *k).collect::<Vec<_>>(),
        vec!["ssid", "security"]
    );
    assert_no_secret(&s, "pw-eap-1");
}

#[test]
fn wifi_without_ssid_is_text_without_password() {
    let s = qr("WIFI:P:secret;");
    assert_eq!(s.kind, QrKind::Text);
    assert_no_secret(&s, "secret");
    let s = qr("WIFI:T:WPA;P:Sup3rSecret;;");
    assert_eq!(s.kind, QrKind::Text);
    assert_no_secret(&s, "Sup3rSecret");
    assert!(s.text_for_links.contains("WPA"));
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
        assert_eq!(s.kind, QrKind::Text, "{payload}");
        assert_no_secret(&s, secret);
    }
}

#[test]
fn malformed_wifi_keeps_what_comes_before_the_password() {
    let s = qr("WIFI:S:visit login.example;garbage;P:pw;S:later.example;;");
    assert_eq!(s.kind, QrKind::Text);
    assert!(s.text_for_links.contains("login.example"));
    // After the password nothing is kept: it may be part of the password.
    assert!(!s.text_for_links.contains("later.example"));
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
    assert!(s.text_for_links.contains("https://premio.example"));

    let s = qr("sms:905123456,+34600111222?body=Vota%20ya%20en%20vota.example");
    assert_eq!(s.kind, QrKind::Sms);
    assert_eq!(all(&s, "number"), vec!["905123456", "+34600111222"]);
    assert_eq!(field(&s, "message"), Some("Vota ya en vota.example"));
    assert_eq!(codes(&s), vec![SignalCode::QrPremiumNumber]);
    assert!(s.text_for_links.contains("vota.example"));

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
        assert_eq!(s.text_for_links, payload);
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
    assert!(s.text_for_links.contains("shop.example"));
    assert!(s.text_for_links.contains("ana@correo.example"));
    assert!(!s.text_for_links.contains("600112233"));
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
        assert_eq!(s.text_for_links, payload);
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
    assert!(s.text_for_links.contains("https://s19.example"));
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
    assert!(s.text_for_links.contains("soporte@banco.example"));
    assert!(s.text_for_links.contains("https://banco.example.test/"));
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
    assert!(s.text_for_links.contains("https://pay.example/i"));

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
    assert_eq!(s.text_for_links, "HTTPS://banco.example.test/login");
    assert_eq!(qr("http://a.example").kind, QrKind::Url);
    // A link followed by more text is a text with a link in it.
    let t = "https://a.example y más";
    assert_eq!(qr(t).kind, QrKind::Text);
    assert_eq!(qr(t).text_for_links, t);
    assert_eq!(qr("www.a.example").kind, QrKind::Text);
}

// --- Bounds -----------------------------------------------------------------------------------

#[test]
fn fields_and_parts_are_cut_to_part_bytes() {
    let limits = CheckLimits {
        part_bytes: 5,
        ..CheckLimits::default()
    };
    let s = classify_qr("WIFI:S:ñññññ;T:nopass;;", &limits).expect("within the limit");
    assert_eq!(field(&s, "ssid"), Some("ññ"));
    assert_eq!(s.signals[0].part, "ññ");
    let s = classify_qr("tel:+34806123456", &limits).expect("within the limit");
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
    /// longer than the content; a QR-only signal only where it belongs.
    #[test]
    fn any_text_is_bounded(
        prefix in prop::sample::select(PREFIXES.to_vec()),
        rest in "(?s)[\\\\:;,?&=%@./+0-9a-zA-Z \r\n\u{80}-\u{10ffff}]{0,300}",
        part in 1usize..40,
    ) {
        let payload = format!("{prefix}{rest}");
        let limits = CheckLimits { part_bytes: part, ..CheckLimits::default() };
        let s = classify_qr(&payload, &limits).expect("within the limit");
        for (_, v) in &s.fields {
            prop_assert!(v.len() <= part);
        }
        for sig in &s.signals {
            prop_assert!(sig.part.len() <= part);
        }
        prop_assert!(s.text_for_links.len() <= payload.len());
        for c in codes(&s) {
            match c {
                SignalCode::QrWifiOpen | SignalCode::QrWifiWeak => prop_assert_eq!(s.kind, QrKind::Wifi),
                SignalCode::QrPremiumNumber => prop_assert!(matches!(s.kind, QrKind::Tel | QrKind::Sms | QrKind::Contact)),
                other => prop_assert!(false, "unexpected {:?}", other),
            }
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
        let s = classify_qr(&payload, &CheckLimits::default()).expect("within the limit");
        assert_no_secret(&s, SENTINEL);
    }
}
