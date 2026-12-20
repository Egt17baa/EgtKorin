// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
#![no_main]
//! The checker bridge (`korin_jni::api::check_open`, `check_text`, `check_qr`, `check_close`: the
//! JNI-free layer behind `nativeCheck*`) and `decode_java_utf8` on arbitrary input. Nothing
//! panics; a config either opens a context (closed again at once) or fails with a documented
//! message and kind; a check of a text or QR content within the caps always gives a report: valid
//! JSON of version 1, at most 256 KiB, `complete` only when it has no issue. The context of the
//! checks is opened once with a phishing list, a shortener list and a PSL.
use std::sync::OnceLock;

use korin_core::filter::{DomainSet, MatchKind};
use korin_jni::api::{
    ApiError, ErrorKind, check_close, check_open, check_qr, check_text, decode_java_utf8,
};
use libfuzzer_sys::fuzz_target;
use serde_json::Value;

struct Fixture {
    check: i64,
}

fn kfl(name: &str) -> Vec<u8> {
    DomainSet::build_with_key([9; 16], [(name.to_string(), MatchKind::Suffix)])
        .to_bytes()
        .expect("kfl")
}

fn fixture() -> &'static Fixture {
    static F: OnceLock<Fixture> = OnceLock::new();
    F.get_or_init(|| {
        let dir = std::env::temp_dir().join(format!("korin-fuzz-jni-check-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let write = |file: &str, bytes: &[u8]| {
            let p = dir.join(file);
            std::fs::write(&p, bytes).expect("write");
            p.to_str().expect("utf-8 temp path").to_string()
        };
        let config = serde_json::json!({
            "lists": {
                "phishing": write("phishing.kfl", &kfl("phish.test")),
                "malware": null,
                "shorteners": write("shorteners.kfl", &kfl("bit.ly")),
                "hosting": null,
                "psl": write("psl.kps", b"KPS1\nco.uk\ncom\ntest\nuk\n"),
            },
            "brands": r#"{"version":1,"brands":[{"id":"ejemplo","tokens":["ejemplo"],"domains":["ejemplo.test"]}]}"#,
            "params": "utm_*\nfbclid\n",
            "allow": [{"domain": "permitido.test", "categories": ["phishing"]}],
            "never_block": ["dns.test"],
        });
        let check = check_open(&config.to_string()).expect("open");
        Fixture { check }
    })
}

fn config_err(e: &ApiError) {
    let m = e.message.as_str();
    let expected = match m {
        "configJson larger than 1 MiB"
        | "invalid check config: allow has more than 10000 entries"
        | "invalid check config: never_block has more than 10000 entries" => ErrorKind::Limit,
        _ if m.starts_with("invalid check config: ") => ErrorKind::Content,
        _ => panic!("undocumented error {e:?}"),
    };
    assert_eq!(e.kind, expected, "{e:?}");
    assert!(m.len() <= 1024, "unbounded error message");
}

fn report(json: &str) {
    assert!(json.len() <= 256 * 1024, "report over 256 KiB");
    let v: Value = serde_json::from_str(json).expect("report is JSON");
    assert_eq!(v["version"], 1);
    let issues = |v: &Value| v["issues"].as_array().expect("issues").is_empty();
    let items = v["items"].as_array().expect("items");
    let clean = issues(&v) && items.iter().all(issues) && v["more"] == 0;
    assert_eq!(v["complete"].as_bool(), Some(clean), "{v}");
}

/// A check gives a report within the cap, and the cap's `limit` error over it.
fn checked(out: Result<String, ApiError>, text: &str, cap: usize, too_long: &str) {
    match out {
        Ok(json) if text.len() <= cap => report(&json),
        Err(e) if text.len() > cap => {
            assert_eq!((e.kind, e.message.as_str()), (ErrorKind::Limit, too_long));
        }
        other => panic!("{} bytes: {other:?}", text.len()),
    }
}

// Input layout: mode: u8 | rest. Mode % 4: 0 a config, 1 a text, 2 a QR content (each as UTF-8),
// 3 the bytes of a Java string for `decode_java_utf8`.
fuzz_target!(|data: &[u8]| {
    let [mode, rest @ ..] = data else {
        return;
    };
    if mode % 4 == 3 {
        let decoded = decode_java_utf8(rest);
        if let Ok(s) = std::str::from_utf8(rest) {
            assert_eq!(decoded.as_deref(), Some(s));
        }
        return;
    }
    let Ok(text) = std::str::from_utf8(rest) else {
        return;
    };
    let f = fixture();
    match mode % 4 {
        0 => match check_open(text) {
            Ok(id) => check_close(id).expect("close"),
            Err(e) => config_err(&e),
        },
        1 => checked(
            check_text(f.check, text, 3000),
            text,
            65_536,
            "text longer than 64 KiB",
        ),
        _ => checked(
            check_qr(f.check, text, 3000),
            text,
            4096,
            "QR content longer than 4 KiB",
        ),
    }
});
