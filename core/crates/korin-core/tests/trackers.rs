// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
use korin_core::scan::{DexTypes, TrackerDb, TrackerDbError, dex_type_names, dex_types};
use proptest::prelude::*;

#[path = "support/dex.rs"]
mod dex_support;
use dex_support::*;

const NAMES: [&str; 3] = [
    "Lcom/appsflyer/AppsFlyerLib;",
    "Lcom/example/Main;",
    "Ljava/lang/Object;",
];

fn db() -> TrackerDb {
    TrackerDb::from_json(include_str!("../../../../data/trackers.json")).expect("bundled db")
}

fn s(v: &[&str]) -> Vec<String> {
    v.iter().map(|x| x.to_string()).collect()
}

#[test]
fn reads_three_descriptors() {
    let dex = build_dex(&NAMES);
    assert_eq!(dex_type_names(&dex), Some(s(&NAMES)));
}

#[test]
fn detects_appsflyer() {
    let names = dex_type_names(&build_dex(&NAMES)).unwrap();
    assert_eq!(db().detect(&names), vec!["appsflyer".to_string()]);
}

#[test]
fn facebook_app_events_is_not_audience_network() {
    // App Events ships in facebook-core, which Login and Share also pull in.
    let n = s(&["Lcom/facebook/appevents/AppEventsLogger;"]);
    assert_eq!(db().detect(&n), vec!["facebook-app-events".to_string()]);
    let n = s(&["Lcom/facebook/ads/AdView;"]);
    assert_eq!(db().detect(&n), vec!["facebook".to_string()]);
    assert!(
        db().detect(&s(&["Lcom/facebook/login/LoginManager;"]))
            .is_empty()
    );
}

#[test]
fn advertising_id_client_is_not_admob() {
    // play-services-ads-identifier, which attribution SDKs ask for, is not AdMob.
    let n = s(&["Lcom/google/android/gms/ads/identifier/AdvertisingIdClient;"]);
    assert!(db().detect(&n).is_empty());
    let n = s(&["Lcom/google/android/gms/ads/initialization/InitializationStatus;"]);
    assert_eq!(db().detect(&n), vec!["admob".to_string()]);
}

#[test]
fn vungle_current_and_legacy_packages() {
    for n in ["Lcom/vungle/ads/VungleAds;", "Lcom/vungle/warren/Vungle;"] {
        assert_eq!(db().detect(&s(&[n])), vec!["vungle".to_string()], "{n}");
    }
}

#[test]
fn mixed_observability_suites_are_not_listed() {
    // Opinion condition 7: doubtful category, so omitted.
    let n = s(&[
        "Lcom/datadog/android/Datadog;",
        "Lcom/newrelic/agent/android/NewRelic;",
    ]);
    assert!(db().detect(&n).is_empty());
}

#[test]
fn near_miss_not_detected() {
    assert!(db().detect(&s(&["Lcom/appsflyerx/Foo;"])).is_empty());
}

#[test]
fn detect_sorted_and_unique() {
    let n = s(&[
        "Lio/sentry/A;",
        "Lcom/appsflyer/B;",
        "Lio/sentry/C;",
        "Lcom/adjust/sdk/D;",
    ]);
    assert_eq!(db().detect(&n), s(&["adjust", "appsflyer", "sentry"]));
}

/// The 11 original signatures; their ids never change.
const ORIGINAL_IDS: [&str; 11] = [
    "admob",
    "firebase-analytics",
    "facebook",
    "appsflyer",
    "adjust",
    "unity-ads",
    "applovin",
    "branch",
    "onesignal",
    "sentry",
    "mixpanel",
];

/// Every prefix of the bundled file, with the id that owns it.
fn bundled_prefixes() -> Vec<(String, String)> {
    let doc: serde_json::Value =
        serde_json::from_str(include_str!("../../../../data/trackers.json")).expect("json");
    let mut out = Vec::new();
    for t in doc["trackers"].as_array().expect("trackers") {
        let id = t["id"].as_str().expect("id").to_string();
        for p in t["prefixes"].as_array().expect("prefixes") {
            out.push((id.clone(), p.as_str().expect("prefix").to_string()));
        }
    }
    out
}

#[test]
fn bundled_db_has_60_to_100_signatures() {
    let ids: std::collections::BTreeSet<String> =
        bundled_prefixes().into_iter().map(|(id, _)| id).collect();
    assert!((60..=100).contains(&ids.len()), "{} signatures", ids.len());
    for id in ORIGINAL_IDS {
        assert!(ids.contains(id), "original id {id} missing");
    }
    let all = [
        "Lcom/google/android/gms/ads/initialization/X;",
        "Lcom/google/firebase/analytics/X;",
        "Lcom/facebook/ads/X;",
        "Lcom/appsflyer/X;",
        "Lcom/adjust/sdk/X;",
        "Lcom/unity3d/ads/X;",
        "Lcom/applovin/X;",
        "Lio/branch/X;",
        "Lcom/onesignal/X;",
        "Lio/sentry/X;",
        "Lcom/mixpanel/X;",
    ];
    let mut want = s(&ORIGINAL_IDS);
    want.sort();
    assert_eq!(db().detect(&s(&all)), want);
}

#[test]
fn no_prefix_is_shorter_than_two_segments() {
    for (id, p) in bundled_prefixes() {
        let segs = p[1..p.len() - 1]
            .split('/')
            .filter(|x| !x.is_empty())
            .count();
        assert!(segs >= 2, "{id}: {p}");
    }
}

#[test]
fn no_prefix_covers_platform_namespaces() {
    const PLATFORM: [&str; 5] = [
        "Landroid/",
        "Landroidx/",
        "Ljava/",
        "Lkotlin/",
        "Lcom/google/android/gms/common/",
    ];
    for (id, p) in bundled_prefixes() {
        for ns in PLATFORM {
            // Neither inside a platform namespace nor covering it.
            assert!(
                !p.starts_with(ns) && !ns.starts_with(p.as_str()),
                "{id}: {p} vs {ns}"
            );
        }
    }
}

#[test]
fn no_prefix_shadows_another_trackers_prefix() {
    let all = bundled_prefixes();
    for (a_id, a) in &all {
        for (b_id, b) in &all {
            if a_id != b_id {
                assert!(
                    !b.starts_with(a.as_str()),
                    "{a_id}: {a} shadows {b_id}: {b}"
                );
            }
        }
    }
}

#[test]
fn bad_version_is_none() {
    let mut d = build_dex(&NAMES);
    d[..8].copy_from_slice(b"dex\n099\0");
    assert_eq!(dex_type_names(&d), None);
    d[..8].copy_from_slice(b"dex\n042\0");
    assert_eq!(dex_type_names(&d), None);
    d[..8].copy_from_slice(b"dex\n035\0");
    assert!(dex_type_names(&d).is_some());
    d[..8].copy_from_slice(b"dex\n04x\0");
    assert_eq!(dex_type_names(&d), None);
}

#[test]
fn bad_header_fields_are_none() {
    let mut d = build_dex(&NAMES);
    put_u32(&mut d, 0x24, 0x71);
    assert_eq!(dex_type_names(&d), None);
    let mut d = build_dex(&NAMES);
    put_u32(&mut d, 0x28, 0x7856_3412);
    assert_eq!(dex_type_names(&d), None);
}

#[test]
fn file_size_beyond_buffer_is_none() {
    let mut d = build_dex(&NAMES);
    let len = d.len() as u32 + 1;
    put_u32(&mut d, FILE_SIZE, len);
    assert_eq!(dex_type_names(&d), None);
}

#[test]
fn string_ids_out_of_range_is_none() {
    let mut d = build_dex(&NAMES);
    put_u32(&mut d, STRING_IDS_OFF, u32::MAX);
    assert_eq!(dex_type_names(&d), None);
    let mut d = build_dex(&NAMES);
    put_u32(&mut d, STRING_IDS_SIZE, 0x3FFF_FFFF);
    assert_eq!(dex_type_names(&d), None);
}

#[test]
fn type_ids_limits() {
    let mut d = build_dex(&NAMES);
    put_u32(&mut d, TYPE_IDS_SIZE, 70000);
    assert_eq!(dex_type_names(&d), None);
    let mut d = build_dex(&NAMES);
    put_u32(&mut d, TYPE_IDS_OFF, u32::MAX);
    assert_eq!(dex_type_names(&d), None);
}

#[test]
fn descriptor_idx_out_of_range_is_none() {
    let mut d = build_dex(&NAMES);
    let at = 0x70 + 3 * 4;
    put_u32(&mut d, at, 3);
    assert_eq!(dex_type_names(&d), None);
}

#[test]
fn overlong_string_is_skipped_and_reported() {
    let long = "L".repeat(5000);
    let d = build_dex(&[NAMES[0], &long, NAMES[2]]);
    // Audit M2: the names read are kept, the skip is reported, and the
    // all-or-nothing reader refuses the partial list.
    assert_eq!(
        dex_types(&d),
        Some(DexTypes {
            names: s(&[NAMES[0], NAMES[2]]),
            skipped: true,
        })
    );
    assert_eq!(dex_type_names(&d), None);
    let d = build_dex(&NAMES);
    assert!(!dex_types(&d).unwrap().skipped);
}

#[test]
fn every_truncation_is_safe() {
    let d = build_dex(&NAMES);
    for n in 0..d.len() {
        let mut t = d[..n].to_vec();
        if n >= 0x70 {
            put_u32(&mut t, FILE_SIZE, n as u32);
        }
        let _ = dex_type_names(&t);
    }
}

#[test]
fn string_data_offset_past_buffer_is_none() {
    let mut d = build_dex(&NAMES);
    put_u32(&mut d, 0x70, 0x00FF_FFFF);
    assert_eq!(dex_type_names(&d), None);
}

#[test]
fn malformed_uleb_is_none() {
    let mut d = build_dex(&NAMES);
    let off = u32::from_le_bytes(d[0x70..0x74].try_into().unwrap()) as usize;
    d[off..off + 5].fill(0x80);
    assert_eq!(dex_type_names(&d), None);
}

#[test]
fn aliased_type_ids_hit_output_cap() {
    let d = build_dex_aliased(&"L".repeat(4000), 65535);
    assert_eq!(dex_type_names(&d), None);
    let ok = build_dex_aliased("Lcom/a/B;", 100);
    // Duplicate descriptor indices violate the DEX spec and are rejected.
    assert_eq!(dex_type_names(&ok), None);
}

#[test]
fn from_json_rejections() {
    let ok = r#"{"format":1,"license":"Apache-2.0","trackers":[{"id":"a","name":"A","category":"ads","prefixes":["Lcom/a/"]}]}"#;
    assert!(TrackerDb::from_json(ok).is_ok());
    let bad = [
        (
            ok.replace("\"format\":1", "\"format\":2"),
            TrackerDbError::UnsupportedFormat(2),
        ),
        (
            ok.replace("\"ads\"", "\"spyware\""),
            TrackerDbError::UnknownCategory {
                id: "a".into(),
                category: "spyware".into(),
            },
        ),
        (
            ok.replace("\"Lcom/a/\"", "\"Lcom/a\""),
            TrackerDbError::InvalidPrefix {
                id: "a".into(),
                prefix: "Lcom/a".into(),
            },
        ),
        (
            ok.replace("Apache-2.0", "MIT"),
            TrackerDbError::UnexpectedLicense("MIT".into()),
        ),
        (
            ok.replace("\"id\":\"a\"", "\"id\":\"A_\""),
            TrackerDbError::InvalidId("A_".into()),
        ),
        (
            ok.replace("\"Lcom/a/\"", "\"com/a/\""),
            TrackerDbError::InvalidPrefix {
                id: "a".into(),
                prefix: "com/a/".into(),
            },
        ),
        (
            ok.replace("\"Lcom/a/\"", ""),
            TrackerDbError::NoPrefixes("a".into()),
        ),
        (
            ok.replace("\"name\":\"A\"", "\"name\":\"\""),
            TrackerDbError::EmptyName("a".into()),
        ),
        (
            ok.replace(
                "\"trackers\":[{",
                "\"trackers\":[{\"id\":\"a\",\"name\":\"A\",\"category\":\"ads\",\"prefixes\":[\"Lx/\"]},{",
            ),
            TrackerDbError::DuplicateId("a".into()),
        ),
        (
            ok.replace("\"Lcom/a/\"", "\"L/\""),
            TrackerDbError::InvalidPrefix {
                id: "a".into(),
                prefix: "L/".into(),
            },
        ),
    ];
    for (b, want) in bad {
        assert_eq!(TrackerDb::from_json(&b).err(), Some(want), "input: {b}");
    }
    for b in [
        "not json".to_string(),
        ok.replace("\"name\"", "\"nom\",\"extra\":1,\"name\""),
    ] {
        assert!(
            matches!(TrackerDb::from_json(&b), Err(TrackerDbError::Json(_))),
            "input: {b}"
        );
    }
}

/// The reply of the isolated analyzer refuses an id over 64 bytes and more
/// than 256 trackers (`scan::reply`), so the signature file must not hold
/// either: one such entry would make every app containing it fail its reply.
#[test]
fn from_json_enforces_the_reply_limits_on_ids_and_count() {
    fn doc(ids: &[String]) -> String {
        let sigs: Vec<String> = ids
            .iter()
            .enumerate()
            .map(|(i, id)| {
                format!(r#"{{"id":"{id}","name":"N","category":"ads","prefixes":["Lp{i}/"]}}"#)
            })
            .collect();
        format!(
            r#"{{"format":1,"license":"Apache-2.0","trackers":[{}]}}"#,
            sigs.join(",")
        )
    }
    let id64 = "a".repeat(64);
    let id65 = "a".repeat(65);
    assert!(TrackerDb::from_json(&doc(&[id64])).is_ok());
    assert_eq!(
        TrackerDb::from_json(&doc(std::slice::from_ref(&id65))).err(),
        Some(TrackerDbError::InvalidId(id65))
    );
    let ids = |n: usize| (0..n).map(|i| format!("t{i}")).collect::<Vec<_>>();
    assert!(TrackerDb::from_json(&doc(&ids(256))).is_ok());
    assert_eq!(
        TrackerDb::from_json(&doc(&ids(257))).err(),
        Some(TrackerDbError::TooManyTrackers(257))
    );
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]
    #[test]
    fn random_bytes_never_panic(b in proptest::collection::vec(any::<u8>(), 0..512)) {
        let _ = dex_type_names(&b);
    }

    #[test]
    fn mutated_dex_never_panics(
        muts in proptest::collection::vec((0usize..400, any::<u8>()), 1..8)
    ) {
        let mut d = build_dex(&NAMES);
        for (i, v) in muts {
            if let Some(x) = d.get_mut(i) { *x = v; }
        }
        let _ = dex_type_names(&d);
    }
}

/// A signature file with `sigs` (`id`, prefixes), all in category `ads`.
fn db_of(sigs: &[(String, Vec<String>)]) -> TrackerDb {
    let body: Vec<String> = sigs
        .iter()
        .map(|(id, p)| {
            let p: Vec<String> = p.iter().map(|x| format!("\"{x}\"")).collect();
            format!(
                r#"{{"id":"{id}","name":"N","category":"ads","prefixes":[{}]}}"#,
                p.join(",")
            )
        })
        .collect();
    let json = format!(
        r#"{{"format":1,"license":"Apache-2.0","trackers":[{}]}}"#,
        body.join(",")
    );
    TrackerDb::from_json(&json).expect("valid generated db")
}

/// The original quadratic algorithm: every prefix of every signature against
/// every name.
fn linear_detect(sigs: &[(String, Vec<String>)], names: &[String]) -> Vec<String> {
    let mut ids: Vec<String> = sigs
        .iter()
        .filter(|(_, ps)| {
            ps.iter()
                .any(|p| names.iter().any(|n| n.as_bytes().starts_with(p.as_bytes())))
        })
        .map(|(id, _)| id.clone())
        .collect();
    ids.sort();
    ids.dedup();
    ids
}

/// Prefixes over a two-letter alphabet so that they nest (`La/`, `La/b/`)
/// and share bytes with the names.
fn prefix() -> impl Strategy<Value = String> {
    proptest::collection::vec("[ab]{1,2}", 1..4).prop_map(|segs| format!("L{}/", segs.join("/")))
}

fn sigs() -> impl Strategy<Value = Vec<(String, Vec<String>)>> {
    proptest::collection::vec(proptest::collection::vec(prefix(), 1..4), 0..8).prop_map(|v| {
        v.into_iter()
            .enumerate()
            .map(|(i, p)| (format!("t{i}"), p))
            .collect()
    })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(1024))]
    #[test]
    fn detect_equals_linear_reference(
        sigs in sigs(),
        names in proptest::collection::vec("L[ab/]{0,9};?", 0..12),
    ) {
        prop_assert_eq!(db_of(&sigs).detect(&names), linear_detect(&sigs, &names));
    }
}

/// Run in CI with `cargo test --release -- --ignored`.
#[test]
#[ignore = "timing test: run in release"]
fn detect_100_sigs_65535_names_under_50ms() {
    let sigs: Vec<(String, Vec<String>)> = (0..100)
        .map(|i| {
            (
                format!("t{i}"),
                vec![
                    format!("Lcom/vendor{i}/sdk/"),
                    format!("Lio/vendor{i}/core/internal/"),
                ],
            )
        })
        .collect();
    let db = db_of(&sigs);
    // Near misses everywhere, one real hit at the end.
    let mut names: Vec<String> = (0..65_534)
        .map(|i| format!("Lcom/vendor{}/sdkx/Class{i};", i % 100))
        .collect();
    names.push("Lio/vendor42/core/internal/Hit;".into());
    let start = std::time::Instant::now();
    let found = db.detect(&names);
    let took = start.elapsed();
    assert_eq!(found, vec!["t42".to_string()]);
    assert!(took < std::time::Duration::from_millis(50), "{took:?}");
}

/// The CI long-fuzz crash (run 50164668136): `[1,"Apache-2.0",[]]` with CR/tab
/// whitespace. `serde` derives also accept a struct as a sequence of its field values;
/// trackers.json is an object, so the array form must be rejected. The input is the
/// committed fuzz seed `core/fuzz/seeds/tracker_db/top_level_array_crlf_tab`.
#[test]
fn top_level_array_is_rejected() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fuzz/seeds/tracker_db/top_level_array_crlf_tab"
    );
    let seed = std::fs::read(path).unwrap_or_else(|e| panic!("{path}: {e}"));
    assert_eq!(seed, b"[1,\r\r\"Apache-2.0\"\r\t,\r\r\r[\r]\r\r\r\r]\r ");
    let text = std::str::from_utf8(&seed).expect("utf-8");
    assert!(matches!(
        TrackerDb::from_json(text),
        Err(TrackerDbError::Json(_))
    ));
    assert!(matches!(
        TrackerDb::from_json(r#"[1,"Apache-2.0",[]]"#),
        Err(TrackerDbError::Json(_))
    ));
}

/// A signature written as an array of its field values is not an object either.
#[test]
fn tracker_as_array_is_rejected() {
    let ok = r#"{"format":1,"license":"Apache-2.0","trackers":[{"id":"x","name":"X","category":"ads","prefixes":["Lcom/x/"]}]}"#;
    assert!(TrackerDb::from_json(ok).is_ok());
    let arr = r#"{"format":1,"license":"Apache-2.0","trackers":[["x","X","ads",["Lcom/x/"]]]}"#;
    assert!(matches!(
        TrackerDb::from_json(arr),
        Err(TrackerDbError::Json(_))
    ));
}

/// The shared fixtures of trackers.json (`fixtures/json/trackers/`, decisions-7 §18.4): the
/// engine accepts every `accept-*.json` and rejects every `reject-*.json`, like the app
/// (`TrackerSignaturesTest`) and the data check (`scripts/test_data_files.py`). A file that is not
/// UTF-8 is rejected before parsing, as `korin scan --trackers` and the app read it.
#[test]
fn shared_fixtures_agree() {
    let dir = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../fixtures/json/trackers"
    );
    let mut wrong = Vec::new();
    let mut seen = 0;
    for entry in std::fs::read_dir(dir).unwrap_or_else(|e| panic!("{dir}: {e}")) {
        let path = entry.expect("entry").path();
        let name = path
            .file_name()
            .expect("name")
            .to_string_lossy()
            .into_owned();
        let accept = if name.starts_with("accept-") {
            true
        } else if name.starts_with("reject-") {
            false
        } else {
            panic!("{name}: neither accept-* nor reject-*");
        };
        let bytes = std::fs::read(&path).expect("read");
        let parsed = std::str::from_utf8(&bytes)
            .map_err(|e| e.to_string())
            .and_then(|s| TrackerDb::from_json(s).map_err(|e| e.to_string()));
        if parsed.is_ok() != accept {
            wrong.push(format!("{name}: {:?}", parsed.map(|_| ())));
        }
        seen += 1;
    }
    assert!(seen >= 60, "only {seen} fixtures in {dir}");
    assert!(wrong.is_empty(), "disagree with the file name: {wrong:#?}");
}

/// decisions-7 §20.2: the parser holds its own limit, the 1 MiB of the APK asset and of
/// `nativeScanOpen` (`MAX_TRACKER_JSON_BYTES`), whatever its caller checks. A generated document
/// padded with JSON whitespace: exactly the cap is read, one byte more is refused before parsing.
#[test]
fn json_over_one_mib_is_refused() {
    use korin_core::scan::MAX_TRACKER_JSON_BYTES;
    assert_eq!(MAX_TRACKER_JSON_BYTES, 1 << 20);
    let doc = r#"{"format":1,"license":"Apache-2.0","trackers":[{"id":"x","name":"X","category":"ads","prefixes":["Lcom/x/"]}]}"#;
    let mut exact = doc.to_owned();
    exact.push_str(&" ".repeat(MAX_TRACKER_JSON_BYTES - doc.len()));
    assert_eq!(exact.len(), MAX_TRACKER_JSON_BYTES);
    assert!(TrackerDb::from_json(&exact).is_ok());
    let over = format!("{exact} ");
    assert_eq!(
        TrackerDb::from_json(&over).map(|_| ()),
        Err(TrackerDbError::TooLarge(MAX_TRACKER_JSON_BYTES + 1))
    );
}
