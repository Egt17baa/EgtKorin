// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
use korin_core::scan::{ManifestInfo, parse_axml};
use proptest::prelude::*;

#[path = "support/axml_writer.rs"]
mod axml_writer;
use axml_writer::{
    A, ANDROID_PERMISSION_RES_ID, El, Spec, app_manifest, assemble, build, build_manifest,
    build_tree, chunks, el, enabled, enabled_ref, name, permission, pool_strings, raw_pool, record,
    resource_map, with_raw_string,
};
#[path = "support/aapt2_fixtures.rs"]
mod aapt2_fixtures;

fn expected() -> ManifestInfo {
    ManifestInfo {
        package: Some("com.example.app".to_string()),
        permissions: vec![
            "android.permission.INTERNET".to_string(),
            "android.permission.READ_SMS".to_string(),
        ],
        truncated: false,
        accessibility_service: false,
        notification_listener: false,
        device_admin: false,
        launcher: Some(false),
    }
}

#[test]
fn parses_utf16() {
    assert_eq!(parse_axml(&build_manifest(false)), Some(expected()));
}

#[test]
fn parses_utf8() {
    assert_eq!(parse_axml(&build_manifest(true)), Some(expected()));
}

#[test]
fn parses_uses_permission_sdk_23() {
    for utf8 in [false, true] {
        let mut s = Spec::standard(utf8);
        s.perm_element = "uses-permission-sdk-23";
        assert_eq!(parse_axml(&build(&s)), Some(expected()));
    }
}

#[test]
fn dedupes_permissions() {
    let mut s = Spec::standard(true);
    s.perms = vec![
        "android.permission.INTERNET",
        "android.permission.INTERNET",
        "android.permission.READ_SMS",
    ];
    assert_eq!(parse_axml(&build(&s)), Some(expected()));
}

#[test]
fn drops_empty_permissions() {
    let mut s = Spec::standard(false);
    s.perms = vec!["", "android.permission.INTERNET"];
    let info = parse_axml(&build(&s)).expect("valid");
    assert_eq!(info.permissions, vec!["android.permission.INTERNET"]);
}

#[test]
fn obfuscated_attribute_name_uses_resource_map() {
    for utf8 in [false, true] {
        let mut s = Spec::standard(utf8);
        s.obfuscate_name = true;
        assert_eq!(parse_axml(&build(&s)), Some(expected()));
    }
}

#[test]
fn wrong_first_chunk_type_is_none() {
    for utf8 in [false, true] {
        let mut b = build_manifest(utf8);
        b[0] = 0x04;
        assert_eq!(parse_axml(&b), None);
    }
}

#[test]
fn bad_file_header_is_none() {
    let mut b = build_manifest(false);
    b[2] = 4; // header size < 8
    assert_eq!(parse_axml(&b), None);
    let mut b = build_manifest(false);
    b[4..8].copy_from_slice(&u32::MAX.to_le_bytes()); // size > buffer
    assert_eq!(parse_axml(&b), None);
    assert_eq!(parse_axml(&[]), None);
}

#[test]
fn every_truncation_is_none_in_both_encodings() {
    for utf8 in [false, true] {
        let b = build_manifest(utf8);
        for n in 0..b.len() {
            assert_eq!(parse_axml(&b[..n]), None, "len {n} utf8={utf8}");
        }
        assert!(parse_axml(&b).is_some());
    }
}

#[test]
fn corrupt_chunk_size_returns_partial_result() {
    let b = build_manifest(false);
    // Find the second start element (first permission) and corrupt its size.
    let mut starts = Vec::new();
    let mut pos = 8;
    while pos + 8 <= b.len() {
        let ty = u16::from_le_bytes([b[pos], b[pos + 1]]);
        let sz = u32::from_le_bytes([b[pos + 4], b[pos + 5], b[pos + 6], b[pos + 7]]) as usize;
        if ty == 0x0102 {
            starts.push(pos);
        }
        pos += sz;
    }
    let mut m = b.clone();
    m[starts[1] + 4..starts[1] + 8].copy_from_slice(&2u32.to_le_bytes());
    let info = parse_axml(&m).expect("partial");
    assert_eq!(info.package.as_deref(), Some("com.example.app"));
    assert!(info.permissions.is_empty());
    assert!(
        info.truncated,
        "entries after the corrupt chunk may be missing"
    );
}

fn le32(b: &[u8], off: usize) -> usize {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]]) as usize
}

fn first_start_element(b: &[u8]) -> usize {
    let mut pos = 8;
    while pos + 8 <= b.len() {
        if u16::from_le_bytes([b[pos], b[pos + 1]]) == 0x0102 {
            return pos;
        }
        pos += le32(b, pos + 4);
    }
    panic!("no start element");
}

#[test]
fn large_string_repeated_is_skipped_quickly() {
    for utf8 in [false, true] {
        let big: &'static str = Box::leak("A".repeat(8192).into_boxed_str());
        let mut s = Spec::standard(utf8);
        s.perms = vec![big; 200];
        s.attrs_per_perm = 300;
        let buf = build(&s);
        let t = std::time::Instant::now();
        let info = parse_axml(&buf).expect("valid");
        // Generous bound (as in tests/exhaustion.rs): a loaded CI runner in a
        // debug build must not flake; the regression it guards was minutes.
        assert!(t.elapsed().as_secs() < 30, "took {:?}", t.elapsed());
        assert!(info.permissions.is_empty());
        assert_eq!(info.package.as_deref(), Some("com.example.app"));
        // Not decoded, so not read (audit M3).
        assert!(info.truncated);
    }
}

#[test]
fn distinct_permissions_are_capped() {
    let names: Vec<&'static str> = (0..3000)
        .map(|i| &*Box::leak(format!("p.{i:05}").into_boxed_str()))
        .collect();
    let mut s = Spec::standard(true);
    s.perms = names;
    let info = parse_axml(&build(&s)).expect("valid");
    assert_eq!(info.permissions.len(), 1024);
    assert!(info.truncated, "permissions cap must be reported");
}

#[test]
fn exactly_1024_permissions_is_not_truncated() {
    let names: Vec<&'static str> = (0..1024)
        .map(|i| &*Box::leak(format!("p.{i:05}").into_boxed_str()))
        .collect();
    let mut s = Spec::standard(true);
    s.perms = names;
    let info = parse_axml(&build(&s)).expect("valid");
    assert_eq!(info.permissions.len(), 1024);
    assert!(!info.truncated);
}

#[test]
fn huge_declared_string_length_does_not_panic() {
    for utf8 in [false, true] {
        let mut b = build_manifest(utf8);
        let strings_start = 8 + le32(&b, 8 + 20);
        let first = strings_start + le32(&b, 8 + 28);
        b[first..first + 4].copy_from_slice(&[0xFF; 4]);
        let _ = parse_axml(&b);
    }
}

#[test]
fn pool_offset_out_of_range_does_not_panic() {
    for utf8 in [false, true] {
        let mut b = build_manifest(utf8);
        for i in 0..8 {
            let o = 8 + 28 + i * 4;
            b[o..o + 4].copy_from_slice(&0xFFFF_FFF0u32.to_le_bytes());
        }
        // No name can be read: nothing found, and never a complete
        // manifest (audit F1).
        assert_eq!(
            parse_axml(&b),
            Some(ManifestInfo {
                truncated: true,
                launcher: None,
                ..ManifestInfo::default()
            })
        );
    }
}

#[test]
fn hostile_attribute_geometry_does_not_panic() {
    for utf8 in [false, true] {
        let base = build_manifest(utf8);
        let ext = first_start_element(&base) + 16;
        let mut b = base.clone();
        b[ext + 10..ext + 12].copy_from_slice(&0xFFFFu16.to_le_bytes());
        let _ = parse_axml(&b);
        let mut b = base.clone();
        b[ext + 12..ext + 14].copy_from_slice(&0xFFFFu16.to_le_bytes());
        let _ = parse_axml(&b);
    }
}

const ACCESSIBILITY: &str = "android.permission.BIND_ACCESSIBILITY_SERVICE";
const LISTENER: &str = "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE";
const DEVICE_ADMIN: &str = "android.permission.BIND_DEVICE_ADMIN";
const MAIN: &str = "android.intent.action.MAIN";
const LAUNCHER: &str = "android.intent.category.LAUNCHER";

fn component(kind: &'static str, perm: &'static str) -> El {
    el(kind, vec![name("x.C"), permission(perm)], vec![])
}

fn filter(action: &'static str, category: &'static str) -> El {
    el(
        "intent-filter",
        vec![],
        vec![
            el("action", vec![name(action)], vec![]),
            el("category", vec![name(category)], vec![]),
        ],
    )
}

fn activity(kind: &'static str, filters: Vec<El>) -> El {
    el(kind, vec![name("x.Main")], filters)
}

fn parsed(children: Vec<El>) -> Vec<ManifestInfo> {
    [false, true]
        .into_iter()
        .map(|utf8| parse_axml(&app_manifest(utf8, children.clone())).expect("valid"))
        .collect()
}

#[test]
fn service_with_bind_accessibility_detected() {
    for i in parsed(vec![
        component("service", "android.permission.BIND_JOB_SERVICE"),
        component("service", ACCESSIBILITY),
    ]) {
        assert!(i.accessibility_service);
        assert!(!i.notification_listener && !i.device_admin);
        assert_eq!(i.package.as_deref(), Some("com.example.app"));
        assert!(!i.truncated);
    }
    // Only a service counts, and only with that permission.
    for i in parsed(vec![
        component("receiver", ACCESSIBILITY),
        component("activity", ACCESSIBILITY),
        component("service", "android.permission.BIND_ACCESSIBILITY_SERVICE_X"),
    ]) {
        assert!(!i.accessibility_service);
    }
    // The permission named by a resource id alone (blank attribute name) is
    // what Android reads; a `permission` attribute with another resource id
    // counts too (review R1: worst case, never less than Android).
    let blank = el(
        "service",
        vec![(A::Android("", 0x0101_0006), ACCESSIBILITY)],
        vec![],
    );
    let other_id = el(
        "service",
        vec![(A::Android("permission", 0x7f01_0001), ACCESSIBILITY)],
        vec![],
    );
    for utf8 in [false, true] {
        let i = parse_axml(&app_manifest(utf8, vec![blank.clone()])).unwrap();
        assert!(i.accessibility_service);
        let i = parse_axml(&app_manifest(utf8, vec![other_id.clone()])).unwrap();
        assert!(i.accessibility_service);
    }
}

#[test]
fn notification_listener_detected() {
    for i in parsed(vec![component("service", LISTENER)]) {
        assert!(i.notification_listener);
        assert!(!i.accessibility_service && !i.device_admin);
    }
    for i in parsed(vec![component("receiver", LISTENER)]) {
        assert!(!i.notification_listener);
    }
}

#[test]
fn device_admin_receiver_detected() {
    for i in parsed(vec![component("receiver", DEVICE_ADMIN)]) {
        assert!(i.device_admin);
        assert!(!i.accessibility_service && !i.notification_listener);
    }
    for i in parsed(vec![component("service", DEVICE_ADMIN)]) {
        assert!(!i.device_admin);
    }
}

#[test]
fn launcher_activity_detected() {
    for i in parsed(vec![
        component("service", LISTENER),
        activity("activity", vec![filter(MAIN, LAUNCHER)]),
    ]) {
        assert_eq!(i.launcher, Some(true));
        assert!(i.notification_listener);
    }
    // The two may come in any order, with other entries in the filter.
    let mixed = el(
        "intent-filter",
        vec![],
        vec![
            el("category", vec![name(LAUNCHER)], vec![]),
            el("data", vec![name("x")], vec![]),
            el("action", vec![name("android.intent.action.VIEW")], vec![]),
            el("action", vec![name(MAIN)], vec![]),
        ],
    );
    for i in parsed(vec![activity("activity", vec![filter(MAIN, "x"), mixed])]) {
        assert_eq!(i.launcher, Some(true));
    }
}

#[test]
fn launcher_alias_detected() {
    for i in parsed(vec![
        activity("activity", vec![]),
        activity("activity-alias", vec![filter(MAIN, LAUNCHER)]),
    ]) {
        assert_eq!(i.launcher, Some(true));
    }
}

#[test]
fn no_launcher_is_false() {
    let cases = [
        vec![],
        vec![activity("activity", vec![])],
        // MAIN and LAUNCHER in different filters.
        vec![activity(
            "activity",
            vec![
                filter(MAIN, "android.intent.category.DEFAULT"),
                filter("android.intent.action.VIEW", LAUNCHER),
            ],
        )],
        // A filter outside any activity.
        vec![el(
            "service",
            vec![name("x.S")],
            vec![filter(MAIN, LAUNCHER)],
        )],
        vec![el(
            "receiver",
            vec![name("x.R")],
            vec![filter(MAIN, LAUNCHER)],
        )],
        // `name` outside the android namespace: Android does not read it.
        vec![activity(
            "activity",
            vec![el(
                "intent-filter",
                vec![],
                vec![
                    el("action", vec![(A::Plain("name"), MAIN)], vec![]),
                    el("category", vec![(A::Plain("name"), LAUNCHER)], vec![]),
                ],
            )],
        )],
    ];
    for (n, children) in cases.into_iter().enumerate() {
        for i in parsed(children) {
            assert_eq!(i.launcher, Some(false), "case {n}");
            assert!(!i.truncated, "case {n}");
        }
    }
}

#[test]
fn truncated_launcher_is_none() {
    for utf8 in [false, true] {
        let b = app_manifest(
            utf8,
            vec![activity("activity", vec![filter(MAIN, LAUNCHER)])],
        );
        assert_eq!(parse_axml(&b).unwrap().launcher, Some(true));
        // Corrupt the size of the third start element (the activity): the
        // walk stops before it.
        let mut starts = Vec::new();
        let mut pos = 8;
        while pos + 8 <= b.len() {
            if u16::from_le_bytes([b[pos], b[pos + 1]]) == 0x0102 {
                starts.push(pos);
            }
            pos += le32(&b, pos + 4);
        }
        let mut m = b.clone();
        m[starts[2] + 4..starts[2] + 8].copy_from_slice(&2u32.to_le_bytes());
        let i = parse_axml(&m).expect("partial");
        assert!(i.truncated);
        assert_eq!(i.package.as_deref(), Some("com.example.app"));
        assert_eq!(i.launcher, None);
        // Truncated inside the filter, before its category: still unknown.
        let mut m = b.clone();
        let last = *starts.last().unwrap();
        let end = m.len();
        m[last + 4..last + 8].copy_from_slice(&((end - last) as u32 + 8).to_le_bytes());
        let i = parse_axml(&m).expect("partial");
        assert!(i.truncated);
        assert_eq!(i.launcher, None, "the category was never read");
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(1024))]

    #[test]
    fn random_bytes_never_panic(bytes in proptest::collection::vec(any::<u8>(), 0..512)) {
        let _ = parse_axml(&bytes);
    }

    #[test]
    fn random_bytes_with_valid_header_never_panic(
        body in proptest::collection::vec(any::<u8>(), 0..512)
    ) {
        let mut b = vec![0x03, 0x00, 0x08, 0x00];
        b.extend_from_slice(&((8 + body.len()) as u32).to_le_bytes());
        b.extend_from_slice(&body);
        let _ = parse_axml(&b);
    }

    #[test]
    fn mutated_valid_buffer_never_panics(
        utf8 in any::<bool>(),
        flips in proptest::collection::vec((any::<usize>(), any::<u8>()), 1..16),
    ) {
        let mut b = build_manifest(utf8);
        for (i, v) in flips {
            let n = b.len();
            b[i % n] = v;
        }
        let _ = parse_axml(&b);
    }
}

/// Review I2: Android only runs an activity that is a direct child of
/// `<application>` (under the root `<manifest>`), and reads an intent filter
/// only as a direct child of that activity; anything else is skipped, so it
/// is no launcher.
#[test]
fn launcher_only_where_android_reads_it() {
    let cases = [
        // Inside a service, a receiver or a provider (L2).
        el(
            "service",
            vec![name("x.S")],
            vec![activity("activity", vec![filter(MAIN, LAUNCHER)])],
        ),
        el(
            "receiver",
            vec![name("x.R")],
            vec![activity("activity", vec![filter(MAIN, LAUNCHER)])],
        ),
        el(
            "provider",
            vec![name("x.P")],
            vec![activity("activity-alias", vec![filter(MAIN, LAUNCHER)])],
        ),
        // Inside another activity.
        activity(
            "activity",
            vec![activity("activity", vec![filter(MAIN, LAUNCHER)])],
        ),
        // A filter inside another filter (L1, a filter under `meta-data`,
        // is a launcher since review q1: see `launcher_follows_aosp_nesting`).
        activity(
            "activity",
            vec![el("intent-filter", vec![], vec![filter(MAIN, LAUNCHER)])],
        ),
    ];
    for (n, child) in cases.into_iter().enumerate() {
        for i in parsed(vec![child.clone()]) {
            assert_eq!(i.launcher, Some(false), "case {n}");
        }
    }
    // An activity directly under `<manifest>`, or under a second-level
    // element that is not `<application>`.
    let roots = [
        el(
            "manifest",
            vec![(A::Plain("package"), "com.example.app")],
            vec![activity("activity", vec![filter(MAIN, LAUNCHER)])],
        ),
        el(
            "manifest",
            vec![(A::Plain("package"), "com.example.app")],
            vec![el(
                "queries",
                vec![],
                vec![activity("activity", vec![filter(MAIN, LAUNCHER)])],
            )],
        ),
        // `<application>` that is not under the root.
        el(
            "manifest",
            vec![(A::Plain("package"), "com.example.app")],
            vec![el(
                "queries",
                vec![],
                vec![el(
                    "application",
                    vec![],
                    vec![activity("activity", vec![filter(MAIN, LAUNCHER)])],
                )],
            )],
        ),
    ];
    for (n, root) in roots.iter().enumerate() {
        for utf8 in [false, true] {
            let i = parse_axml(&build_tree(utf8, root)).expect("valid");
            assert_eq!(i.launcher, Some(false), "root case {n}");
        }
    }
    // The real one still counts after any of those.
    for i in parsed(vec![
        el(
            "service",
            vec![name("x.S")],
            vec![activity("activity", vec![filter(MAIN, LAUNCHER)])],
        ),
        activity("activity", vec![filter(MAIN, LAUNCHER)]),
    ]) {
        assert_eq!(i.launcher, Some(true));
    }
}

/// Review m3: a disabled activity, alias or application shows no icon.
#[test]
fn disabled_launcher_is_no_launcher() {
    let disabled = |kind| {
        el(
            kind,
            vec![name("x.Main"), enabled("false")],
            vec![filter(MAIN, LAUNCHER)],
        )
    };
    for kind in ["activity", "activity-alias"] {
        for i in parsed(vec![disabled(kind)]) {
            assert_eq!(i.launcher, Some(false), "{kind}");
        }
        // Explicitly enabled still counts.
        let on = el(
            kind,
            vec![name("x.Main"), enabled("true")],
            vec![filter(MAIN, LAUNCHER)],
        );
        for i in parsed(vec![on]) {
            assert_eq!(i.launcher, Some(true), "{kind} enabled");
        }
    }
    // A string value other than "true" (Android's boolean conversion).
    let s = el(
        "activity",
        vec![name("x.Main"), (A::Android("enabled", 0x0101_000e), "no")],
        vec![filter(MAIN, LAUNCHER)],
    );
    for i in parsed(vec![s]) {
        assert_eq!(i.launcher, Some(false));
    }
    // A disabled application disables its activities.
    for utf8 in [false, true] {
        let root = el(
            "manifest",
            vec![(A::Plain("package"), "com.example.app")],
            vec![el(
                "application",
                vec![enabled("false")],
                vec![activity("activity", vec![filter(MAIN, LAUNCHER)])],
            )],
        );
        let i = parse_axml(&build_tree(utf8, &root)).expect("valid");
        assert_eq!(i.launcher, Some(false));
    }
}

/// Review I5: an `android:enabled` that only the device can resolve (a
/// resource reference) makes that launcher unknown, not absent: `None`,
/// unless a launcher that is surely enabled is also found. The manifest is
/// still read whole.
#[test]
fn launcher_with_unresolved_enabled_is_unknown() {
    let by_ref = |kind| {
        el(
            kind,
            vec![name("x.Main"), enabled_ref()],
            vec![filter(MAIN, LAUNCHER)],
        )
    };
    for kind in ["activity", "activity-alias"] {
        for i in parsed(vec![by_ref(kind)]) {
            assert_eq!(i.launcher, None, "{kind}");
            assert!(!i.truncated);
            assert_eq!(i.package.as_deref(), Some("com.example.app"));
        }
        // With a launcher that is surely enabled, in either order.
        for children in [
            vec![
                by_ref(kind),
                activity("activity", vec![filter(MAIN, LAUNCHER)]),
            ],
            vec![
                activity("activity", vec![filter(MAIN, LAUNCHER)]),
                by_ref(kind),
            ],
        ] {
            for i in parsed(children) {
                assert_eq!(i.launcher, Some(true), "{kind}");
            }
        }
        // A surely disabled one does not make it known.
        let off = el(
            kind,
            vec![name("x.Off"), enabled("false")],
            vec![filter(MAIN, LAUNCHER)],
        );
        for i in parsed(vec![off, by_ref(kind)]) {
            assert_eq!(i.launcher, None, "{kind}");
        }
    }
    // An unresolved activity without MAIN and LAUNCHER changes nothing.
    let plain = el(
        "activity",
        vec![name("x.A"), enabled_ref()],
        vec![filter(MAIN, "x")],
    );
    for i in parsed(vec![plain]) {
        assert_eq!(i.launcher, Some(false));
    }
    // An unresolved application makes its launchers unknown.
    for utf8 in [false, true] {
        let root = el(
            "manifest",
            vec![(A::Plain("package"), "com.example.app")],
            vec![el(
                "application",
                vec![enabled_ref()],
                vec![activity("activity", vec![filter(MAIN, LAUNCHER)])],
            )],
        );
        let i = parse_axml(&build_tree(utf8, &root)).expect("valid");
        assert_eq!(i.launcher, None);
        assert!(!i.truncated);
    }
}

/// Resource ids of `android:mimeType`, `android:scheme` and `android:host`.
const MIME_TYPE_ID: u32 = 0x0101_0026;
const SCHEME_ID: u32 = 0x0101_0027;
const HOST_ID: u32 = 0x0101_0028;

/// A MAIN + LAUNCHER filter with direct `<data>` children.
fn filter_with_data(data: Vec<Vec<(A, &'static str)>>) -> El {
    let mut children = vec![
        el("action", vec![name(MAIN)], vec![]),
        el("category", vec![name(LAUNCHER)], vec![]),
    ];
    children.extend(data.into_iter().map(|attrs| el("data", attrs, vec![])));
    el("intent-filter", vec![], children)
}

/// Review I6: Android's `IntentFilter.matchData` refuses the launcher
/// intent (no type, no data) when the filter has a MIME type, or has
/// schemes none of which is empty, or has an empty scheme and an
/// authority. A `<data>` with only a host or path (no scheme, no type)
/// still matches: the filter has neither, so an intent with no data does.
#[test]
fn launcher_filter_with_data_follows_match_data() {
    let scheme = |v| (A::Android("scheme", SCHEME_ID), v);
    let mime = |v| (A::Android("mimeType", MIME_TYPE_ID), v);
    let host = |v| (A::Android("host", HOST_ID), v);
    let path = (A::Android("path", 0x0101_002a), "/p");
    let not_launcher = [
        vec![vec![scheme("x")]],
        vec![vec![mime("a/b")]],
        vec![vec![scheme("x"), mime("a/b")]],
        vec![vec![host("h")], vec![scheme("https")]],
        // An empty scheme matches no data, but not with an authority.
        vec![vec![scheme(""), host("h")]],
        vec![vec![scheme("")], vec![mime("a/b")]],
    ];
    for (n, data) in not_launcher.into_iter().enumerate() {
        for i in parsed(vec![activity("activity", vec![filter_with_data(data)])]) {
            assert_eq!(i.launcher, Some(false), "case {n}");
        }
    }
    let launcher = [
        vec![vec![host("h")]],
        vec![vec![host("h"), path.clone()]],
        vec![vec![path.clone()]],
        vec![vec![scheme("")]],
        vec![vec![scheme("x")], vec![scheme("")]],
    ];
    for (n, data) in launcher.into_iter().enumerate() {
        for i in parsed(vec![activity("activity", vec![filter_with_data(data)])]) {
            assert_eq!(i.launcher, Some(true), "case {n}");
        }
    }
    // Another filter of the same activity, without data, still counts.
    let both = activity(
        "activity",
        vec![
            filter_with_data(vec![vec![scheme("x")]]),
            filter(MAIN, LAUNCHER),
        ],
    );
    for i in parsed(vec![both]) {
        assert_eq!(i.launcher, Some(true));
    }
}

/// Review I6: a `<data>` value only the device resolves (a reference), or
/// a `<data>` whose attributes cannot be read, leaves that launcher
/// unknown, unless another launcher is sure.
#[test]
fn launcher_filter_with_unreadable_data_is_unknown() {
    let by_ref = filter_with_data(vec![vec![(A::Ref("scheme", SCHEME_ID), "@string/s")]]);
    for i in parsed(vec![activity("activity", vec![by_ref.clone()])]) {
        assert_eq!(i.launcher, None);
        assert!(!i.truncated);
    }
    for i in parsed(vec![
        activity("activity", vec![by_ref]),
        activity("activity-alias", vec![filter(MAIN, LAUNCHER)]),
    ]) {
        assert_eq!(i.launcher, Some(true));
    }
    // A MIME type decides even next to an unresolved value.
    let typed = filter_with_data(vec![
        vec![(A::Ref("scheme", SCHEME_ID), "@string/s")],
        vec![(A::Android("mimeType", MIME_TYPE_ID), "a/b")],
    ]);
    for i in parsed(vec![activity("activity", vec![typed])]) {
        assert_eq!(i.launcher, Some(false));
    }
    // A `<data>` start element with an attribute size too small to read.
    for utf8 in [false, true] {
        let data = filter_with_data(vec![vec![(A::Android("host", HOST_ID), "h")]]);
        let b = app_manifest(utf8, vec![activity("activity", vec![data])]);
        assert_eq!(parse_axml(&b).unwrap().launcher, Some(true));
        let mut starts = Vec::new();
        let mut pos = 8;
        while pos + 8 <= b.len() {
            if u16::from_le_bytes([b[pos], b[pos + 1]]) == 0x0102 {
                starts.push(pos);
            }
            pos += le32(&b, pos + 4);
        }
        // manifest, application, activity, intent-filter, action, category, data
        let d = starts[6];
        let mut m = b.clone();
        m[d + 16 + 10..d + 16 + 12].copy_from_slice(&8u16.to_le_bytes());
        let i = parse_axml(&m).expect("parsed");
        assert_eq!(i.launcher, None, "utf8 {utf8}");
    }
}

/// `android:mimeGroup`'s resource id.
const MIME_GROUP_ID: u32 = 0x0101_0615;

fn tag(name: &'static str, children: Vec<El>) -> El {
    el(name, vec![], children)
}

fn data(attrs: Vec<(A, &'static str)>, children: Vec<El>) -> El {
    el("data", attrs, children)
}

fn action(value: &'static str, children: Vec<El>) -> El {
    el("action", vec![name(value)], children)
}

fn category(value: &'static str, children: Vec<El>) -> El {
    el("category", vec![name(value)], children)
}

/// A manifest whose `<application>` holds `children`, as a root element.
fn root(children: Vec<El>) -> El {
    el(
        "manifest",
        vec![(A::Plain("package"), "com.example.app")],
        children,
    )
}

fn launcher_of(root: &El) -> Vec<Option<bool>> {
    [false, true]
        .into_iter()
        .map(|utf8| parse_axml(&build_tree(utf8, root)).expect("valid").launcher)
        .collect()
}

/// Review I7, q1: the launcher rule follows AOSP's parser loops
/// (ParsedIntentInfoUtils.parseIntentInfo, ParsedActivityUtils,
/// ParsingPackageUtils.parseBaseApplication): `action`, `category` and
/// `data` are read at any depth inside an intent filter, since those tags
/// do not skip their subtree; any other tag there (and its subtree) is
/// skipped. An intent filter under an activity's `meta-data`, `property` or
/// `layout`, and an activity under the application's `meta-data`,
/// `property`, `uses-library` and similar, are the real ones.
#[test]
fn launcher_follows_aosp_nesting() {
    let scheme = || (A::Android("scheme", SCHEME_ID), "x");
    let mime = || (A::Android("mimeType", MIME_TYPE_ID), "a/b");
    let host = || (A::Android("host", HOST_ID), "h");
    let in_filter = |children: Vec<El>| activity("activity", vec![tag("intent-filter", children)]);
    // I7: nested data reaches the filter.
    let hidden = [
        in_filter(vec![
            action(MAIN, vec![]),
            category(LAUNCHER, vec![data(vec![scheme()], vec![])]),
        ]),
        in_filter(vec![
            action(MAIN, vec![data(vec![mime()], vec![])]),
            category(LAUNCHER, vec![]),
        ]),
        in_filter(vec![
            action(MAIN, vec![]),
            category(LAUNCHER, vec![]),
            data(vec![host()], vec![data(vec![scheme()], vec![])]),
        ]),
    ];
    for (n, a) in hidden.into_iter().enumerate() {
        for i in parsed(vec![a]) {
            assert_eq!(i.launcher, Some(false), "I7 case {n}");
        }
    }
    // Nested action and category count too; anything under another tag
    // inside the filter is skipped.
    let shown = [
        in_filter(vec![action(MAIN, vec![category(LAUNCHER, vec![])])]),
        in_filter(vec![data(
            vec![host()],
            vec![action(MAIN, vec![]), category(LAUNCHER, vec![])],
        )]),
        in_filter(vec![
            action(MAIN, vec![]),
            category(LAUNCHER, vec![]),
            tag("extra", vec![data(vec![scheme()], vec![])]),
        ]),
        in_filter(vec![
            action(MAIN, vec![]),
            category(LAUNCHER, vec![]),
            tag(
                "uri-relative-filter-group",
                vec![data(vec![scheme()], vec![])],
            ),
        ]),
    ];
    for (n, a) in shown.into_iter().enumerate() {
        for i in parsed(vec![a]) {
            assert_eq!(i.launcher, Some(true), "shown case {n}");
        }
    }
    let skipped = in_filter(vec![tag(
        "extra",
        vec![action(MAIN, vec![]), category(LAUNCHER, vec![])],
    )]);
    for i in parsed(vec![skipped]) {
        assert_eq!(i.launcher, Some(false));
    }
    // q1: the activity loop does not skip `meta-data`, `property` or (for
    // an activity) `layout`; it skips any other tag, and `preferred`
    // filters are not the activity's.
    for wrapper in ["meta-data", "property", "layout"] {
        let a = activity("activity", vec![tag(wrapper, vec![filter(MAIN, LAUNCHER)])]);
        for i in parsed(vec![a]) {
            assert_eq!(i.launcher, Some(true), "{wrapper}");
        }
    }
    for (kind, wrapper) in [
        ("activity", "preferred"),
        ("activity", "other"),
        ("activity-alias", "layout"),
        ("activity-alias", "preferred"),
    ] {
        let a = activity(kind, vec![tag(wrapper, vec![filter(MAIN, LAUNCHER)])]);
        for i in parsed(vec![a]) {
            assert_eq!(i.launcher, Some(false), "{kind} {wrapper}");
        }
    }
    // The application loop does not skip `meta-data`, `property`,
    // `uses-library` and the like; it skips components and unknown tags.
    for wrapper in [
        "meta-data",
        "property",
        "uses-library",
        "uses-native-library",
        "profileable",
    ] {
        let a = tag(
            wrapper,
            vec![activity("activity", vec![filter(MAIN, LAUNCHER)])],
        );
        for i in parsed(vec![a]) {
            assert_eq!(i.launcher, Some(true), "{wrapper}");
        }
    }
    for wrapper in [
        "service",
        "receiver",
        "provider",
        "processes",
        "uses-sdk-library",
        "other",
    ] {
        let a = tag(
            wrapper,
            vec![activity("activity", vec![filter(MAIN, LAUNCHER)])],
        );
        for i in parsed(vec![a]) {
            assert_eq!(i.launcher, Some(false), "{wrapper}");
        }
    }
    // `uses-static-library` takes its children only from target SDK 27,
    // which this parse does not weigh: unknown.
    let a = tag(
        "uses-static-library",
        vec![activity("activity", vec![filter(MAIN, LAUNCHER)])],
    );
    for i in parsed(vec![a]) {
        assert_eq!(i.launcher, None);
    }
}

/// Which `<application>` Android takes: the first that the manifest loop
/// sees, also under a tag that does not skip its subtree; none under one
/// that does. Under a tag whose handling this parse does not model, it is
/// unknown.
#[test]
fn application_is_the_first_the_manifest_loop_sees() {
    let app = |children: Vec<El>| tag("application", children);
    let launcher = || activity("activity", vec![filter(MAIN, LAUNCHER)]);
    // Under `uses-feature` (attributes only): that empty one is the app.
    let r = root(vec![
        tag("uses-feature", vec![app(vec![])]),
        app(vec![launcher()]),
    ]);
    assert_eq!(launcher_of(&r), [Some(false), Some(false)]);
    let r = root(vec![tag("uses-feature", vec![app(vec![launcher()])])]);
    assert_eq!(launcher_of(&r), [Some(true), Some(true)]);
    // Under `uses-permission` or `queries` (which read their children) or
    // an unknown tag: never seen.
    for wrapper in ["uses-permission", "queries", "other"] {
        let r = root(vec![tag(wrapper, vec![app(vec![])]), app(vec![launcher()])]);
        assert_eq!(launcher_of(&r), [Some(true), Some(true)], "{wrapper}");
    }
    // Under `permission` (its handler is not modelled here): unknown.
    let r = root(vec![
        tag("permission", vec![app(vec![])]),
        app(vec![launcher()]),
    ]);
    assert_eq!(launcher_of(&r), [None, None]);
    // A second application is ignored.
    let r = root(vec![app(vec![]), app(vec![launcher()])]);
    assert_eq!(launcher_of(&r), [Some(false), Some(false)]);
}

/// q2: a `mimeGroup` gets its types at run time, so that filter's launcher
/// is unknown unless another one is sure; and an `android:featureFlag`
/// anywhere drops elements by the device's flags, so the launcher is
/// unknown.
#[test]
fn mime_group_and_feature_flags_leave_the_launcher_unknown() {
    let group = || (A::Android("mimeGroup", MIME_GROUP_ID), "g");
    let grouped = activity(
        "activity",
        vec![tag(
            "intent-filter",
            vec![
                action(MAIN, vec![]),
                category(LAUNCHER, vec![]),
                data(vec![group()], vec![]),
            ],
        )],
    );
    for i in parsed(vec![grouped.clone()]) {
        assert_eq!(i.launcher, None);
    }
    for i in parsed(vec![
        grouped,
        activity("activity-alias", vec![filter(MAIN, LAUNCHER)]),
    ]) {
        assert_eq!(i.launcher, Some(true));
    }
    let flagged = el(
        "data",
        vec![
            (A::Android("featureFlag", 0x0101_068c), "f"),
            (A::Android("scheme", SCHEME_ID), "x"),
        ],
        vec![],
    );
    let a = activity(
        "activity",
        vec![tag(
            "intent-filter",
            vec![action(MAIN, vec![]), category(LAUNCHER, vec![]), flagged],
        )],
    );
    for i in parsed(vec![a]) {
        assert_eq!(i.launcher, None);
    }
    let flagged_activity = el(
        "activity",
        vec![name("x.A"), (A::Android("featureFlag", 0x0101_068c), "!f")],
        vec![filter(MAIN, LAUNCHER)],
    );
    for i in parsed(vec![flagged_activity]) {
        assert_eq!(i.launcher, None);
    }
}

const FEATURE_FLAG_ID: u32 = 0x0101_068c;

fn flag() -> (A, &'static str) {
    (A::Android("featureFlag", FEATURE_FLAG_ID), "x.y")
}

/// A MAIN + LAUNCHER filter whose action and category carry `attrs`.
fn named_filter(action: Vec<(A, &'static str)>, category: Vec<(A, &'static str)>) -> El {
    tag(
        "intent-filter",
        vec![
            el("action", action, vec![]),
            el("category", category, vec![]),
        ],
    )
}

/// Review I8: `parseIntentInfo` reads `getAttributeValue(ANDROID, "name")`,
/// the first attribute with that namespace and name, by its raw value
/// (ResXMLParser::indexOfAttribute, XmlBlock.getAttributeValue); a string
/// with no raw value reads as null.
#[test]
fn launcher_names_are_the_first_android_name_by_raw_value() {
    let raw = |v: &'static str, typed: &'static str| {
        (
            A::Typed("name", axml_writer::ANDROID_NAME_RES_ID, typed, true),
            v,
        )
    };
    let no_raw = |typed: &'static str| {
        (
            A::Typed("name", axml_writer::ANDROID_NAME_RES_ID, typed, false),
            "unused",
        )
    };
    let cases: Vec<(&str, El, Option<bool>)> = vec![
        // raw.axml: the raw value names a decoy, the typed data MAIN.
        (
            "raw action",
            named_filter(vec![raw("x.decoy", MAIN)], vec![name(LAUNCHER)]),
            Some(false),
        ),
        (
            "raw category",
            named_filter(vec![name(MAIN)], vec![raw("x.decoy", LAUNCHER)]),
            Some(false),
        ),
        (
            "raw agrees",
            named_filter(vec![raw(MAIN, "x.decoy")], vec![name(LAUNCHER)]),
            Some(true),
        ),
        // rawnone.axml: no raw value, a null name.
        (
            "no raw action",
            named_filter(vec![no_raw(MAIN)], vec![name(LAUNCHER)]),
            Some(false),
        ),
        (
            "no raw category",
            named_filter(vec![name(MAIN)], vec![no_raw(LAUNCHER)]),
            Some(false),
        ),
        // dup.axml: two android:name, the first a decoy.
        (
            "dup action",
            named_filter(vec![name("x.decoy"), name(MAIN)], vec![name(LAUNCHER)]),
            Some(false),
        ),
        (
            "dup category",
            named_filter(vec![name(MAIN)], vec![name("x.decoy"), name(LAUNCHER)]),
            Some(false),
        ),
        (
            "dup, first is MAIN",
            named_filter(vec![name(MAIN), name("x.decoy")], vec![name(LAUNCHER)]),
            Some(true),
        ),
        // A `name` in no namespace is not android:name.
        (
            "plain name first",
            named_filter(
                vec![(A::Plain("name"), "x.decoy"), name(MAIN)],
                vec![name(LAUNCHER)],
            ),
            Some(true),
        ),
    ];
    for (label, f, want) in cases {
        for i in parsed(vec![activity("activity", vec![f.clone()])]) {
            assert_eq!(i.launcher, want, "{label}");
        }
    }
}

/// Review I9 (a): AconfigFlags drops only the flagged element, so a flag
/// counts only where dropping it can change the launcher: on the launcher
/// path, or on an element whose subtree the walker hides and that holds a
/// launcher path element.
#[test]
fn feature_flags_count_only_on_the_launcher_path() {
    let hidden = || el("activity", vec![name("x.A")], vec![]);
    let with_flag = |n: &'static str| el(n, vec![name("k"), flag()], vec![]);
    for unrelated in [
        with_flag("meta-data"),
        with_flag("property"),
        with_flag("service"),
        with_flag("uses-library"),
        el(
            "service",
            vec![name("x.S"), flag()],
            vec![tag("meta-data", vec![])],
        ),
    ] {
        for i in parsed(vec![unrelated.clone(), hidden()]) {
            assert_eq!(i.launcher, Some(false), "{unrelated:?}");
        }
    }
    // On the manifest: uses-feature, uses-permission without children.
    for n in ["uses-feature", "uses-permission"] {
        let r = root(vec![with_flag(n), tag("application", vec![hidden()])]);
        assert_eq!(launcher_of(&r), vec![Some(false); 2], "{n}");
    }
    // Inside a filter on an element of no consequence.
    let f = tag(
        "intent-filter",
        vec![action(MAIN, vec![]), el("extra", vec![flag()], vec![])],
    );
    for i in parsed(vec![activity("activity", vec![f])]) {
        assert_eq!(i.launcher, Some(false));
    }
    // On the launcher path: unknown.
    let launcher = || filter(MAIN, LAUNCHER);
    let on_path: Vec<El> = vec![
        el("activity", vec![name("x.A"), flag()], vec![launcher()]),
        el(
            "activity-alias",
            vec![name("x.B"), flag()],
            vec![launcher()],
        ),
        activity(
            "activity",
            vec![el(
                "intent-filter",
                vec![flag()],
                vec![action(MAIN, vec![]), category(LAUNCHER, vec![])],
            )],
        ),
        activity(
            "activity",
            vec![tag(
                "intent-filter",
                vec![
                    el("action", vec![name(MAIN), flag()], vec![]),
                    category(LAUNCHER, vec![]),
                ],
            )],
        ),
        activity(
            "activity",
            vec![tag(
                "intent-filter",
                vec![
                    action(MAIN, vec![]),
                    el("category", vec![name(LAUNCHER), flag()], vec![]),
                ],
            )],
        ),
        // A flagged element whose subtree Android would see when the flag
        // drops it, and that holds a launcher path element.
        el(
            "service",
            vec![name("x.S"), flag()],
            vec![activity("activity", vec![launcher()])],
        ),
        activity(
            "activity",
            vec![tag(
                "intent-filter",
                vec![
                    el(
                        "extra",
                        vec![flag()],
                        vec![data(vec![(A::Android("scheme", SCHEME_ID), "x")], vec![])],
                    ),
                    action(MAIN, vec![]),
                    category(LAUNCHER, vec![]),
                ],
            )],
        ),
    ];
    for e in on_path {
        for i in parsed(vec![e.clone()]) {
            assert_eq!(i.launcher, None, "{e:?}");
        }
    }
    let r = root(vec![el(
        "application",
        vec![flag()],
        vec![activity("activity", vec![launcher()])],
    )]);
    assert_eq!(launcher_of(&r), vec![None; 2]);
    let r = root(vec![
        el(
            "uses-permission",
            vec![name("p"), flag()],
            vec![tag("application", vec![hidden()])],
        ),
        tag("application", vec![activity("activity", vec![launcher()])]),
    ]);
    assert_eq!(launcher_of(&r), vec![None; 2]);
}

/// Start-element offsets, in document order.
fn start_elements(b: &[u8]) -> Vec<usize> {
    let mut starts = Vec::new();
    let mut pos = 8;
    while pos + 8 <= b.len() {
        if u16::from_le_bytes([b[pos], b[pos + 1]]) == 0x0102 {
            starts.push(pos);
        }
        pos += le32(b, pos + 4);
    }
    starts
}

/// Audit F1: a `uses-permission`, `service` or `receiver` whose attributes
/// cannot be read (an `attributeSize` under 20, which Android reads anyway,
/// or attributes past the chunk) leaves the manifest truncated, never a
/// complete manifest without that permission or capability.
#[test]
fn unreadable_attributes_leave_the_manifest_truncated() {
    let patch = |b: &[u8], start: usize, at: usize, v: u16| {
        let mut m = b.to_vec();
        m[start + 16 + at..start + 16 + at + 2].copy_from_slice(&v.to_le_bytes());
        m
    };
    for utf8 in [false, true] {
        // manifest, uses-permission, uses-permission
        let b = build_manifest(utf8);
        let s = start_elements(&b);
        for size in [0u16, 8, 19] {
            let i = parse_axml(&patch(&b, s[1], 10, size)).expect("parsed");
            assert!(
                i.truncated,
                "uses-permission size {size} utf8 {utf8}: {i:?}"
            );
            assert_eq!(i.launcher, None);
        }
        // attributeCount past the chunk.
        let i = parse_axml(&patch(&b, s[1], 12, 0x7fff)).expect("parsed");
        assert!(i.truncated, "uses-permission count: {i:?}");
        for (kind, perm) in [
            ("service", ACCESSIBILITY),
            ("service", LISTENER),
            ("receiver", DEVICE_ADMIN),
        ] {
            // manifest, application, component
            let b = app_manifest(utf8, vec![component(kind, perm)]);
            let s = start_elements(&b);
            for size in [0u16, 8] {
                let i = parse_axml(&patch(&b, s[2], 10, size)).expect("parsed");
                assert!(i.truncated, "{kind} {perm} size {size}: {i:?}");
                assert_eq!(i.launcher, None);
            }
        }
        // The manifest element itself (its package).
        let i = parse_axml(&patch(&b, s[0], 10, 0)).expect("parsed");
        assert!(i.truncated, "manifest: {i:?}");
    }
}

/// Audit M3: a wanted value (a permission name) that is not decoded, being
/// longer than the decoder reads, leaves the manifest truncated.
#[test]
fn undecoded_permission_value_is_truncated() {
    for utf8 in [false, true] {
        let big: &'static str = Box::leak(format!("p.{}", "A".repeat(5000)).into_boxed_str());
        let mut s = Spec::standard(utf8);
        s.perms = vec!["android.permission.INTERNET", big];
        let i = parse_axml(&build(&s)).expect("valid");
        assert_eq!(i.permissions, ["android.permission.INTERNET"]);
        assert!(i.truncated, "utf8 {utf8}: {i:?}");
    }
}

/// Review I1: Android resolves a reference in a component's
/// `android:permission` (`getNonConfigurationString` after
/// `obtainAttributes`), so `@string/p` may be a BIND permission. A value
/// that is not a plain string leaves the manifest truncated, never a
/// component read without one.
#[test]
fn component_permission_reference_is_truncated() {
    for kind in ["service", "receiver"] {
        let c = el(
            kind,
            vec![
                name("x.C"),
                (A::Ref("permission", ANDROID_PERMISSION_RES_ID), "@string/p"),
            ],
            vec![],
        );
        for i in parsed(vec![c.clone()]) {
            assert!(i.truncated, "{kind}: {i:?}");
            assert_eq!(i.launcher, None);
            assert!(!i.accessibility_service && !i.device_admin);
        }
    }
}

/// Review N1, R1: the `<application>`'s permission counts for every service
/// or receiver (a worst-case union), as Android gives it to one with no
/// `android:permission` (or `@null`)
/// (`permission != null ? permission : pkg.getPermission()`). One that is a
/// reference or unreadable leaves the manifest truncated.
#[test]
fn component_inherits_the_application_permission() {
    let app = |perm: (A, &'static str), children: Vec<El>| {
        root(vec![el("application", vec![perm], children)])
    };
    let bare = |kind: &'static str| el(kind, vec![name("x.C")], vec![]);
    let null = |kind: &'static str| {
        el(
            kind,
            vec![
                name("x.C"),
                (A::Null("permission", ANDROID_PERMISSION_RES_ID), ""),
            ],
            vec![],
        )
    };
    for utf8 in [false, true] {
        for (perm, kind, check) in [
            (ACCESSIBILITY, "service", 0),
            (LISTENER, "service", 1),
            (DEVICE_ADMIN, "receiver", 2),
        ] {
            for c in [bare(kind), null(kind)] {
                let i = parse_axml(&build_tree(utf8, &app(permission(perm), vec![c]))).unwrap();
                let got = [
                    i.accessibility_service,
                    i.notification_listener,
                    i.device_admin,
                ];
                assert!(got[check], "{perm} {kind} utf8 {utf8}: {i:?}");
                assert!(!i.truncated);
            }
            // Review R1 (worst-case union): the application's permission
            // counts for every component, even one with its own, which
            // Android may not read (attribute order, resource ids).
            let own = el(kind, vec![name("x.C"), permission("x.OTHER")], vec![]);
            let i = parse_axml(&build_tree(utf8, &app(permission(perm), vec![own]))).unwrap();
            let got = [
                i.accessibility_service,
                i.notification_listener,
                i.device_admin,
            ];
            assert!(got[check], "own {perm} {kind} utf8 {utf8}: {i:?}");
        }
        // And for a component anywhere in the manifest.
        let outside = root(vec![
            el("application", vec![permission(ACCESSIBILITY)], vec![]),
            bare("service"),
        ]);
        let i = parse_axml(&build_tree(utf8, &outside)).unwrap();
        assert!(i.accessibility_service);
        // An application permission only the device resolves.
        let r = app(
            (A::Ref("permission", ANDROID_PERMISSION_RES_ID), "@string/p"),
            vec![bare("service")],
        );
        let i = parse_axml(&build_tree(utf8, &r)).unwrap();
        assert!(i.truncated, "{i:?}");
        assert_eq!(i.launcher, None);
    }
}

/// Review R1: the shapes that hid an application's BIND permission. Each
/// reports the capability; an ambiguous one (a second `<application>`
/// with a permission, several permission attributes) is also truncated.
#[test]
fn application_permission_is_never_hidden() {
    let svc = |attrs: Vec<(A, &'static str)>| {
        let mut a = vec![name("x.S")];
        a.extend(attrs);
        el("service", a, vec![])
    };
    let app = |children: Vec<El>| el("application", vec![permission(ACCESSIBILITY)], children);
    for utf8 in [false, true] {
        let parse = |r: &El| parse_axml(&build_tree(utf8, r)).unwrap();
        // 1. A decoy application first, under a tag Android skips.
        for wrapper in ["foo", "uses-sdk"] {
            let r = root(vec![
                tag(wrapper, vec![el("application", vec![], vec![])]),
                app(vec![svc(vec![])]),
            ]);
            let i = parse(&r);
            assert!(i.accessibility_service, "{wrapper}: {i:?}");
        }
        // A decoy with a permission of its own: which one Android takes is
        // ambiguous here.
        let r = root(vec![
            tag(
                "foo",
                vec![el("application", vec![permission("x.DECOY")], vec![])],
            ),
            app(vec![svc(vec![])]),
        ]);
        let i = parse(&r);
        assert!(i.accessibility_service && i.truncated, "{i:?}");
        // 2. A permission attribute Android does not read on the component.
        for decoy in [
            (A::Plain("permission"), "x.OTHER"),
            (A::Android("permission", 0), "x.OTHER"),
        ] {
            let i = parse(&root(vec![app(vec![svc(vec![decoy.clone()])])]));
            assert!(i.accessibility_service, "{decoy:?}: {i:?}");
        }
        // ... or before the real one on the application.
        let r = root(vec![el(
            "application",
            vec![
                (A::Plain("permission"), "x.OTHER"),
                permission(ACCESSIBILITY),
            ],
            vec![svc(vec![])],
        )]);
        let i = parse(&r);
        assert!(i.accessibility_service && i.truncated, "{i:?}");
        // 3. Several permission attributes: @null first, then a string.
        let i = parse(&root(vec![app(vec![svc(vec![
            (A::Null("permission", ANDROID_PERMISSION_RES_ID), ""),
            (A::Plain("permission"), "x.OTHER"),
        ])])]));
        assert!(i.accessibility_service && i.truncated, "{i:?}");
        // A component permission named only by a no-namespace attribute
        // counts too.
        let i = parse(&root(vec![el(
            "application",
            vec![],
            vec![svc(vec![(A::Plain("permission"), ACCESSIBILITY)])],
        )]));
        assert!(i.accessibility_service, "{i:?}");
    }
}

/// Review N1 (fix round 4): a chunk layout other than the canonical one
/// (one string pool first, at most one resource map next, then nodes with
/// standard headers) is never read as whole, whichever pool or map Android
/// would pick.
#[test]
fn non_canonical_chunk_layout_is_truncated() {
    let svc = |attrs: Vec<(A, &'static str)>| {
        let mut a = vec![name("x.S")];
        a.extend(attrs);
        root(vec![el(
            "application",
            vec![],
            vec![el("service", a, vec![])],
        )])
    };
    for utf8 in [false, true] {
        let control = build_tree(utf8, &svc(vec![permission(ACCESSIBILITY)]));
        let i = parse_axml(&control).unwrap();
        assert!(i.accessibility_service && !i.truncated, "{i:?}");
        // P1: two pools before the nodes; the second names the BIND
        // permission where the first names x.FOO.
        let foo = chunks(&build_tree(utf8, &svc(vec![permission("x.FOOFOO")])));
        let bind = chunks(&control);
        let mut p1 = foo.clone();
        p1.insert(1, bind[0].clone());
        let i = parse_axml(&assemble(&p1)).unwrap();
        assert!(i.truncated && i.launcher != Some(false), "P1: {i:?}");
        // P2: a late resource map (header 16) after <manifest> starts turns
        // `zzz` back into a plain name.
        let zzz = chunks(&build_tree(
            utf8,
            &svc(vec![(
                A::Android("zzz", ANDROID_PERMISSION_RES_ID),
                ACCESSIBILITY,
            )]),
        ));
        let n_ids = (zzz[1].len() - 8) / 4;
        let mut p2 = zzz.clone();
        p2.insert(4, resource_map(16, &vec![0; n_ids]));
        let i = parse_axml(&assemble(&p2)).unwrap();
        assert!(i.truncated && i.launcher != Some(false), "P2: {i:?}");
        let i = parse_axml(&assemble(&zzz)).unwrap();
        assert!(i.accessibility_service && !i.truncated, "P2 control: {i:?}");
        // Other shapes: a second map before the nodes, a map with another
        // header size, a pool after the nodes start, an unknown chunk, a
        // node header that is not 16 bytes, no pool first, a file header
        // that is not 8 bytes.
        let ids = vec![0; n_ids];
        let mut shapes: Vec<(&str, Vec<u8>)> = Vec::new();
        let mut c = bind.clone();
        c.insert(2, resource_map(8, &ids));
        shapes.push(("second map", assemble(&c)));
        let mut c = bind.clone();
        c[1] = resource_map(12, &ids);
        shapes.push(("map header 12", assemble(&c)));
        let mut c = bind.clone();
        c.insert(4, bind[0].clone());
        shapes.push(("late pool", assemble(&c)));
        let mut c = bind.clone();
        c.insert(3, vec![0x34, 0x12, 8, 0, 8, 0, 0, 0]);
        shapes.push(("unknown chunk", assemble(&c)));
        let mut c = bind.clone();
        c[2][2] = 20;
        let len = c[2].len();
        c[2].resize(len + 4, 0);
        let n = c[2].len() as u32;
        c[2][4..8].copy_from_slice(&n.to_le_bytes());
        shapes.push(("namespace header 20", assemble(&c)));
        let mut c = bind.clone();
        c.swap(0, 1);
        shapes.push(("map first", assemble(&c)));
        let mut f = assemble(&bind);
        f.splice(8..8, [0u8; 4]);
        f[2] = 12;
        let n = f.len() as u32;
        f[4..8].copy_from_slice(&n.to_le_bytes());
        shapes.push(("file header 12", f));
        for (what, f) in &shapes {
            let i = parse_axml(f).unwrap();
            assert!(i.truncated && i.launcher != Some(false), "{what}: {i:?}");
        }
    }
}

/// A UTF-8 record whose two lengths say `n` and whose bytes are `bytes`
/// (no terminator added).
fn utf8_raw(n: usize, bytes: &[u8]) -> Vec<u8> {
    assert!(n < 0x80);
    let mut r = vec![n as u8, n as u8];
    r.extend_from_slice(bytes);
    r
}

/// Review S1 (fix round 5): a manifest string is read only in the exact
/// form aapt2 writes; any other form leaves the manifest truncated, never
/// a wrong fact as complete. Probes A–E of the review.
#[test]
fn non_canonical_strings_are_truncated() {
    let svc = |perm: &'static str| {
        root(vec![el(
            "application",
            vec![],
            vec![el("service", vec![name("x.S"), permission(perm)], vec![])],
        )])
    };
    let check = |what: &str, f: &[u8]| {
        let i = parse_axml(f).unwrap();
        assert!(i.truncated && i.launcher.is_none(), "{what}: {i:?}");
    };
    let bind = format!("{ACCESSIBILITY}\0x");
    // A: the service permission with a NUL inside its declared bytes.
    let base = build_tree(true, &svc(ACCESSIBILITY));
    let mut rec = utf8_raw(bind.len(), bind.as_bytes());
    rec.push(0);
    check("A", &with_raw_string(&base, ACCESSIBILITY, 0, &rec));
    // B: the tag `service\0x`.
    let mut rec = utf8_raw(9, b"service\0x");
    rec.push(0);
    check("B", &with_raw_string(&base, "service", 0, &rec));
    // C: UTF-16, the tag `service` at an odd offset.
    let base16 = build_tree(false, &svc(ACCESSIBILITY));
    let mut rec = vec![0x00, 0x80, 0x07, 0x00];
    for u in "service".encode_utf16() {
        rec.extend_from_slice(&u.to_le_bytes());
    }
    rec.extend_from_slice(&[0; 4000]);
    check("C", &with_raw_string(&base16, "service", 1, &rec));
    // C2: the same bytes at an even offset are a long form for a short
    // string, which aapt2 does not write either.
    check("C2", &with_raw_string(&base16, "service", 2, &rec));
    // D: a uses-permission with a NUL inside.
    let sms = "android.permission.SEND_SMS";
    let base = build_tree(
        true,
        &root(vec![el("uses-permission", vec![name(sms)], vec![])]),
    );
    let mut rec = utf8_raw(sms.len() + 2, format!("{sms}\0x").as_bytes());
    rec.push(0);
    check("D", &with_raw_string(&base, sms, 0, &rec));
    // E: the action MAIN with no NUL at its declared length.
    let base = build_tree(
        true,
        &root(vec![el(
            "application",
            vec![],
            vec![activity("activity", vec![filter(MAIN, LAUNCHER)])],
        )]),
    );
    let mut rec = utf8_raw(MAIN.len(), MAIN.as_bytes());
    rec.extend_from_slice(b"x.HIDDEN\0");
    check("E", &with_raw_string(&base, MAIN, 0, &rec));
    // More shapes, in both encodings where they apply.
    let base = build_tree(true, &svc(ACCESSIBILITY));
    // Overlong UTF-8 (`a` as C1 A1) in the tag.
    let mut rec = utf8_raw(7, b"serv\xc1\xa1ce");
    rec[1] = 8;
    rec.push(0);
    check("overlong", &with_raw_string(&base, "service", 0, &rec));
    // A surrogate written in UTF-8 (CESU), and a char count that does not
    // match the bytes.
    let mut rec = utf8_raw(9, b"service\xed\xa0\x80");
    rec[1] = 10;
    rec.push(0);
    check("cesu", &with_raw_string(&base, "service", 0, &rec));
    let mut rec = record(true, "service");
    rec[0] = 6;
    check("char count", &with_raw_string(&base, "service", 0, &rec));
    // A length in the two-byte form for a short string.
    let mut rec = vec![0x80, 7, 7];
    rec.extend_from_slice(b"service\0");
    check("long length", &with_raw_string(&base, "service", 0, &rec));
    // A string that runs past the pool.
    let rec = utf8_raw(100, b"service\0");
    check("past the pool", &with_raw_string(&base, "service", 0, &rec));
    // UTF-16: a NUL unit inside, no NUL at the end, a lone surrogate.
    for (what, units) in [
        ("utf16 nul", &[0x73u16, 0, 0x65][..]),
        ("utf16 lone surrogate", &[0x73, 0xd800, 0x65][..]),
    ] {
        let mut rec = Vec::new();
        rec.extend_from_slice(&(units.len() as u16).to_le_bytes());
        for u in units {
            rec.extend_from_slice(&u.to_le_bytes());
        }
        rec.extend_from_slice(&[0, 0]);
        check(what, &with_raw_string(&base16, "service", 0, &rec));
    }
    let mut rec = record(false, "service");
    let n = rec.len();
    rec[n - 2] = b'x';
    check(
        "utf16 no end",
        &with_raw_string(&base16, "service", 0, &rec),
    );
}

/// Review S1: an element or attribute that names a string the pool does
/// not have, and a pool whose header does not match its strings, leave the
/// manifest truncated.
#[test]
fn string_references_and_pool_geometry_are_checked() {
    for utf8 in [false, true] {
        let base = build_tree(
            utf8,
            &root(vec![el(
                "application",
                vec![],
                vec![el(
                    "service",
                    vec![name("x.S"), permission(ACCESSIBILITY)],
                    vec![],
                )],
            )]),
        );
        let control = parse_axml(&base).unwrap();
        assert!(control.accessibility_service && !control.truncated);
        let cs = chunks(&base);
        let count = u32::from_le_bytes(cs[0][8..12].try_into().unwrap());
        // The first attribute of the last start element: its raw value,
        // its typed string, its name and its namespace out of range.
        let last = cs.iter().rposition(|c| c[0..2] == [0x02, 0x01]).unwrap();
        for at in [16 + 20 + 4, 16 + 20 + 8, 16 + 20 + 16, 16 + 4, 16 + 20] {
            let mut c = cs.clone();
            c[last][at..at + 4].copy_from_slice(&(count + 3).to_le_bytes());
            let i = parse_axml(&assemble(&c)).unwrap();
            assert!(i.truncated && i.launcher.is_none(), "{utf8} {at}: {i:?}");
        }
        // A namespace node naming a missing string.
        let mut c = cs.clone();
        c[2][20..24].copy_from_slice(&(count + 3).to_le_bytes());
        let i = parse_axml(&assemble(&c)).unwrap();
        assert!(i.truncated, "{utf8} namespace: {i:?}");
        // A style count with no style section, and strings that start
        // before the end of the offsets.
        let mut c = cs.clone();
        c[0][12..16].copy_from_slice(&1u32.to_le_bytes());
        let i = parse_axml(&assemble(&c)).unwrap();
        assert!(i.truncated, "{utf8} styles: {i:?}");
        let mut c = cs.clone();
        let start = u32::from_le_bytes(c[0][20..24].try_into().unwrap());
        c[0][20..24].copy_from_slice(&(start - 4).to_le_bytes());
        let i = parse_axml(&assemble(&c)).unwrap();
        assert!(i.truncated, "{utf8} strings start: {i:?}");
    }
}

/// Review S1: what aapt2 itself writes stays complete, with every fact.
#[test]
fn aapt2_output_is_complete() {
    for m in [
        &aapt2_fixtures::MANIFEST[..],
        &aapt2_fixtures::MANIFEST_DEBUG[..],
    ] {
        let i = parse_axml(m).unwrap();
        assert!(!i.truncated, "{i:?}");
        assert_eq!(i.package.as_deref(), Some("com.example.fixture"));
        assert_eq!(
            i.permissions,
            ["android.permission.INTERNET", "android.permission.SEND_SMS"]
        );
        assert!(i.accessibility_service && i.device_admin && !i.notification_listener);
        assert_eq!(i.launcher, Some(true));
    }
    let i = parse_axml(&aapt2_fixtures::RES_XML_UTF8).unwrap();
    assert!(!i.truncated, "{i:?}");
}

/// Director ruling (a), review m1/m2 and Note 1: each pool rule is pinned
/// by a probe that only that rule rejects. The service manifest reads
/// complete with the BIND permission; every probe must leave it truncated
/// with no launcher fact.
#[test]
fn each_pool_rule_is_pinned_alone() {
    let svc = root(vec![el(
        "application",
        vec![],
        vec![el(
            "service",
            vec![name("x.S"), permission(ACCESSIBILITY)],
            vec![],
        )],
    )]);
    let check = |what: &str, f: &[u8]| {
        let i = parse_axml(f).unwrap();
        assert!(i.truncated && i.launcher.is_none(), "{what}: {i:?}");
    };
    // m1, strict UTF-8: `serv\xC1\xA1ce` with the UTF-16 count a lenient
    // decoder gives (8: two replacement characters), so only strictness
    // rejects it. ART would read the overlong `a` as `service`.
    let base8 = build_tree(true, &svc);
    let mut rec = utf8_raw(8, b"serv\xc1\xa1ce");
    rec.push(0);
    check(
        "lenient count",
        &with_raw_string(&base8, "service", 0, &rec),
    );
    // m1, even UTF-16 offset: a record that is valid where it starts, at an
    // odd offset, where Android rounds the offset down.
    let base16 = build_tree(false, &svc);
    check(
        "odd offset",
        &with_raw_string(&base16, "service", 1, &record(false, "service")),
    );
    for base in [&base8, &base16] {
        let cs = chunks(base);
        let set =
            |c: &mut Vec<u8>, at: usize, v: u32| c[at..at + 4].copy_from_slice(&v.to_le_bytes());
        let get = |c: &[u8], at: usize| u32::from_le_bytes(c[at..at + 4].try_into().unwrap());
        // Note 1: a gap between the offsets and the strings (offsets are
        // relative to the strings, so every string still reads the same).
        let mut c = cs.clone();
        let start = get(&c[0], 20) as usize;
        c[0].splice(start..start, [0u8; 4]);
        set(&mut c[0], 20, start as u32 + 4);
        let n = c[0].len() as u32;
        set(&mut c[0], 4, n);
        check("gap before the strings", &assemble(&c));
        // Note 1: a styles offset with no styles.
        let mut c = cs.clone();
        set(&mut c[0], 24, start as u32);
        check("styles offset, no styles", &assemble(&c));
        // m2, the byte budget: 256 more entries that all point at one
        // 1000-byte string (each canonical on its own). Read once per
        // entry they would cost about 256 000 byte checks in a string
        // data of about 1 KiB; past the budget the pool is not read whole.
        let (utf8, strings) = pool_strings(&cs[0]);
        let mut data = Vec::new();
        let mut offsets = Vec::new();
        for s in &strings {
            offsets.push(data.len() as u32);
            data.extend(record(utf8, s));
        }
        let big = data.len() as u32;
        data.extend(record(utf8, &"a".repeat(1000)));
        offsets.push(big);
        let mut shared = offsets.clone();
        shared.extend(std::iter::repeat_n(big, 256));
        let mut c = cs.clone();
        c[0] = raw_pool(utf8, &data, &offsets);
        let i = parse_axml(&assemble(&c)).unwrap();
        assert!(
            i.accessibility_service && !i.truncated,
            "budget control: {i:?}"
        );
        c[0] = raw_pool(utf8, &data, &shared);
        check("shared bytes past the budget", &assemble(&c));
    }
}
