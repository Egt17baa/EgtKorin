// SPDX-License-Identifier: Apache-2.0
use korin_core::scan::{ManifestInfo, parse_axml};
use proptest::prelude::*;

#[path = "support/axml_writer.rs"]
mod axml_writer;
use axml_writer::{
    A, El, Spec, app_manifest, build, build_manifest, build_tree, el, enabled, enabled_ref, name,
    permission,
};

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
        assert_eq!(
            parse_axml(&b),
            Some(ManifestInfo {
                launcher: Some(false),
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
    // what Android reads; a `permission` attribute outside the android
    // namespace with another resource id is not.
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
        assert!(!i.accessibility_service);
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
        // The filter one level too deep (L1), or inside another filter.
        activity(
            "activity",
            vec![el(
                "meta-data",
                vec![name("m")],
                vec![filter(MAIN, LAUNCHER)],
            )],
        ),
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
