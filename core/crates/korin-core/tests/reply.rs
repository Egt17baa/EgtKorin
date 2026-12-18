// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
//! The analyzer reply schema accepts only its documented JSON forms.

use korin_core::scan::reply::{ANALYZER_VERSION, ReplyError, ReplyKind, parse_reply};

fn app(body: &str) -> String {
    format!(r#"{{"v":1,"kind":"app","analyzer":{ANALYZER_VERSION},"issues":[],{body}}}"#)
}

fn file(body: &str) -> String {
    format!(
        r#"{{"v":1,"kind":"file","analyzer":{ANALYZER_VERSION},"issues":[],"format":"apk",{body}}}"#
    )
}

const APK: &str = r#"{"package":"a.b","permissions":[],"accessibility_service":false,"notification_listener":false,"device_admin":false,"launcher":true,"trackers":[]}"#;
const SHA: &str = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";

/// The cases of `cases` that `parse_reply` does not reject as [`ReplyError::Json`].
fn accepted(cases: &[(String, ReplyKind)]) -> Vec<String> {
    cases
        .iter()
        .filter(|(json, kind)| {
            !matches!(
                parse_reply(json.as_bytes(), *kind),
                Err(ReplyError::Json(_))
            )
        })
        .map(|(json, _)| json.clone())
        .collect()
}

/// `serde` derives also accept a struct as a sequence of its field values, and a unit enum as
/// a one-key object (`{"app":null}`). The reply is objects and plain strings only: each of those
/// other forms, at every level, is rejected.
#[test]
fn array_and_enum_object_forms_are_rejected() {
    let ok_app = app(r#""trackers":["fake"],"dex_bytes":0"#);
    let ok_file = file(&format!(
        r#""findings":[{{"code":"office_macro","path":""}}],"entries":[{{"path":"a","sha256":"{SHA}"}}],"apk":{APK}"#
    ));
    parse_reply(ok_app.as_bytes(), ReplyKind::App).expect("app reply");
    parse_reply(ok_file.as_bytes(), ReplyKind::File).expect("file reply");

    let cases = [
        // The whole reply as an array of its field values (field order of the schema).
        (
            format!(r#"[1,"app",{ANALYZER_VERSION},[],["fake"],0,null,null,null]"#),
            ReplyKind::App,
        ),
        // `kind` as a one-key object.
        (
            format!(
                r#"{{"v":1,"kind":{{"app":null}},"analyzer":{ANALYZER_VERSION},"issues":[],"trackers":["fake"],"dex_bytes":0}}"#
            ),
            ReplyKind::App,
        ),
        // A finding, an entry and the apk as arrays.
        (
            file(&format!(
                r#""findings":[["office_macro",""]],"entries":[{{"path":"a","sha256":"{SHA}"}}],"apk":{APK}"#
            )),
            ReplyKind::File,
        ),
        (
            file(&format!(
                r#""findings":[],"entries":[["a","{SHA}"]],"apk":{APK}"#
            )),
            ReplyKind::File,
        ),
        (
            file(r#""findings":[],"entries":[],"apk":["a.b",[],false,false,false,true,[]]"#),
            ReplyKind::File,
        ),
    ];
    let accepted = accepted(&cases);
    assert!(accepted.is_empty(), "accepted: {accepted:#?}");
}

/// A field of the other kind is unknown even when it is `null` (formats.md, `parse_reply` step 2:
/// «un campo del otro tipo tampoco»); only `apk`, `package` and `launcher` may be `null`.
#[test]
fn null_field_of_the_other_kind_is_rejected() {
    let mut cases = Vec::new();
    for field in ["format", "findings", "entries"] {
        cases.push((
            app(&format!(
                r#""trackers":["fake"],"dex_bytes":0,"{field}":null"#
            )),
            ReplyKind::App,
        ));
    }
    for field in ["trackers", "dex_bytes"] {
        cases.push((
            file(&format!(
                r#""findings":[],"entries":[],"apk":{APK},"{field}":null"#
            )),
            ReplyKind::File,
        ));
    }
    let accepted = accepted(&cases);
    assert!(accepted.is_empty(), "accepted: {accepted:#?}");
}
