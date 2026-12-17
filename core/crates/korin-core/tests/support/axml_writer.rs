// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
//! Minimal AXML writer for tests only.
#![allow(dead_code)]

pub const ANDROID_NAME_RES_ID: u32 = 0x0101_0003;
const NONE: u32 = 0xFFFF_FFFF;

#[derive(Clone, Debug)]
pub struct Spec {
    pub utf8: bool,
    pub package: &'static str,
    pub perms: Vec<&'static str>,
    pub perm_element: &'static str,
    /// Blank the attribute-name string "name" (resource map still maps it).
    pub obfuscate_name: bool,
    /// Number of identical name attributes per permission element.
    pub attrs_per_perm: usize,
}

impl Spec {
    pub fn standard(utf8: bool) -> Spec {
        Spec {
            utf8,
            package: "com.example.app",
            perms: vec!["android.permission.READ_SMS", "android.permission.INTERNET"],
            perm_element: "uses-permission",
            obfuscate_name: false,
            attrs_per_perm: 1,
        }
    }
}

pub fn build_manifest(utf8: bool) -> Vec<u8> {
    build(&Spec::standard(utf8))
}

fn p16(v: &mut Vec<u8>, x: u16) {
    v.extend_from_slice(&x.to_le_bytes());
}
fn p32(v: &mut Vec<u8>, x: u32) {
    v.extend_from_slice(&x.to_le_bytes());
}

fn intern(pool: &mut Vec<String>, s: &str) -> u32 {
    if let Some(i) = pool.iter().position(|p| p == s) {
        return i as u32;
    }
    pool.push(s.to_string());
    (pool.len() - 1) as u32
}

fn varint8(v: &mut Vec<u8>, n: usize) {
    if n > 0x7f {
        v.push(0x80 | (n >> 8) as u8);
    }
    v.push((n & 0xff) as u8);
}

fn string_pool(strings: &[String], utf8: bool) -> Vec<u8> {
    let mut offsets = Vec::new();
    let mut data = Vec::new();
    for s in strings {
        offsets.push(data.len() as u32);
        if utf8 {
            varint8(&mut data, s.chars().count());
            varint8(&mut data, s.len());
            data.extend_from_slice(s.as_bytes());
            data.push(0);
        } else {
            let units: Vec<u16> = s.encode_utf16().collect();
            p16(&mut data, units.len() as u16);
            for u in units {
                p16(&mut data, u);
            }
            p16(&mut data, 0);
        }
    }
    while data.len() % 4 != 0 {
        data.push(0);
    }
    let header = 28usize;
    let strings_start = header + offsets.len() * 4;
    let mut c = Vec::new();
    p16(&mut c, 0x0001);
    p16(&mut c, header as u16);
    p32(&mut c, (strings_start + data.len()) as u32);
    p32(&mut c, strings.len() as u32);
    p32(&mut c, 0);
    p32(&mut c, if utf8 { 0x100 } else { 0 });
    p32(&mut c, strings_start as u32);
    p32(&mut c, 0);
    for o in offsets {
        p32(&mut c, o);
    }
    c.extend_from_slice(&data);
    c
}

fn node_header(c: &mut Vec<u8>, ty: u16, size: u32) {
    p16(c, ty);
    p16(c, 16);
    p32(c, size);
    p32(c, 1); // line number
    p32(c, NONE); // comment
}

fn start_element(ns: u32, name: u32, attrs: &[(u32, u32, u32)]) -> Vec<u8> {
    // attrs: (ns, name, string value index)
    let typed: Vec<_> = attrs
        .iter()
        .map(|&(ans, aname, val)| (ans, aname, val, 0x03, val))
        .collect();
    start_element_typed(ns, name, &typed)
}

/// Value type of a boolean attribute as aapt2 compiles it.
const TYPE_INT_BOOLEAN: u8 = 0x12;
/// Value type of a reference to a resource.
const TYPE_REFERENCE: u8 = 0x01;

fn start_element_typed(ns: u32, name: u32, attrs: &[(u32, u32, u32, u8, u32)]) -> Vec<u8> {
    // attrs: (ns, name, rawValue, typedValue.dataType, typedValue.data)
    let size = 16 + 20 + attrs.len() * 20;
    let mut c = Vec::new();
    node_header(&mut c, 0x0102, size as u32);
    p32(&mut c, ns);
    p32(&mut c, name);
    p16(&mut c, 20); // attributeStart
    p16(&mut c, 20); // attributeSize
    p16(&mut c, attrs.len() as u16);
    p16(&mut c, 0);
    p16(&mut c, 0);
    p16(&mut c, 0);
    for &(ans, aname, raw, ty, data) in attrs {
        p32(&mut c, ans);
        p32(&mut c, aname);
        p32(&mut c, raw);
        p16(&mut c, 8); // typedValue.size
        c.push(0);
        c.push(ty);
        p32(&mut c, data);
    }
    c
}

fn end_element(ns: u32, name: u32) -> Vec<u8> {
    let mut c = Vec::new();
    node_header(&mut c, 0x0103, 24);
    p32(&mut c, ns);
    p32(&mut c, name);
    c
}

fn namespace(ty: u16, prefix: u32, uri: u32) -> Vec<u8> {
    let mut c = Vec::new();
    node_header(&mut c, ty, 24);
    p32(&mut c, prefix);
    p32(&mut c, uri);
    c
}

pub fn build(spec: &Spec) -> Vec<u8> {
    let mut pool: Vec<String> = Vec::new();
    let name_attr = intern(&mut pool, if spec.obfuscate_name { "" } else { "name" });
    let package_attr = intern(&mut pool, "package");
    let prefix = intern(&mut pool, "android");
    let uri = intern(&mut pool, "http://schemas.android.com/apk/res/android");
    let manifest = intern(&mut pool, "manifest");
    let perm_el = intern(&mut pool, spec.perm_element);
    let package = intern(&mut pool, spec.package);
    let perm_vals: Vec<u32> = spec.perms.iter().map(|p| intern(&mut pool, p)).collect();

    let mut chunks = Vec::new();
    chunks.extend(string_pool(&pool, spec.utf8));

    let mut rm = Vec::new();
    p16(&mut rm, 0x0180);
    p16(&mut rm, 8);
    p32(&mut rm, 8 + 4 * pool.len() as u32);
    for i in 0..pool.len() as u32 {
        p32(
            &mut rm,
            if i == name_attr {
                ANDROID_NAME_RES_ID
            } else {
                0
            },
        );
    }
    chunks.extend(rm);

    chunks.extend(namespace(0x0100, prefix, uri));
    chunks.extend(start_element(
        NONE,
        manifest,
        &[(NONE, package_attr, package)],
    ));
    for &v in &perm_vals {
        chunks.extend(start_element(
            NONE,
            perm_el,
            &vec![(uri, name_attr, v); spec.attrs_per_perm],
        ));
        chunks.extend(end_element(NONE, perm_el));
    }
    chunks.extend(end_element(NONE, manifest));
    chunks.extend(namespace(0x0101, prefix, uri));

    let mut out = Vec::new();
    p16(&mut out, 0x0003);
    p16(&mut out, 8);
    p32(&mut out, 8 + chunks.len() as u32);
    out.extend(chunks);
    out
}

/// Resource id of `android:permission`.
pub const ANDROID_PERMISSION_RES_ID: u32 = 0x0101_0006;
const ANDROID_URI: &str = "http://schemas.android.com/apk/res/android";

/// The name of an attribute in a [`El`] tree.
#[derive(Clone, Debug)]
pub enum A {
    /// In the android namespace, with its resource id (0: none in the map).
    Android(&'static str, u32),
    /// No namespace and no resource id.
    Plain(&'static str),
    /// In the android namespace, with its resource id, compiled as a
    /// boolean (no raw string) from the value "true" or "false".
    Bool(&'static str, u32),
    /// In the android namespace, with its resource id, compiled as a
    /// reference to a resource (`@bool/…`), which only the device resolves.
    Ref(&'static str, u32),
    /// In the android namespace, with its resource id, a string whose
    /// typed data is the given string while its raw value is the pair's
    /// value (`None`: no raw value), as a crafted file may write it.
    Typed(&'static str, u32, &'static str, bool),
    /// In the android namespace, with its resource id, `@null`
    /// (`TYPE_NULL`, no raw value).
    Null(&'static str, u32),
}

/// An element of a manifest tree: name, string attributes, children.
#[derive(Clone, Debug)]
pub struct El {
    pub name: &'static str,
    pub attrs: Vec<(A, &'static str)>,
    pub children: Vec<El>,
}

pub fn el(name: &'static str, attrs: Vec<(A, &'static str)>, children: Vec<El>) -> El {
    El {
        name,
        attrs,
        children,
    }
}

/// `android:name`.
pub fn name(v: &'static str) -> (A, &'static str) {
    (A::Android("name", ANDROID_NAME_RES_ID), v)
}

/// Resource id of `android:enabled`.
pub const ANDROID_ENABLED_RES_ID: u32 = 0x0101_000e;

/// `android:enabled`, compiled as a boolean.
pub fn enabled(v: &'static str) -> (A, &'static str) {
    (A::Bool("enabled", ANDROID_ENABLED_RES_ID), v)
}

/// `android:enabled="@bool/…"`, a reference only the device resolves.
pub fn enabled_ref() -> (A, &'static str) {
    (A::Ref("enabled", ANDROID_ENABLED_RES_ID), "@bool/x")
}

/// `android:permission`.
pub fn permission(v: &'static str) -> (A, &'static str) {
    (A::Android("permission", ANDROID_PERMISSION_RES_ID), v)
}

fn intern_tree(pool: &mut Vec<String>, ids: &mut Vec<u32>, e: &El) {
    for (a, _) in &e.attrs {
        let (n, id) = match a {
            A::Android(n, id)
            | A::Bool(n, id)
            | A::Ref(n, id)
            | A::Typed(n, id, ..)
            | A::Null(n, id) => (*n, *id),
            A::Plain(n) => (*n, 0),
        };
        // Attribute names come first in the pool, as aapt2 lays them out, so
        // that the resource map covers them. The same name with another id
        // is a distinct pool entry (aapt2 keeps such strings apart too).
        if !pool.iter().zip(ids.iter()).any(|(p, i)| p == n && *i == id) {
            pool.push(n.to_string());
            ids.push(id);
        }
    }
    for c in &e.children {
        intern_tree(pool, ids, c);
    }
}

fn values_tree(pool: &mut Vec<String>, e: &El) {
    intern(pool, e.name);
    for (a, v) in &e.attrs {
        intern(pool, v);
        if let A::Typed(_, _, t, _) = a {
            intern(pool, t);
        }
    }
    for c in &e.children {
        values_tree(pool, c);
    }
}

fn emit_tree(out: &mut Vec<u8>, pool: &[String], ids: &[u32], uri: u32, e: &El) {
    let find = |s: &str| pool.iter().position(|p| p == s).unwrap() as u32;
    let attrs: Vec<(u32, u32, u32, u8, u32)> = e
        .attrs
        .iter()
        .map(|(a, v)| {
            let (ns, n, id) = match a {
                A::Android(n, id)
                | A::Bool(n, id)
                | A::Ref(n, id)
                | A::Typed(n, id, ..)
                | A::Null(n, id) => (uri, *n, *id),
                A::Plain(n) => (NONE, *n, 0),
            };
            let idx = pool
                .iter()
                .zip(ids)
                .position(|(p, i)| p == n && *i == id)
                .unwrap() as u32;
            match a {
                A::Bool(..) => {
                    let data = if *v == "true" { u32::MAX } else { 0 };
                    (ns, idx, NONE, TYPE_INT_BOOLEAN, data)
                }
                A::Ref(..) => (ns, idx, NONE, TYPE_REFERENCE, 0x7f05_0001),
                A::Null(..) => (ns, idx, NONE, 0x00, 0),
                A::Typed(_, _, t, has_raw) => {
                    let raw = if *has_raw { find(v) } else { NONE };
                    (ns, idx, raw, 0x03, find(t))
                }
                _ => (ns, idx, find(v), 0x03, find(v)),
            }
        })
        .collect();
    let name = find(e.name);
    out.extend(start_element_typed(NONE, name, &attrs));
    for c in &e.children {
        emit_tree(out, pool, ids, uri, c);
    }
    out.extend(end_element(NONE, name));
}

/// A manifest with `root` as its document element.
pub fn build_tree(utf8: bool, root: &El) -> Vec<u8> {
    let mut pool: Vec<String> = Vec::new();
    let mut ids: Vec<u32> = Vec::new();
    intern_tree(&mut pool, &mut ids, root);
    let n_attr_names = pool.len();
    let prefix = intern(&mut pool, "android");
    let uri = intern(&mut pool, ANDROID_URI);
    values_tree(&mut pool, root);

    let mut chunks = Vec::new();
    chunks.extend(string_pool(&pool, utf8));
    let mut rm = Vec::new();
    p16(&mut rm, 0x0180);
    p16(&mut rm, 8);
    p32(&mut rm, 8 + 4 * n_attr_names as u32);
    for id in &ids {
        p32(&mut rm, *id);
    }
    chunks.extend(rm);
    chunks.extend(namespace(0x0100, prefix, uri));
    emit_tree(&mut chunks, &pool, &ids, uri, root);
    chunks.extend(namespace(0x0101, prefix, uri));

    let mut out = Vec::new();
    p16(&mut out, 0x0003);
    p16(&mut out, 8);
    p32(&mut out, 8 + chunks.len() as u32);
    out.extend(chunks);
    out
}

/// `<manifest package=…><application>children</application></manifest>`.
pub fn app_manifest(utf8: bool, children: Vec<El>) -> Vec<u8> {
    build_tree(
        utf8,
        &el(
            "manifest",
            vec![(A::Plain("package"), "com.example.app")],
            vec![el("application", vec![], children)],
        ),
    )
}

/// The chunks after the 8-byte XML file header, each whole.
pub fn chunks(file: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut pos = 8;
    while pos < file.len() {
        let size = u32::from_le_bytes(file[pos + 4..pos + 8].try_into().unwrap()) as usize;
        out.push(file[pos..pos + size].to_vec());
        pos += size;
    }
    out
}

/// An XML file from its chunks, with the standard 8-byte header.
pub fn assemble(chunks: &[Vec<u8>]) -> Vec<u8> {
    let body: Vec<u8> = chunks.concat();
    let mut out = Vec::new();
    p16(&mut out, 0x0003);
    p16(&mut out, 8);
    p32(&mut out, 8 + body.len() as u32);
    out.extend(body);
    out
}

/// A resource map chunk with `header` bytes of header and these ids.
pub fn resource_map(header: u16, ids: &[u32]) -> Vec<u8> {
    let mut rm = Vec::new();
    p16(&mut rm, 0x0180);
    p16(&mut rm, header);
    p32(&mut rm, u32::from(header) + 4 * ids.len() as u32);
    rm.resize(usize::from(header), 0);
    for id in ids {
        p32(&mut rm, *id);
    }
    rm
}

/// The strings of the writer's own pool chunk (canonical, as written by
/// [`build_tree`]), and whether it is UTF-8.
pub fn pool_strings(pool: &[u8]) -> (bool, Vec<String>) {
    let u32_at = |at: usize| u32::from_le_bytes(pool[at..at + 4].try_into().unwrap()) as usize;
    let (count, utf8, start) = (u32_at(8), u32_at(16) & 0x100 != 0, u32_at(20));
    let strings = (0..count)
        .map(|i| {
            let pos = start + u32_at(28 + 4 * i);
            if utf8 {
                let skip = |p: usize| if pool[p] & 0x80 != 0 { 2 } else { 1 };
                let p = pos + skip(pos);
                let len = if pool[p] & 0x80 != 0 {
                    (usize::from(pool[p] & 0x7f) << 8) | usize::from(pool[p + 1])
                } else {
                    usize::from(pool[p])
                };
                let d = p + skip(p);
                String::from_utf8(pool[d..d + len].to_vec()).unwrap()
            } else {
                let len = usize::from(u16::from_le_bytes([pool[pos], pool[pos + 1]]));
                let units: Vec<u16> = (0..len)
                    .map(|k| u16::from_le_bytes([pool[pos + 2 + 2 * k], pool[pos + 3 + 2 * k]]))
                    .collect();
                String::from_utf16(&units).unwrap()
            }
        })
        .collect();
    (utf8, strings)
}

/// A string record as aapt2 writes it: its lengths, its data and a NUL.
pub fn record(utf8: bool, s: &str) -> Vec<u8> {
    let mut r = Vec::new();
    if utf8 {
        varint8(&mut r, s.encode_utf16().count());
        varint8(&mut r, s.len());
        r.extend_from_slice(s.as_bytes());
        r.push(0);
    } else {
        let units: Vec<u16> = s.encode_utf16().collect();
        p16(&mut r, units.len() as u16);
        for u in units {
            p16(&mut r, u);
        }
        p16(&mut r, 0);
    }
    r
}

/// A string pool chunk from raw string data and the offsets of its
/// strings in it (the data is padded to 4 bytes).
pub fn raw_pool(utf8: bool, data: &[u8], offsets: &[u32]) -> Vec<u8> {
    let mut data = data.to_vec();
    while !data.len().is_multiple_of(4) {
        data.push(0);
    }
    let strings_start = 28 + offsets.len() * 4;
    let mut c = Vec::new();
    p16(&mut c, 0x0001);
    p16(&mut c, 28);
    p32(&mut c, (strings_start + data.len()) as u32);
    p32(&mut c, offsets.len() as u32);
    p32(&mut c, 0);
    p32(&mut c, if utf8 { 0x100 } else { 0 });
    p32(&mut c, strings_start as u32);
    p32(&mut c, 0);
    for o in offsets {
        p32(&mut c, *o);
    }
    c.extend_from_slice(&data);
    c
}

/// `file` with string `target` of its pool written as the raw `rec`
/// (after `pad` bytes of padding), every other string as aapt2 writes it.
pub fn with_raw_string(file: &[u8], target: &str, pad: usize, rec: &[u8]) -> Vec<u8> {
    let mut cs = chunks(file);
    let (utf8, strings) = pool_strings(&cs[0]);
    // Every other string first, as aapt2 lays them out; the target last,
    // so that its padding moves no other string.
    let mut data = Vec::new();
    let mut offsets = vec![0; strings.len()];
    for (i, s) in strings.iter().enumerate().filter(|(_, s)| *s != target) {
        offsets[i] = data.len() as u32;
        data.extend(record(utf8, s));
    }
    let i = strings
        .iter()
        .position(|s| s == target)
        .expect("target in the pool");
    data.resize(data.len() + pad, 0x41);
    offsets[i] = data.len() as u32;
    data.extend_from_slice(rec);
    cs[0] = raw_pool(utf8, &data, &offsets);
    assemble(&cs)
}
