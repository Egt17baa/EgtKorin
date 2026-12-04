// SPDX-License-Identifier: Apache-2.0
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
    for &(ans, aname, val) in attrs {
        p32(&mut c, ans);
        p32(&mut c, aname);
        p32(&mut c, val); // rawValue
        p16(&mut c, 8); // typedValue.size
        c.push(0);
        c.push(0x03); // TYPE_STRING
        p32(&mut c, val);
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
