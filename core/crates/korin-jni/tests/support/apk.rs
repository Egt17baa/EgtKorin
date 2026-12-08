// SPDX-License-Identifier: Apache-2.0
//! Fabricated APKs for the app-scan tests (`tests/api.rs`, `tests/jvm.rs`): a minimal writer of
//! stored (uncompressed) ZIP archives, so `korin-jni` needs no `zip` dev-dependency, and a
//! one-tracker `trackers.json`. The DEX inside comes from `korin-core`'s test builder. All data is
//! fabricated by the project.
#![allow(dead_code)]

/// Descriptor prefix of the fabricated tracker.
pub const FAKE_PREFIX: &str = "Lio/github/egt17baa/fake/";
/// A type the fabricated tracker matches.
pub const FAKE_TYPE: &str = "Lio/github/egt17baa/fake/Sdk;";

/// A valid `trackers.json` with the single tracker `fake`.
pub fn trackers_json() -> String {
    format!(
        r#"{{"format":1,"license":"Apache-2.0","trackers":[{{"id":"fake","name":"Fake","category":"ads","prefixes":["{FAKE_PREFIX}"]}}]}}"#
    )
}

/// CRC-32 (IEEE), bit by bit: test data is small.
pub fn crc32(data: &[u8]) -> u32 {
    let mut c = !0u32;
    for &b in data {
        c ^= u32::from(b);
        for _ in 0..8 {
            c = if c & 1 == 0 {
                c >> 1
            } else {
                (c >> 1) ^ 0xEDB8_8320
            };
        }
    }
    !c
}

fn u16le(out: &mut Vec<u8>, v: usize) {
    out.extend_from_slice(&u16::try_from(v).expect("u16").to_le_bytes());
}

fn u32le(out: &mut Vec<u8>, v: usize) {
    out.extend_from_slice(&u32::try_from(v).expect("u32").to_le_bytes());
}

/// A ZIP archive holding `entries` stored (method 0), in order.
pub fn stored_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut cd = Vec::new();
    for (name, data) in entries {
        let offset = out.len();
        let crc = crc32(data) as usize;
        // Local file header.
        u32le(&mut out, 0x0403_4b50);
        for v in [20, 0, 0, 0, 0] {
            u16le(&mut out, v); // version needed, flags, method, time, date
        }
        u32le(&mut out, crc);
        u32le(&mut out, data.len());
        u32le(&mut out, data.len());
        u16le(&mut out, name.len());
        u16le(&mut out, 0);
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(data);
        // Central directory record.
        u32le(&mut cd, 0x0201_4b50);
        for v in [20, 20, 0, 0, 0, 0] {
            u16le(&mut cd, v); // made by, needed, flags, method, time, date
        }
        u32le(&mut cd, crc);
        u32le(&mut cd, data.len());
        u32le(&mut cd, data.len());
        u16le(&mut cd, name.len());
        for v in [0, 0, 0, 0] {
            u16le(&mut cd, v); // extra, comment, disk, internal attributes
        }
        u32le(&mut cd, 0); // external attributes
        u32le(&mut cd, offset);
        cd.extend_from_slice(name.as_bytes());
    }
    let cd_offset = out.len();
    out.extend_from_slice(&cd);
    // End of central directory.
    u32le(&mut out, 0x0605_4b50);
    u16le(&mut out, 0);
    u16le(&mut out, 0);
    u16le(&mut out, entries.len());
    u16le(&mut out, entries.len());
    u32le(&mut out, cd.len());
    u32le(&mut out, cd_offset);
    u16le(&mut out, 0);
    out
}

/// An APK with one `classes.dex` holding `dex`.
pub fn apk_with_dex(dex: &[u8]) -> Vec<u8> {
    stored_zip(&[("AndroidManifest.xml", b"fabricated"), ("classes.dex", dex)])
}
