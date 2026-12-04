// SPDX-License-Identifier: Apache-2.0
//! Domain name normalisation and hashing.

/// Normalises a domain: ASCII lowercase, single trailing dot removed.
/// Returns `None` if empty, longer than 253 bytes, has an empty or >63-byte
/// label, or contains characters outside `[a-z0-9-_.]`.
pub fn normalize(raw: &str) -> Option<String> {
    let lower = raw.to_ascii_lowercase();
    let d = lower.strip_suffix('.').unwrap_or(&lower);
    if d.is_empty() || d.len() > 253 {
        return None;
    }
    let ok_chars = d
        .bytes()
        .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.'));
    if !ok_chars || d.split('.').any(|l| l.is_empty() || l.len() > 63) {
        return None;
    }
    Some(d.to_string())
}

/// 64-bit FNV-1a hash.
pub fn fnv1a64(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}
