// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
//! SipHash-2-4 (64-bit output, 128-bit key), Aumasson and Bernstein 2012.
//!
//! Used as a keyed PRF over domain names in `KFL2` sets: with a secret, per-build random key an
//! attacker who submits a name to a source list cannot choose it to collide with a victim name.
//! Verified against the reference test vectors (see the tests below).

#[inline(always)]
fn sip_round(v: &mut [u64; 4]) {
    v[0] = v[0].wrapping_add(v[1]);
    v[1] = v[1].rotate_left(13);
    v[1] ^= v[0];
    v[0] = v[0].rotate_left(32);
    v[2] = v[2].wrapping_add(v[3]);
    v[3] = v[3].rotate_left(16);
    v[3] ^= v[2];
    v[0] = v[0].wrapping_add(v[3]);
    v[3] = v[3].rotate_left(21);
    v[3] ^= v[0];
    v[2] = v[2].wrapping_add(v[1]);
    v[1] = v[1].rotate_left(17);
    v[1] ^= v[2];
    v[2] = v[2].rotate_left(32);
}

fn le_u64(b: &[u8; 8]) -> u64 {
    u64::from_le_bytes(*b)
}

/// SipHash-2-4 of `msg` under `key` (`k0 = key[..8]`, `k1 = key[8..]`, both little-endian).
pub fn siphash24(key: &[u8; 16], msg: &[u8]) -> u64 {
    let (k0, k1) = key.split_at(8);
    let k0 = k0.first_chunk::<8>().map_or(0, le_u64);
    let k1 = k1.first_chunk::<8>().map_or(0, le_u64);
    let mut v = [
        k0 ^ 0x736f_6d65_7073_6575,
        k1 ^ 0x646f_7261_6e64_6f6d,
        k0 ^ 0x6c79_6765_6e65_7261,
        k1 ^ 0x7465_6462_7974_6573,
    ];
    let (blocks, rest) = msg.as_chunks::<8>();
    for block in blocks {
        let m = le_u64(block);
        v[3] ^= m;
        sip_round(&mut v);
        sip_round(&mut v);
        v[0] ^= m;
    }
    // Final block: remaining bytes little-endian, length (mod 256) in the top byte.
    let mut last = [0u8; 8];
    last[..rest.len()].copy_from_slice(rest);
    // The specification takes the length modulo 256: the shift keeps only its low byte (`as u64`
    // is lossless on every supported target, and bits shifted past bit 63 are discarded).
    let m = le_u64(&last) | ((msg.len() as u64) << 56);
    v[3] ^= m;
    sip_round(&mut v);
    sip_round(&mut v);
    v[0] ^= m;
    v[2] ^= 0xff;
    for _ in 0..4 {
        sip_round(&mut v);
    }
    v[0] ^ v[1] ^ v[2] ^ v[3]
}

#[cfg(test)]
mod tests {
    use super::siphash24;
    use proptest::prelude::*;

    /// `vectors_sip64` from the reference implementation (github.com/veorq/SipHash, `vectors.h`):
    /// key `00 01 .. 0f`, message `00 01 .. (i-1)` for vector `i`, output as little-endian bytes.
    const VECTORS: [&str; 64] = [
        "310e0edd47db6f72",
        "fd67dc93c539f874",
        "5a4fa9d909806c0d",
        "2d7efbd796666785",
        "b7877127e09427cf",
        "8da699cd64557618",
        "cee3fe586e46c9cb",
        "37d1018bf50002ab",
        "6224939a79f5f593",
        "b0e4a90bdf82009e",
        "f3b9dd94c5bb5d7a",
        "a7ad6b22462fb3f4",
        "fbe50e86bc8f1e75",
        "903d84c02756ea14",
        "eef27a8e90ca23f7",
        "e545be4961ca29a1",
        "db9bc2577fcc2a3f",
        "9447be2cf5e99a69",
        "9cd38d96f0b3c14b",
        "bd6179a71dc96dbb",
        "98eea21af25cd6be",
        "c7673b2eb0cbf2d0",
        "883ea3e395675393",
        "c8ce5ccd8c030ca8",
        "94af49f6c650adb8",
        "eab8858ade92e1bc",
        "f315bb5bb835d817",
        "adcf6b0763612e2f",
        "a5c91da7acaa4dde",
        "716595876650a2a6",
        "28ef495c53a387ad",
        "42c341d8fa92d832",
        "ce7cf2722f512771",
        "e37859f94623f3a7",
        "381205bb1ab0e012",
        "ae97a10fd434e015",
        "b4a31508beff4d31",
        "81396229f0907902",
        "4d0cf49ee5d4dcca",
        "5c73336a76d8bf9a",
        "d0a704536ba93e0e",
        "925958fcd6420cad",
        "a915c29bc8067318",
        "952b79f3bc0aa6d4",
        "f21df2e41d4535f9",
        "87577519048f53a9",
        "10a56cf5dfcd9adb",
        "eb75095ccd986cd0",
        "51a9cb9ecba312e6",
        "96afadfc2ce666c7",
        "72fe52975a4364ee",
        "5a1645b276d592a1",
        "b274cb8ebf87870a",
        "6f9bb4203de7b381",
        "eaecb2a30b22a87f",
        "9924a43cc1315724",
        "bd838d3aafbf8db7",
        "0b1a2a3265d51aea",
        "135079a3231ce660",
        "932b2846e4d70666",
        "e1915f5cb1eca46c",
        "f325965ca16d629f",
        "575ff28e60381be5",
        "724506eb4c328a95",
    ];

    #[test]
    fn reference_vectors() {
        let key: [u8; 16] = core::array::from_fn(|i| i as u8);
        let msg: Vec<u8> = (0u8..64).collect();
        for (len, hex) in VECTORS.iter().enumerate() {
            let mut want = [0u8; 8];
            hex::decode_to_slice(hex, &mut want).unwrap();
            assert_eq!(
                siphash24(&key, &msg[..len]),
                u64::from_le_bytes(want),
                "vector for a {len}-byte message"
            );
        }
    }

    proptest! {
        /// Cross-check against `core`'s (deprecated but still SipHash-2-4) `SipHasher`.
        #[test]
        fn agrees_with_core_siphasher(key in any::<[u8; 16]>(), msg in prop::collection::vec(any::<u8>(), 0..300)) {
            #[allow(deprecated)]
            let mut h = core::hash::SipHasher::new_with_keys(
                u64::from_le_bytes(key[..8].try_into().unwrap()),
                u64::from_le_bytes(key[8..].try_into().unwrap()),
            );
            core::hash::Hasher::write(&mut h, &msg);
            prop_assert_eq!(siphash24(&key, &msg), core::hash::Hasher::finish(&h));
        }
    }
}
