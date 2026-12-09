// SPDX-License-Identifier: Apache-2.0
use korin_core::hashset::{HashSet256, HashSetError, Sha256, parse_hash_lines, sha256_reader};
use std::io::Read;

/// Built at runtime so no file contains the contiguous test string.
fn eicar() -> Vec<u8> {
    let a = r"X5O!P%@AP[4\PZX54(P^)7CC)7}$";
    let b = "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
    format!("{a}{b}").into_bytes()
}
const EICAR_SHA256: &str = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";

fn eicar_hash() -> Sha256 {
    hex::decode(EICAR_SHA256).unwrap().try_into().unwrap()
}

fn blob(version: u16, count: u32, entries: &[Sha256]) -> Vec<u8> {
    let mut b = b"KHS1".to_vec();
    b.extend_from_slice(&version.to_le_bytes());
    b.extend_from_slice(&0u16.to_le_bytes());
    b.extend_from_slice(&count.to_le_bytes());
    for e in entries {
        b.extend_from_slice(e);
    }
    b
}

#[test]
fn eicar_hash_matches() {
    assert_eq!(
        hex::encode(sha256_reader(eicar().as_slice()).unwrap()),
        EICAR_SHA256
    );
}

#[test]
fn empty_input_hash() {
    assert_eq!(
        hex::encode(sha256_reader(&b""[..]).unwrap()),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
}

#[test]
fn nist_abc_vector() {
    // NIST FIPS 180 test vector: the three bytes "abc" (one block).
    assert_eq!(
        hex::encode(sha256_reader(&b"abc"[..]).unwrap()),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
}

#[test]
fn nist_million_a_vector_with_small_chunks() {
    // NIST FIPS 180 test vector: one million repetitions of 'a'.
    struct Chunked {
        remaining: usize,
    }
    impl Read for Chunked {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let n = buf.len().min(7).min(self.remaining);
            buf[..n].fill(b'a');
            self.remaining -= n;
            Ok(n)
        }
    }
    let h = sha256_reader(Chunked {
        remaining: 1_000_000,
    })
    .unwrap();
    assert_eq!(
        hex::encode(h),
        "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
    );
    // Same input in one large slice (spans several 64 KiB buffers).
    let data = vec![b'a'; 1_000_000];
    assert_eq!(sha256_reader(&data[..]).unwrap(), h);
}

#[test]
fn reader_error_propagates() {
    struct Bad;
    impl Read for Bad {
        fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
            Err(std::io::Error::other("boom"))
        }
    }
    let err = sha256_reader(Bad).unwrap_err();
    assert_eq!(err.to_string(), "boom");
}

#[test]
fn set_roundtrip_and_corruption() {
    let h = eicar_hash();
    let s = HashSet256::build([h, h, [0u8; 32]]);
    assert_eq!(s.len(), 2);
    assert!(!s.is_empty());
    let b = s.to_bytes().unwrap();
    let back = HashSet256::from_bytes(&b).unwrap();
    assert!(back.contains(&h));
    assert!(back.contains(&[0u8; 32]));
    assert!(!back.contains(&[1u8; 32]));
    assert_eq!(back, s);
    assert!(matches!(
        HashSet256::from_bytes(&b[..b.len() - 3]),
        Err(HashSetError::Truncated)
    ));
}

#[test]
fn empty_set_roundtrip() {
    let s = HashSet256::build([]);
    assert!(s.is_empty());
    assert_eq!(HashSet256::from_bytes(&s.to_bytes().unwrap()).unwrap(), s);
}

#[test]
fn duplicate_entries_rejected() {
    let b = blob(1, 2, &[[5u8; 32], [5u8; 32]]);
    assert_eq!(HashSet256::from_bytes(&b), Err(HashSetError::NotSorted));
}

#[test]
fn descending_entries_rejected() {
    let b = blob(1, 2, &[[6u8; 32], [5u8; 32]]);
    assert_eq!(HashSet256::from_bytes(&b), Err(HashSetError::NotSorted));
}

#[test]
fn ordering_is_lexicographic() {
    let mut a = [0u8; 32];
    a[0] = 1;
    let mut b = [0u8; 32];
    b[31] = 255;
    // b < a lexicographically.
    let s = HashSet256::build([a, b]);
    let bytes = s.to_bytes().unwrap();
    assert_eq!(&bytes[12..44], &b);
    assert_eq!(&bytes[44..76], &a);
}

#[test]
fn huge_count_short_body_is_truncated() {
    let b = blob(1, u32::MAX, &[]);
    assert_eq!(HashSet256::from_bytes(&b), Err(HashSetError::Truncated));
}

#[test]
fn tiny_inputs_are_truncated() {
    for n in [0usize, 4, 11] {
        let b = vec![b'K'; n];
        assert_eq!(HashSet256::from_bytes(&b), Err(HashSetError::Truncated));
    }
}

#[test]
fn bad_magic_and_version() {
    let mut b = blob(1, 0, &[]);
    b[0] = b'X';
    assert_eq!(HashSet256::from_bytes(&b), Err(HashSetError::BadMagic));
    let b = blob(2, 0, &[]);
    assert_eq!(
        HashSet256::from_bytes(&b),
        Err(HashSetError::UnsupportedVersion(2))
    );
}

#[test]
fn nonzero_reserved_field_is_rejected() {
    for idx in [6, 7] {
        let mut b = blob(1, 0, &[]);
        b[idx] = 0xAA;
        assert_eq!(
            HashSet256::from_bytes(&b),
            Err(HashSetError::ReservedNonZero)
        );
    }
}

const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

fn empty_hash() -> Sha256 {
    hex::decode(EMPTY_SHA256).unwrap().try_into().unwrap()
}

#[test]
fn build_drops_empty_file_hash() {
    let s = HashSet256::build([empty_hash(), eicar_hash()]);
    assert_eq!(s.len(), 1);
    assert!(!s.contains(&empty_hash()));
    assert!(s.contains(&eicar_hash()));
    assert!(HashSet256::build([empty_hash()]).is_empty());
}

#[test]
fn from_bytes_rejects_empty_file_hash() {
    let mut entries = [empty_hash(), eicar_hash()];
    entries.sort();
    let b = blob(1, 2, &entries);
    assert_eq!(HashSet256::from_bytes(&b), Err(HashSetError::EmptyFileHash));
}

#[test]
fn csv_and_plain_lines() {
    let txt = format!(
        "# h\n{EICAR_SHA256}\n\"2024-01-01\",\"{}\",\"x\"\nnope\n",
        EICAR_SHA256.to_uppercase()
    );
    let (v, skipped) = parse_hash_lines(&txt);
    assert_eq!(v.len(), 2);
    assert_eq!(skipped, 1);
    assert_eq!(v[0], eicar_hash());
    assert_eq!(v[1], eicar_hash());
}

#[test]
fn crlf_and_bom_tolerated() {
    let txt = format!("\u{feff}{EICAR_SHA256}\r\n\r\n# c\r\nnope\r\n  {EICAR_SHA256}  \r\n");
    let (v, skipped) = parse_hash_lines(&txt);
    assert_eq!(v.len(), 2);
    assert_eq!(skipped, 1);
}

#[test]
fn csv_fields_trimmed_and_first_hash_wins() {
    let other = "ab".repeat(32);
    let txt = format!("x, \"{other}\" ,{EICAR_SHA256}\n");
    let (v, skipped) = parse_hash_lines(&txt);
    assert_eq!(skipped, 0);
    let expected: Sha256 = hex::decode(&other).unwrap().try_into().unwrap();
    assert_eq!(v, vec![expected]);
}

#[test]
fn wrong_length_hex_is_skipped() {
    let txt = format!("{}\n{}0\n", &EICAR_SHA256[..63], EICAR_SHA256);
    let (v, skipped) = parse_hash_lines(&txt);
    assert!(v.is_empty());
    assert_eq!(skipped, 2);
}

#[test]
fn doubled_hex_is_not_a_hash() {
    let txt = format!("{EICAR_SHA256}{EICAR_SHA256}\n");
    let (v, skipped) = parse_hash_lines(&txt);
    assert!(v.is_empty());
    assert_eq!(skipped, 1);
}

#[test]
fn csv_long_hex_field_then_valid_hash() {
    let txt = format!("\"{EICAR_SHA256}{EICAR_SHA256}\",{EICAR_SHA256}\n");
    let (v, skipped) = parse_hash_lines(&txt);
    assert_eq!(skipped, 0);
    assert_eq!(v, vec![eicar_hash()]);
}

#[test]
fn to_bytes_is_fallible_not_panicking() {
    let s = HashSet256::build([[7u8; 32]]);
    let r: Result<Vec<u8>, HashSetError> = s.to_bytes();
    assert_eq!(HashSet256::from_bytes(&r.unwrap()).unwrap(), s);
    assert_eq!(
        HashSetError::TooLarge.to_string(),
        "set has more than u32::MAX hashes"
    );
}

/// Which SHA-256 backend sha2 0.11 uses on this machine, by its own rule (`src/sha256.rs`): the
/// software one when built with `--cfg sha2_backend="soft"`, otherwise the CPU's SHA instructions
/// when the OS reports them (aarch64: `sha2`; x86 and x86_64: `sha` and `sse4.1`), otherwise the
/// software one. sha2 keeps its own detection private (through `cpufeatures`, which is not a
/// dependency of this crate), so this reads the same rule through `std::arch`: a deduction, not
/// a report from sha2.
#[allow(unexpected_cfgs)]
fn sha256_backend() -> &'static str {
    if cfg!(sha2_backend = "soft") {
        return "soft (forced by --cfg sha2_backend=\"soft\")";
    }
    #[cfg(target_arch = "aarch64")]
    if std::arch::is_aarch64_feature_detected!("sha2") {
        return "aarch64-sha2 (the CPU reports sha2)";
    }
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    if std::arch::is_x86_feature_detected!("sha") && std::arch::is_x86_feature_detected!("sse4.1") {
        return "x86-sha (the CPU reports sha and sse4.1)";
    }
    "soft (the CPU reports no SHA instructions)"
}

/// Task 17 A4: the engine's SHA-256 gives the FIPS 180-4 vectors (one block, two blocks and
/// 15 625 blocks) on whatever backend this machine selects, and says which one for the CI log
/// (`core.yml` runs it with `--nocapture`, on arm64 with and without the software backend).
#[test]
fn sha256_backend_gives_the_fips_vectors() {
    println!("sha2 backend: {}", sha256_backend());
    let vectors: [(Vec<u8>, &str); 3] = [
        (
            b"abc".to_vec(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        ),
        (
            b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq".to_vec(),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
        ),
        (
            vec![b'a'; 1_000_000],
            "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0",
        ),
    ];
    for (input, expected) in vectors {
        assert_eq!(hex::encode(sha256_reader(&input[..]).unwrap()), expected);
    }
}
