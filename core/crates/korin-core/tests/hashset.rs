// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
use korin_core::hashset::{
    CSV_MAX_FIELDS, CSV_MAX_LINE, CsvHashError, ExcludedApps, HashSet256, HashSetError,
    PACKAGE_CERTIFICATE_PREFIX, Sha256, StalkerwareColumns, StalkerwareRows, StalkerwareRules,
    app_name_hash, package_certificate_value, parse_hash_csv_column, parse_hash_lines,
    parse_stalkerware_csv, sha256_reader, stalkerware_excluded_values,
};
use std::collections::HashSet;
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

// ---------------------------------------------------------------------------
// parse_hash_csv_column (Plan 5b Task 7c: Echap `samples.csv`, column SHA256)
// ---------------------------------------------------------------------------

/// A fabricated 64-hex hash (`n` repeated), never a real sample.
fn fake(n: u8) -> String {
    format!("{n:02x}").repeat(32)
}

fn h(s: &str) -> Sha256 {
    hex::decode(s).unwrap().try_into().unwrap()
}

#[test]
fn csv_takes_only_named_column() {
    let (a, b) = (fake(0xa1), fake(0xb2));
    let txt = format!("SHA256,Other\n{a},{b}\n{b},{a}\n");
    let (v, skipped) = parse_hash_csv_column(&txt, "SHA256").unwrap();
    assert_eq!(v, vec![h(&a), h(&b)]);
    assert_eq!(skipped, 0);
    let (v, _) = parse_hash_csv_column(&txt, "Other").unwrap();
    assert_eq!(v, vec![h(&b), h(&a)]);
}

#[test]
fn csv_ignores_hash_in_other_column() {
    // 64 hex in Certificate, SHA256 empty: the row is skipped, never read from another column.
    let txt = format!(
        "SHA256,Package Name,Certificate,Version,App\n,com.x,{},1,X\n",
        fake(0xc3)
    );
    assert_eq!(parse_hash_csv_column(&txt, "SHA256").unwrap(), (vec![], 1));
}

#[test]
fn csv_header_without_column_is_error() {
    let txt = format!("sha256,Other\n{},x\n", fake(1));
    assert_eq!(
        parse_hash_csv_column(&txt, "SHA256"),
        Err(CsvHashError::MissingColumn)
    );
    // The name is exact after trimming spaces and quotes: neither a prefix nor a case change.
    let txt = format!("SHA2560,x\n{},x\n", fake(1));
    assert_eq!(
        parse_hash_csv_column(&txt, "SHA256"),
        Err(CsvHashError::MissingColumn)
    );
    let txt = format!(" \"SHA256\" ,x\n{},x\n", fake(1));
    assert_eq!(
        parse_hash_csv_column(&txt, "SHA256").unwrap(),
        (vec![h(&fake(1))], 0)
    );
}

#[test]
fn csv_duplicate_column_is_error() {
    let txt = format!("SHA256,x,\"SHA256\"\n{},y,z\n", fake(1));
    assert_eq!(
        parse_hash_csv_column(&txt, "SHA256"),
        Err(CsvHashError::DuplicateColumn)
    );
}

#[test]
fn csv_no_header_is_error() {
    for txt in ["", "\n\n", "# only a comment\r\n  \r\n", "\u{feff}"] {
        assert_eq!(
            parse_hash_csv_column(txt, "SHA256"),
            Err(CsvHashError::NoHeader),
            "{txt:?}"
        );
    }
}

#[test]
fn csv_header_unterminated_quote_is_error() {
    let txt = format!("\"SHA256,x\n{},y\n", fake(1));
    assert_eq!(
        parse_hash_csv_column(&txt, "SHA256"),
        Err(CsvHashError::NoHeader)
    );
}

#[test]
fn csv_header_over_limits_is_error() {
    let long = format!("SHA256,{}\n{},x\n", "a".repeat(CSV_MAX_LINE), fake(1));
    assert_eq!(
        parse_hash_csv_column(&long, "SHA256"),
        Err(CsvHashError::HeaderTooLarge)
    );
    let many = format!("SHA256{}\n", ",c".repeat(CSV_MAX_FIELDS));
    assert_eq!(
        parse_hash_csv_column(&many, "SHA256"),
        Err(CsvHashError::HeaderTooLarge)
    );
    // Exactly at both limits is accepted.
    let fields = format!("SHA256{}", ",c".repeat(CSV_MAX_FIELDS - 1));
    let row = format!("{}{}", fake(2), ",".repeat(CSV_MAX_FIELDS - 1));
    let txt = format!("{fields}\n{row}\n");
    assert_eq!(
        parse_hash_csv_column(&txt, "SHA256").unwrap(),
        (vec![h(&fake(2))], 0)
    );
    let pad = CSV_MAX_LINE - "SHA256,".len();
    let txt = format!("SHA256,{}\n{},x\n", "p".repeat(pad), fake(3));
    assert_eq!(
        parse_hash_csv_column(&txt, "SHA256").unwrap(),
        (vec![h(&fake(3))], 0)
    );
}

#[test]
fn csv_quoted_fields_and_escaped_quotes() {
    let txt = format!(
        "\"App \"\"name\"\"\",\"SHA256\"\n\"a, \"\"b\"\"\",\"{}\"\nplain, {} \n\"x\",\"{}\"\n",
        fake(4),
        fake(5).to_uppercase(),
        fake(6)
    );
    let (v, skipped) = parse_hash_csv_column(&txt, "SHA256").unwrap();
    assert_eq!(v, vec![h(&fake(4)), h(&fake(5)), h(&fake(6))]);
    assert_eq!(skipped, 0);
    // A quote that closes before the end of the field leaves a malformed row: skipped.
    let txt = format!("x,SHA256\na,\"{}\"zz\n", fake(7));
    assert_eq!(parse_hash_csv_column(&txt, "SHA256").unwrap(), (vec![], 1));
}

#[test]
fn csv_row_field_count_mismatch_skipped() {
    let txt = format!(
        "SHA256,a,b\n{},1\n{},1,2,3\n{},1,2\n",
        fake(1),
        fake(2),
        fake(3)
    );
    assert_eq!(
        parse_hash_csv_column(&txt, "SHA256").unwrap(),
        (vec![h(&fake(3))], 2)
    );
}

#[test]
fn csv_unterminated_quote_skipped() {
    let txt = format!("SHA256,a\n{},\"open\n{},ok\n", fake(1), fake(2));
    assert_eq!(
        parse_hash_csv_column(&txt, "SHA256").unwrap(),
        (vec![h(&fake(2))], 1)
    );
}

#[test]
fn csv_line_over_64k_skipped() {
    let txt = format!(
        "SHA256,a\n{},{}\n{},{}\n",
        fake(1),
        "z".repeat(CSV_MAX_LINE),
        fake(2),
        "z".repeat(CSV_MAX_LINE - 65)
    );
    assert_eq!(
        parse_hash_csv_column(&txt, "SHA256").unwrap(),
        (vec![h(&fake(2))], 1)
    );
    // A row with more than CSV_MAX_FIELDS fields is skipped.
    let txt = format!("SHA256,a\n{}{}\n", fake(3), ",".repeat(CSV_MAX_FIELDS));
    assert_eq!(parse_hash_csv_column(&txt, "SHA256").unwrap(), (vec![], 1));
}

#[test]
fn csv_bom_crlf_comments_tolerated() {
    let txt = format!(
        "\u{feff}# generated\r\n\r\nSHA256,a\r\n# a comment row\r\n{},x\r\n  \r\n{},y\r\n",
        fake(1),
        fake(2)
    );
    // The comment before the header is tolerated; the `#` row after it is skipped and counted
    // (CORE-P28).
    assert_eq!(
        parse_hash_csv_column(&txt, "SHA256").unwrap(),
        (vec![h(&fake(1)), h(&fake(2))], 1)
    );
}

#[test]
fn csv_replacement_char_row_skipped() {
    // build.rs reads sources as lossy UTF-8: an invalid byte becomes U+FFFD and the row is skipped.
    let bad = format!("{}\u{fffd}", &fake(1)[..63]);
    let txt = format!("SHA256,a\n{bad},x\n{},y\n", fake(2));
    assert_eq!(
        parse_hash_csv_column(&txt, "SHA256").unwrap(),
        (vec![h(&fake(2))], 1)
    );
}

#[test]
fn csv_empty_file_hash_returned_like_hash_lines() {
    // No special case here: HashSet256::build is the one place that drops it.
    let empty = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    let (v, skipped) = parse_hash_csv_column(&format!("SHA256\n{empty}\n"), "SHA256").unwrap();
    assert_eq!(
        (v.clone(), skipped),
        parse_hash_lines(&format!("{empty}\n"))
    );
    assert_eq!(v, vec![empty_hash()]);
}

#[test]
fn csv_echap_shaped_fixture() {
    // Echap samples.csv shape (checked 2026-12-10): this header, CRLF on every line, a SHA-1
    // Certificate (40 hex). Hashes and names are made up by the test.
    let mut txt = String::from("SHA256,Package Name,Certificate,Version,App\r\n");
    for n in 1..=3u8 {
        txt.push_str(&format!(
            "{},com.example.app{n},{},1.{n},Example {n}\r\n",
            fake(0x10 + n),
            format!("{n:02x}").repeat(20)
        ));
    }
    let (v, skipped) = parse_hash_csv_column(&txt, "SHA256").unwrap();
    assert_eq!(v, vec![h(&fake(0x11)), h(&fake(0x12)), h(&fake(0x13))]);
    assert_eq!(skipped, 0);
}

#[test]
fn csv_errors_have_messages() {
    for e in [
        CsvHashError::NoHeader,
        CsvHashError::MissingColumn,
        CsvHashError::DuplicateColumn,
        CsvHashError::HeaderTooLarge,
    ] {
        assert!(!e.to_string().is_empty());
    }
}

/// A failed reservation of the hash copy is `OutOfMemory` (its own text), never `TooLarge`, which
/// stays for a set over `u32::MAX` hashes (spec 5b §6).
#[test]
fn hash_list_reserve_failure_is_out_of_memory_not_too_large() {
    let good = HashSet256::build([[7u8; 32], [9u8; 32]])
        .to_bytes()
        .unwrap();
    let refuse = |_: &mut Vec<Sha256>, _: usize| Vec::<u8>::new().try_reserve(usize::MAX);
    assert_eq!(
        HashSet256::from_bytes_with_reserve(&good, refuse),
        Err(HashSetError::OutOfMemory)
    );
    assert_eq!(
        HashSetError::OutOfMemory.to_string(),
        "not enough memory for the hash list"
    );
    // Header and length are still checked before any reservation.
    assert_eq!(
        HashSet256::from_bytes_with_reserve(b"KHS0", refuse),
        Err(HashSetError::Truncated)
    );
    // The seam with a reservation that succeeds is `from_bytes`.
    let ok = |v: &mut Vec<Sha256>, n: usize| v.try_reserve_exact(n);
    assert_eq!(
        HashSet256::from_bytes_with_reserve(&good, ok),
        HashSet256::from_bytes(&good)
    );
}

const CERT_1: &str = "9ba9a0d0cbbc7be91ad484176ed38f58d8a339e0";
const CERT_2: &str = "90097a76c62a20394a45646b996233d16e79e295";

/// The value of a pair; the same two vectors are in Rust, Python and Kotlin.
#[test]
fn package_certificate_vectors() {
    let package = "com.example.vector";
    for (cert, value) in [
        (
            CERT_1,
            "21d5e6f5ac30ab78a7422ad96032e0b49bd2f3234d8554210dcab6102ebde43c",
        ),
        (
            CERT_2,
            "80a9c30120f2278d725f9508e6f5fc6a8df8913a45e1f628983ec977ddac1e04",
        ),
    ] {
        assert_eq!(package_certificate_value(package, cert), Some(h(value)));
        // The digits may come in either case.
        assert_eq!(
            package_certificate_value(package, &cert.to_ascii_uppercase()),
            Some(h(value))
        );
        // The bytes hashed, as docs/formats.md writes them.
        let text = format!("{PACKAGE_CERTIFICATE_PREFIX}\n{package}\n{cert}");
        assert_eq!(text.len(), 91);
        assert_eq!(sha256_reader(text.as_bytes()).unwrap(), h(value));
    }
}

#[test]
fn package_certificate_refuses_bad_input() {
    let long = format!("com.{}", "a".repeat(251));
    assert!(package_certificate_value(&long, CERT_1).is_some());
    let longer = format!("{long}a");
    for package in [
        "android",
        "",
        "com.example.",
        ".com.example",
        "com..example",
        "com.1example",
        "com._example",
        "com.exa-mple",
        "com.example\n",
        " com.example",
        "com.ejemplo.ñ",
        &longer,
    ] {
        assert_eq!(
            package_certificate_value(package, CERT_1),
            None,
            "{package:?}"
        );
    }
    let (short, long) = (&CERT_1[1..], format!("{CERT_1}0"));
    let not_hex = format!("g{short}");
    for cert in ["", short, &long, &not_hex] {
        assert_eq!(
            package_certificate_value("com.example.vector", cert),
            None,
            "{cert:?}"
        );
    }
}

#[test]
fn package_case_matters() {
    let value = |p| package_certificate_value(p, CERT_1).unwrap();
    assert_ne!(value("com.example.vector"), value("com.example.Vector"));
}

const STALKERWARE_HEADER: &str = "SHA256,Package Name,Certificate,Version,App\n";

fn owned(items: &[&str]) -> HashSet<String> {
    items.iter().map(|s| (*s).to_owned()).collect()
}

const STALKERWARE_COLUMNS: StalkerwareColumns = StalkerwareColumns {
    hash: "SHA256",
    package: "Package Name",
    certificate: "Certificate",
    app: "App",
};

/// Reads `rows` with those apps, packages and certificates taken out.
fn try_stalkerware(
    rows: &str,
    apps: &[&str],
    packages: &[&str],
    certificates: &[&str],
) -> Result<StalkerwareRows, CsvHashError> {
    // Every name of these rows is reviewed.
    let names = rows.lines().filter_map(|l| l.rsplit(',').next());
    let reviewed = names.map(|n| app_name_hash(n.trim_matches(['"', ' '])));
    parse_stalkerware_csv(
        &format!("{STALKERWARE_HEADER}{rows}"),
        &STALKERWARE_COLUMNS,
        &StalkerwareRules {
            reviewed: &reviewed.collect(),
            apps: &excluded(apps, &[]),
            packages: &owned(packages),
            certificates: &owned(certificates),
        },
    )
}

/// Apps taken out by their name in any case, and by the value of the exact one.
fn excluded(names: &[&str], exact: &[&str]) -> ExcludedApps {
    ExcludedApps {
        names: owned(names),
        hashes: exact.iter().map(|n| app_name_hash(n)).collect(),
    }
}

fn stalkerware(
    rows: &str,
    apps: &[&str],
    packages: &[&str],
    certificates: &[&str],
) -> StalkerwareRows {
    try_stalkerware(rows, apps, packages, certificates).unwrap()
}

fn pair(package: &str, cert: &str) -> Sha256 {
    package_certificate_value(package, cert).unwrap()
}

#[test]
fn row_gives_its_hash_and_its_pair() {
    // The certificate comes in upper case in the source.
    let cert = CERT_1.to_ascii_uppercase();
    let r = stalkerware(
        &format!("{},com.example.one,{cert},1,One\n", fake(1)),
        &[],
        &[],
        &[],
    );
    assert_eq!(
        r,
        StalkerwareRows {
            hashes: vec![h(&fake(1))],
            pairs: vec![pair("com.example.one", CERT_1)],
            ..StalkerwareRows::default()
        }
    );
}

#[test]
fn row_without_certificate_gives_only_its_hash() {
    let r = stalkerware(
        &format!("{},com.example.one,,1,One\n{},,,,Two\n", fake(1), fake(2)),
        &[],
        &[],
        &[],
    );
    assert_eq!(r.hashes, [h(&fake(1)), h(&fake(2))]);
    assert_eq!((r.pairs.len(), r.bad_pairs, r.skipped), (0, 0, 0));
}

#[test]
fn row_with_a_bad_certificate_gives_its_hash_and_is_counted() {
    for (package, cert) in [
        ("com.example.one", &CERT_1[1..]),
        ("android", CERT_1),
        ("", CERT_1),
    ] {
        let r = stalkerware(
            &format!("{},{package},{cert},1,One\n", fake(1)),
            &[],
            &[],
            &[],
        );
        assert_eq!(r.hashes, [h(&fake(1))]);
        assert_eq!((r.pairs.len(), r.bad_pairs), (0, 1), "{package} {cert}");
    }
    // A row without a valid hash gives nothing, its pair included.
    let r = stalkerware(
        &format!("x,com.example.one,{CERT_1},1,One\n"),
        &[],
        &[],
        &[],
    );
    assert_eq!((r.hashes.len(), r.pairs.len(), r.skipped), (0, 0, 1));
}

#[test]
fn package_or_certificate_alone_never_match() {
    let (a, b) = ("com.example.a", "com.example.b");
    let r = stalkerware(
        &format!(
            "{},{a},{CERT_1},1,A\n{},{b},{CERT_2},1,B\n",
            fake(1),
            fake(2)
        ),
        &[],
        &[],
        &[],
    );
    let set = HashSet256::build(r.hashes.into_iter().chain(r.pairs));
    assert!(set.contains(&pair(a, CERT_1)) && set.contains(&pair(b, CERT_2)));
    assert!(!set.contains(&pair(a, CERT_2)));
    assert!(!set.contains(&pair(b, CERT_1)));
}

#[test]
fn public_test_certificate_gives_only_its_hash() {
    let cert = CERT_1.to_ascii_uppercase();
    let r = stalkerware(
        &format!(
            "{},com.example.a,{cert},1,A\n{},com.example.a,{CERT_2},1,A\n",
            fake(1),
            fake(2)
        ),
        &[],
        &[],
        &[CERT_1],
    );
    assert_eq!(r.hashes, [h(&fake(1)), h(&fake(2))]);
    assert_eq!(r.pairs, [pair("com.example.a", CERT_2)]);
    assert_eq!((r.excluded_certificates, r.bad_pairs), (1, 0));
}

/// The rows of an app that is taken out give neither their hash nor their pair, and nobody else
/// gives them either.
#[test]
fn watchware_never_enters_by_hash_nor_by_pair() {
    let only_stalkerware = format!("{},com.example.spy,{CERT_1},1,Spy\n", fake(1));
    let kept = (vec![h(&fake(1))], vec![pair("com.example.spy", CERT_1)]);
    let watch = format!("{},com.example.watch,{CERT_2},1,Watch\n", fake(2));
    for (how, both) in [
        ("watchware only", String::new()),
        (
            "name",
            format!("{},com.example.both,{CERT_1},1,WATCH\n", fake(3)),
        ),
        (
            "alias",
            format!("{},com.example.both,{CERT_1},1,Watch Alias\n", fake(3)),
        ),
        (
            "package",
            format!("{},com.example.watch,{CERT_1},1,Other\n", fake(3)),
        ),
        (
            "same hash",
            format!("{},com.example.both,{CERT_1},1,Other\n", fake(2)),
        ),
        (
            "same pair",
            // Not by its package: that one is not of the list in this case.
            format!("{},com.example.shared,{CERT_2},1,Other\n", fake(3)),
        ),
    ] {
        let shared = format!("{},com.example.shared,{CERT_2},1,Watch\n", fake(4));
        // The order of the rows does not matter.
        for rows in [
            format!("{only_stalkerware}{watch}{shared}{both}"),
            format!("{both}{shared}{watch}{only_stalkerware}"),
        ] {
            let r = stalkerware(
                &rows,
                &["watch", "watch alias"],
                &["com.example.watch"],
                &[],
            );
            assert_eq!((r.hashes, r.pairs), kept, "{how}");
            let gone: usize = r.excluded.values().sum();
            assert_eq!(gone, 2 + usize::from(!both.is_empty()), "{how}");
        }
    }
    // Quoted spaces and letters outside ASCII do not hide a name; quoted spaces, nor a package.
    for (package, app) in [
        ("com.example.both", "\" WATCH \""),
        ("com.example.both", "VIGÍA"),
        ("\"com.example.watch \"", "Other"),
    ] {
        let row = format!("{},{package},{CERT_1},1,{app}\n", fake(3));
        let r = stalkerware(&row, &["watch", "vigía"], &["com.example.watch"], &[]);
        assert_eq!((r.hashes.len(), r.pairs.len()), (0, 0), "{package} {app}");
    }
}

/// Its name is the only thing that takes it out: another row with its package is the same app under
/// another name, whatever it is signed with.
#[test]
fn the_package_of_an_app_taken_out_by_its_name_takes_out_its_other_rows() {
    let watch = format!("{},com.example.watch,{CERT_1},1,Watch\n", fake(1));
    let kept = format!("{},com.example.spy,{CERT_1},1,Spy\n", fake(9));
    for other in [
        format!("{},com.example.watch,{CERT_2},1,Other\n", fake(2)),
        format!("{},com.example.watch,,1,Other\n", fake(2)),
    ] {
        for rows in [
            format!("{watch}{other}{kept}"),
            format!("{kept}{other}{watch}"),
        ] {
            let r = stalkerware(&rows, &["watch"], &[], &[]);
            assert_eq!(r.hashes, [h(&fake(9))], "{rows}");
            assert_eq!(r.pairs, [pair("com.example.spy", CERT_1)], "{rows}");
            assert_eq!(r.excluded.values().sum::<usize>(), 2, "{rows}");
        }
    }
    // What is no package name joins no two apps: most rows have none.
    for package in ["", "-", "android"] {
        let rows = format!(
            "{},{package},,1,Watch\n{},{package},,1,Spy\n",
            fake(1),
            fake(2)
        );
        let r = stalkerware(&rows, &["watch"], &[], &[]);
        assert_eq!(r.hashes, [h(&fake(2))], "{package:?}");
    }
    // Only by its name: a row taken out by its hash says nothing of its package.
    let rows = format!(
        "{watch}{},com.example.b,,1,B\n{},com.example.b,,1,B\n",
        fake(1),
        fake(3)
    );
    let r = stalkerware(&rows, &["watch"], &[], &[]);
    assert_eq!(r.hashes, [h(&fake(3))]);
}

/// What it has is not known, so it could be in another row: nothing of that day is used.
#[test]
fn a_rejected_row_that_names_an_excluded_app_is_an_error() {
    let good = format!("{},com.example.spy,{CERT_1},1,Spy\n", fake(1));
    let named = format!("{},com.example.named,,1,Vigía\n", fake(3));
    let long = "x".repeat(CSV_MAX_LINE);
    let many = ",".repeat(300);
    for (what, line) in [
        (
            "a loose comma",
            format!("{},com.example.a,,1,WATCH,2", fake(2)),
        ),
        ("a comment", format!("#{},com.example.a,,1,Watch", fake(2))),
        (
            "an open quote",
            format!("{},com.example.a,,1,\"Watch", fake(2)),
        ),
        (
            "too long",
            format!("{},com.example.a,{long},1,Watch", fake(2)),
        ),
        ("too many fields", format!("{many}Watch")),
        (
            "its package",
            format!("{},com.example.watch,,1,Other,2", fake(2)),
        ),
        (
            "the package of one named",
            format!("{},com.example.named,,1,Other,2", fake(2)),
        ),
        ("letters outside ASCII", format!("{},,,1,VIGÍA,2", fake(2))),
        ("no hash", "x,com.example.a,,1,Watch".to_owned()),
        (
            "no hash, by its package",
            "x,com.example.watch,,1,Other".to_owned(),
        ),
        // A name that is whole only once the quotes are read: the line does not have it as it is.
        (
            "no hash, a name with a comma and quotes",
            "x,com.example.a,,1,\"One, \"\"Two\"\"\"".to_owned(),
        ),
    ] {
        for rows in [
            format!("{good}{named}{line}\n"),
            format!("{line}\n{named}{good}"),
        ] {
            let apps = ["watch", "vigía", "one, \"two\""];
            let r = try_stalkerware(&rows, &apps, &["com.example.watch"], &[]);
            assert_eq!(r, Err(CsvHashError::ExcludedRowRejected), "{what}");
        }
        // With nothing of it taken out, it is one more row skipped.
        let r = stalkerware(
            &format!("{good}{line}\n"),
            &["nobody"],
            &["com.example.no"],
            &[],
        );
        assert_eq!((r.hashes.len(), r.skipped), (1, 1), "{what}");
    }
}

/// Reads `rows` with those names reviewed, and with an app taken out by its name, one by the value
/// of its name and one by its package.
fn only_reviewed(rows: &str, reviewed: &[&str]) -> Result<StalkerwareRows, CsvHashError> {
    parse_stalkerware_csv(
        &format!("{STALKERWARE_HEADER}{rows}"),
        &STALKERWARE_COLUMNS,
        &StalkerwareRules {
            reviewed: &reviewed.iter().map(|n| app_name_hash(n)).collect(),
            apps: &excluded(&["watch"], &["Exact"]),
            packages: &owned(&["com.example.file"]),
            certificates: &owned(&[]),
        },
    )
}

/// The value that stands for a name: `printf %s 'Una app' | sha256sum`.
#[test]
fn the_value_of_an_app_name_is_the_hash_of_its_exact_text() {
    let want = "2743f8e84601beb0d14bb8b954150af50773fb92c6c01fedfd41e7be6aca9304";
    let same = ["Una app", "Otra app"].map(|n| app_name_hash(n) == h(want));
    assert_eq!(same, [true, false]);
}

#[test]
fn only_the_rows_of_a_reviewed_name_are_used() {
    let spy = format!("{},com.example.spy,{CERT_1},1,Spy\n", fake(1));
    let entered = |rows: &str| {
        let r = only_reviewed(rows, &["Spy", "Vigía"]).unwrap();
        (r.hashes, r.pairs, r.not_reviewed, r.names_not_reviewed)
    };
    let one = (vec![h(&fake(1))], vec![pair("com.example.spy", CERT_1)]);
    assert_eq!(entered(&spy), (one.0.clone(), one.1.clone(), 0, 0));
    // A new name does not enter, alone or with the package, the pair or the file of a reviewed
    // one, and it takes nothing out. Nor does one that only looks like a reviewed name.
    for new in [
        format!("{},com.example.new,{CERT_2},1,New\n", fake(2)),
        format!("{},com.example.spy,{CERT_2},1,New\n", fake(2)),
        format!("{},com.example.spy,{CERT_1},1,New\n", fake(2)),
        format!("{},com.example.spy,{CERT_1},1,New\n", fake(1)),
        format!("{},com.example.new,{CERT_2},1,spy\n", fake(2)),
        format!("{},com.example.new,{CERT_2},1,S\u{200b}py\n", fake(2)),
        format!("{},com.example.new,{CERT_2},1,Vigi\u{301}a\n", fake(2)),
        format!("{},com.example.new,{CERT_2},1,\n", fake(2)),
    ] {
        for rows in [format!("{new}{spy}{new}"), format!("{spy}{new}{new}")] {
            let want = (one.0.clone(), one.1.clone(), 2, 1);
            assert_eq!(entered(&rows), want, "{new:?}");
        }
        let r = only_reviewed(&new, &["Spy"]).unwrap();
        assert_eq!((r.hashes, r.pairs, r.skipped), (vec![], vec![], 0), "{new}");
    }
    // A new row of a reviewed name enters.
    let more = format!(
        "{spy}{},com.example.other,{CERT_2},2,Spy\n{},,,1,Vigía\n",
        fake(2),
        fake(3)
    );
    let r = only_reviewed(&more, &["Spy", "Vigía"]).unwrap();
    assert_eq!((r.hashes.len(), r.pairs.len(), r.not_reviewed), (3, 2, 0));
    // With no name reviewed nothing enters.
    let r = only_reviewed(&more, &[]).unwrap();
    assert_eq!((r.hashes.len(), r.pairs.len(), r.not_reviewed), (0, 0, 3));
    assert_eq!(r.names_not_reviewed, 2);
}

#[test]
fn taking_out_wins_over_a_reviewed_name() {
    let row = |n: u8, package: &str, app: &str| format!("{},{package},,1,{app}\n", fake(n));
    for rows in [
        // By its own name, though it is in both sets.
        row(1, "com.example.a", "WATCH"),
        row(1, "com.example.a", "Exact"),
        // By its package: that of the file, or that of an app taken out by its name.
        row(1, "com.example.file", "Spy"),
        row(1, "com.example.a", "Spy") + &row(2, "com.example.a", "Watch"),
        row(1, "com.example.a", "Spy") + &row(2, "com.example.a", "Exact"),
        // By its file.
        row(1, "com.example.a", "Spy") + &row(1, "com.example.b", "Exact"),
        // The row that takes it out has a name that is not reviewed.
        row(1, "com.example.a", "Spy") + &row(1, "com.example.file", "New"),
    ] {
        let r = only_reviewed(&rows, &["Spy", "WATCH", "Exact"]).unwrap();
        assert_eq!((r.hashes.len(), r.not_reviewed), (0, 0), "{rows}");
        assert_eq!(r.excluded.values().sum::<usize>(), rows.lines().count());
    }
    // A row that cannot be read and has the exact name of one, in a cell of its own.
    for cell in ["Exact", " Exact ", "\"Exact\"", "\"Exact"] {
        let bad = format!("{},com.example.a,,1,{cell},2\n", fake(1));
        let r = only_reviewed(&bad, &["Spy"]);
        assert_eq!(r, Err(CsvHashError::ExcludedRowRejected), "{cell}");
    }
    let r = only_reviewed("x,com.example.a,,1,New,Exactly\n", &["Spy"]).unwrap();
    assert_eq!((r.skipped, r.not_reviewed), (1, 0));
}

/// The second pass gives, by itself, every value of the rows of an excluded app or package.
#[test]
fn the_second_pass_gives_every_value_of_the_rows_taken_out() {
    let values = |rows: &str| {
        stalkerware_excluded_values(
            &format!("{STALKERWARE_HEADER}{rows}"),
            &STALKERWARE_COLUMNS,
            &StalkerwareRules {
                reviewed: &HashSet::new(),
                apps: &excluded(&["watch"], &["Exact"]),
                packages: &owned(&["com.example.file"]),
                certificates: &owned(&[]),
            },
        )
        .unwrap()
    };
    let kept = format!("{},com.example.spy,{CERT_1},1,Spy\n", fake(9));
    assert_eq!(values(&kept), HashSet::new());
    for (how, row, want) in [
        (
            "name",
            format!("{},com.example.a,{CERT_1},1,WATCH\n", fake(1)),
            vec![h(&fake(1)), pair("com.example.a", CERT_1)],
        ),
        (
            "value of a name",
            format!("{},com.example.a,{CERT_1},1,Exact\n", fake(1)),
            vec![h(&fake(1)), pair("com.example.a", CERT_1)],
        ),
        (
            "package",
            format!("{},com.example.file,{CERT_1},1,Other\n", fake(1)),
            vec![h(&fake(1)), pair("com.example.file", CERT_1)],
        ),
        (
            "package of a name",
            format!(
                "{},com.example.a,{CERT_2},1,Other\n{},com.example.a,,1,Watch\n",
                fake(1),
                fake(2)
            ),
            vec![h(&fake(1)), pair("com.example.a", CERT_2), h(&fake(2))],
        ),
        (
            "no pair",
            format!("{},,,1,Watch\n", fake(1)),
            vec![h(&fake(1))],
        ),
        (
            "no hash",
            format!("x,com.example.a,{CERT_1},1,Watch\n"),
            vec![pair("com.example.a", CERT_1)],
        ),
    ] {
        let got = values(&format!("{kept}{row}"));
        assert_eq!(got, want.into_iter().collect(), "{how}");
    }
}

#[test]
fn missing_or_repeated_column_is_an_error() {
    let none = HashSet::new();
    let read = |header: &str| {
        parse_stalkerware_csv(
            &format!("{header}\n"),
            &StalkerwareColumns {
                hash: "H",
                package: "P",
                certificate: "C",
                app: "A",
            },
            &StalkerwareRules {
                reviewed: &HashSet::new(),
                apps: &ExcludedApps::default(),
                packages: &none,
                certificates: &none,
            },
        )
        .map(|_| ())
    };
    assert_eq!(read("H,P,C,A"), Ok(()));
    for missing in ["P,C,A", "H,C,A", "H,P,A", "H,P,C"] {
        assert_eq!(read(missing), Err(CsvHashError::MissingColumn), "{missing}");
    }
    for repeated in ["H,P,C,A,H", "H,P,C,A,P", "H,P,C,A,C", "H,P,C,A,A"] {
        assert_eq!(
            read(repeated),
            Err(CsvHashError::DuplicateColumn),
            "{repeated}"
        );
    }
    assert_eq!(read(""), Err(CsvHashError::NoHeader));
}
