// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
//! `check::psl`: KPS1 public suffix rules and registrable domains. The vectors
//! are written from the algorithm published at <https://publicsuffix.org/list/>
//! (prevailing rule, default rule `*`), not copied from its `test_psl.txt`. The
//! rules are shaped like real PSL rules; every name outside them is fabricated.
use korin_core::check::limits::{MAX_KPS1_BYTES, MAX_PSL_RULES};
use korin_core::check::{PslError, PublicSuffixes, kps1_from_psl_dat};

/// A test KPS1: exact rules, two wildcards and two exceptions, sorted by bytes.
const TEST_KPS1: &str = "KPS1\n\
!city.kawasaki.jp\n\
!www.ck\n\
*.ck\n\
*.kawasaki.jp\n\
co.uk\n\
github.io\n\
io\n\
jp\n\
uk\n";

fn test_psl() -> PublicSuffixes {
    PublicSuffixes::from_kps1(TEST_KPS1.as_bytes()).expect("the test KPS1 loads")
}

fn dat(icann: &str, private: &str) -> String {
    format!(
        "// This Source Code Form is subject to the terms of the Mozilla Public\n\
         // License, v. 2.0.\n\
         \n\
         // ===BEGIN ICANN DOMAINS===\n\
         {icann}\
         // ===END ICANN DOMAINS===\n\
         \n\
         // ===BEGIN PRIVATE DOMAINS===\n\
         {private}\
         // ===END PRIVATE DOMAINS===\n"
    )
}

#[test]
fn registrable_follows_psl_algorithm() {
    let psl = test_psl();
    let cases: &[(&str, Option<&str>)] = &[
        // Exact rules: the longest matching rule prevails.
        ("www.example.co.uk", Some("example.co.uk")),
        ("example.co.uk", Some("example.co.uk")),
        ("a.b.example.co.uk", Some("example.co.uk")),
        ("example.uk", Some("example.uk")),
        // A private-section rule.
        ("x.github.io", Some("x.github.io")),
        ("a.x.github.io", Some("x.github.io")),
        ("example.io", Some("example.io")),
        // No rule matches: the default rule `*` (one label).
        ("example.com", Some("example.com")),
        ("a.b.example.com", Some("example.com")),
        ("under_score.example.com", Some("example.com")),
        // Wildcard `*.ck`: any one label under `ck` is a suffix.
        ("a.b.ck", Some("a.b.ck")),
        ("c.a.b.ck", Some("a.b.ck")),
        // Exception `!www.ck` prevails over `*.ck`: its leftmost label is dropped.
        ("www.ck", Some("www.ck")),
        ("a.www.ck", Some("www.ck")),
        // Wildcard and exception under a two-label name.
        ("x.other.kawasaki.jp", Some("x.other.kawasaki.jp")),
        ("y.x.other.kawasaki.jp", Some("x.other.kawasaki.jp")),
        ("city.kawasaki.jp", Some("city.kawasaki.jp")),
        ("a.city.kawasaki.jp", Some("city.kawasaki.jp")),
        // `*.kawasaki.jp` does not match `kawasaki.jp` itself; `jp` does.
        ("kawasaki.jp", Some("kawasaki.jp")),
        ("a.kawasaki.jp", None),
    ];
    for (host, want) in cases {
        assert_eq!(psl.registrable(host), *want, "{host}");
    }
}

#[test]
fn registrable_is_a_slice_of_the_host() {
    let psl = test_psl();
    let host = String::from("mail.example.co.uk");
    let got = psl.registrable(&host).expect("has a registrable domain");
    assert_eq!(got, "example.co.uk");
    assert_eq!(got.as_ptr(), host[5..].as_ptr());
}

#[test]
fn suffix_itself_has_no_registrable() {
    let psl = test_psl();
    for host in [
        "co.uk",
        "uk",
        "github.io",
        "io",
        "b.ck",
        "ck",
        "com",
        "other.kawasaki.jp",
        "jp",
    ] {
        assert_eq!(psl.registrable(host), None, "{host}");
    }
    // A name the engine never produces has no registrable domain either.
    for host in [
        "",
        ".",
        "example.co.uk.",
        "Example.co.uk",
        "a..co.uk",
        ".example.co.uk",
        "127.0.0.1",
        "a.0x1f",
        "[::1]",
        "exa mple.com",
        "ex\u{e4}mple.com",
    ] {
        assert_eq!(psl.registrable(host), None, "{host:?}");
    }
    let long = format!("{}.com", "a.".repeat(126));
    assert!(long.len() > 253);
    assert_eq!(psl.registrable(&long), None);
    let long_label = format!("{}.com", "a".repeat(64));
    assert_eq!(psl.registrable(&long_label), None);
}

#[test]
fn is_known_suffix_needs_an_explicit_rule() {
    let psl = test_psl();
    for name in [
        "co.uk",
        "uk",
        "github.io",
        "b.ck",
        "other.kawasaki.jp",
        "jp",
    ] {
        assert!(psl.is_known_suffix(name), "{name}");
    }
    // `ck` only matches the default rule; `www.ck` is an exception; `com` has no rule;
    // `example.co.uk` is a registrable domain; invalid names are never known.
    for name in [
        "ck",
        "www.ck",
        "city.kawasaki.jp",
        "com",
        "example.co.uk",
        "kawasaki.jp",
        "",
        "CO.UK",
        "co.uk.",
    ] {
        assert!(!psl.is_known_suffix(name), "{name:?}");
    }
}

#[test]
fn comments_are_dropped_and_rules_sorted() {
    let text = dat(
        "// uk : https://example.test/registry\n\
         uk\n\
         co.uk\n\
         \n\
         // jp : Jane Doe <jane@example.test>\n\
         jp\n\
         *.kawasaki.jp\n\
         !city.kawasaki.jp\n\
         \t  // an indented comment\n\
         io  trailing text after whitespace is ignored\n",
        "// Submitted by John Roe <john@example.test>\n\
         github.io\r\n\
         *.ck\n\
         !www.ck\n\
         uk\n",
    );
    let kps1 = kps1_from_psl_dat(&text).expect("converts");
    assert_eq!(String::from_utf8(kps1.clone()).unwrap(), TEST_KPS1);
    assert!(!kps1.contains(&b'@'));
    assert!(PublicSuffixes::from_kps1(&kps1).is_ok());
}

#[test]
fn unicode_rule_becomes_punycode() {
    let text = dat("cn\n公司.cn\n*.ＥＸＡＭＰＬＥ.cn\n!Www.公司.cn\n", "");
    let kps1 = kps1_from_psl_dat(&text).expect("converts");
    assert_eq!(
        String::from_utf8(kps1).unwrap(),
        "KPS1\n!www.xn--55qx5d.cn\n*.example.cn\ncn\nxn--55qx5d.cn\n"
    );
    // The same rule in Unicode and in punycode is one rule.
    let text = dat("公司.cn\nxn--55qx5d.cn\n", "");
    assert_eq!(
        kps1_from_psl_dat(&text).unwrap(),
        b"KPS1\nxn--55qx5d.cn\n".to_vec()
    );
    // A rule that does not normalize rejects the file, with its line.
    for (rule, line) in [
        ("a!b.cn", 5),
        ("a.*.cn", 5),
        ("*", 5),
        ("!cn", 5),
        ("xn--a.cn", 5),
        ("a%2eb.cn", 5),
        ("cn.", 5),
        ("1.2.3.4", 5),
        ("a..cn", 5),
        ("[::1]", 5),
    ] {
        let text = dat(&format!("{rule}\n"), "");
        assert_eq!(
            kps1_from_psl_dat(&text),
            Err(PslError::BadRule { line }),
            "{rule}"
        );
    }
}

#[test]
fn unicode_full_stop_is_a_dot_in_a_rule() {
    // UTS-46 maps U+3002, U+FF0E and U+FF61 to `.`, as for any host: inside a rule they separate
    // labels like `.` does.
    for stop in ['\u{3002}', '\u{FF0E}', '\u{FF61}'] {
        let text = dat(&format!("a{stop}cn\n"), "");
        assert_eq!(
            kps1_from_psl_dat(&text).unwrap(),
            b"KPS1\na.cn\n".to_vec(),
            "{stop:?}"
        );
        // At the end they are a final dot, which rejects the file, like an ASCII `.`.
        for rule in [
            format!("a.cn{stop}"),
            format!("*.a.cn{stop}"),
            format!("!b.a.cn{stop}"),
        ] {
            let text = dat(&format!("cn\n{rule}\n"), "");
            assert_eq!(
                kps1_from_psl_dat(&text),
                Err(PslError::BadRule { line: 6 }),
                "{rule:?}"
            );
        }
    }
}

#[test]
fn psl_dat_needs_both_sections() {
    assert_eq!(kps1_from_psl_dat(""), Err(PslError::BadMagic));
    assert_eq!(
        kps1_from_psl_dat("uk\n"),
        Err(PslError::BadRule { line: 1 })
    );
    let only_icann = "// ===BEGIN ICANN DOMAINS===\nuk\n// ===END ICANN DOMAINS===\n";
    assert_eq!(kps1_from_psl_dat(only_icann), Err(PslError::BadMagic));
    let unclosed = "// ===BEGIN ICANN DOMAINS===\nuk\n";
    assert_eq!(kps1_from_psl_dat(unclosed), Err(PslError::BadMagic));
    // A rule outside both sections.
    let outside = format!("uk\n{}", dat("jp\n", ""));
    assert_eq!(
        kps1_from_psl_dat(&outside),
        Err(PslError::BadRule { line: 1 })
    );
    // Sections without a single rule are not a PSL either.
    assert_eq!(kps1_from_psl_dat(&dat("", "")), Err(PslError::BadMagic));
    // A section opened twice.
    let twice = dat("// ===BEGIN ICANN DOMAINS===\nuk\n", "");
    assert_eq!(
        kps1_from_psl_dat(&twice),
        Err(PslError::BadRule { line: 5 })
    );
    // Too large before any parsing.
    let huge = "/".repeat(8 * 1024 * 1024 + 1);
    assert_eq!(kps1_from_psl_dat(&huge), Err(PslError::TooLarge));
}

#[test]
fn unsorted_kps1_is_rejected() {
    for text in [
        "KPS1\nuk\nco.uk\n",
        "KPS1\nco.uk\nco.uk\n",
        "KPS1\n*.ck\n!www.ck\n",
        "KPS1\nb\na.b\na\n",
    ] {
        assert_eq!(
            PublicSuffixes::from_kps1(text.as_bytes()).err(),
            Some(PslError::NotSorted),
            "{text:?}"
        );
    }
}

fn numbered_rules(n: usize) -> String {
    let mut text = String::from("KPS1\n");
    for i in 0..n {
        text.push_str(&format!("r{i:05}\n"));
    }
    text
}

#[test]
fn over_50000_rules_is_rejected() {
    assert_eq!(MAX_PSL_RULES, 50_000);
    assert_eq!(MAX_KPS1_BYTES, 2 * 1024 * 1024);
    let at_limit = numbered_rules(50_000);
    assert!(at_limit.len() <= MAX_KPS1_BYTES);
    let psl = PublicSuffixes::from_kps1(at_limit.as_bytes()).expect("50 000 rules load");
    assert_eq!(psl.registrable("a.b.r49999"), Some("b.r49999"));
    assert_eq!(
        PublicSuffixes::from_kps1(numbered_rules(50_001).as_bytes()).err(),
        Some(PslError::TooManyRules)
    );
    // Through the converter too.
    let mut icann = String::new();
    for i in 0..50_001 {
        icann.push_str(&format!("r{i:05}\n"));
    }
    assert_eq!(
        kps1_from_psl_dat(&dat(&icann, "")),
        Err(PslError::TooManyRules)
    );
    // Over 2 MiB is rejected before it is read.
    let mut big = String::from("KPS1\n");
    while big.len() <= MAX_KPS1_BYTES {
        big.push_str("a\n");
    }
    assert_eq!(
        PublicSuffixes::from_kps1(big.as_bytes()).err(),
        Some(PslError::TooLarge)
    );
}

#[test]
fn bad_line_rejects_the_whole_file() {
    let bad_magic: &[&[u8]] = &[
        b"",
        b"KPS1",
        b"KPS2\nuk\n",
        b"kps1\nuk\n",
        b"\xEF\xBB\xBFKPS1\nuk\n",
        b"KPS1\r\nuk\n",
        b" KPS1\nuk\n",
    ];
    for bytes in bad_magic {
        assert_eq!(
            PublicSuffixes::from_kps1(bytes).err(),
            Some(PslError::BadMagic),
            "{bytes:?}"
        );
    }
    // Each bad line is reported with its 1-based line number (the header is line 1).
    let bad_rule: &[(&[u8], usize)] = &[
        (b"KPS1\n", 2),
        (b"KPS1\nco.uk\nuk", 3),
        (b"KPS1\nco.uk\n\nuk\n", 3),
        (b"KPS1\n// c\nuk\n", 2),
        (b"KPS1\nco.uk\nuk\r\n", 3),
        (b"KPS1\n*\n", 2),
        (b"KPS1\n*.\n", 2),
        (b"KPS1\n!\n", 2),
        (b"KPS1\n!uk\n", 2),
        (b"KPS1\na.*.uk\n", 2),
        (b"KPS1\n**.uk\n", 2),
        (b"KPS1\n!*.uk\n", 2),
        (b"KPS1\nUK\n", 2),
        (b"KPS1\nuk.\n", 2),
        (b"KPS1\n.uk\n", 2),
        (b"KPS1\na..uk\n", 2),
        (b"KPS1\n uk\n", 2),
        (b"KPS1\nuk \n", 2),
        (b"KPS1\na.1\n", 2),
        (b"KPS1\na.0x1f\n", 2),
        (b"KPS1\nxn--a.uk\n", 2),
        (b"KPS1\nxn--55qx5d.cn\n\xC3\xBC.uk\n", 3),
        (b"KPS1\nco.uk\n\xFF\n", 3),
        (b"KPS1\na%2eb.uk\n", 2),
    ];
    for (bytes, line) in bad_rule {
        assert_eq!(
            PublicSuffixes::from_kps1(bytes).err(),
            Some(PslError::BadRule { line: *line }),
            "{:?}",
            String::from_utf8_lossy(bytes)
        );
    }
    let long_label = format!("KPS1\n{}.uk\n", "a".repeat(64));
    assert_eq!(
        PublicSuffixes::from_kps1(long_label.as_bytes()).err(),
        Some(PslError::BadRule { line: 2 })
    );
}

/// Every error variant, provoked from input full of a marker, through both entry points. The
/// guarantee comes from the type (`PslError` is `Copy` and holds at most a line number); this pins
/// it: `Display` and `Debug` are fixed text, and neither carries a byte of the input.
#[test]
fn errors_never_carry_input_text() {
    const MARK: &str = "zqxjv";
    let marked_kps1 = |body: &str| format!("KPS1\n{body}");
    let mut too_many = String::from("KPS1\n");
    for i in 0..=MAX_PSL_RULES {
        too_many.push_str(&format!("{MARK}{i:05}\n"));
    }
    let mut too_large = String::from("KPS1\n");
    while too_large.len() <= MAX_KPS1_BYTES {
        too_large.push_str(MARK);
        too_large.push('\n');
    }
    let mut dat_too_many = String::new();
    for i in 0..=MAX_PSL_RULES {
        dat_too_many.push_str(&format!("{MARK}{i:05}\n"));
    }
    let cases: Vec<(Result<(), PslError>, &str, &str)> = vec![
        (
            PublicSuffixes::from_kps1(format!("{MARK}\n{MARK}\n").as_bytes()).map(drop),
            "not a public suffix list",
            "BadMagic",
        ),
        (
            PublicSuffixes::from_kps1(marked_kps1(&format!("{MARK}!{MARK}\n")).as_bytes())
                .map(drop),
            "bad public suffix rule on line 2",
            "BadRule { line: 2 }",
        ),
        (
            PublicSuffixes::from_kps1(marked_kps1(&format!("{MARK}b\n{MARK}a\n")).as_bytes())
                .map(drop),
            "public suffix rules not sorted or repeated",
            "NotSorted",
        ),
        (
            PublicSuffixes::from_kps1(too_large.as_bytes()).map(drop),
            "public suffix list larger than the limit",
            "TooLarge",
        ),
        (
            PublicSuffixes::from_kps1(too_many.as_bytes()).map(drop),
            "more public suffix rules than the limit",
            "TooManyRules",
        ),
        (
            kps1_from_psl_dat(&format!("// {MARK}\n{MARK}.cn\n")).map(drop),
            "bad public suffix rule on line 2",
            "BadRule { line: 2 }",
        ),
        (
            kps1_from_psl_dat(&dat(&format!("{MARK}.cn\n{MARK}%.cn\n"), "")).map(drop),
            "bad public suffix rule on line 6",
            "BadRule { line: 6 }",
        ),
        (
            kps1_from_psl_dat(&dat("", &format!("// {MARK}\n"))).map(drop),
            "not a public suffix list",
            "BadMagic",
        ),
        (
            kps1_from_psl_dat(&dat(&dat_too_many, "")).map(drop),
            "more public suffix rules than the limit",
            "TooManyRules",
        ),
    ];
    for (result, display, debug) in cases {
        let err = result.expect_err(debug);
        assert_eq!(err.to_string(), display);
        assert_eq!(format!("{err:?}"), debug);
        for text in [err.to_string(), format!("{err:?}"), format!("{err:#?}")] {
            assert!(!text.contains(MARK), "{text}");
            assert!(!text.contains('!') && !text.contains('%'), "{text}");
        }
    }
}

/// The committed fuzz seeds of `psl_load` (`core/fuzz/seeds/psl_load/`) stay what they are meant
/// to be: a KPS1 that loads, and a `public_suffix_list.dat` with both sections that converts.
#[test]
fn psl_load_fuzz_seeds_are_valid() {
    let seed = |name: &str| {
        let path = format!(
            "{}/../../fuzz/seeds/psl_load/{name}",
            env!("CARGO_MANIFEST_DIR")
        );
        std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
    };
    let kps1 = seed("kps1_all_rule_forms");
    let psl = PublicSuffixes::from_kps1(&kps1).expect("the KPS1 seed loads");
    assert_eq!(
        psl.registrable("a.b.city.kawasaki.jp"),
        Some("city.kawasaki.jp")
    );
    assert_eq!(
        psl.registrable("a.b.xn--55qx5d.cn"),
        Some("b.xn--55qx5d.cn")
    );
    let text = String::from_utf8(seed("dat_both_sections")).expect("the .dat seed is UTF-8");
    assert!(text.contains("// ===BEGIN PRIVATE DOMAINS==="));
    let converted = kps1_from_psl_dat(&text).expect("the .dat seed converts");
    let psl = PublicSuffixes::from_kps1(&converted).expect("its KPS1 loads");
    assert_eq!(psl.registrable("a.b.x.github.io"), Some("x.github.io"));
    assert_eq!(
        psl.registrable("www.example.xn--55qx5d.cn"),
        Some("example.xn--55qx5d.cn")
    );
}

proptest::proptest! {
    /// A one-rule KPS1 loads exactly when its name is what `parse_host` makes of it (the loader
    /// skips UTS-46 for names without an `xn--` label; this checks that shortcut).
    #[test]
    fn a_rule_loads_iff_parse_host_keeps_it(name in "(xn--)?[a-z0-9_-]{0,8}(\\.[a-z0-9_x-]{0,6}){0,3}") {
        let host = korin_core::check::parse_host(&name);
        let kept = matches!(&host, Ok(h) if h.kind == korin_core::check::HostKind::Domain && h.ascii == name);
        let loaded = PublicSuffixes::from_kps1(format!("KPS1\n{name}\n").as_bytes()).is_ok();
        proptest::prop_assert_eq!(loaded, kept, "{:?} {:?}", name, host);
    }
}
