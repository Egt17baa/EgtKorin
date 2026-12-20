// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
//! `check::url`: the link checker's bounded, WHATWG-style URL and host parser.
//! Every expected host below is what a WHATWG-conforming browser opens (checked
//! against Node 22's `URL`, which implements the URL Standard). All names are
//! fabricated (`*.example`, `*.test`) except `paypal.com`, which only appears as
//! the decoy text the parser must not take for the host.
use std::net::{Ipv4Addr, Ipv6Addr};

use korin_core::check::{
    CheckLimits, DangerousScheme, HostKind, ParsedUrl, Scheme, UrlError, parse_host, parse_url,
};

fn parse(input: &str) -> Result<ParsedUrl, UrlError> {
    parse_url(input, &CheckLimits::default())
}

fn host_ascii(input: &str) -> String {
    let url = parse(input).unwrap_or_else(|e| panic!("{input:?}: {e:?}"));
    url.host
        .unwrap_or_else(|| panic!("{input:?}: no host"))
        .ascii
}

#[test]
fn limits_have_the_plan_values() {
    let l = CheckLimits::default();
    assert_eq!(
        (
            l.text_bytes,
            l.items,
            l.link_bytes,
            l.qr_bytes,
            l.part_bytes,
            l.signals_per_item
        ),
        (65_536, 20, 4096, 4096, 256, 32)
    );
}

#[test]
fn host_matches_whatwg_for_fixed_corpus() {
    // Review point 1: the host a browser would open, not the one read at a glance.
    let corpus: &[(&str, &str)] = &[
        // `\` is `/` in http(s): the host ends before it, the rest is the path.
        ("https://paypal.com\\@ejemplo.test", "paypal.com"),
        // Userinfo is everything before the last `@` of the authority.
        ("https://paypal.com@ejemplo.test", "ejemplo.test"),
        ("https://a@paypal.com@ejemplo.test/x", "ejemplo.test"),
        ("http://0x7f.1/", "127.0.0.1"),
        ("http://%70aypal.example/", "paypal.example"),
        // U+3002 IDEOGRAPHIC FULL STOP is a label separator.
        ("https://ejemplo.test\u{3002}com", "ejemplo.test.com"),
        (
            "https://\u{FF45}\u{FF58}\u{FF41}\u{FF4D}\u{FF50}\u{FF4C}\u{FF45}\u{FF0E}com",
            "example.com",
        ),
        (
            "HTTPS://WWW.PayPal.com.ejemplo.test",
            "www.paypal.com.ejemplo.test",
        ),
        // Trailing dot: dropped in `ascii`.
        ("https://x.example./", "x.example"),
        // Tabs and newlines inside the link are removed; C0 and spaces trimmed at the ends.
        ("https://x.ex\tam\nple/", "x.example"),
        ("https://x.ex\r\nample/a", "x.example"),
        (" \u{1}\thttps://x.example/ \u{0}\n", "x.example"),
        // Any run of `/` and `\` after a special scheme, or none.
        ("https:\\\\\\x.example", "x.example"),
        ("https:x.example", "x.example"),
        ("https:////x.example/", "x.example"),
        ("https://x.example?q=1", "x.example"),
        ("https://x.example#frag", "x.example"),
        ("https://a:b@c.example:0443/", "c.example"),
        ("http://0300.0250.1.1", "192.168.1.1"),
        ("http://4294967295", "255.255.255.255"),
        ("http://1.2.3.4.", "1.2.3.4"),
        ("http://1.0x", "1.0.0.0"),
        ("http://0x", "0.0.0.0"),
        ("http://[::FFFF:1.2.3.4]/", "[::ffff:102:304]"),
        ("http://[2001:DB8:0:0:1:0:0:1]/", "[2001:db8::1:0:0:1]"),
        ("http://[1:0:2:0:3:0:4:0]/", "[1:0:2:0:3:0:4:0]"),
        ("https://xn--bcher-kva.example", "xn--bcher-kva.example"),
        ("ws://x.example:80", "x.example"),
        ("ftp://x.example/", "x.example"),
        ("HtTp://X.Example", "x.example"),
        ("https://under_score.example", "under_score.example"),
    ];
    for (input, want) in corpus {
        assert_eq!(&host_ascii(input), want, "{input:?}");
    }

    let backslash = parse("https://paypal.com\\@ejemplo.test").expect("parses");
    assert!(!backslash.userinfo, "`\\@` is in the path, not userinfo");
    let at = parse("https://paypal.com@ejemplo.test").expect("parses");
    assert!(at.userinfo);
    assert!(parse("https://@ejemplo.test").expect("parses").userinfo);
    assert!(!parse("https://ejemplo.test/a@b").expect("parses").userinfo);
    assert_eq!(
        parse("http://0x7f.1/")
            .expect("parses")
            .host
            .expect("host")
            .kind,
        HostKind::Ipv4(Ipv4Addr::new(127, 0, 0, 1))
    );
    assert_eq!(
        parse("http://[::1]/")
            .expect("parses")
            .host
            .expect("host")
            .kind,
        HostKind::Ipv6(Ipv6Addr::LOCALHOST)
    );
    let mixed = parse("HTTPS://WWW.PayPal.com.ejemplo.test").expect("parses");
    assert_eq!(mixed.scheme, Scheme::Https);
    assert_eq!(mixed.host.expect("host").kind, HostKind::Domain);
}

#[test]
fn whatwg_failures_are_unparsable() {
    for input in [
        "",
        "   ",
        "x.example",
        "//x.example",
        "1https://x.example",
        "https://",
        "https:///",
        "https://user@/",
        "https://x.example:65536/",
        "https://x.example:8a/",
        "https://x.example:1:2/",
        "https://exa mple.test/",
        "https://exa%20mple.test/",
        "https://x%2fy.example/",
        "https://x.example%",
        "https://%zz.example/",
        "https://%ff.example/",
        "https://a<b.example/",
        "http://[::1/",
        "http://[::1]x/",
        "http://[1:2:3:4:5:6:7:8:9]/",
        "http://[::1::]/",
        "http://[::01.2.3.4]/",
        "http://[::1.2.3.256]/",
        "http://[12345::]/",
        "http://[::%251]/",
        "http://09.1",
        "http://1.2.3.4.5",
        "http://0x100.1.1.1",
        "http://256.1.1.1",
        "http://4294967296",
        "https://\u{FFFD}.example/",
    ] {
        assert_eq!(parse(input).err(), Some(UrlError::Unparsable), "{input:?}");
    }
}

#[test]
fn invalid_ipv4_number_is_unparsable() {
    assert_eq!(parse("http://1.2.3.999/").err(), Some(UrlError::Unparsable));
    assert_eq!(parse_host("1.2.3.999").err(), Some(UrlError::Unparsable));
}

#[test]
fn idn_host_has_ascii_and_unicode_forms() {
    let host = parse("https://bücher.example")
        .expect("parses")
        .host
        .expect("host");
    assert_eq!(host.ascii, "xn--bcher-kva.example");
    assert_eq!(host.unicode, "bücher.example");
    assert_eq!(host.kind, HostKind::Domain);
    assert!(!host.typed_xn);
    let upper = parse_host("BÜCHER.example.").expect("parses");
    assert_eq!(upper.ascii, "xn--bcher-kva.example");
    assert_eq!(upper.unicode, "bücher.example");
}

#[test]
fn typed_xn_is_recorded() {
    for (input, typed) in [
        ("https://xn--bcher-kva.example", true),
        ("https://XN--BCHER-KVA.example", true),
        ("https://a.xn--bcher-kva.example/", true),
        ("https://%78n--bcher-kva.example/", true),
        ("https://bücher.example", false),
        ("https://x.example", false),
    ] {
        let host = parse(input).expect("parses").host.expect("host");
        assert_eq!(host.typed_xn, typed, "{input:?}");
    }
    // Review I-1: what UTS-46 maps onto `x`, `n` and `-`, or ignores, before it decodes punycode is
    // still a label typed as `xn--`.
    for input in [
        "https://\u{FF58}\u{FF4E}\u{FF0D}\u{FF0D}80ak6aa92e.com/",
        "https://%EF%BD%98n--80ak6aa92e.com/",
        "https://x\u{AD}n--80ak6aa92e.com/",
        "https://\u{AD}xn--80ak6aa92e.com/",
        "https://x\u{200B}n--80ak6aa92e.com/",
        "https://x\u{FE0F}n--80ak6aa92e.com/",
        "https://\u{24E7}\u{24DD}--80ak6aa92e.com/",
        "https://\u{2179}n--80ak6aa92e.com/",
        "https://xn\u{FE63}-80ak6aa92e.com/",
        "https://xn--80ak6aa92e.com/",
    ] {
        let host = parse(input).expect("parses").host.expect("host");
        assert_eq!(host.ascii, "xn--80ak6aa92e.com", "{input:?}");
        assert!(host.typed_xn, "{input:?}");
    }
    // Labels typed in Unicode stay unmarked, whatever their script.
    for input in [
        "https://\u{430}\u{440}\u{440}\u{4CF}\u{435}.com/",
        "https://b\u{FC}cher.example/",
        "https://B\u{DC}CHER.example/",
        "https://\u{5D0}\u{5D1}.example/",
        "https://\u{4F8B}\u{3048}.test/",
        "https://x.n--a.example/",
        "https://axn--b.example/",
    ] {
        let host = parse(input).expect("parses").host.expect("host");
        assert!(!host.typed_xn, "{input:?}");
    }
    let typed = parse_host("xn--bcher-kva.example").expect("parses");
    assert!(typed.typed_xn);
    assert_eq!(typed.unicode, "bücher.example");
}

#[test]
fn default_port_is_not_a_port() {
    let port = |s: &str| parse(s).expect("parses").port;
    assert_eq!(port("https://x.example:443"), None);
    assert_eq!(port("https://x.example:0443/"), None);
    assert_eq!(port("http://x.example:80/"), None);
    assert_eq!(port("https://x.example:/"), None);
    assert_eq!(port("https://x.example"), None);
    assert_eq!(port("https://x.example:8443"), Some(8443));
    assert_eq!(port("http://x.example:443/"), Some(443));
    assert_eq!(port("https://x.example:80/"), Some(80));
    assert_eq!(port("https://x.example:0/"), Some(0));
    assert_eq!(port("https://x.example:65535/"), Some(65535));
    assert_eq!(port("http://[::1]:8080/"), Some(8080));
    assert_eq!(
        port("https://x.example:0000000000000000000000008443"),
        Some(8443)
    );
}

#[test]
fn dangerous_schemes_have_no_host() {
    for (input, kind) in [
        ("javascript:alert(1)", DangerousScheme::Javascript),
        (
            "JavaScript://x.example/%0aalert(1)",
            DangerousScheme::Javascript,
        ),
        ("data:text/html,<b>x</b>", DangerousScheme::Data),
        (
            "intent://x.example/#Intent;scheme=https;end",
            DangerousScheme::Intent,
        ),
        ("file:///etc/passwd", DangerousScheme::File),
        ("FILE://x.example/share", DangerousScheme::File),
    ] {
        let url = parse(input).unwrap_or_else(|e| panic!("{input:?}: {e:?}"));
        assert_eq!(url.scheme, Scheme::Dangerous(kind), "{input:?}");
        assert_eq!(url.host, None, "{input:?}");
        assert!(!url.userinfo, "{input:?}");
        assert_eq!(url.port, None, "{input:?}");
    }
}

#[test]
fn other_schemes_are_lowercase_and_bounded() {
    let url = parse("MailTo:a@x.example").expect("parses");
    assert_eq!(url.scheme, Scheme::Other("mailto".to_string()));
    assert_eq!(url.host, None);
    let ws = parse("WSS://x.example:443/").expect("parses");
    assert_eq!(ws.scheme, Scheme::Other("wss".to_string()));
    assert_eq!(ws.port, None);
    let s32 = format!("{}:x", "a".repeat(32));
    assert_eq!(
        parse(&s32).expect("parses").scheme,
        Scheme::Other("a".repeat(32))
    );
    let s33 = format!("{}:x", "a".repeat(33));
    assert_eq!(parse(&s33).err(), Some(UrlError::Unparsable));
}

#[test]
fn over_4096_bytes_is_too_long() {
    let base = "https://x.example/";
    let fits = format!("{base}{}", "a".repeat(4096 - base.len()));
    assert_eq!(fits.len(), 4096);
    assert!(parse(&fits).is_ok());
    let over = format!("{fits}a");
    assert_eq!(parse(&over).err(), Some(UrlError::TooLong));
    // Whitespace that would be trimmed still counts: the limit is on what was given.
    let padded = format!("{fits} ");
    assert_eq!(parse(&padded).err(), Some(UrlError::TooLong));
    let small = CheckLimits {
        link_bytes: 10,
        ..CheckLimits::default()
    };
    assert_eq!(
        parse_url("https://x.example", &small).err(),
        Some(UrlError::TooLong)
    );
    assert_eq!(parse_host(&"a".repeat(4097)).err(), Some(UrlError::TooLong));
}

#[test]
fn label_of_64_bytes_is_bad_host() {
    let ok = format!("https://{}.example/", "a".repeat(63));
    assert!(parse(&ok).is_ok());
    let bad = format!("https://{}.example/", "a".repeat(64));
    assert_eq!(parse(&bad).err(), Some(UrlError::BadHost));
    // The limit applies after IDNA: 60 'ü' are 120 bytes of UTF-8 but more than 63 in punycode.
    let idn = format!("https://{}.example/", "ü".repeat(60));
    assert_eq!(parse(&idn).err(), Some(UrlError::BadHost));
}

#[test]
fn name_of_254_bytes_is_bad_host() {
    // 63 + 1 + 63 + 1 + 63 + 1 + 61 = 253.
    let l63 = "a".repeat(63);
    let name253 = format!("{l63}.{l63}.{l63}.{}", "b".repeat(61));
    assert_eq!(name253.len(), 253);
    assert_eq!(parse_host(&name253).expect("fits").ascii, name253);
    // A trailing dot does not count.
    assert!(parse_host(&format!("{name253}.")).is_ok());
    let name254 = format!("{l63}.{l63}.{l63}.{}", "b".repeat(62));
    assert_eq!(parse_host(&name254).err(), Some(UrlError::BadHost));
    assert_eq!(
        parse(&format!("https://{name254}/")).err(),
        Some(UrlError::BadHost)
    );
}

#[test]
fn names_outside_dns_rules_are_bad_host() {
    for host in [
        "a..b.example",
        "x.example..",
        ".",
        "a!b.example",
        "a$b.example",
    ] {
        assert_eq!(parse_host(host).err(), Some(UrlError::BadHost), "{host:?}");
    }
}

#[test]
fn parse_host_follows_the_url_host_rules() {
    assert_eq!(parse_host("X.Example").expect("ok").ascii, "x.example");
    assert_eq!(
        parse_host("%70aypal.example").expect("ok").ascii,
        "paypal.example"
    );
    assert_eq!(
        parse_host("0x7f.1").expect("ok").kind,
        HostKind::Ipv4(Ipv4Addr::new(127, 0, 0, 1))
    );
    assert_eq!(parse_host("[::1]").expect("ok").ascii, "[::1]");
    assert_eq!(parse_host("").err(), Some(UrlError::Unparsable));
    assert_eq!(parse_host("a/b").err(), Some(UrlError::Unparsable));
    assert_eq!(parse_host("::1").err(), Some(UrlError::Unparsable));
}

#[test]
fn query_range_is_exact() {
    let q = |s: &str| {
        let url = parse(s).expect("parses");
        url.query.map(|r| url.input[r].to_string())
    };
    assert_eq!(
        q("https://x.example/a?b=1&c=2#frag").as_deref(),
        Some("b=1&c=2")
    );
    assert_eq!(q("https://x.example?b=1").as_deref(), Some("b=1"));
    assert_eq!(q("https://x.example/?").as_deref(), Some(""));
    assert_eq!(q("https://x.example/#a?b"), None);
    assert_eq!(q("https://x.example/a"), None);
    assert_eq!(q("https://x.example/a?b?c").as_deref(), Some("b?c"));
    assert_eq!(q("https://x.example/a\\?b").as_deref(), Some("b"));
    assert_eq!(
        q("mailto:a@x.example?subject=hi").as_deref(),
        Some("subject=hi")
    );
    // The range is into the cleaned input: trimmed, tabs and newlines removed.
    let url = parse("  https://x.example/?a=\t1\n#x ").expect("parses");
    assert_eq!(url.input, "https://x.example/?a=1#x");
    assert_eq!(url.query.map(|r| &url.input[r]), Some("a=1"));
    let unicode = parse("https://x.example/ü?ñ=ö#é").expect("parses");
    assert_eq!(unicode.query.map(|r| &unicode.input[r]), Some("ñ=ö"));
}

#[test]
fn hostile_input_never_panics() {
    let mut cases: Vec<String> = vec![
        "https://[".into(),
        "https://]".into(),
        "https://[]".into(),
        "https://@".into(),
        "https://:".into(),
        "https://%".into(),
        "https://%f".into(),
        "https://x.example:".into(),
        "https:".into(),
        ":".into(),
        "a:".into(),
        "\u{0}".into(),
        "https://\u{200B}.example".into(),
        "https://\u{202E}x.example".into(),
        "http://[::ffff:1.2.3.4.5]/".into(),
        "http://[::1.2.3]/".into(),
        "http://[1:2:3:4:5:6:7:1.2.3.4]/".into(),
        "http://[:1]/".into(),
        "http://[1:]/".into(),
        "http://0x".repeat(200),
        format!("https://{}", "9".repeat(4000)),
        format!("https://x.example:{}", "9".repeat(4000)),
        format!("https://{}", "%".repeat(4000)),
        format!("https://{}", "@".repeat(4000)),
        format!("https://{}", ".".repeat(4000)),
        format!("https://{}", "ü".repeat(2000)),
        format!("https://[{}]", ":".repeat(4000)),
    ];
    for b in 0u8..=0x7f {
        cases.push(format!("https://a{}b.example/", char::from(b)));
    }
    for c in &cases {
        if let Ok(url) = parse(c)
            && let Some(r) = &url.query
        {
            assert!(url.input.get(r.clone()).is_some(), "{c:?}");
        }
        let _ = parse_host(c);
    }
}
