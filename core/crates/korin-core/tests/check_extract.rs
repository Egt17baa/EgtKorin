// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
//! `check::extract`: links, bare domains and e-mail domains found in a shared text, with the item
//! limit counted, never cut silently. Every name here is fabricated or reserved.
use korin_core::check::{
    CheckLimits, Extracted, ItemSource, PublicSuffixes, RawItem, extract, parse_url,
};

/// A test KPS1, sorted by bytes. `pdf` is not in it; `xn--fiqs8s` is `中国`, `xn--p1ai` is `рф`.
const TEST_KPS1: &str = "KPS1\nco.uk\ncom\nes\nexample\ntest\nuk\nxn--fiqs8s\nxn--p1ai\n";

fn psl() -> PublicSuffixes {
    PublicSuffixes::from_kps1(TEST_KPS1.as_bytes()).expect("the test KPS1 loads")
}

fn run(text: &str) -> Extracted {
    extract(text, Some(&psl()), &CheckLimits::default())
}

fn run_without_psl(text: &str) -> Extracted {
    extract(text, None, &CheckLimits::default())
}

fn item(text: &str, source: ItemSource) -> RawItem {
    RawItem {
        text: text.to_string(),
        source,
    }
}

fn link(text: &str) -> RawItem {
    item(text, ItemSource::Link)
}

fn domain(text: &str) -> RawItem {
    item(text, ItemSource::Domain)
}

fn email(text: &str) -> RawItem {
    item(text, ItemSource::Email)
}

fn host_of(link: &str) -> String {
    let url = parse_url(link, &CheckLimits::default()).expect("the link parses");
    url.host.expect("the link has a host").ascii
}

/// Review focus 2: links wrapped in the punctuation or markup of a shared mail or chat keep their
/// bounds, and the real host is never lost.
#[test]
fn wrapped_links_keep_their_host() {
    let cases: &[(&str, &str)] = &[
        ("mira (https://x.example/a) ya", "https://x.example/a"),
        ("<https://x.example>", "https://x.example"),
        ("[texto](https://x.example)", "https://x.example"),
        ("«https://x.example»", "https://x.example"),
        ("“https://x.example”", "https://x.example"),
        ("\"https://x.example\"", "https://x.example"),
        ("'https://x.example'", "https://x.example"),
        ("Entra en https://x.example.", "https://x.example"),
        ("¿Es https://x.example?", "https://x.example"),
        ("https://x.example/a,b", "https://x.example/a,b"),
        (
            "(https://x.example/wiki/A_(b))",
            "https://x.example/wiki/A_(b)",
        ),
        ("[https://x.example/a]", "https://x.example/a"),
        ("{https://x.example/a}.", "https://x.example/a"),
        ("https://x.example/a).", "https://x.example/a"),
        (
            "<a href=\"https://x.example/p\">pulsa</a>",
            "https://x.example/p",
        ),
    ];
    for &(text, want) in cases {
        let got = run(text);
        assert_eq!(got.items, vec![link(want)], "{text}");
        assert_eq!(got.more, 0, "{text}");
        assert_eq!(host_of(&got.items[0].text), "x.example", "{text}");
    }
}

/// A Markdown link whose label is itself a link: both hosts are items, so the target behind a
/// misleading label is never lost.
#[test]
fn markdown_link_with_link_label_keeps_both_hosts() {
    let got = run("[https://banco.example/](https://estafa.example/login)");
    assert_eq!(
        got.items,
        vec![
            link("https://banco.example/"),
            link("https://estafa.example/login")
        ]
    );
}

/// Review I-1: a `](` inside the authority that starts no link is userinfo, not the end of a
/// Markdown label: the link keeps the host a browser would open.
#[test]
fn markdown_bracket_before_userinfo_keeps_the_real_host() {
    for text in [
        "https://paypal.com](@evil.example/login",
        "[https://paypal.com](@evil.example/login",
    ] {
        for got in [run(text), run_without_psl(text)] {
            assert_eq!(
                got.items,
                vec![link("https://paypal.com](@evil.example/login")],
                "{text}"
            );
            assert_eq!(host_of(&got.items[0].text), "evil.example", "{text}");
        }
    }
    // A `](` followed by a link still ends the label.
    assert_eq!(
        run_without_psl("[a](www.b.example)").items,
        vec![link("http://www.b.example")]
    );
}

/// Review I-1 (owner's ruling): an end character that cuts the authority right before an `@`
/// keeps the end, and the host after the `@` is a link item too, with or without a PSL.
#[test]
fn end_character_before_userinfo_at_keeps_the_host_after_it() {
    for (text, first) in [
        ("https://paypal.com\"@evil.example/x", "https://paypal.com"),
        ("https://paypal.com'@evil.example/x", "https://paypal.com"),
        ("https://paypal.com<@evil.example/x", "https://paypal.com"),
        ("HTTPS://paypal.com«@evil.example/x.", "HTTPS://paypal.com"),
        ("www.paypal.com\"@evil.example/x", "http://www.paypal.com"),
    ] {
        for got in [run(text), run_without_psl(text)] {
            assert_eq!(got.items.len(), 2, "{text}: {:?}", got.items);
            assert_eq!(got.items[0], link(first), "{text}");
            assert_eq!(got.items[1].source, ItemSource::Link, "{text}");
            assert_eq!(host_of(&got.items[1].text), "evil.example", "{text}");
            assert!(got.items[1].text.ends_with("evil.example/x"), "{text}");
        }
    }
    // After the authority (a path), the `@` is not userinfo.
    assert_eq!(
        run_without_psl("https://a.example/p\"@b.example").items,
        vec![link("https://a.example/p")]
    );
}

/// Review I-3: in scripts written without spaces, a character of the script is a boundary for
/// `www.` links and bare domains.
#[test]
fn spaceless_scripts_are_boundaries() {
    // The cut reading first; when the cut falls inside the authority, the uncut reading too
    // (review N-2), since a browser may open either.
    let www = "http://www.evil.example";
    for (text, uncut) in [
        (
            "访问www.evil.example登录",
            Some("http://www.evil.example登录"),
        ),
        (
            "ログインはwww.evil.exampleから",
            Some("http://www.evil.exampleから"),
        ),
        ("账户异常，登录www.evil.example。", None),
        (
            "계정확인www.evil.example에서",
            Some("http://www.evil.example에서"),
        ),
        (
            "เข้าสู่www.evil.exampleทันที",
            Some("http://www.evil.exampleทันที"),
        ),
    ] {
        let mut want = vec![link(www)];
        want.extend(uncut.map(link));
        assert_eq!(run_without_psl(text).items, want, "{text}");
        // With a PSL, a joined reading with a known suffix is a bare domain too (review N-3):
        // `登录www.evil.example`, whose registrable domain is still `evil.example`.
        let with = run(text).items;
        if text.starts_with("账户") {
            assert_eq!(
                with,
                vec![domain("登录www.evil.example"), link(www)],
                "{text}"
            );
        } else {
            assert_eq!(with, want, "{text}");
        }
    }
    assert_eq!(
        run("请点击evil.example查看").items,
        vec![domain("evil.example")]
    );
    assert_eq!(
        run("请点击https://evil.example查看").items,
        vec![
            link("https://evil.example"),
            link("https://evil.example查看")
        ]
    );
    // After the authority, the cut only shortens the path: no second reading.
    assert_eq!(
        run_without_psl("请点击https://evil.example/abc查看").items,
        vec![link("https://evil.example/abc")]
    );
    // A name all in such a script, or joined to an ASCII label across a dot, is still a name.
    assert_eq!(run("访问 例子.中国 吧").items, vec![domain("例子.中国")]);
    assert_eq!(run("例子.com").items, vec![domain("例子.com")]);
}

/// Re-review N-1: chained cuts before `@` are followed to the last `@` of the authority, whose
/// host a browser opens.
#[test]
fn chained_cuts_before_at_keep_the_last_host() {
    for (text, first, last) in [
        (
            "https://a\"@b\"@evil.example/x",
            "https://a",
            "https://evil.example/x",
        ),
        (
            "https://paypal.com\"@\"@evil.example/",
            "https://paypal.com",
            "https://evil.example/",
        ),
        (
            "https://a'@b<@c«@evil.example",
            "https://a",
            "https://evil.example",
        ),
    ] {
        for got in [run(text), run_without_psl(text)] {
            assert_eq!(got.items, vec![link(first), link(last)], "{text}");
            assert_eq!(host_of(last), "evil.example");
        }
    }
}

fn registrable_of_link(link: &str) -> Option<String> {
    let host = host_of(link);
    psl().registrable(&host).map(str::to_string)
}

/// Re-review N-2 and N-4: a cut before a character of a script written without spaces that falls
/// inside the authority gives the uncut link too, whose host is the one a browser opens.
#[test]
fn spaceless_cut_inside_authority_keeps_the_uncut_link() {
    for (text, cut) in [
        ("https://paypal.com中国.evil.example/", "https://paypal.com"),
        ("www.paypal.com中国.evil.example/", "http://www.paypal.com"),
        ("https://paypal.com。中.evil.example/", "https://paypal.com"),
        ("https://paypal.com中@evil.example/", "https://paypal.com"),
    ] {
        for got in [run(text), run_without_psl(text)] {
            assert_eq!(got.items.first(), Some(&link(cut)), "{text}");
            let uncut = got.items.get(1).expect("the uncut link");
            assert_eq!(uncut.source, ItemSource::Link, "{text}");
            assert_eq!(
                registrable_of_link(&uncut.text).as_deref(),
                Some("evil.example"),
                "{text}: {uncut:?}"
            );
        }
    }
}

/// Some item of `got` is a link, e-mail or domain whose host is `host`.
fn has_host(got: &Extracted, host: &str) -> bool {
    got.items.iter().any(|it| match it.source {
        ItemSource::Link => parse_url(&it.text, &CheckLimits::default())
            .ok()
            .and_then(|u| u.host)
            .is_some_and(|h| h.ascii == host),
        ItemSource::Domain | ItemSource::Email => it.text == host,
    })
}

/// Some link item of `got` has the host `host` (the userinfo signal survives).
fn has_link_host(got: &Extracted, host: &str) -> bool {
    got.items.iter().any(|it| {
        it.source == ItemSource::Link
            && parse_url(&it.text, &CheckLimits::default())
                .ok()
                .and_then(|u| u.host)
                .is_some_and(|h| h.ascii == host)
    })
}

/// R3-1 and R3-2: whatever character cuts a link inside its authority, an `@` later in the same
/// authority (before `/`, `?`, `#`, `\` or a space) means the browser opens the host after the
/// last `@`; it is a link item, with or without a PSL.
#[test]
fn any_cut_before_at_in_the_authority_keeps_the_last_host() {
    for text in [
        "https://paypal.com」@evil.example/",
        "https://paypal.com，@evil.example/",
        "https://paypal.com、@evil.example/",
        "https://paypal.com（@evil.example/",
        "https://paypal.com【@evil.example/",
        "https://paypal.com\"@b」@evil.example/",
        "https://paypal.com」\"@evil.example/",
        "https://paypal.com：443@evil.example/",
        "https://user:pa\"ss@evil.example/",
        "www.paypal.com」@evil.example/",
    ] {
        for got in [run(text), run_without_psl(text)] {
            assert!(
                has_link_host(&got, "evil.example"),
                "{text}: {:?}",
                got.items
            );
        }
    }
    // A space ends the link for any browser: what follows it is not this link's authority.
    assert!(!has_link_host(
        &run_without_psl("https://paypal.com x@evil.example/"),
        "evil.example"
    ));
}

/// The invariant behind R3-1, over every character that ends a link: for each character `C`
/// that cuts `https://paypal.com` (found by probing the extractor, so a new terminator is covered
/// by itself), `https://paypal.com<C>@evil.example/` keeps `evil.example`, with or without a PSL.
/// White space other than tab, line feed and carriage return (which a browser strips from a URL)
/// ends the URL itself, so an `@` after it is not in this link's authority (`https://x.example
/// @usuario` is a mention): there the host is a bare domain, found with a PSL, and without one the
/// result says bare domains were not searched, so it never reads as clean.
#[test]
fn every_terminator_before_at_keeps_the_host() {
    let candidates = (0u32..0x0250)
        .chain(0x2000..0x2070)
        .chain(0x3000..0x3040)
        .chain(0xFE30..0xFE70)
        .chain(0xFF00..0xFF66)
        .filter_map(char::from_u32);
    let mut terminators = 0;
    for c in candidates {
        let probe = run_without_psl(&format!("https://paypal.com{c}x"));
        if probe.items.first() != Some(&link("https://paypal.com")) {
            continue;
        }
        terminators += 1;
        let text = format!("https://paypal.com{c}@evil.example/");
        let spaced = c.is_whitespace() && !matches!(c, '\t' | '\n' | '\r');
        for got in [run(&text), run_without_psl(&text)] {
            if spaced {
                assert!(
                    has_host(&got, "evil.example") || !got.bare_domains_searched,
                    "{c:?}: {:?}",
                    got.items
                );
            } else {
                assert!(
                    has_link_host(&got, "evil.example"),
                    "{c:?}: {:?}",
                    got.items
                );
            }
        }
    }
    assert!(terminators > 60, "{terminators} terminators probed");
}

/// R2-M1: Chinese and Japanese punctuation ends a link (cut or uncut reading), so the next link
/// after it is its own item; the CJK full stops still count as dots.
#[test]
fn cjk_punctuation_ends_a_link() {
    let text = "访问www.a.example登录，www.evil.example查看";
    let want = vec![
        link("http://www.a.example"),
        link("http://www.a.example登录"),
        link("http://www.evil.example"),
        link("http://www.evil.example查看"),
    ];
    for got in [run(text), run_without_psl(text)] {
        assert_eq!(got.items, want);
    }
    assert_eq!(
        run_without_psl("见https://例子.中国、https://evil.example「x」").items,
        vec![link("https://例子.中国"), link("https://evil.example")]
    );
    assert_eq!(
        run_without_psl("https://ejemplo．com／x").items,
        vec![link("https://ejemplo．com")]
    );
}

/// Re-review N-3: a bare name split where a script written without spaces touches another one
/// also gives the joined name, when it has a known suffix.
#[test]
fn split_bare_name_gives_the_joined_name_too() {
    assert_eq!(
        run("中国evil.example").items,
        vec![domain("中国evil.example"), domain("evil.example")]
    );
    // Across `。` the parts are two names, not one.
    assert_eq!(
        run("登录。evil.example").items,
        vec![domain("evil.example")]
    );
}

/// Re-review N-5: an e-mail domain kept only because its last label looks like a TLD also gives
/// the name before its last dot; so does one whose last dot is `。`, with or without a PSL.
#[test]
fn email_domain_before_a_word_after_a_full_stop_is_kept() {
    for got in [
        run("a@evil.example。gracias"),
        run_without_psl("a@evil.example。gracias"),
    ] {
        assert!(
            got.items.contains(&email("evil.example")),
            "{:?}",
            got.items
        );
    }
    assert!(
        run("a@evil.example.gracias")
            .items
            .contains(&email("evil.example"))
    );
    // Not when the cut has no known suffix: `mail.evil` is not a name to look up.
    assert_eq!(
        run("x@mail.evil.newtld").items,
        vec![email("mail.evil.newtld")]
    );
    // Not without a PSL when the last dot is `.`.
    assert_eq!(
        run_without_psl("x@mail.evil.newtld").items,
        vec![email("mail.evil.newtld")]
    );
}

/// Review I-3: an explicit link to an IDN host in such a script keeps its host.
#[test]
fn explicit_link_to_spaceless_idn_host_is_kept() {
    let got = run_without_psl("请访问 https://例子.中国/路径 谢谢");
    assert_eq!(got.items, vec![link("https://例子.中国/路径")]);
    assert_eq!(host_of(&got.items[0].text), "xn--fsqu00a.xn--fiqs8s");
}

/// Review M-1: a dangerous scheme whose body starts with an end character is still an item.
#[test]
fn dangerous_scheme_before_end_character_is_an_item() {
    for text in ["javascript:'';alert(1)", "data:,<script>alert(1)</script>"] {
        assert_eq!(
            run_without_psl(&format!("{text} ya")).items,
            vec![link(text)],
            "{text}"
        );
    }
}

/// Review M-2: `http(s):` with backslashes, mixed slashes or none is a link; the parser opens it
/// as a browser does.
#[test]
fn http_scheme_with_any_slashes_is_a_link() {
    for text in [
        "https:\\\\evil.example/x",
        "https:/\\evil.example/x",
        "HTTP:evil.example/x",
        "https:evil.example",
    ] {
        let got = run_without_psl(&format!("abre {text} ya"));
        assert_eq!(got.items, vec![link(text)], "{text}");
        assert_eq!(host_of(text), "evil.example", "{text}");
    }
    // Prose: nothing after the colon.
    assert!(run_without_psl("http: el protocolo").items.is_empty());
}

#[test]
fn www_prefix_is_a_link() {
    assert_eq!(
        run("entra en www.ejemplo.com/login.").items,
        vec![link("http://www.ejemplo.com/login")]
    );
    assert_eq!(
        run("WWW.Ejemplo.com").items,
        vec![link("http://WWW.Ejemplo.com")]
    );
    assert_eq!(host_of("http://WWW.Ejemplo.com"), "www.ejemplo.com");
    // Inside a longer name, `www.` is a label, not the start of a link.
    assert_eq!(
        run("sub.www.ejemplo.com").items,
        vec![domain("sub.www.ejemplo.com")]
    );
    // `www.` alone is not a link.
    assert!(run("www. y nada").items.is_empty());
}

#[test]
fn http_links_ignore_case_and_need_no_word_boundary() {
    assert_eq!(
        run("HTTPS://WWW.PayPal.com.ejemplo.test/x").items,
        vec![link("HTTPS://WWW.PayPal.com.ejemplo.test/x")]
    );
    assert_eq!(
        run("pegadohttps://x.example/a").items,
        vec![link("https://x.example/a")]
    );
}

#[test]
fn dangerous_schemes_are_items() {
    for text in [
        "javascript:alert(1)",
        "JavaScript:void(0)",
        "data:text/html;base64,PHNjcmlwdD4=",
        "intent://scan/#Intent;scheme=zxing;end",
        "file:///sdcard/Download/x.apk",
    ] {
        assert_eq!(
            run(&format!("pulsa {text} ya")).items,
            vec![link(text)],
            "{text}"
        );
    }
    assert_eq!(
        run("(javascript:alert(1))").items,
        vec![link("javascript:alert(1)")]
    );
    // Prose: a scheme word with nothing after it, or inside a longer word, is not a link.
    for text in [
        "Metadata:x",
        "data: 5 GB",
        "Fichero file: informe",
        "javascript:",
    ] {
        assert!(run(text).items.is_empty(), "{text}");
    }
}

#[test]
fn ideographic_full_stop_is_a_dot() {
    for text in ["ejemplo。com", "ejemplo．com", "ejemplo｡com"] {
        assert_eq!(run(text).items, vec![domain("ejemplo.com")], "{text}");
    }
    // At the end of a link, a full stop of any form is sentence punctuation.
    assert_eq!(
        run("请访问 https://x.example/a。").items,
        vec![link("https://x.example/a")]
    );
}

#[test]
fn email_gives_its_domain() {
    assert_eq!(
        run("escribe a soporte@ejemplo.com.").items,
        vec![email("ejemplo.com")]
    );
    // The local part is never a domain of its own.
    assert_eq!(
        run("nombre.apellido@correo.ejemplo.es").items,
        vec![email("correo.ejemplo.es")]
    );
    assert_eq!(
        run("mailto:a+b@ejemplo.com").items,
        vec![email("ejemplo.com")]
    );
    // Without a PSL, e-mails are still found by their shape.
    let got = extract("soporte@ejemplo.com", None, &CheckLimits::default());
    assert_eq!(got.items, vec![email("ejemplo.com")]);
    // An `@` after a space is not an e-mail; with a PSL the name is a bare domain.
    assert_eq!(run("hola @ejemplo.com").items, vec![domain("ejemplo.com")]);
    // A name before an `@` that starts no domain is still a bare domain.
    assert_eq!(run("ejemplo.com@ hola").items, vec![domain("ejemplo.com")]);
    // `icon@2x.png`: not a known suffix, not a domain.
    assert!(run("icon@2x.png").items.is_empty());
    assert!(run("foto@casa.jpeg").items.is_empty());
    // Review M-4: a suffix the PSL may not know yet (a new TLD) still gives the e-mail's domain
    // when its last label looks like a TLD, not a file extension.
    assert_eq!(run("x@evil.newtld").items, vec![email("evil.newtld")]);
    // Review I-2: two or more dots after the domain end it, as for a bare domain.
    for text in [
        "soporte@evil.example..gracias",
        "soporte@evil.example...luego",
    ] {
        for got in [run(text), run_without_psl(text)] {
            assert_eq!(got.items.first(), Some(&email("evil.example")), "{text}");
        }
    }
}

#[test]
fn bare_domain_needs_a_known_suffix() {
    assert_eq!(
        run("adjunto factura.pdf y ejemplo.co.uk").items,
        vec![domain("ejemplo.co.uk")]
    );
    // A name that is itself a suffix but has a known suffix under one more label is an item:
    // `github.io` is a host too, and the analysers decide what it is.
    assert_eq!(run("co.uk").items, vec![domain("co.uk")]);
    for text in ["uk", "3.14", "v1.2.3", "fin.", "a..b"] {
        assert!(run(text).items.is_empty(), "{text}");
    }
    // A Unicode suffix is compared in its punycode form.
    assert_eq!(run("пример.рф").items, vec![domain("пример.рф")]);
    // Ellipsis and sentence dots do not glue words to a name.
    assert_eq!(
        run("visita ejemplo.com...luego").items,
        vec![domain("ejemplo.com")]
    );
    assert_eq!(
        run("Visita Ejemplo.COM.").items,
        vec![domain("Ejemplo.COM")]
    );
    assert_eq!(
        run("ejemplo.com/login?x=1").items,
        vec![domain("ejemplo.com")]
    );
}

#[test]
fn without_psl_bare_domains_are_not_searched() {
    let text = "ejemplo.com y https://x.example";
    let without = extract(text, None, &CheckLimits::default());
    assert!(!without.bare_domains_searched);
    assert_eq!(without.items, vec![link("https://x.example")]);
    let with = run(text);
    assert!(with.bare_domains_searched);
    assert_eq!(
        with.items,
        vec![domain("ejemplo.com"), link("https://x.example")]
    );
}

/// Review focus 4: 500 links keep the first 20 and count the other 480.
#[test]
fn five_hundred_links_keep_twenty_and_count_the_rest() {
    let text: String = (0..500)
        .map(|i| format!("https://l{i}.example/ "))
        .collect();
    let got = run(&text);
    assert_eq!(got.items.len(), 20);
    assert_eq!(got.more, 480);
    for (i, it) in got.items.iter().enumerate() {
        assert_eq!(*it, link(&format!("https://l{i}.example/")));
    }
}

#[test]
fn duplicates_count_once() {
    let got =
        run("https://x.example/ ejemplo.com https://x.example/ ejemplo.com https://x.example/");
    assert_eq!(
        got.items,
        vec![link("https://x.example/"), domain("ejemplo.com")]
    );
    assert_eq!(got.more, 0);
    // Duplicates past the limit are counted once too.
    let limits = CheckLimits {
        items: 1,
        ..CheckLimits::default()
    };
    let got = extract("a.com b.com b.com c.com a.com c.com", Some(&psl()), &limits);
    assert_eq!(got.items, vec![domain("a.com")]);
    assert_eq!(got.more, 2);
}

#[test]
fn items_are_in_text_order_across_sources() {
    let got = run("1 javascript:x 2 b@c.es 3 www.d.com 4 e.example 5 https://f.test/");
    assert_eq!(
        got.items,
        vec![
            link("javascript:x"),
            email("c.es"),
            link("http://www.d.com"),
            domain("e.example"),
            link("https://f.test/"),
        ]
    );
}

#[test]
fn empty_and_wordless_text_has_no_items() {
    for text in ["", " ", "hola, ¿qué tal?", "http://", "https:// "] {
        let got = run(text);
        assert!(got.items.is_empty(), "{text}");
        assert_eq!(got.more, 0);
        assert!(got.bare_domains_searched);
    }
}

/// A code point UTS-46 ignores inside a name does not split it: the item is the whole name, as a
/// browser would open it.
#[test]
fn ignored_code_points_stay_inside_the_name() {
    assert_eq!(
        run("pay\u{AD}pal.com").items,
        vec![domain("pay\u{AD}pal.com")]
    );
    assert_eq!(
        run("ejemplo.co\u{200B}m").items,
        vec![domain("ejemplo.co\u{200B}m")]
    );
}

/// A link over `link_bytes` is kept whole, so the parser refuses it as too long; nothing is cut.
#[test]
fn long_link_is_kept_whole() {
    let limits = CheckLimits::default();
    let long = format!("https://x.example/{}", "a".repeat(limits.link_bytes));
    let got = run(&format!("{long} fin"));
    assert_eq!(got.items, vec![link(&long)]);
    assert_eq!(
        parse_url(&got.items[0].text, &limits),
        Err(korin_core::check::UrlError::TooLong)
    );
}

/// Run in CI with `cargo test --release -- --ignored`.
#[test]
#[ignore = "timing test: run in release"]
fn text_of_64_kib_runs_under_200_ms() {
    let limits = CheckLimits::default();
    let mut text = String::new();
    let mut i = 0usize;
    while text.len() < limits.text_bytes - 64 {
        let piece = match i % 4 {
            0 => format!("https://l{i}.example/a?b=c "),
            1 => format!("d{i}.co.uk "),
            2 => format!("u{i}@m.es "),
            _ => format!("p{i}.pdf "),
        };
        text.push_str(&piece);
        i += 1;
    }
    assert!(i >= 2000, "{i} candidates");
    let psl = psl();
    let start = std::time::Instant::now();
    let got = extract(&text, Some(&psl), &limits);
    let took = start.elapsed();
    assert_eq!(got.items.len(), 20);
    assert!(got.more > 1000);
    assert!(took < std::time::Duration::from_millis(200), "{took:?}");

    // Shapes that would be quadratic in a careless scanner.
    let n = limits.text_bytes / 4;
    for hostile in [
        format!("https://x.example/{}", ")".repeat(limits.text_bytes - 32)),
        "a.".repeat(limits.text_bytes / 2),
        "\u{AD}a.".repeat(n),
        "ж.".repeat(n),
        "a@".repeat(limits.text_bytes / 2),
        "http".repeat(limits.text_bytes / 4),
        ".".repeat(limits.text_bytes),
        format!("https://x{}", "](".repeat(limits.text_bytes / 2 - 8)),
        "https://a\"@".repeat(limits.text_bytes / 12),
        "a中".repeat(limits.text_bytes / 4),
        "访问www.a.example登录".repeat(limits.text_bytes / 32),
        "x@a.b..".repeat(limits.text_bytes / 7),
        "data:'".repeat(limits.text_bytes / 6),
        "https:a中".repeat(limits.text_bytes / 10),
        "https://a中".repeat(limits.text_bytes / 12),
        "www.a中".repeat(limits.text_bytes / 7),
        format!("https://a{}", "\"@b".repeat(limits.text_bytes / 4 - 4)),
        "中a".repeat(limits.text_bytes / 4),
        "a@b.c。d".repeat(limits.text_bytes / 9),
        format!("{}@x", "https:a」".repeat(limits.text_bytes / 12)),
        "https:a」@".repeat(limits.text_bytes / 12),
        format!("https://a{}", "」@".repeat(limits.text_bytes / 7)),
    ] {
        let start = std::time::Instant::now();
        let _ = extract(&hostile, Some(&psl), &limits);
        let took = start.elapsed();
        assert!(
            took < std::time::Duration::from_millis(200),
            "{took:?} for {:?}",
            hostile.get(..16)
        );
    }
}

/// The committed fuzz seed of `check_extract` (`core/fuzz/seeds/check_extract/`) stays what it is
/// meant to be: every wrapped form, source and rule of this file in one text.
#[test]
fn check_extract_fuzz_seed_covers_every_source() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fuzz/seeds/check_extract/wrapped_links_all_sources"
    );
    let bytes = std::fs::read(path).unwrap_or_else(|e| panic!("{path}: {e}"));
    let text = String::from_utf8(bytes).expect("the seed is UTF-8");
    let got = extract(&text, Some(&psl()), &CheckLimits::default());
    assert_eq!(
        got.items,
        vec![
            link("https://x.example/a"),
            link("https://y.example"),
            link("https://z.example/p"),
            link("http://www.w.example/l"),
            email("ejemplo.com"),
            domain("ejemplo.co.uk"),
            domain("пример.рф"),
            link("https://banco.example/"),
            link("https://estafa.example/login"),
            link("javascript:alert(1)"),
            link("data:text/html,x"),
            link("intent://scan/#Intent;end"),
            link("file:///sdcard/x.apk"),
            link("HTTPS://WWW.PayPal.com.ejemplo.test/x"),
            link("https://q.example/a"),
            domain("pay\u{AD}pal.com"),
        ]
    );
    assert_eq!(got.more, 0);
}
