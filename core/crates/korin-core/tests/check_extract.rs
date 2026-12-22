// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
//! `check::extract`: links, bare domains and e-mail domains found in a shared text, with the item
//! limit counted, never cut silently. Every name here is fabricated or reserved.
use korin_core::check::{
    CheckLimits, Extracted, ItemSource, PublicSuffixes, RawItem, extract, parse_url,
};

/// A test KPS1, sorted by bytes. `pdf` is not in it; `xn--fiqs8s` is `中国`, `xn--p1ai` is `рф`.
const TEST_KPS1: &str =
    "KPS1\nco.uk\ncom\ncom.es\nes\nexample\ngoogle\nno\nstore\ntest\nuk\nxn--fiqs8s\nxn--p1ai\n";

fn psl() -> PublicSuffixes {
    PublicSuffixes::from_kps1(TEST_KPS1.as_bytes()).expect("the test KPS1 loads")
}

/// `extract` with the test PSL. Every text a test passes through here is also checked against the
/// reference extractor (see `assert_hosts_covered`).
fn run(text: &str) -> Extracted {
    let psl = psl();
    let got = extract(text, Some(&psl), &CheckLimits::default());
    assert_hosts_covered(text, Some(&psl), &got);
    got
}

/// `extract` without a PSL, checked against the reference extractor too.
fn run_without_psl(text: &str) -> Extracted {
    let got = extract(text, None, &CheckLimits::default());
    assert_hosts_covered(text, None, &got);
    got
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

/// The link items of `got`, in order.
fn links_of(got: &Extracted) -> Vec<RawItem> {
    got.items
        .iter()
        .filter(|it| it.source == ItemSource::Link)
        .cloned()
        .collect()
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
            // The link as written first, then its leading name (a reader that knows no userinfo
            // stops there); with a PSL, what follows the name is searched for bare domains too.
            assert_eq!(
                links_of(&got),
                vec![
                    link("https://paypal.com](@evil.example/login"),
                    link("https://paypal.com")
                ],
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
            // (With a PSL, the text after the cut is searched for bare domains as well.)
            let got = links_of(&got);
            assert_eq!(got.len(), 2, "{text}: {got:?}");
            assert_eq!(got[0], link(first), "{text}");
            assert_eq!(host_of(&got[1].text), "evil.example", "{text}");
            assert!(got[1].text.ends_with("evil.example/x"), "{text}");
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
            assert_eq!(links_of(&got), vec![link(first), link(last)], "{text}");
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
        // Links that start inside the host part of a link (the scan goes on after a leading name).
        "https://a,".repeat(limits.text_bytes / 10),
        "http:a,".repeat(limits.text_bytes / 7),
        "www.a,".repeat(limits.text_bytes / 6),
        "https://a@".repeat(limits.text_bytes / 10),
        "https://a,@x/".repeat(limits.text_bytes / 13),
        "https://a.b,@x.y".repeat(limits.text_bytes / 16),
        "http:a.b;".repeat(limits.text_bytes / 9),
        "https://a:".repeat(limits.text_bytes / 10),
        "https://a,中".repeat(limits.text_bytes / 13),
        "https://a,b中@c".repeat(limits.text_bytes / 16),
        format!(
            "{}@{}",
            "http:a,".repeat(n / 2),
            "b".repeat(limits.text_bytes / 2)
        ),
        format!("{}\"@x", "https://a,".repeat(limits.text_bytes / 10 - 1)),
        "https://a\"\n".repeat(limits.text_bytes / 11) + "x@y.z",
        "a..b@".repeat(limits.text_bytes / 5),
        // Names whose last label is not a known suffix (the shorter reading is tried).
        "a.com.zz ".repeat(limits.text_bytes / 9),
        "www.a.com.zz,".repeat(limits.text_bytes / 13),
        "https://a.com.zz\"@b.com.zz ".repeat(limits.text_bytes / 27),
        format!("https://{}zz", "a.".repeat(limits.text_bytes / 2 - 8)),
        format!("{}zz", "ж.".repeat(n - 8)),
        "x@a.com.zz1 ".repeat(limits.text_bytes / 12),
        // Names whose last label looks glued on.
        "a.com.Es ".repeat(limits.text_bytes / 9),
        "www.a.com。es,".repeat(limits.text_bytes / 15),
        "x@a.com.Es ".repeat(limits.text_bytes / 11),
        format!("{}Es", "a.".repeat(limits.text_bytes / 2 - 8)),
        "a..".repeat(limits.text_bytes / 3),
        // Escapes, mapped characters and symbols, where a name is read whole.
        "%70".repeat(limits.text_bytes / 3),
        "%2E".repeat(limits.text_bytes / 3),
        "%70a.es ".repeat(limits.text_bytes / 8),
        "%20a.es,".repeat(limits.text_bytes / 8),
        format!("{}es", "%70.".repeat(limits.text_bytes / 4 - 1)),
        "a\u{2122}".repeat(limits.text_bytes / 4),
        "a\u{2024}".repeat(limits.text_bytes / 4),
        "\u{1F449}a.es".repeat(limits.text_bytes / 8),
        "\u{1F449}.".repeat(limits.text_bytes / 5),
        "a\u{1F449}中".repeat(limits.text_bytes / 8),
        "https://a\u{1F449}中".repeat(limits.text_bytes / 16),
        "www.a\u{AB}".repeat(limits.text_bytes / 7),
        "http:a%70中,".repeat(limits.text_bytes / 13),
        "https:a\u{1F449}中@".repeat(limits.text_bytes / 15),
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

/// R4-1: the host after the last `@` of a cut host part is an extra item; the scan goes on at
/// the end of the cut link, so every link, domain and e-mail between the cut and that `@` is
/// still an item, with or without a PSL.
#[test]
fn items_between_a_cut_link_and_a_later_at_are_kept() {
    for (text, between) in [
        (
            "Pulsa \"https://banco.example\"\nwww.evil.example\ninfo@x.example",
            "www.evil.example",
        ),
        (
            "<https://banco.example>,www.evil.example,a@b.example",
            "www.evil.example",
        ),
        (
            "访问https://paypal.com，或点击www.evil.example，联系a@b.example",
            "www.evil.example",
        ),
        (
            "https://banco.example\"\nhttps://evil.example\na@b.example",
            "evil.example",
        ),
    ] {
        for got in [run(text), run_without_psl(text)] {
            assert!(has_link_host(&got, between), "{text}: {:?}", got.items);
            assert_eq!(got.more, 0, "{text}");
        }
    }
    // The e-mail between the cut and the last `@` is an item too.
    let text = "\"https://banco.example\"\nsoporte@evil.example\ninfo@x.example";
    for got in [run(text), run_without_psl(text)] {
        assert!(
            got.items.contains(&email("evil.example")),
            "{:?}",
            got.items
        );
        assert!(got.items.contains(&email("x.example")), "{:?}", got.items);
    }
    // A bare domain between them is found with a PSL (bare domains need one).
    let text = "https://paypal.com」evil.example，客服a@b.example";
    let got = run(text);
    assert!(
        got.items.contains(&domain("evil.example")),
        "{:?}",
        got.items
    );
    assert!(got.items.contains(&email("b.example")), "{:?}", got.items);
    assert!(!run_without_psl(text).bare_domains_searched);
    // A dangerous scheme between them is an item.
    let text = "https://a.example\",javascript:alert(1),a@b.example";
    for got in [run(text), run_without_psl(text)] {
        assert!(
            got.items
                .iter()
                .any(|it| it.source == ItemSource::Link && it.text.starts_with("javascript:")),
            "{:?}",
            got.items
        );
    }
    // The host after the last `@` is still an item (the browser's reading of the whole text).
    let got = run_without_psl("https://paypal.com\"x,www.evil.example,@real.example/");
    assert!(has_link_host(&got, "www.evil.example"), "{:?}", got.items);
    assert!(has_link_host(&got, "real.example"), "{:?}", got.items);
}

/// The extra item for the host after the last `@` is written `http://` or `https://` whatever the
/// letter case and slashes of the cut link, so one `@` gives at most two such items.
#[test]
fn host_after_the_last_at_has_a_plain_scheme() {
    let got =
        run_without_psl("HtTpS:\\\\paypal.com\"@evil.example/x hTTp:/paypal.com\"@evil.example/x");
    assert!(
        got.items.contains(&link("https://evil.example/x")),
        "{:?}",
        got.items
    );
    assert!(
        got.items.contains(&link("http://evil.example/x")),
        "{:?}",
        got.items
    );
}

// ---------------------------------------------------------------------------------------------
// Differential test: a naive reference extractor against `extract`.
//
// The reference shares no code with `extract` and keeps no scan state beyond «this link was read
// up to here». It reads the text as pieces between white space, the end characters, Chinese and
// Japanese letters and punctuation, and collects every host it can see: after a link prefix,
// after the last `@` of a host part (in the cut reading, the uncut reading and the reading on to
// the end of the host part), after `www.`, after an e-mail's `@`, and bare `label.label`.
//
// It is conservative: it finds a subset of the hosts of a text. It gives up on a candidate
// that touches a character it does not model (a letter outside ASCII, Chinese, Japanese, Korean
// and Thai, a combining mark, `_`, `%`), on a bare name right before `@` (a local part), and on
// a name whose last dot is followed by a Chinese or Japanese letter (the start of a longer
// name). What is inside a link after its host part is the link's own text, never a candidate.
//
// The property (`assert_hosts_covered`): every host the reference finds is
//   (a) the host of an item, a suffix of one at a label boundary, or a name with the same
//       registrable domain as one under the PSL; or
//   (b) excused because `more > 0` (the result says it is incomplete); or
//   (c) a bare name (or an e-mail domain without a known suffix) that the rules only search with
//       a PSL, when `bare_domains_searched == false` or its suffix is not known. With a PSL, a
//       name whose last label is not a known suffix does not get away whole: the name before its
//       last dot must be covered when that one has a known suffix (`evil.example.Gracias` names
//       `evil.example`; review R5-1), and this holds for the hosts of links too. The same goes
//       for a name whose last label is a known suffix but looks glued on: after `。`, `｡` or
//       `．`, or capitalised, with a lower-case letter, whatever the labels before it look like
//       (`evil.com.Es`, `Evil.Com.Es`; reviews R5R-1 and R5R2-1); or
//   (d) part of the text of a link item that has no host to analyse (a dangerous scheme, or a
//       link `parse_url` refuses), which the caller reports as dangerous or as not checkable,
//       never as clean.
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Class {
    /// Unicode white space.
    Space,
    /// One of the brief's end characters `<>"'«»“”`.
    End,
    /// An ASCII letter or digit, or `-`.
    Host,
    /// `.` or `．`.
    Dot,
    /// `。` or `｡`.
    Stop,
    At,
    /// Any other ASCII character.
    Punct,
    /// A Chinese, Japanese, Korean or Thai letter.
    CjkLetter,
    /// Chinese and Japanese punctuation, but the signs UTS-46 maps to something a name can hold
    /// (`－＿｟｠｢｣､･`): those are part of a name.
    CjkPunct,
    /// A character the reference does not model, those signs included.
    Opaque,
}

fn class(c: char) -> Class {
    match c {
        _ if c.is_whitespace() => Class::Space,
        '<' | '>' | '"' | '\'' | '«' | '»' | '“' | '”' => Class::End,
        '.' | '．' => Class::Dot,
        '。' | '｡' => Class::Stop,
        '@' => Class::At,
        '_' | '%' => Class::Opaque,
        _ if c.is_ascii_alphanumeric() || c == '-' => Class::Host,
        _ if c.is_ascii() => Class::Punct,
        '\u{0E01}'..='\u{0E30}'
        | '々'..='〇'
        | '\u{3041}'..='\u{3096}'
        | '\u{30A1}'..='\u{30FA}'
        | '\u{3400}'..='\u{4DBF}'
        | '\u{4E00}'..='\u{9FFF}'
        | '\u{AC00}'..='\u{D7A3}' => Class::CjkLetter,
        '、'
        | '〈'..='】'
        | '〔'..='〟'
        | '！'..='，'
        | '／'
        | '：'..='＠'
        | '［'..='＾'
        | '｀'
        | '｛'..='～' => Class::CjkPunct,
        _ => Class::Opaque,
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum RefKind {
    /// The host of a link in one of its readings: an item with or without a PSL.
    Link,
    /// The domain of an e-mail: an item without a PSL, and with one if its suffix is known.
    Email,
    /// A bare name: only searched with a PSL, an item if its suffix is known.
    Bare,
    /// A dangerous scheme (`javascript:` and the like), lower case.
    Scheme,
}

#[derive(Clone, PartialEq, Eq, Debug)]
struct RefHost {
    /// Lower case, with `。．｡` written as `.` and no outer dots.
    name: String,
    kind: RefKind,
    /// Its last label looks like a word glued on after a sentence-final dot: the last dot is
    /// `。`, `｡` or `．`, or the last label starts with an upper-case letter and has a lower-case
    /// one (`evil.com.Es`, `Evil.Com.Es`).
    glued: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RefPrefix {
    Http,
    Www,
    Word(&'static str),
}

const REF_WORDS: [&str; 4] = ["javascript:", "data:", "intent:", "file:"];

fn ref_starts_with(t: &[char], at: usize, word: &str) -> bool {
    (at..)
        .zip(word.chars())
        .all(|(k, w)| t.get(k).is_some_and(|c| c.eq_ignore_ascii_case(&w)))
}

/// The link prefix at `t[at..]` and its length in characters.
fn ref_prefix(t: &[char], at: usize) -> Option<(RefPrefix, usize)> {
    let prev = at.checked_sub(1).and_then(|p| t.get(p)).copied();
    let boundary = prev.is_none_or(|p| match class(p) {
        Class::Host | Class::Dot => false,
        Class::Opaque => !(p.is_alphanumeric() || p == '_'),
        _ => true,
    });
    for scheme in ["https:", "http:"] {
        if ref_starts_with(t, at, scheme) {
            let after = at + scheme.len();
            let slashes = t
                .get(after..)
                .unwrap_or_default()
                .iter()
                .take_while(|&&c| c == '/' || c == '\\')
                .count();
            if slashes > 0 || boundary {
                return Some((RefPrefix::Http, scheme.len() + slashes));
            }
            return None;
        }
    }
    if !boundary {
        return None;
    }
    if ref_starts_with(t, at, "www.") {
        return Some((RefPrefix::Www, 4));
    }
    REF_WORDS
        .iter()
        .find(|w| ref_starts_with(t, at, w))
        .map(|w| (RefPrefix::Word(w), w.len()))
}

/// Where the link that starts at `t[start..]` ends: at white space, an end character, Chinese or
/// Japanese punctuation, or `](` before a link. With `cut`, also at a Chinese or Japanese letter
/// right after an ASCII letter, digit or `-` (or `。` after one).
fn ref_link_end(t: &[char], start: usize, cut: bool) -> usize {
    let mut spaced = false;
    for k in start..t.len() {
        let c = t[k];
        let kind = class(c);
        let markdown = c == ']' && t.get(k + 1) == Some(&'(') && ref_prefix_after_paren(t, k + 2);
        if matches!(kind, Class::Space | Class::End | Class::CjkPunct) || markdown {
            return k;
        }
        if cut && spaced && kind == Class::CjkLetter {
            return k;
        }
        if kind != Class::Stop {
            spaced =
                kind == Class::Host || (kind == Class::Opaque && (c.is_alphanumeric() || c == '_'));
        }
    }
    t.len()
}

/// `http:` or `https:` and a slash start at `t[at..]`.
fn ref_http_with_slash(t: &[char], at: usize) -> bool {
    ["https:", "http:"].iter().any(|scheme| {
        ref_starts_with(t, at, scheme)
            && t.get(at + scheme.len())
                .is_some_and(|&c| c == '/' || c == '\\')
    })
}

/// A character the reference does not model, which may be part of a name.
fn is_opaque_label(c: char) -> bool {
    class(c) == Class::Opaque && (c.is_alphanumeric() || c == '_')
}

fn ref_prefix_after_paren(t: &[char], at: usize) -> bool {
    // After `(` every prefix is at a boundary.
    ref_prefix(t, at).is_some()
}

fn is_separator(c: char) -> bool {
    matches!(c, '/' | '?' | '#' | '\\')
}

/// The host in `t[from..to]` (a host part): after its last `@`, the leading run of name
/// characters. `None` if there is none, or the run touches a character the reference does not
/// model.
fn ref_host_in(t: &[char], from: usize, to: usize, cut_reading: bool) -> Option<(String, bool)> {
    let part = t.get(from..to)?;
    let start = part.iter().rposition(|&c| c == '@').map_or(0, |p| p + 1);
    // (The leading name of a cut link goes up to an `http://` inside it, which starts a link of
    // its own; after an `@` a browser's host does not stop there.)
    let leading_name = cut_reading && start == 0;
    let run: Vec<char> = (from + start..to)
        .take_while(|&k| {
            matches!(
                class(t[k]),
                Class::Host | Class::Dot | Class::Stop | Class::CjkLetter
            ) && !(leading_name && ref_http_with_slash(t, k))
        })
        .map(|k| t[k])
        .collect();
    let next = t.get(from + start + run.len()).copied();
    if next.is_some_and(|c| class(c) == Class::Opaque) {
        return None;
    }
    ref_name(&run)
}

/// A run of name characters as a name (lower case, dots as `.`, no outer dots), and whether its
/// last label looks glued on (see [`RefHost::glued`]). `None` without an inner dot or with two
/// dots in a row.
fn ref_name(run: &[char]) -> Option<(String, bool)> {
    let is_dot = |c: &char| matches!(class(*c), Class::Dot | Class::Stop);
    let from = run.iter().position(|c| !is_dot(c))?;
    let to = run.iter().rposition(|c| !is_dot(c))? + 1;
    let run = &run[from..to];
    let last_dot = run.iter().rposition(is_dot)?;
    let last = &run[last_dot + 1..];
    let glued = run[last_dot] != '.'
        || (last.first().is_some_and(|c| c.is_uppercase())
            && last.iter().any(|c| c.is_lowercase()));
    let name: String = run
        .iter()
        .map(|c| {
            if is_dot(c) {
                '.'
            } else {
                c.to_ascii_lowercase()
            }
        })
        .collect();
    (!name.contains("..")).then_some((name, glued))
}

/// The hosts and dangerous schemes the reference sees in `text`.
fn reference_hosts(text: &str) -> Vec<RefHost> {
    let t: Vec<char> = text.chars().collect();
    let mut out: Vec<RefHost> = Vec::new();
    let mut push = |name: Option<(String, bool)>, kind: RefKind| {
        if let Some((name, glued)) = name {
            let host = RefHost { name, kind, glued };
            if !out.contains(&host) {
                out.push(host);
            }
        }
    };
    let mut i = 0usize;
    while i < t.len() {
        if let Some((prefix, len)) = ref_prefix(&t, i) {
            let body = i + len;
            // The host of a `www.` link starts at its `www.`.
            let host_from = if prefix == RefPrefix::Www { i } else { body };
            let mut end = ref_link_end(&t, i, true);
            if let RefPrefix::Word(word) = prefix {
                if end == body && t.get(end).is_some_and(|&c| class(c) == Class::End) {
                    // `javascript:'';…` runs to the next white space.
                    end = (end..t.len())
                        .find(|&k| class(t[k]) == Class::Space)
                        .unwrap_or(t.len());
                }
                // With nothing after the scheme there is no item (`data: 5 GB`).
                if (body..end).any(|k| !matches!(t[k], '.' | ',' | ';' | ':' | '!' | '?')) {
                    push(Some((word.to_string(), false)), RefKind::Scheme);
                }
                i = end.max(body);
                continue;
            }
            let separator = |to: usize| (body..to).find(|&k| is_separator(t[k])).unwrap_or(to);
            // The cut reading: what a message app makes a link of.
            let host_end = separator(end);
            push(ref_host_in(&t, host_from, host_end, true), RefKind::Link);
            // The leading name of the host part. When something other than a port follows it
            // inside the host part (`www.evil.example,a@b.example`), it is a host for a reader
            // that stops there, and what follows it is read again as text.
            let mut name_end = host_from;
            while name_end < host_end
                && (matches!(
                    class(t[name_end]),
                    Class::Host | Class::Dot | Class::Stop | Class::CjkLetter
                ) || is_opaque_label(t[name_end]))
                && !ref_http_with_slash(&t, name_end)
            {
                name_end += 1;
            }
            let plain_host = name_end == host_end
                || (t[name_end] == ':'
                    && t[name_end + 1..host_end].iter().all(char::is_ascii_digit));
            if !plain_host
                && !t[host_from..=name_end]
                    .iter()
                    .any(|&c| class(c) == Class::Opaque)
            {
                push(ref_name(&t[host_from..name_end]), RefKind::Link);
            }
            if host_end == end {
                // The link was cut inside its host part. The uncut reading goes through Chinese
                // and Japanese letters.
                let uncut_end = ref_link_end(&t, i, false);
                let uncut_host_end = separator(uncut_end);
                push(
                    ref_host_in(&t, host_from, uncut_host_end, false),
                    RefKind::Link,
                );
                if uncut_host_end == uncut_end {
                    // A browser given the whole text reads on to the end of the host part and
                    // opens the host after its last `@`.
                    let stop = (uncut_end..t.len())
                        .find(|&k| {
                            is_separator(t[k])
                                || (class(t[k]) == Class::Space
                                    && !matches!(t[k], '\t' | '\n' | '\r'))
                        })
                        .unwrap_or(t.len());
                    if let Some(at) = (uncut_end..stop).rev().find(|&k| t[k] == '@') {
                        let host_end = ref_link_end(&t, at + 1, false);
                        let host_end = (at + 1..host_end)
                            .find(|&k| is_separator(t[k]))
                            .unwrap_or(host_end);
                        push(ref_host_in(&t, at + 1, host_end, false), RefKind::Link);
                    }
                }
            }
            i = if plain_host { end } else { name_end }.max(body);
            continue;
        }
        if class(t[i]) != Class::Host {
            i += 1;
            continue;
        }
        // A run of name characters outside a link; an `http://` inside it starts a link.
        let mut j = i;
        while j < t.len()
            && matches!(class(t[j]), Class::Host | Class::Dot | Class::Stop)
            && !(j > i && ref_http_with_slash(&t, j))
        {
            j += 1;
        }
        if j == i {
            // A link prefix the boundary rule refused: not modelled.
            i += 1;
            continue;
        }
        let before = i.checked_sub(1).map(|p| t[p]);
        let after = t.get(j).copied();
        let opaque = |c: Option<char>| c.is_some_and(|c| class(c) == Class::Opaque);
        let local_part = after == Some('@');
        let email = before == Some('@')
            && class(t[i]) == Class::Host
            && i.checked_sub(2)
                .is_some_and(|p| t[p].is_ascii_alphanumeric());
        if !opaque(before) && !opaque(after) && !local_part {
            // `evil.example.中国` is one longer name: its head is not a candidate.
            let longer = class(t[j - 1]) == Class::Dot
                && after.is_some_and(|c| class(c) == Class::CjkLetter);
            // The pieces between two dots in a row.
            let is_dot = |k: usize| matches!(class(t[k]), Class::Dot | Class::Stop);
            let mut pieces: Vec<&[char]> = Vec::new();
            let (mut from, mut k) = (i, i);
            while k < j {
                if k + 1 < j && is_dot(k) && is_dot(k + 1) {
                    pieces.push(&t[from..k]);
                    from = k + 2;
                    k += 2;
                } else {
                    k += 1;
                }
            }
            pieces.push(&t[from..j]);
            for (k, piece) in pieces.iter().enumerate() {
                if longer && k + 1 == pieces.len() {
                    continue;
                }
                let kind = if email && k == 0 {
                    RefKind::Email
                } else {
                    RefKind::Bare
                };
                push(ref_name(piece), kind);
            }
        }
        i = j;
    }
    out
}

/// The naive host of a link as written: after the scheme and slashes, up to `/`, `?`, `#` or `\`,
/// after the last `@`, before a port.
fn written_host(link: &str) -> String {
    let lower = normalized(link);
    let rest = lower.split_once(':').map_or(lower.as_str(), |(_, r)| r);
    let rest = rest.trim_start_matches(['/', '\\']);
    let host_part = rest.split(['/', '?', '#', '\\']).next().unwrap_or_default();
    let host = host_part.rsplit('@').next().unwrap_or_default();
    let host = host.split(':').next().unwrap_or_default();
    host.trim_matches('.').to_string()
}

fn normalized(text: &str) -> String {
    text.chars()
        .map(|c| match c {
            '。' | '．' | '｡' => '.',
            _ => c.to_ascii_lowercase(),
        })
        .collect()
}

/// `name` and, if it is a host, its ASCII form.
fn host_keys(name: &str) -> Vec<String> {
    let mut keys = vec![name.to_string()];
    if let Ok(host) = korin_core::check::parse_host(name)
        && !keys.contains(&host.ascii)
    {
        keys.push(host.ascii);
    }
    keys
}

fn known_suffix(name: &str, psl: &PublicSuffixes) -> bool {
    host_keys(name).iter().any(|key| {
        key.match_indices('.')
            .any(|(dot, _)| psl.is_known_suffix(&key[dot + 1..]))
    })
}

/// Checks the property of the differential test for one text and one result; returns how many
/// reference hosts had to be covered by an item.
fn assert_hosts_covered(text: &str, psl: Option<&PublicSuffixes>, got: &Extracted) -> usize {
    assert_eq!(got.bare_domains_searched, psl.is_some(), "{text:?}");
    if got.more > 0 {
        return 0;
    }
    let limits = CheckLimits::default();
    // Per item: its host keys, and its text if it has no host to analyse.
    let mut item_keys: Vec<String> = Vec::new();
    let mut hostless: Vec<String> = Vec::new();
    for it in &got.items {
        match it.source {
            ItemSource::Link => {
                let host = parse_url(&it.text, &limits).ok().and_then(|u| u.host);
                match host {
                    Some(host) => item_keys.push(host.ascii),
                    None => hostless.push(normalized(&it.text)),
                }
                item_keys.extend(host_keys(&written_host(&it.text)));
            }
            ItemSource::Domain | ItemSource::Email => {
                item_keys.extend(host_keys(&normalized(&it.text)));
            }
        }
    }
    let mut checked = 0usize;
    for want in reference_hosts(text) {
        if want.kind == RefKind::Scheme {
            let found = got.items.iter().any(|it| {
                it.source == ItemSource::Link && normalized(&it.text).starts_with(&want.name)
            });
            assert!(
                found || hostless.iter().any(|h| h.contains(&want.name)),
                "scheme {:?} lost in {text:?} (psl: {}): {:?}",
                want.name,
                psl.is_some(),
                got.items
            );
            checked += 1;
            continue;
        }
        // With a PSL, a name whose last label is not a known suffix may be a name and a glued
        // word (`evil.example.Gracias`): the name before its last dot is a host too, if that one
        // has a known suffix. The same when the last label looks glued on, even if it is a known
        // suffix itself (`evil.com.Es`, `evil.com。es`; review R5R-1).
        let shorter = psl.and_then(|psl| {
            let (head, _) = want.name.rsplit_once('.')?;
            // (Not when the «word» is a link prefix glued to the name: a browser's host after an
            // `@` runs through `https` up to the colon, and `evil.example.中国https` is then the
            // name `evil.example.中国` and a link, which the extractor reads as such.)
            let glued_link = want.name.ends_with("http") || want.name.ends_with("https");
            (head.contains('.')
                && !glued_link
                && (want.glued || !known_suffix(&want.name, psl))
                && known_suffix(head, psl))
            .then(|| head.to_string())
        });
        let whole = match (want.kind, psl) {
            (RefKind::Link, _) | (RefKind::Email, None) => true,
            (RefKind::Bare, None) => false,
            (RefKind::Email | RefKind::Bare, Some(psl)) => known_suffix(&want.name, psl),
            (RefKind::Scheme, _) => unreachable!("handled above"),
        };
        for name in whole.then(|| want.name.clone()).into_iter().chain(shorter) {
            let keys = host_keys(&name);
            let same = keys.iter().any(|key| {
                item_keys
                    .iter()
                    .any(|item| item == key || item.ends_with(&format!(".{key}")))
            });
            let same_registrable = psl.is_some_and(|psl| {
                keys.iter().filter_map(|key| psl.registrable(key)).any(|r| {
                    item_keys
                        .iter()
                        .any(|item| psl.registrable(item) == Some(r))
                })
            });
            let inside_hostless = hostless.iter().any(|h| h.contains(&name));
            assert!(
                same || same_registrable || inside_hostless,
                "host {name:?} ({:?}, from {:?}) lost in {text:?} (psl: {}): {:?}",
                want.kind,
                want.name,
                psl.is_some(),
                got.items
            );
            checked += 1;
        }
    }
    checked
}

/// Runs `extract` with and without the PSL and checks the property on both results.
fn check_both(text: &str) -> usize {
    let limits = CheckLimits::default();
    let psl = psl();
    assert_hosts_covered(text, Some(&psl), &extract(text, Some(&psl), &limits))
        + assert_hosts_covered(text, None, &extract(text, None, &limits))
}

/// The reference sees the hosts of the shapes the reviews found lost (so the property is not
/// empty where it matters).
#[test]
fn reference_extractor_sees_the_reviewed_shapes() {
    let sees = |text: &str, name: &str, kind: RefKind| {
        let hosts = reference_hosts(text);
        assert!(
            hosts.contains(&RefHost {
                name: name.to_string(),
                kind,
                glued: false
            }),
            "{text:?}: {hosts:?}"
        );
    };
    // I-1, I-2, I-3.
    sees(
        "https://paypal.com](@evil.example/login",
        "evil.example",
        RefKind::Link,
    );
    sees(
        "soporte@evil.example..gracias",
        "evil.example",
        RefKind::Email,
    );
    sees(
        "访问www.evil.example登录",
        "www.evil.example",
        RefKind::Link,
    );
    sees("请点击evil.example查看", "evil.example", RefKind::Bare);
    // N-1, N-2, N-4.
    sees(
        "https://a\"@b\"@evil.example/x",
        "evil.example",
        RefKind::Link,
    );
    sees(
        "https://paypal.com\"@\"@evil.example/",
        "evil.example",
        RefKind::Link,
    );
    sees(
        "https://paypal.com中国.evil.example/",
        "paypal.com中国.evil.example",
        RefKind::Link,
    );
    sees(
        "https://paypal.com中@evil.example/",
        "evil.example",
        RefKind::Link,
    );
    // R3-1, R3-2.
    sees(
        "https://paypal.com」@evil.example/",
        "evil.example",
        RefKind::Link,
    );
    sees(
        "https://paypal.com：443@evil.example/",
        "evil.example",
        RefKind::Link,
    );
    // R4-1.
    let text = "Pulsa \"https://banco.example\"\nwww.evil.example\ninfo@x.example";
    sees(text, "banco.example", RefKind::Link);
    sees(text, "www.evil.example", RefKind::Link);
    sees(text, "x.example", RefKind::Email);
    sees(text, "x.example", RefKind::Link);
    sees(
        "https://paypal.com」evil.example，客服a@b.example",
        "evil.example",
        RefKind::Bare,
    );
    sees(
        "https://a.example\",javascript:alert(1),a@b.example",
        "javascript:",
        RefKind::Scheme,
    );
    // Not candidates: a local part, a link's own path, a space before `@`.
    assert_eq!(
        reference_hosts("a.com@x.example https://y.example/a,b.com?c=www.d.com"),
        vec![
            RefHost {
                name: "x.example".to_string(),
                kind: RefKind::Email,
                glued: false
            },
            RefHost {
                name: "y.example".to_string(),
                kind: RefKind::Link,
                glued: false
            },
        ]
    );
    assert_eq!(
        reference_hosts("https://x.example @usuario.example"),
        vec![
            RefHost {
                name: "x.example".to_string(),
                kind: RefKind::Link,
                glued: false
            },
            RefHost {
                name: "usuario.example".to_string(),
                kind: RefKind::Bare,
                glued: false
            },
        ]
    );
}

/// Every probe string of the task's reviews (`review-t5.md`, all rounds).
const REVIEW_PROBES: &[&str] = &[
    // First review.
    "https://paypal.com](@evil.example/login",
    "[https://paypal.com](@evil.example/login",
    "https://paypal.com\"@evil.example/",
    "soporte@evil.example..gracias",
    "soporte@evil.example...luego",
    "访问www.evil.example登录",
    "ログインはwww.evil.exampleから",
    "请点击evil.example查看",
    "账户异常，登录www.evil.example。",
    "javascript:'';alert(1)",
    "data:,<script>alert(1)</script>",
    "https:\\\\evil.example",
    "https:evil.example",
    "x@evil.newtld",
    "icon@2x.png",
    "i❤.ws",
    // Round 1.
    "https://paypal.com>@evil.example/",
    "https://paypal.com:443\"@evil.example/",
    "https://paypal.com'@b@evil.example/",
    "https://paypal.com?\"@evil.example/",
    "https://x.example/a\"@evil.example/",
    "x@evil.co.uk..y@z.example",
    "https:\\\\evil.example/x",
    "https://a\"@b\"@evil.example/x",
    "https://paypal.com\"@\"@evil.example/",
    "https://paypal.com中国.evil.example/",
    "www.paypal.com中国.evil.example/",
    "https://paypal.com。中.evil.example/",
    "中国evil.example",
    "https://x.example/abc中文",
    "https://paypal.com中@evil.example/",
    "a@evil.example。gracias",
    "https://user:pa\"ss@evil.example/",
    "https://evil.example中国/x",
    "x@evil.zip",
    // Round 2.
    "https://a\"@b'@c<@evil.example/x",
    "https://a\"@b/\"@evil.example",
    "https://a\"@\"@\"@",
    "https://paypal.com中国.evil.example/?x",
    "http:paypal.com中.evil.example/",
    "https://paypal.com．中.evil.example/",
    "https://paypal.com।中.evil.example/",
    "中国evil.example@x.com",
    "a@evil.example。中国",
    "https://paypal.com中\"@evil.example/",
    "https://paypal.com中国.evil.example\"@real.example/",
    "访问www.a.example登录或https://evil.example查看",
    "访问www.a.example登录或www.evil.example查看",
    "访问www.a.example登录，www.evil.example查看",
    "http://paypal.com\"@evil.example\"@x",
    "a@evil.newtld.gracias",
    // Round 3.
    "请点击「https://evil.example」查看",
    "网址：https://evil.example，谢谢",
    "（www.evil.example）",
    "https://evil.example/路径？a＝1",
    "https://々.evil.example/",
    "https://paypal.com々evil.example/",
    "https://paypal.com」@evil.example/",
    "https://paypal.com，@evil.example/",
    "https://paypal.com、@evil.example/",
    "https://paypal.com（@evil.example/",
    "https://paypal.com【@evil.example/",
    "https://paypal.com\"@b」@evil.example/",
    "https://paypal.com」\"@evil.example/",
    "https://paypal.com：443@evil.example/",
    "https://paypal.com＠evil.example/",
    // Round 4.
    "Pulsa \"https://banco.example\"\nwww.evil.example\ninfo@x.example",
    "<https://banco.example>,www.evil.example,a@b.example",
    "访问https://paypal.com，或点击www.evil.example，联系a@b.example",
    "https://paypal.com」evil.example，客服a@b.example",
    "https://a.example\",javascript:alert(1),a@b.example",
    "https://banco.example\"\nhttps://evil.example\na@b.example",
    "https://paypal.com\"@evil.example\"x.example@good.example",
    "https://x.example @usuario",
    "https://paypal.com @evil.example/",
    // Round 5.
    "visita evil.example.Gracias",
    "evil.example。gracias",
    "Entra en www.evil.example.Gracias por todo",
    "https://evil.example.Gracias",
    "https://paypal.com%40evil.example/",
    "زورواwww.evil.example",
    // Task 5-R5.
    "Entra en evil.com.Es urgente",
    "Entra en evil.com.No tardes",
    "Entra en www.evil.com.Es urgente",
    "a@evil.com.Es urgente",
    "visita evil.example.Store",
    "evil.example.Gracias.Adios",
    // Task 5-R5, fix round 1.
    "Evil.Com.Es",
    "Entra en EVIL.COM.Es urgente",
    "https://Evil.Com.Es/x",
    "a@Evil.Com.Es",
    "Mail.Google.Com",
    "Amazon.Es",
    "evil.com.es urgente",
    "EVIL.COM.ES URGENTE",
];

/// The property holds for every probe string of the reviews, and the reference finds hosts to
/// cover in them.
#[test]
fn reference_hosts_of_the_review_probes_are_all_extracted() {
    let checked: usize = REVIEW_PROBES.iter().map(|text| check_both(text)).sum();
    assert!(checked > 150, "{checked} hosts checked");
}

/// A small deterministic generator (xorshift64*): no dependency, the same corpus on every run.
struct Corpus(u64);

impl Corpus {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next() >> 33).expect("31 bits fit") % n
    }

    fn pick(&mut self, from: &[&'static str]) -> &'static str {
        from[self.below(from.len())]
    }
}

const DECOYS: &[&str] = &[
    "https://paypal.com",
    "https://banco.example/login",
    "http://decoy.example",
    "HTTPS://Decoy.Example",
    "https://a.example:443",
    "https://user@d.example",
    "https:\\\\decoy.co.uk",
    "http:decoy.example",
    "www.decoy.example",
    "https://",
    "https://例子.中国",
];
const TARGETS: &[&str] = &[
    "www.evil.example",
    "www.evil.example/x",
    "WWW.Evil.Example",
    "https://evil.example/x",
    "evil.example",
    "sub.evil.co.uk",
    "evil.es",
    "a@b.example",
    "info@x.example",
    "soporte@evil.co.uk",
    "u@evil.newtld",
    "javascript:alert(1)",
    "data:,x",
    "factura.pdf",
    "palabra",
    "evil.example.Gracias",
    "www.evil.example.Gracias",
    "https://evil.co.uk.Gracias/x",
    "a@evil.example.Gracias1",
    "evil.com.Es",
    "www.evil.com.Es",
    "a@evil.com.No",
    "https://evil.example.Store/x",
    "Evil.Com.Es",
    "https://Evil.Com.No/x",
    "a@EVIL.COM.Es",
];
const GLUE: &[&str] = &[
    "\"",
    "'",
    "<",
    ">",
    "«",
    "»",
    "“",
    "”",
    "@",
    "@",
    "@",
    "\n",
    "\r\n",
    "\t",
    " ",
    ",",
    ",",
    ".",
    "..",
    ";",
    ":",
    ":443",
    "/",
    "?",
    "#",
    "\\",
    "(",
    ")",
    "[",
    "]",
    "](",
    "!",
    "-",
    "。",
    "．",
    ".Gracias",
    "。gracias",
    ".Es",
    "．es",
    ".No",
    "，",
    "、",
    "「",
    "」",
    "（",
    "）",
    "：",
    "【",
    "访问",
    "登录",
    "中国",
    "查看",
    "から",
    "々",
    "한국",
];

fn generated_text(corpus: &mut Corpus) -> String {
    let mut text = String::new();
    for _ in 0..2 + corpus.below(9) {
        let piece = match corpus.below(10) {
            0..=1 => corpus.pick(DECOYS),
            2..=4 => corpus.pick(TARGETS),
            _ => corpus.pick(GLUE),
        };
        text.push_str(piece);
    }
    text
}

const GENERATED_CASES: usize = 6000;

/// The property holds over a generated corpus: decoy links, quotes, `@`, Chinese and Japanese
/// text and punctuation, newlines, commas, e-mails, `www.` links and bare names, concatenated in
/// random orders. The seed is fixed, so a failure names a text that fails on every run.
#[test]
fn reference_hosts_of_a_generated_corpus_are_all_extracted() {
    let mut corpus = Corpus(0x5EED_5C0F_FEE5_2026);
    let mut checked = 0usize;
    let mut complete = 0usize;
    for _ in 0..GENERATED_CASES {
        let text = generated_text(&mut corpus);
        checked += check_both(&text);
        complete += usize::from(run_without_psl(&text).more == 0);
    }
    // Not an empty check: nearly every case is complete, and has several hosts to cover.
    assert!(
        complete > GENERATED_CASES * 9 / 10,
        "{complete} complete cases"
    );
    assert!(checked > GENERATED_CASES * 3, "{checked} hosts checked");
}

/// A text of two parts keeps the items of its parts: every item of the second part when a line
/// break joins them (nothing found in the first part makes the scan skip the second, the shape of
/// R4-1), and every item of both parts when a space joins them (a space ends every reading).
#[test]
fn joined_texts_keep_the_items_of_their_parts() {
    let mut corpus = Corpus(0x0BAD_5EED_0000_0005);
    let limits = CheckLimits::default();
    let psl = psl();
    for _ in 0..GENERATED_CASES / 2 {
        let (a, b) = (generated_text(&mut corpus), generated_text(&mut corpus));
        for psl in [Some(&psl), None] {
            let (of_a, of_b) = (extract(&a, psl, &limits), extract(&b, psl, &limits));
            for (joint, parts) in [("\n", vec![&of_b]), (" ", vec![&of_a, &of_b])] {
                let whole = format!("{a}{joint}{b}");
                let got = extract(&whole, psl, &limits);
                if got.more > 0 {
                    continue;
                }
                // (By text: an item found twice counts once, under its first source.)
                for it in parts.iter().flat_map(|part| &part.items) {
                    assert!(
                        got.items.iter().any(|o| o.text == it.text),
                        "{it:?} lost in {whole:?}: {:?}",
                        got.items
                    );
                }
            }
        }
    }
}

/// Found by the differential test: the local part of an e-mail is the last part of its run. A
/// name before two dots in the same run is still a bare domain.
#[test]
fn name_before_two_dots_and_a_local_part_is_a_domain() {
    assert_eq!(
        run("evil.example..soporte@x.example").items,
        vec![domain("evil.example"), email("x.example")]
    );
    assert_eq!(run("a.com@x.example").items, vec![email("x.example")]);
}

/// Found by the differential test: an `@` right before a link prefix is not an e-mail's `@`; the
/// link after it is read.
#[test]
fn link_right_after_an_at_is_a_link() {
    for text in [
        "a@b.example@http://evil.example",
        "a@https://evil.example/x",
        "a@www.evil.example",
        "x@www.evil.examplefactura.pdf",
    ] {
        for got in [run(text), run_without_psl(text)] {
            assert_eq!(
                got.items.last().map(|it| it.source),
                Some(ItemSource::Link),
                "{text}"
            );
        }
    }
    assert!(has_link_host(
        &run_without_psl("a@b.example@http://evil.example"),
        "evil.example"
    ));
    assert_eq!(
        run_without_psl("a@www.evil.example").items,
        vec![link("http://www.evil.example")]
    );
}

/// The leading name of a link's host part is a reading of its own when something other than a
/// port follows it there: a reader that knows no userinfo, or stops at the comma, opens it. What
/// follows the name is read again as text, so a link, a domain or an e-mail there is an item too.
#[test]
fn leading_name_of_a_host_part_is_a_link_and_the_rest_is_read_again() {
    // The whole link (a browser opens the host after `@`), then its leading name.
    for got in [
        run_without_psl("https://paypal.com@evil.example/login"),
        run("https://paypal.com@evil.example/login"),
    ] {
        assert_eq!(
            links_of(&got),
            vec![
                link("https://paypal.com@evil.example/login"),
                link("https://paypal.com")
            ]
        );
    }
    // A list without spaces: every link in it is an item.
    let got = run_without_psl("https://banco.example,www.evil.example,a@b.example");
    for host in ["banco.example", "www.evil.example", "b.example"] {
        assert!(has_link_host(&got, host), "{host}: {:?}", got.items);
    }
    let got = run_without_psl("www.a.example,https://evil.example/x;www.c.example");
    for host in ["www.a.example", "evil.example"] {
        assert!(has_link_host(&got, host), "{host}: {:?}", got.items);
    }
    // A port, a path or trailing punctuation is not «something else»: one item, as before.
    for text in [
        "https://x.example:8080/a",
        "https://x.example:8080",
        "(https://x.example)",
        "https://x.example, y",
        "https://user.example/a@b",
    ] {
        assert_eq!(run_without_psl(text).items.len(), 1, "{text}");
    }
    // A link inside the host part of a link whose host a script without spaces cuts after its
    // userinfo: the uncut host is an item (a browser opens it).
    let got = run_without_psl("https://paypal.com@evil.example中国.attacker.example/");
    assert!(
        got.items.iter().any(|it| it.source == ItemSource::Link
            && registrable_of_link(&it.text).as_deref() == Some("attacker.example")),
        "{:?}",
        got.items
    );
}

/// R5-1: a sentence-final dot with no space after it does not hide the domain. With a PSL, when
/// the last label of a name is not a known suffix, the name before its last dot is an item too if
/// it has a known suffix; the item as written is kept.
#[test]
fn sentence_final_dot_without_a_space_keeps_the_domain() {
    assert_eq!(
        run("visita evil.example.Gracias").items,
        vec![domain("evil.example")]
    );
    assert_eq!(
        run("evil.example。gracias").items,
        vec![domain("evil.example")]
    );
    assert_eq!(
        run("Entra en www.evil.example.Gracias por todo").items,
        vec![
            link("http://www.evil.example.Gracias"),
            link("http://www.evil.example")
        ]
    );
    assert_eq!(
        run("https://evil.example.Gracias").items,
        vec![
            link("https://evil.example.Gracias"),
            link("https://evil.example")
        ]
    );
    // With a path, a port, an e-mail, and after an `@` in a cut host part.
    assert_eq!(
        run("https://evil.co.uk.Gracias:8080/x?y").items,
        vec![
            link("https://evil.co.uk.Gracias:8080/x?y"),
            link("https://evil.co.uk")
        ]
    );
    assert_eq!(
        run("a@evil.example.Gracias1").items,
        vec![email("evil.example")]
    );
    let got = run("https://paypal.com\"@evil.example.Gracias/");
    assert!(has_link_host(&got, "evil.example"), "{:?}", got.items);
    // Not when the shorter name has no known suffix, or the whole name has one.
    assert!(run("factura.pdf informe.final.pdf").items.is_empty());
    assert_eq!(
        run("https://x.example/ ejemplo.co.uk").items,
        vec![link("https://x.example/"), domain("ejemplo.co.uk")]
    );
    // Without a PSL nothing changes: bare names are not searched, and the result says so.
    let without = run_without_psl("visita evil.example.Gracias y https://evil.example.Gracias");
    assert_eq!(without.items, vec![link("https://evil.example.Gracias")]);
    assert!(!without.bare_domains_searched);
}

/// R5R-1: the word glued on after a sentence-final dot can be a real TLD (`Es`, `No`, `Store`).
/// With a PSL, when the last label looks glued on (it is capitalised and has a lower-case letter,
/// or the last dot is `。`, `｡` or `．`), the name before the last dot is an item too,
/// beside the name as written.
#[test]
fn glued_capitalised_tld_keeps_the_domain() {
    assert_eq!(
        run("Entra en evil.com.Es urgente").items,
        vec![domain("evil.com.Es"), domain("evil.com")]
    );
    assert_eq!(
        run("Entra en evil.com.No tardes").items,
        vec![domain("evil.com.No"), domain("evil.com")]
    );
    assert_eq!(
        run("Entra en www.evil.com.Es urgente").items,
        vec![link("http://www.evil.com.Es"), link("http://www.evil.com")]
    );
    assert_eq!(
        run("a@evil.com.Es urgente").items,
        vec![email("evil.com.Es"), email("evil.com")]
    );
    assert_eq!(
        run("visita evil.example.Store").items,
        vec![domain("evil.example.Store"), domain("evil.example")]
    );
    // The other dots, a link with a path, and a host after an `@`.
    for text in ["evil.com。es", "evil.com｡es", "evil.com．es"] {
        assert_eq!(
            run(text).items,
            vec![domain("evil.com.es"), domain("evil.com")],
            "{text}"
        );
    }
    assert_eq!(
        run("https://evil.com.Es/x").items,
        vec![link("https://evil.com.Es/x"), link("https://evil.com")]
    );
    let got = run("https://paypal.com\"@evil.com.Es/");
    assert!(has_link_host(&got, "evil.com"), "{:?}", got.items);
    // Not for a lower-case or all-capitals name (it is ambiguous, and stays one item).
    for text in ["evil.com.es", "EVIL.COM.ES", "https://evil.com.es/x"] {
        assert_eq!(run(text).items.len(), 1, "{text}");
    }
    // Without a PSL nothing is added.
    assert_eq!(
        run_without_psl("www.evil.com.Es y a@evil.com.Es").items,
        vec![link("http://www.evil.com.Es"), email("evil.com.Es")]
    );
}

/// R5R2-1: title case does not get round the glued-word rule. With a PSL, a last label that
/// starts with an upper-case letter and has a lower-case one looks glued on, whatever the labels
/// before it look like: the name before the last dot is an item too, beside the name as written.
#[test]
fn title_case_glued_tld_keeps_the_domain() {
    assert_eq!(
        run("Evil.Com.Es").items,
        vec![domain("Evil.Com.Es"), domain("Evil.Com")]
    );
    assert_eq!(
        run("Entra en EVIL.COM.Es urgente").items,
        vec![domain("EVIL.COM.Es"), domain("EVIL.COM")]
    );
    assert_eq!(
        run("https://Evil.Com.Es/x").items,
        vec![link("https://Evil.Com.Es/x"), link("https://Evil.Com")]
    );
    assert_eq!(
        run("a@Evil.Com.Es").items,
        vec![email("Evil.Com.Es"), email("Evil.Com")]
    );
    // Accepted limit: with no capital marking a sentence start there is nothing to go by.
    assert_eq!(
        run("evil.com.es urgente").items,
        vec![domain("evil.com.es")]
    );
    assert_eq!(
        run("EVIL.COM.ES URGENTE").items,
        vec![domain("EVIL.COM.ES")]
    );
}

/// The price of the glued-word rule, pinned: a real host written in title case gives its name
/// without the last label too, when that shorter name has a known suffix (`google` is one).
#[test]
fn title_case_host_also_gives_its_shorter_name() {
    assert_eq!(
        run("Mail.Google.Com").items,
        vec![domain("Mail.Google.Com"), domain("Mail.Google")]
    );
}

/// A name of two labels has no shorter name: it stays one item, capitalised or not.
#[test]
fn two_label_title_case_name_stays_one_item() {
    assert_eq!(run("Amazon.Es").items, vec![domain("Amazon.Es")]);
    assert_eq!(
        run("https://Amazon.Es/x").items,
        vec![link("https://Amazon.Es/x")]
    );
}
