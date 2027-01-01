// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
//! The message signals (`check::message`, Task 10b commit 2): `brand_named_elsewhere` and
//! `brand_in_path`, the item spans they mask, the folding they compare with, and the template of
//! the owner's wording as the golden test. Only invented brands and hosts
//! under `.test`: no committed file writes a real entity's name inside a scam message.

use std::time::{Duration, Instant};

use korin_core::check::{
    CheckLimits, CheckLists, CheckListsInput, CheckReport, CheckedItem, Findings, IssueCode,
    ItemReport, ItemSource, Level, ListInput, ListSlot, MissingWhy, PublicSuffixes, Severity,
    Signal, SignalCode, analyze, check_text, extract, fold_for_match, item_spans, level_of,
    message_analyzers, message_context, parse_url,
};
use korin_core::filter::{DomainSet, MatchKind};

use MatchKind::{Exact, Suffix};

const KEY: [u8; 16] = [7; 16];
const KPS1: &str = "KPS1\nco.uk\ncom\nes\nio\ntest\nuk\n";
/// `paquetix` (`names`) and `ejemplo` (`names_cased`), both invented.
const MARCAS_PRUEBA: &str = include_str!("data/marcas-prueba.json");
/// The owner's wording as a template: `{marca}` and `{parecido}` are filled by each test.
const SMS_GOLDEN: &str = include_str!("data/sms_golden.txt");
const PARAMS: &str = "utm_*\n";

/// The message codes (Task 10b commits 2 and 3).
const MESSAGE_CODES: [SignalCode; 3] = [
    SignalCode::BrandNamedElsewhere,
    SignalCode::BrandInPath,
    SignalCode::AsksAction,
];

fn kfl(entries: &[(&str, MatchKind)]) -> Vec<u8> {
    DomainSet::build_with_key(KEY, entries.iter().map(|(n, k)| (n.to_string(), *k)))
        .to_bytes()
        .expect("serialises")
}

fn psl() -> PublicSuffixes {
    PublicSuffixes::from_kps1(KPS1.as_bytes()).expect("KPS1")
}

/// The owned bytes of every slot, so that a test changes one thing and loads.
struct Data {
    shorteners: Vec<u8>,
    hosting: Vec<u8>,
    brands: Vec<u8>,
    absent: Vec<(ListSlot, MissingWhy)>,
}

impl Default for Data {
    fn default() -> Self {
        Data {
            shorteners: kfl(&[("corto.test", Exact), ("bit.ly", Exact)]),
            hosting: kfl(&[("alojado.test", Suffix), ("sitios.test", Exact)]),
            brands: MARCAS_PRUEBA.as_bytes().to_vec(),
            absent: Vec::new(),
        }
    }
}

impl Data {
    fn brands(brands: &str) -> Data {
        Data {
            brands: brands.as_bytes().to_vec(),
            ..Data::default()
        }
    }

    fn without(mut self, slot: ListSlot, why: MissingWhy) -> Self {
        self.absent.push((slot, why));
        self
    }

    fn input<'a>(&self, slot: ListSlot, bytes: &'a [u8]) -> ListInput<'a> {
        match self.absent.iter().find(|(s, _)| *s == slot) {
            Some((_, MissingWhy::NotGiven)) => ListInput::NotGiven,
            Some((_, MissingWhy::Unreadable)) => ListInput::Unreadable,
            Some((_, MissingWhy::AbsentByManifest)) => ListInput::AbsentByManifest,
            None => ListInput::Bytes(bytes),
        }
    }

    fn load(&self) -> CheckLists {
        let phishing = kfl(&[("phish.test", Suffix)]);
        let malware = kfl(&[("malware.test", Suffix)]);
        CheckLists::load(CheckListsInput {
            phishing: self.input(ListSlot::Phishing, &phishing),
            malware: self.input(ListSlot::Malware, &malware),
            shorteners: self.input(ListSlot::Shorteners, &self.shorteners),
            hosting: self.input(ListSlot::Hosting, &self.hosting),
            psl: self.input(ListSlot::Psl, KPS1.as_bytes()),
            brands: self.input(ListSlot::Brands, &self.brands),
            params: self.input(ListSlot::Params, PARAMS.as_bytes()),
            allow: Vec::new(),
            never_block: Vec::new(),
        })
    }
}

fn check(text: &str, lists: &CheckLists) -> CheckReport {
    check_text(
        lists,
        text,
        Instant::now() + Duration::from_secs(60),
        &CheckLimits::default(),
    )
}

fn check_default(text: &str) -> CheckReport {
    check(text, &Data::default().load())
}

/// The item whose shown host is `host`.
fn item<'a>(report: &'a CheckReport, host: &str) -> &'a ItemReport {
    report
        .items
        .iter()
        .find(|i| i.host_unicode.as_deref() == Some(host))
        .unwrap_or_else(|| panic!("no item for {host} in {report:#?}"))
}

fn has(item: &ItemReport, code: SignalCode) -> bool {
    item.signals.iter().any(|s| s.code == code)
}

fn part(item: &ItemReport, code: SignalCode) -> &str {
    &item
        .signals
        .iter()
        .find(|s| s.code == code)
        .unwrap_or_else(|| panic!("no {code:?} in {item:?}"))
        .part
}

/// The message codes of every item.
fn message_codes(report: &CheckReport) -> Vec<(String, SignalCode)> {
    report
        .items
        .iter()
        .flat_map(|i| {
            i.signals
                .iter()
                .filter(|s| MESSAGE_CODES.contains(&s.code))
                .map(|s| (i.text.clone(), s.code))
        })
        .collect()
}

/// The golden template with `{marca}` and `{parecido}` filled.
fn golden(marca: &str, parecido: &str) -> String {
    SMS_GOLDEN
        .replace("{marca}", marca)
        .replace("{parecido}", parecido)
}

/// The look-alike of a token: its first letter written three times (`paquetix` ⇒ `pppaquetix`).
fn lookalike(token: &str) -> String {
    let first = token.chars().next().expect("a token");
    format!("{first}{first}{token}")
}

/// The look-alike of the middle: the letter at `len / 2` (from 0) written three times.
fn lookalike_middle(token: &str) -> String {
    let (head, tail) = token.split_at(token.len() / 2);
    let mid = tail.chars().next().expect("a middle letter");
    format!("{head}{mid}{mid}{tail}")
}

// --- spans and folding -----------------------------------------------------------------------

#[test]
fn item_spans_cover_every_link_domain_and_email() {
    let limits = CheckLimits::default();
    let psl = psl();
    let mut text = String::from("Paquetix dice: ");
    for i in 0..25 {
        text.push_str(&format!("https://l{i}.test/x?y=Paquetix y "));
    }
    text.push_str(
        "visita tienda.paquetix.es o escribe a soporte.Paquetix@correo.test. Fin Paquetix",
    );
    let spans = item_spans(&text, Some(&psl), &limits);
    // In order and without overlapping.
    assert!(
        spans.windows(2).all(|w| w[0].end <= w[1].start),
        "{spans:?}"
    );
    let covered = |needle: &str| {
        let at = text.find(needle).unwrap_or_else(|| panic!("{needle}"));
        spans
            .iter()
            .any(|s| s.start <= at && at + needle.len() <= s.end)
    };
    // Every link, past the 20 items a check keeps too.
    assert!(extract(&text, Some(&psl), &limits).more > 0);
    for i in 0..25 {
        assert!(
            covered(&format!("https://l{i}.test/x?y=Paquetix")),
            "link {i}"
        );
    }
    assert!(covered("tienda.paquetix.es"));
    assert!(covered("soporte.Paquetix@correo.test"));
    // The words of the message are not in any span.
    for word in ["Paquetix dice", "Fin Paquetix", "visita", "escribe"] {
        assert!(!covered(word), "{word}");
    }
    // Without a PSL bare domains are not searched; links and e-mails still are.
    let spans = item_spans(&text, None, &limits);
    assert!(spans.iter().all(|s| text.get(s.clone()).is_some()));
    assert!(!spans.is_empty());
}

#[test]
fn fold_for_match_strips_case_accents_and_zero_width() {
    for s in [
        "\u{FF30}\u{FF21}\u{FF31}\u{FF35}\u{FF25}\u{FF34}\u{FF29}\u{FF38}",
        "Páquetix",
        "Paque\u{200B}tix",
        "PAQUETIX",
        "Pa\u{301}quetix",
    ] {
        assert_eq!(fold_for_match(s), fold_for_match("paquetix"), "{s:?}");
    }
}

// --- brand_named_elsewhere --------------------------------------------------------------------

#[test]
fn brand_named_in_sender_line_with_foreign_link() {
    let report = check_default("Paquetix\nSu envio esta en https://otro.test/x");
    let i = item(&report, "otro.test");
    assert!(has(i, SignalCode::BrandNamedElsewhere), "{i:?}");
    assert_eq!(part(i, SignalCode::BrandNamedElsewhere), "Paquetix");
    assert_eq!(report.level, Level::Caution);
    // The name as written, with its own capitals and accents.
    let report = check_default("  PÁQUETIX  \n\nSu envio esta en https://otro.test/x");
    assert_eq!(
        part(item(&report, "otro.test"), SignalCode::BrandNamedElsewhere),
        "PÁQUETIX"
    );
}

#[test]
fn brand_named_before_colon_with_foreign_link() {
    let report = check_default("Aviso de Paquetix: su envio https://otro.test/x");
    let i = item(&report, "otro.test");
    assert_eq!(part(i, SignalCode::BrandNamedElsewhere), "Paquetix");
    // More than four words before the colon: not the sender position.
    let report = check_default("Hoy te cuento que en Paquetix: nada https://otro.test/x");
    assert!(message_codes(&report).is_empty(), "{report:#?}");
    // The colon only counts on the first line.
    let report = check_default("Hola\nPaquetix: su envio https://otro.test/x");
    assert!(message_codes(&report).is_empty(), "{report:#?}");
}

#[test]
fn brand_named_with_shortener_link() {
    for link in [
        "https://corto.test/abc",
        "https://x.alojado.test/abc",
        "https://sitios.test/abc",
    ] {
        let report = check_default(&format!("Tu envio de Paquetix va bien {link}"));
        assert_eq!(
            message_codes(&report),
            [(link.to_string(), SignalCode::BrandNamedElsewhere)],
            "{link}"
        );
    }
}

#[test]
fn article_about_a_brand_with_news_link_is_silent() {
    let report = check_default(
        "Mira este articulo sobre Ejemplo y sus cuentas https://periodico.test/noticia",
    );
    assert!(message_codes(&report).is_empty(), "{report:#?}");
    assert_eq!(report.level, Level::NoMatch);
}

#[test]
fn official_link_of_a_named_brand_is_silent() {
    for text in [
        "Paquetix\nSigue tu envio en https://www.paquetix.test/seguimiento",
        "Paquetix: su envio https://paquetix.test/x",
        "Paquetix\nEntra en paquetix.test",
    ] {
        let report = check_default(text);
        assert!(message_codes(&report).is_empty(), "{text}: {report:#?}");
        assert_eq!(report.level, Level::NoMatch, "{text}");
    }
    // Official of another brand named in the message also counts as official.
    let report = check_default("Paquetix\nPaga en Ejemplo https://ejemplo.test/x");
    assert!(message_codes(&report).is_empty(), "{report:#?}");
    // But not the official domain of a brand that only the link itself names.
    let report = check_default("Paquetix\nPaga en https://ejemplo.test/x");
    assert!(has(
        item(&report, "ejemplo.test"),
        SignalCode::BrandNamedElsewhere
    ));
}

#[test]
fn hosting_host_under_official_domain_is_never_official() {
    let data = Data {
        hosting: kfl(&[
            ("pages.paquetix.test", Suffix),
            ("paginas.paquetix.test", Exact),
        ]),
        ..Data::default()
    };
    let lists = data.load();
    for host in ["x.pages.paquetix.test", "paginas.paquetix.test"] {
        let report = check(&format!("Paquetix\nEntra en https://{host}/a"), &lists);
        assert!(
            has(item(&report, host), SignalCode::BrandNamedElsewhere),
            "{host}: {report:#?}"
        );
    }
}

/// A host of the shortener list under an official domain of a named brand is not official.
#[test]
fn shortener_host_is_never_official() {
    let data = Data {
        shorteners: kfl(&[("ir.paquetix.test", Exact)]),
        ..Data::default()
    };
    let report = check(
        "Paquetix\nEntra en https://ir.paquetix.test/a",
        &data.load(),
    );
    let i = item(&report, "ir.paquetix.test");
    assert!(has(i, SignalCode::BrandNamedElsewhere), "{i:?}");
}

/// A homonym is never «the link goes to the official site» of a named brand.
#[test]
fn homonym_never_makes_a_link_official_of_a_named_brand() {
    let brands = r#"{"version":1,"brands":[{"id":"ejemplo","tokens":["ejemplo"],"domains":["ejemplo.test"],"homonyms":["ejemplo-ciudad.test"],"names_cased":["Ejemplo"]}]}"#;
    let report = check(
        "Ejemplo\nTu cita en https://www.ejemplo-ciudad.test/a",
        &Data::brands(brands).load(),
    );
    let i = item(&report, "www.ejemplo-ciudad.test");
    assert!(has(i, SignalCode::BrandNamedElsewhere), "{i:?}");
    // The homonym still silences the host signal of that brand.
    assert!(!has(i, SignalCode::BrandInDomain), "{i:?}");
}

#[test]
fn names_cased_needs_capital_or_all_caps() {
    for (first, signal) in [
        ("Ejemplo", true),
        ("EJEMPLO", true),
        ("ejemplo", false),
        ("eJEMPLO", false),
    ] {
        let report = check_default(&format!("{first}\nSu cuenta https://otro.test/x"));
        assert_eq!(
            has(item(&report, "otro.test"), SignalCode::BrandNamedElsewhere),
            signal,
            "{first}"
        );
    }
}

/// An all-capitals `names_cased` entry matches only all capitals.
#[test]
fn names_cased_all_capitals_matches_only_all_capitals() {
    let brands = r#"{"version":1,"brands":[{"id":"ejm","tokens":["ejm"],"domains":["ejm.test"],"names_cased":["EJM","Ejemplo Norte"]}]}"#;
    let lists = Data::brands(brands).load();
    for (first, signal) in [
        ("EJM", true),
        ("Ejm", false),
        ("ejm", false),
        ("Ejemplo Norte", true),
        ("Ejemplo norte", true),
        ("EJEMPLO NORTE", true),
        ("ejemplo Norte", false),
    ] {
        let report = check(&format!("{first}: su envio https://otro.test/x"), &lists);
        assert_eq!(
            has(item(&report, "otro.test"), SignalCode::BrandNamedElsewhere),
            signal,
            "{first}"
        );
    }
}

/// A name of 4 letters in `names` matches in any case (here the invented «Ejem»).
#[test]
fn short_name_in_names_matches_in_any_case() {
    let brands = r#"{"version":1,"brands":[{"id":"ejem","tokens":["ejem"],"domains":["ejem.test"],"names":["Ejem"]}]}"#;
    let lists = Data::brands(brands).load();
    for first in ["Ejem", "EJEM", "ejem", "eJeM"] {
        let report = check(&format!("{first}: su paquete https://otro.test/x"), &lists);
        let i = item(&report, "otro.test");
        assert_eq!(part(i, SignalCode::BrandNamedElsewhere), first, "{first}");
    }
}

#[test]
fn name_matches_whole_words_only() {
    for text in [
        "Paquetixs\nSu envio https://otro.test/x",
        "SuperPaquetix\nSu envio https://otro.test/x",
        "Paquetix2\nSu envio https://otro.test/x",
    ] {
        let report = check_default(text);
        assert!(message_codes(&report).is_empty(), "{text}: {report:#?}");
    }
    // Punctuation and a zero-width character are not part of a word.
    for text in [
        "¡Paquetix!: su envio https://otro.test/x",
        "Paque\u{200B}tix\nSu envio https://otro.test/x",
    ] {
        let report = check_default(text);
        assert!(
            has(item(&report, "otro.test"), SignalCode::BrandNamedElsewhere),
            "{text}"
        );
    }
}

#[test]
fn multi_word_name_needs_its_words_in_a_row() {
    let brands = r#"{"version":1,"brands":[{"id":"paquetix","tokens":["paquetix"],"domains":["paquetix.test"],"names":["Paquetix Envios Rapidos"]}]}"#;
    let lists = Data::brands(brands).load();
    let report = check(
        "Paquetix Envíos Rápidos\nSu envio https://otro.test/x",
        &lists,
    );
    assert_eq!(
        part(item(&report, "otro.test"), SignalCode::BrandNamedElsewhere),
        "Paquetix Envíos Rápidos"
    );
    for text in [
        "Paquetix Envios\nSu envio https://otro.test/x",
        "Paquetix y Envios Rapidos\nSu envio https://otro.test/x",
    ] {
        assert!(message_codes(&check(text, &lists)).is_empty(), "{text}");
    }
}

#[test]
fn brand_without_names_is_not_matched_in_text() {
    let brands = r#"{"version":1,"brands":[{"id":"otramarca","tokens":["otramarca"],"domains":["otramarca.test"]}]}"#;
    let report = check(
        "Otramarca\nSu envio https://otro.test/x",
        &Data::brands(brands).load(),
    );
    assert!(message_codes(&report).is_empty(), "{report:#?}");
}

/// A name written inside a link is not a name in the message.
#[test]
fn a_name_inside_a_link_is_not_named() {
    let report = check_default("https://otro.test/Paquetix\nhttps://otro2.test/?q=Paquetix");
    assert!(message_codes(&report).is_empty(), "{report:#?}");
}

#[test]
fn part_is_the_sender_name_or_the_first_one() {
    let report = check_default("Hola, Ejemplo te escribe\nPaquetix: https://corto.test/a");
    // No sender (the first line has no colon): the first name in the text.
    assert_eq!(
        part(item(&report, "corto.test"), SignalCode::BrandNamedElsewhere),
        "Ejemplo"
    );
    let report = check_default("Paquetix: hola, Ejemplo y Paquetix https://corto.test/a");
    assert_eq!(
        part(item(&report, "corto.test"), SignalCode::BrandNamedElsewhere),
        "Paquetix"
    );
    let report = check_default("Aviso de Ejemplo: Paquetix https://corto.test/a");
    assert_eq!(
        part(item(&report, "corto.test"), SignalCode::BrandNamedElsewhere),
        "Ejemplo"
    );
}

// --- brand_in_path ------------------------------------------------------------------------------

#[test]
fn brand_in_path_on_shortener() {
    let report = check_default("https://corto.test/pppaquetix-ejemplo");
    let i = item(&report, "corto.test");
    assert_eq!(part(i, SignalCode::BrandInPath), "pppaquetix");
    assert!(has(i, SignalCode::Shortener));
    // Exact, any piece between `/` and `.`, in any ASCII case; also on hosting and user content.
    for link in [
        "https://corto.test/a/Paquetix",
        "https://corto.test/a.paquetix.b",
        "https://x.alojado.test/paquetix/",
        "https://sitios.test/u/PAQUETIX-pago",
    ] {
        let report = check_default(link);
        assert!(
            has(&report.items[0], SignalCode::BrandInPath),
            "{link}: {report:#?}"
        );
    }
    // Never in the query or the fragment.
    for link in [
        "https://corto.test/a?paquetix",
        "https://corto.test/a#paquetix",
    ] {
        let report = check_default(link);
        assert!(!has(&report.items[0], SignalCode::BrandInPath), "{link}");
    }
}

#[test]
fn brand_in_path_after_skeleton() {
    // The skeleton of `m` is `rn`, and `í` folds to `i`.
    for (link, piece) in [
        ("https://corto.test/ejernplo", "ejernplo"),
        ("https://corto.test/x/paquet\u{ed}x", "paquet\u{ed}x"),
    ] {
        let report = check_default(link);
        assert_eq!(part(&report.items[0], SignalCode::BrandInPath), piece);
    }
}

#[test]
fn brand_in_path_with_repeated_letters() {
    for piece in ["pppaquetix", "paqueeetix", "ppaaqquueettiixx", "eejjemmplo"] {
        let report = check_default(&format!("https://corto.test/{piece}"));
        assert_eq!(part(&report.items[0], SignalCode::BrandInPath), piece);
    }
    for piece in ["paquetixs", "paquetis", "paquet", "ejemplos"] {
        let report = check_default(&format!("https://corto.test/{piece}"));
        assert!(!has(&report.items[0], SignalCode::BrandInPath), "{piece}");
    }
}

/// A name written with `%XX` (up to three times over) or with characters that do not show is read
/// as it shows, and the part has none of them.
#[test]
fn brand_in_path_reads_escapes_and_invisible_characters() {
    for (path, piece) in [
        ("%70aquetix", "paquetix"),
        ("%2570aquetix", "paquetix"),
        ("%252570aquetix", "paquetix"),
        ("paque%E2%80%8Btix", "paquetix"),
        ("paque\u{200B}tix", "paquetix"),
        ("paque%25E2%2580%258Btix", "paquetix"),
        ("%E2%80%AEpaquetix", "paquetix"),
        ("paque%00tix%0A", "paquetix"),
        ("pa%71uet%C3%ADx", "paquet\u{ed}x"),
        ("%70ppaquetix-pago", "pppaquetix"),
        ("x%2Fpaquetix%2Dpago", "paquetix"),
        ("%FF/%70aquetix", "paquetix"),
        ("PAQUE%74IX", "PAQUEtIX"),
    ] {
        let report = check_default(&format!("https://corto.test/{path}"));
        assert_eq!(
            part(&report.items[0], SignalCode::BrandInPath),
            piece,
            "{path}"
        );
    }
    for path in [
        "%25252570aquetix",
        "%70aquetix%FF",
        "paque%20tix",
        "%7aquetix",
        "paquetix%",
        "a?%70aquetix",
        "%E2%80%8B",
    ] {
        let report = check_default(&format!("https://corto.test/{path}"));
        assert!(!has(&report.items[0], SignalCode::BrandInPath), "{path}");
    }
    // Only a reason more, never on another host.
    let report = check_default("https://periodico.test/%70aquetix");
    assert!(message_codes(&report).is_empty(), "{report:#?}");
}

/// A 3-character token matches a path part only exactly.
#[test]
fn brand_in_path_three_letter_token_is_exact_only() {
    let brands = r#"{"version":1,"brands":[{"id":"ejm","tokens":["ejm"],"domains":["ejm.test"]}]}"#;
    let lists = Data::brands(brands).load();
    for piece in ["ejm", "EJM", "ejm-pago", "a.ejm"] {
        let report = check(&format!("https://corto.test/{piece}"), &lists);
        assert!(has(&report.items[0], SignalCode::BrandInPath), "{piece}");
    }
    for piece in ["eejm", "ejjm", "ejmm", "ejrn", "\u{435}jm", "ejmx"] {
        let report = check(&format!("https://corto.test/{piece}"), &lists);
        assert!(!has(&report.items[0], SignalCode::BrandInPath), "{piece}");
    }
}

#[test]
fn brand_in_path_never_on_other_hosts() {
    for link in [
        "https://periodico.test/paquetix",
        "https://paquetix.test/paquetix",
        "https://alojado.test/paquetix",
    ] {
        let report = check_default(link);
        assert!(message_codes(&report).is_empty(), "{link}: {report:#?}");
    }
}

// --- where they run and what they never do ------------------------------------------------------

#[test]
fn email_item_gets_no_message_signal() {
    let report = check_default("Paquetix\nEscribe a soporte@otro.test o a soporte@corto.test");
    assert_eq!(report.items.len(), 2, "{report:#?}");
    assert!(report.items.iter().all(|i| i.source == ItemSource::Email));
    assert!(message_codes(&report).is_empty(), "{report:#?}");
}

#[test]
fn domain_item_gets_message_signals() {
    let report = check_default("Paquetix\nEntra en otro.test");
    let i = item(&report, "otro.test");
    assert_eq!(i.source, ItemSource::Domain);
    assert!(has(i, SignalCode::BrandNamedElsewhere));
}

#[test]
fn missing_brands_is_an_issue_never_silence() {
    for why in [MissingWhy::NotGiven, MissingWhy::Unreadable] {
        let lists = Data::default().without(ListSlot::Brands, why).load();
        let report = check(&golden("Paquetix", "pppaquetix"), &lists);
        // No brand signal; the ask needs no brand, and with no brand known no host is official
        // of one: it is shown (never silence).
        assert_eq!(
            message_codes(&report),
            [(
                "https://corto.test/pppaquetix-ejemplo".to_string(),
                SignalCode::AsksAction
            )]
        );
        let i = item(&report, "corto.test");
        assert!(
            i.issues
                .contains(&IssueCode::missing(ListSlot::Brands, why).expect("an issue"))
        );
        assert_ne!(report.level, Level::NoMatch);
    }
    // And a missing shortener list is named, never read as «not a shortener».
    let lists = Data::default()
        .without(ListSlot::Shorteners, MissingWhy::NotGiven)
        .load();
    let report = check("Tu envio de Paquetix https://corto.test/pppaquetix", &lists);
    let i = item(&report, "corto.test");
    assert!(
        i.issues
            .contains(&IssueCode::ListMissing(ListSlot::Shorteners))
    );
    assert_ne!(report.level, Level::NoMatch);
}

#[test]
fn message_signals_are_caution_never_danger() {
    for code in MESSAGE_CODES {
        assert_eq!(code.severity(), Severity::Caution, "{code:?}");
    }
    assert_eq!(
        SignalCode::BrandNamedElsewhere.code(),
        "brand_named_elsewhere"
    );
    assert_eq!(SignalCode::BrandInPath.code(), "brand_in_path");
    assert_eq!(SignalCode::AsksAction.code(), "asks_action");
    let only: Vec<Signal> = MESSAGE_CODES.iter().map(|&c| Signal::new(c, "x")).collect();
    assert_eq!(level_of(&only, &[], 1), Level::Caution);
    let report = check_default(&golden("Paquetix", "pppaquetix"));
    assert_eq!(report.level, Level::Caution);
}

#[test]
fn message_analyzers_only_append() {
    let lists = Data::default().load();
    let text = golden("Paquetix", "pppaquetix");
    let report = check(&text, &lists);
    let link = "https://corto.test/pppaquetix-ejemplo";
    let before = analyze(
        &CheckedItem::new(
            parse_url(link, &CheckLimits::default()).expect("url"),
            &lists,
        ),
        &lists,
    );
    let i = item(&report, "corto.test");
    assert!(i.signals.len() > before.signals.len());
    assert_eq!(i.signals[..before.signals.len()], before.signals[..]);
    assert_eq!(i.issues, before.issues);

    // Directly: what is in `out` before stays as it was, in its order.
    let limits = CheckLimits::default();
    let msg = message_context(&text, &lists, &limits);
    let checked = CheckedItem::new(parse_url(link, &limits).expect("url"), &lists);
    let mut out = Findings::default();
    out.signal(SignalCode::Http, "uno");
    out.issue(IssueCode::TimeLimit);
    let first = out.clone();
    assert_eq!(message_analyzers().len(), 3);
    for a in message_analyzers() {
        a.analyze(&msg, &checked, &lists, &mut out);
    }
    assert_eq!(out.signals[..1], first.signals[..]);
    assert_eq!(out.issues[..1], first.issues[..]);
    let codes: Vec<SignalCode> = out.signals[1..].iter().map(|s| s.code).collect();
    assert_eq!(codes, MESSAGE_CODES);
    let ids: Vec<&str> = message_analyzers().iter().map(|a| a.id()).collect();
    assert_eq!(
        ids,
        ["brand_named_elsewhere", "brand_in_path", "asks_action"]
    );
}

#[test]
fn at_most_one_signal_of_each_code_per_item() {
    let report = check_default(
        "Paquetix: Ejemplo, Paquetix y Ejemplo. Su paquete retenido, su envio retenido. https://corto.test/pppaquetix/ejemplo/paquetix-ejemplo",
    );
    let i = item(&report, "corto.test");
    for code in MESSAGE_CODES {
        assert_eq!(
            i.signals.iter().filter(|s| s.code == code).count(),
            1,
            "{code:?}"
        );
    }
}

#[test]
fn qr_content_gets_no_message_signal() {
    let lists = Data::default().load();
    let report = korin_core::check::check_qr(
        &lists,
        &golden("Paquetix", "pppaquetix"),
        Instant::now() + Duration::from_secs(60),
        &CheckLimits::default(),
    )
    .expect("fits");
    assert!(message_codes(&report).is_empty(), "{report:#?}");
}

// --- the golden test ----------------------------------------------------

#[test]
fn sms_golden_template_is_the_owners_wording() {
    assert_eq!(SMS_GOLDEN.lines().count(), 2);
    assert!(SMS_GOLDEN.ends_with('\n'));
    assert_eq!(SMS_GOLDEN.lines().next(), Some("{marca}"));
    assert!(SMS_GOLDEN.contains("https://corto.test/{parecido}-ejemplo"));
}

#[test]
fn sms_golden_is_caution_with_brand_and_path() {
    let report = check_default(&golden("Paquetix", &lookalike("paquetix")));
    assert_eq!(report.level, Level::Caution);
    let i = item(&report, "corto.test");
    assert!(has(i, SignalCode::Shortener));
    assert_eq!(part(i, SignalCode::BrandNamedElsewhere), "Paquetix");
    assert_eq!(part(i, SignalCode::BrandInPath), "pppaquetix");
    assert_eq!(part(i, SignalCode::AsksAction), "delivery");
}

#[test]
fn sms_golden_middle_letter_repeated_gives_brand_in_path() {
    let parecido = lookalike_middle("paquetix");
    assert_eq!(parecido, "paqueeetix");
    let report = check_default(&golden("Paquetix", &parecido));
    assert_eq!(report.level, Level::Caution);
    let i = item(&report, "corto.test");
    assert_eq!(part(i, SignalCode::BrandInPath), "paqueeetix");
    assert!(has(i, SignalCode::BrandNamedElsewhere));
}

#[test]
fn sms_golden_without_the_shortener_in_lists_is_still_caution() {
    let data = Data {
        shorteners: kfl(&[("bit.ly", Exact)]),
        ..Data::default()
    };
    let report = check(&golden("Paquetix", &lookalike("paquetix")), &data.load());
    assert_eq!(report.level, Level::Caution);
    let i = item(&report, "corto.test");
    assert_eq!(part(i, SignalCode::BrandNamedElsewhere), "Paquetix");
    assert!(!has(i, SignalCode::Shortener));
}

/// The real `marcas.json`, 64 KiB of names and links: the whole check stays fast.
/// Run in CI with `cargo test --release -- --ignored`.
#[test]
#[ignore = "timing test: run in release"]
fn message_of_64_kib_with_real_brands_runs_under_200_ms() {
    let real = include_str!("../../../../data/marcas.json");
    let brands = korin_core::check::parse_brands(real).expect("data/marcas.json");
    let names: Vec<&str> = brands
        .iter()
        .flat_map(|b| b.names.iter().chain(&b.names_cased))
        .map(String::as_str)
        .collect();
    assert!(names.len() >= 40);
    let limits = CheckLimits::default();
    let mut text = String::new();
    let mut i = 0usize;
    while text.len() < limits.text_bytes - 256 {
        let name = names[i % names.len()];
        let piece = match i % 4 {
            0 => format!("{name}: su paquete https://corto.test/{i}{name} "),
            1 => format!("Banco de {name} y {name} Norte ejemplo{i}.test "),
            2 => format!("incidencia con su cuenta de {name}. "),
            _ => format!("{name} {name} {name} {name} "),
        };
        text.push_str(&piece);
        i += 1;
    }
    assert!(text.len() <= limits.text_bytes);
    let lists = Data::brands(real).load();
    let start = Instant::now();
    let report = check(&text, &lists);
    let took = start.elapsed();
    assert!(!report.items.is_empty());
    assert!(took < Duration::from_millis(200), "{took:?}");

    // Names with many readings: marks, and tabs and line breaks inside them. With few brands: with
    // all of them, most of the time of these texts is the search for their names.
    let lists = Data::default().load();
    for piece in [
        "http:\n",
        "a.test\n@",
        "a\t.test\t",
        "\u{AD}\n",
        "%2E\n",
        "%2E",
        "a%70.",
        "\u{E0100}",
        "\u{2122}.",
        "a\u{2122}\u{1F449}",
        "%70hish.test\u{4E2D}",
        "https:%70.test\u{2122}.",
        "\u{436}a.test\n",
    ] {
        let text = format!("https://{}.test/x", piece.repeat(65_000 / piece.len()));
        let start = Instant::now();
        let report = check(&text, &lists);
        let took = start.elapsed();
        assert!(!report.items.is_empty(), "{piece:?}");
        assert!(took < Duration::from_millis(200), "{took:?} for {piece:?}");
    }

    // A sentence full of premium-rate numbers, with and without what is looked for around them.
    for piece in [
        "806112233, ",
        "806112233 min ",
        "numero 806112233, llame al ",
        "contacto 806112233, en ",
        "pedidos en el 806112233 ",
        "me llama en el telefono numero 806112233, ",
        "telefono a b c d 806112233, ",
        "atencion ",
    ] {
        let text = piece.repeat(limits.text_bytes / piece.len());
        let start = Instant::now();
        check(&text, &lists);
        let took = start.elapsed();
        assert!(took < Duration::from_millis(200), "{took:?} for {piece:?}");
    }

    // Sixteen links full of what may be an address inside them, as they are and with a text after them.
    for piece in [
        "/",
        "=",
        "=%",
        "/https://",
        "=https%3A%2F%2F",
        "=%2568",
        "=//b.test/",
        "=//b.es&",
        "/https://b.es",
        "/%2F%2F",
        "h",
        "h%",
        "https://%",
        "%68",
        "%2568",
        "%",
        "%25",
        "%2525252525",
        "https:",
        "https:%2F",
        "https:%",
        "=//a@%2%",
        "https%3A%2F%2Fa.test%20",
        "https%3A%2F%2Fb.es%20",
        "+",
        "%20",
        "%2B",
        "+%2B",
        "%0A",
        "%09",
        "%00",
        "%2520",
        "%252B",
        "%25252B",
        "%252520",
        "%2525252520",
        "=%20",
        "=http:%20",
        "%E2%80%8B",
    ] {
        for after in ["", "中hola"] {
            let all = piece.repeat((4_000 - after.len()) / piece.len());
            let links = (10..26).map(|n| format!("https://a.test/{n}?u={all}{after} "));
            let text: String = links.collect();
            assert!(text.len() <= limits.text_bytes);
            let start = Instant::now();
            let report = check(&text, &lists);
            let took = start.elapsed();
            assert!(!report.items.is_empty(), "{piece:?}");
            assert!(
                took < Duration::from_millis(200),
                "{took:?} for {piece:?} and {after:?}"
            );
        }
    }

    // Two that take longer, far from what the app waits for.
    for piece in ["\u{F1}https:%25@", "%http%3A%40"] {
        let all = piece.repeat(4_000 / piece.len());
        let links = (10..26).map(|n| format!("https://a.test/{n}?u={all} "));
        let text: String = links.collect();
        assert!(text.len() <= limits.text_bytes);
        let start = Instant::now();
        let report = check(&text, &lists);
        let took = start.elapsed();
        assert!(!report.items.is_empty(), "{piece:?}");
        assert!(took < Duration::from_millis(500), "{took:?} for {piece:?}");
    }
}

/// The committed seeds of the `check_message` fuzz target (`core/fuzz/seeds/check_message`):
/// `brands` is a `marcas.json` with a 3-letter token, a NUL and a message that gives both signals;
/// `golden` is the template filled for the target's own invented brands.
#[test]
fn fuzz_seeds_load_and_give_the_signals() {
    let seed = include_str!("../../../fuzz/seeds/check_message/brands");
    let (json, text) = seed.split_once('\0').expect("a NUL");
    let lists = Data::brands(json).load();
    let report = check(text, &lists);
    let i = item(&report, "corto.test");
    assert_eq!(part(i, SignalCode::BrandNamedElsewhere), "EJM");
    assert_eq!(part(i, SignalCode::BrandInPath), "ejm");
    let seed_golden = include_str!("../../../fuzz/seeds/check_message/golden");
    let filled = golden("Paquetix", "pppaquetix");
    assert!(seed_golden.starts_with(filled.trim_end()), "{seed_golden}");
    assert!(seed_golden.contains("https://corto.test/pppaquetix-ejemplo"));
}

/// An item on an official domain of a brand names it, with the item as written as the
/// part; it is in the sender position as the whole text before the first `:` or the whole first
/// line, never as one word among others.
#[test]
fn official_domain_as_sender_names_the_brand() {
    let lists = Data::default().load();
    for text in [
        "paquetix.test: su envio sale hoy, paga en https://otra.test/pago",
        "paquetix.test\nSu envio sale hoy, paga en https://otra.test/pago",
        "  paquetix.test.\nSu envio sale hoy, paga en https://otra.test/pago",
        "www.paquetix.test: su envio sale hoy, paga en https://otra.test/pago",
    ] {
        let report = check(text, &lists);
        let shown = text
            .trim_start()
            .split([':', '\n'])
            .next()
            .unwrap_or_default();
        let shown = shown.trim_end_matches('.');
        assert_eq!(
            part(item(&report, "otra.test"), SignalCode::BrandNamedElsewhere),
            shown,
            "{text}"
        );
        let msg = message_context(text, &lists, &CheckLimits::default());
        assert!(msg.has_sender(), "{text}");
        assert_eq!(msg.named_brands(), [0], "{text}");
        // The official item itself gets nothing.
        let official = report
            .items
            .iter()
            .find(|i| i.text.contains("paquetix.test"))
            .expect("the official item");
        assert!(
            message_codes(&report)
                .iter()
                .all(|(t, _)| *t != official.text)
        );
    }
    for text in [
        "Info de paquetix.test: paga en https://otra.test/pago",
        "Hola\npaquetix.test: paga en https://otra.test/pago",
        "paquetix.test y mas: paga en https://otra.test/pago",
    ] {
        let report = check(text, &lists);
        assert!(message_codes(&report).is_empty(), "{text}: {report:#?}");
        let msg = message_context(text, &lists, &CheckLimits::default());
        assert!(!msg.has_sender(), "{text}");
        assert_eq!(msg.named_brands(), [0], "{text}");
        assert_eq!(msg.part(), Some("paquetix.test"), "{text}");
    }
}

/// An official domain named anywhere in the text, beside a shortener link.
#[test]
fn official_domain_beside_a_shortener_link_names_the_brand() {
    let report = check_default("Entra en paquetix.test o pulsa https://corto.test/abc");
    let i = item(&report, "corto.test");
    assert_eq!(part(i, SignalCode::BrandNamedElsewhere), "paquetix.test");
    assert!(!has(i, SignalCode::BrandInPath));
    let report =
        check_default("Entra en https://paquetix.test/envios o pulsa https://corto.test/abc");
    assert_eq!(
        part(item(&report, "corto.test"), SignalCode::BrandNamedElsewhere),
        "https://paquetix.test/envios"
    );
    // Without it, nothing names a brand.
    let report = check_default("Entra o pulsa https://corto.test/abc");
    assert!(message_codes(&report).is_empty(), "{report:#?}");
    // A shortener or hosting host is never official, so it names nothing.
    let brands = r#"{"version":1,"brands":[{"id":"paquetix","tokens":["paquetix"],"domains":["paquetix.test","corto.test"],"names":["Paquetix"]}]}"#;
    let lists = Data::brands(brands).load();
    let report = check("corto.test: pulsa https://corto.test/abc", &lists);
    assert!(message_codes(&report).is_empty(), "{report:#?}");
    assert!(
        message_context("corto.test: pulsa", &lists, &CheckLimits::default())
            .named_brands()
            .is_empty()
    );
}

/// Official items alone add no signal: each is official of the brand it names.
#[test]
fn only_official_items_give_nothing() {
    for text in [
        "paquetix.test: su envio https://paquetix.test/s/1 y https://www.paquetix.test/x",
        "Paquetix: mira paquetix.test",
        "ejemplo.test\nTu cita en https://ejemplo.test/citas",
        "paquetix.test: hola",
        "Hola https://ejemplo.test/x",
    ] {
        let report = check_default(text);
        assert!(message_codes(&report).is_empty(), "{text}: {report:#?}");
        assert_ne!(report.level, Level::Caution, "{text}");
    }
}

/// A homonym never names its brand, as sender or beside a shortener link.
#[test]
fn homonym_domain_never_names_the_brand() {
    let brands = r#"{"version":1,"brands":[{"id":"ejemplo","tokens":["ejemplo"],"domains":["ejemplo.test"],"homonyms":["ejemplo-ciudad.test"],"names_cased":["Ejemplo"]}]}"#;
    let lists = Data::brands(brands).load();
    for text in [
        "ejemplo-ciudad.test: aviso de lluvias https://otra.test/avisos",
        "www.ejemplo-ciudad.test\nAviso de lluvias https://otra.test/avisos",
        "Fiestas en ejemplo-ciudad.test, programa en https://corto.test/fiestas",
    ] {
        let report = check(text, &lists);
        assert!(message_codes(&report).is_empty(), "{text}: {report:#?}");
        let msg = message_context(text, &lists, &CheckLimits::default());
        assert!(msg.named_brands().is_empty(), "{text}");
        assert_eq!(msg.part(), None, "{text}");
    }
    // The official domain of the same brand still names it.
    let report = check(
        "ejemplo.test: aviso de lluvias https://otra.test/avisos",
        &lists,
    );
    assert!(has(
        item(&report, "otra.test"),
        SignalCode::BrandNamedElsewhere
    ));
}

/// A `names_cased` name is in the sender position only as the whole text before the
/// colon or the whole first line; a `names` name keeps the rule of at most four words.
#[test]
fn cased_name_is_sender_only_as_the_whole_prefix() {
    let lists = Data::default().load();
    for (text, sender) in [
        ("Ejemplo: su cita https://otra.test/x", true),
        ("  Ejemplo : su cita https://otra.test/x", true),
        ("EJEMPLO: su cita https://otra.test/x", true),
        ("Ejemplo\nsu cita https://otra.test/x", true),
        ("Ejemplo electronico: su cita https://otra.test/x", false),
        ("Ejemplos y Ejemplo: su cita https://otra.test/x", false),
        ("Aviso de Ejemplo: su cita https://otra.test/x", false),
        ("Aviso de Paquetix: su envio https://otra.test/x", true),
        (
            "Paquetix envios urgentes: su envio https://otra.test/x",
            true,
        ),
        (
            "Aviso urgente de envios Paquetix: su envio https://otra.test/x",
            false,
        ),
    ] {
        let msg = message_context(text, &lists, &CheckLimits::default());
        assert_eq!(msg.has_sender(), sender, "{text}");
        let report = check(text, &lists);
        assert_eq!(
            has(item(&report, "otra.test"), SignalCode::BrandNamedElsewhere),
            sender,
            "{text}"
        );
    }
}

// --- Round 1 of the review ------------------------------------------------------

/// The bidirectional controls, which the message matcher skips and `extract` does not.
const BIDI_CONTROLS: [char; 12] = [
    '\u{200E}', '\u{200F}', '\u{061C}', '\u{202A}', '\u{202B}', '\u{202C}', '\u{202D}', '\u{202E}',
    '\u{2066}', '\u{2067}', '\u{2068}', '\u{2069}',
];

/// `text` has a sender for the message matcher, and the link to `otra.test` gets
/// `brand_named_elsewhere`.
fn assert_sender(text: &str, sender: bool) {
    let lists = Data::default().load();
    let msg = message_context(text, &lists, &CheckLimits::default());
    assert_eq!(msg.has_sender(), sender, "{text:?}: {msg:?}");
    let report = check(text, &lists);
    assert_eq!(
        has(item(&report, "otra.test"), SignalCode::BrandNamedElsewhere),
        sender,
        "{text:?}"
    );
}

/// Review I-1 (probe RS1): a BOM or a zero-width character around the sender line.
#[test]
fn sender_line_with_leading_bom_or_zero_width_is_still_sender() {
    for text in [
        "\u{FEFF}Paquetix\nSu paquete no pudo entregarse. Actualice: https://otra.test/d",
        "\u{200B}Paquetix\nSu paquete no pudo entregarse. Actualice: https://otra.test/d",
        "\u{FEFF} \u{200B}Paquetix\u{200B}\nSu paquete no pudo entregarse: https://otra.test/d",
        "\u{FEFF}Ejemplo: su cita https://otra.test/d",
        "\u{200B}\n\u{FEFF}Paquetix\nSu paquete https://otra.test/d",
    ] {
        assert_sender(text, true);
    }
    let msg = message_context(
        "\u{FEFF}Paquetix\u{200B}\nSu paquete https://otra.test/d",
        &Data::default().load(),
        &CheckLimits::default(),
    );
    assert_eq!(msg.part(), Some("Paquetix"));
}

/// Probe RS3: each bidirectional control inside a name, before it or after it.
#[test]
fn bidi_controls_never_hide_a_name() {
    for c in BIDI_CONTROLS {
        for text in [
            format!("Paque{c}tix: su paquete no pudo entregarse. https://otra.test/d"),
            format!("{c}Paquetix{c}\nSu paquete no pudo entregarse. https://otra.test/d"),
            format!("Ejem{c}plo: su cita https://otra.test/d"),
        ] {
            assert_sender(&text, true);
        }
        assert_eq!(
            fold_for_match(&format!("Paque{c}tix")),
            fold_for_match("paquetix"),
            "{c:?}"
        );
    }
}

/// `extract` still ends a host at a bidirectional control (UTS-46 disallows them), while
/// it still ignores a zero-width character.
#[test]
fn extract_still_ends_a_host_at_a_bidi_control() {
    let limits = CheckLimits::default();
    let psl = psl();
    for c in BIDI_CONTROLS {
        let text = format!("entra en https://paque{c}tix.test/a o paque{c}tix.test");
        let got = extract(&text, Some(&psl), &limits);
        assert!(
            got.items.iter().all(|i| !i.text.contains("paquetix")),
            "{c:?}: {:?}",
            got.items
        );
    }
    let got = extract("entra en paque\u{200B}tix.test", Some(&psl), &limits);
    assert!(
        got.items.iter().any(|i| i.text.contains("tix.test")),
        "{:?}",
        got.items
    );
}

/// The whole first line: the name alone, with or without a final `.`, `!` or `:`.
#[test]
fn sender_form_whole_line() {
    for text in [
        "Paquetix\nSu envio https://otra.test/x",
        "Paquetix.\nSu envio https://otra.test/x",
        "Paquetix!\nSu envio https://otra.test/x",
        "Paquetix:\nSu envio https://otra.test/x",
        "Ejemplo.\nSu cita https://otra.test/x",
    ] {
        assert_sender(text, true);
    }
}

#[test]
fn sender_form_whole_line_refusals() {
    for text in [
        "Paquetix envios\nSu envio https://otra.test/x",
        "Paquetix?\nSu envio https://otra.test/x",
        "Paquetix..\nSu envio https://otra.test/x",
        "Hola\nPaquetix\nSu envio https://otra.test/x",
    ] {
        assert_sender(text, false);
    }
}

/// In brackets at the very start.
#[test]
fn sender_form_in_brackets() {
    for text in [
        "[Paquetix] Su envio sale hoy https://otra.test/x",
        "(Paquetix) Su envio sale hoy https://otra.test/x",
        "( Ejemplo ) Su cita https://otra.test/x",
    ] {
        assert_sender(text, true);
    }
}

#[test]
fn sender_form_in_brackets_refusals() {
    for text in [
        "Hola [Paquetix] su envio sale hoy https://otra.test/x",
        "[Paquetix envios] Su envio sale hoy https://otra.test/x",
        "[Paquetix) Su envio sale hoy https://otra.test/x",
        "{Paquetix} Su envio sale hoy https://otra.test/x",
    ] {
        assert_sender(text, false);
    }
}

/// A name followed by a spaced dash is not a sender form (a shared headline is
/// ordinary).
#[test]
fn spaced_dash_is_not_a_sender_form() {
    for text in [
        "Paquetix - nueva tarifa de envio. Consulte https://otra.test/x",
        "Paquetix \u{2013} su envio https://otra.test/x",
        "Paquetix  \u{2014}  su envio https://otra.test/x",
        "Ejemplo - Norte: horarios de la linea https://otra.test/x",
        "Paquetix-envios su paquete https://otra.test/x",
        "Hola Paquetix - su paquete https://otra.test/x",
    ] {
        assert_sender(text, false);
    }
}

/// Before the colon: at most four words; a `names` name opens the line or follows only
/// lead-in words; a `names_cased` name is the whole text before it.
#[test]
fn sender_form_before_a_colon() {
    for text in [
        "Paquetix: su envio https://otra.test/x",
        "Aviso de Paquetix: su envio https://otra.test/x",
        "Paquetix informa: su envio https://otra.test/x",
        "Información del Paquetix: su envio https://otra.test/x",
        "ALERTA Paquetix: su envio https://otra.test/x",
        "¡Paquetix!: su envio https://otra.test/x",
        "Ejemplo: su cita https://otra.test/x",
    ] {
        assert_sender(text, true);
    }
}

#[test]
fn sender_form_before_a_colon_refusals() {
    for text in [
        // RL1: a shop naming its courier.
        "Tu pedido con Paquetix: llegara manana https://otra.test/x",
        "Paquetix envia hoy tu paquete: llega manana https://otra.test/x",
        "Aviso de envios de Paquetix: su envio https://otra.test/x",
        "Aviso de Ejemplo: su cita https://otra.test/x",
        "Ejemplo informa: su cita https://otra.test/x",
        "Su envio: Paquetix lo tiene https://otra.test/x",
    ] {
        assert_sender(text, false);
    }
}

/// Review m-1: the words of a name never cross a masked link, so `part` never holds one.
#[test]
fn multi_word_name_never_crosses_a_masked_link() {
    let brands = r#"{"version":1,"brands":[{"id":"paquex","tokens":["paquex"],"domains":["paquex.test"],"names":["Banco Paquex"]}]}"#;
    let lists = Data::brands(brands).load();
    let limits = CheckLimits::default();
    let msg = message_context(
        "Banco https://x.test/aaaa Paquex: hola https://otra.test/y",
        &lists,
        &limits,
    );
    assert!(msg.named_brands().is_empty(), "{msg:?}");
    assert_eq!(msg.part(), None);
    let msg = message_context(
        "Banco paquex.test Paquex: hola https://otra.test/y",
        &lists,
        &limits,
    );
    assert_eq!(msg.named_brands(), [0]);
    assert_eq!(msg.part(), Some("paquex.test"));
    let msg = message_context("Banco Paquex: hola https://otra.test/y", &lists, &limits);
    assert_eq!(msg.part(), Some("Banco Paquex"));
}

/// Review m-6: an e-mail's range covers its whole local part, also when the local part starts
/// before earlier ranges.
#[test]
fn email_span_covers_its_whole_local_part() {
    let psl = psl();
    let limits = CheckLimits::default();
    let text = "Paquetix+a.test+b@c.test";
    let spans = item_spans(text, Some(&psl), &limits);
    assert_eq!((spans.len(), spans.first()), (1, Some(&(0..text.len()))));
    let text = "hola x.test+y.test+b@c.test y";
    let spans = item_spans(text, Some(&psl), &limits);
    assert_eq!((spans.len(), spans.first()), (1, Some(&(5..27))));
    let msg = message_context(
        "Paquetix+a.test+b@c.test https://otra.test/y",
        &Data::default().load(),
        &limits,
    );
    assert!(msg.named_brands().is_empty(), "{msg:?}");
}

/// An item's own brand counts as named, for that item's silence, only if the text or
/// another item names it; an official item still names its brand for the other items and never
/// signals itself.
#[test]
fn own_brand_of_an_official_item_counts_only_if_named_elsewhere() {
    // N1 and N2: another brand's sender; the official link of a brand only it names.
    let report = check_default("Paquetix\nPaga en https://ejemplo.test/x");
    assert_eq!(
        part(
            item(&report, "ejemplo.test"),
            SignalCode::BrandNamedElsewhere
        ),
        "Paquetix"
    );
    let report = check_default("Paquetix: https://www.ejemplo.test/redir?u=https://malo.test");
    assert!(has(
        item(&report, "www.ejemplo.test"),
        SignalCode::BrandNamedElsewhere
    ));
    // «<official>: hola» alone, or one official link alone: nothing.
    for text in [
        "ejemplo.test: hola",
        "https://ejemplo.test/x",
        "ejemplo.test\nhola",
    ] {
        let report = check_default(text);
        assert!(message_codes(&report).is_empty(), "{text}: {report:#?}");
        let lists = Data::default().load();
        let msg = message_context(text, &lists, &CheckLimits::default());
        assert_eq!(msg.named_brands(), [1], "{text}");
        assert!(msg.for_item(0).named_brands().is_empty(), "{text}");
    }
    // «<official A>: … <official B>»: the signal on B, with A as the part; none on A.
    let report = check_default("paquetix.test: su cita en https://ejemplo.test/x");
    assert_eq!(
        part(
            item(&report, "ejemplo.test"),
            SignalCode::BrandNamedElsewhere
        ),
        "paquetix.test"
    );
    let a = report
        .items
        .iter()
        .find(|i| i.host_unicode.as_deref() == Some("paquetix.test"))
        .expect("item A");
    assert!(
        a.signals
            .iter()
            .all(|s| s.code != SignalCode::BrandNamedElsewhere),
        "{a:?}"
    );
    // Named by the text, or by another item of the same brand: silent.
    for text in [
        "Ejemplo: tu cita https://ejemplo.test/x",
        "ejemplo.test: tu cita https://www.ejemplo.test/x",
    ] {
        let report = check_default(text);
        assert!(message_codes(&report).is_empty(), "{text}: {report:#?}");
    }
}

// --- asks_action (Task 10b commit 3) --------------------------------------------

/// The `asks_action` part of the item on `host`, if any.
fn ask(report: &CheckReport, host: &str) -> Option<String> {
    item(report, host)
        .signals
        .iter()
        .find(|s| s.code == SignalCode::AsksAction)
        .map(|s| s.part.clone())
}

#[test]
fn asks_action_delivery_pair_in_one_sentence() {
    for text in [
        "Su paquete tiene una incidencia https://otra.test/x",
        "SU ENVÍO ESTÁ RETENIDO: https://otra.test/x",
        "Entrega pendiente por falta de datos, complete en https://otra.test/x",
        "Pedido con direccion incompleta https://otra.test/x",
    ] {
        let report = check_default(text);
        assert_eq!(
            ask(&report, "otra.test").as_deref(),
            Some("delivery"),
            "{text}"
        );
        assert_eq!(report.level, Level::Caution, "{text}");
    }
}

#[test]
fn asks_action_each_class_has_its_case() {
    for (text, class) in [
        ("Su tarjeta sanitaria caduca hoy", "health_card"),
        ("Renueve ya su tarjeta sanitaria", "health_card"),
        ("Su paquete esta retenido en aduanas", "delivery"),
        ("Su cuenta ha sido bloqueada", "account"),
        ("Acceso no autorizado a su banca", "account"),
        ("Tiene una multa pendiente", "money"),
        ("Reclame su reembolso aqui", "money"),
        ("Sanción: abone el importe", "money"),
    ] {
        let report = check_default(&format!("{text} https://otra.test/x"));
        assert_eq!(ask(&report, "otra.test").as_deref(), Some(class), "{text}");
    }
}

#[test]
fn asks_action_words_in_different_sentences_are_silent() {
    for sep in [". ", "! ", "? ", " ¿", " ¡", "\n"] {
        let text = format!("Su paquete ya salio{sep}Hubo una incidencia https://otra.test/x");
        let report = check_default(&text);
        assert_eq!(ask(&report, "otra.test"), None, "{text:?}");
        assert!(message_codes(&report).is_empty(), "{text:?}");
    }
    // Words inside a link are masked: never a pair.
    let report = check_default("Mira https://otra.test/paquete-incidencia");
    assert!(message_codes(&report).is_empty(), "{report:#?}");
    // A multi-word word in a row only.
    let report = check_default("Su paquete: falta un dato de los datos https://otra.test/x");
    assert_eq!(ask(&report, "otra.test"), None);
}

#[test]
fn asks_action_never_without_a_link() {
    let report = check_default("Su paquete tiene una incidencia, llame a su oficina.");
    assert!(report.items.is_empty());
    assert_eq!(report.level, Level::Empty);
    let report = check_default("Su paquete tiene una incidencia, escriba a ayuda@otra.test");
    assert!(message_codes(&report).is_empty(), "{report:#?}");
}

#[test]
fn asks_action_silent_when_every_link_is_official_of_a_named_brand() {
    for text in [
        "Paquetix: su paquete tiene una incidencia https://paquetix.test/x",
        "Paquetix\nSu envio esta retenido, mire https://www.paquetix.test/x y paquetix.test",
    ] {
        let report = check_default(text);
        assert!(message_codes(&report).is_empty(), "{text}: {report:#?}");
    }
    // A link official only of the brand it names itself still asks.
    let report = check_default("Su paquete tiene una incidencia https://paquetix.test/x");
    assert_eq!(ask(&report, "paquetix.test").as_deref(), Some("delivery"));
    // Only the links that are not official get it.
    let report = check_default(
        "Paquetix: su paquete tiene una incidencia https://paquetix.test/x o https://otra.test/y",
    );
    assert_eq!(ask(&report, "paquetix.test"), None);
    assert_eq!(ask(&report, "otra.test").as_deref(), Some("delivery"));
}

#[test]
fn urgency_words_alone_are_not_a_signal() {
    for text in [
        "Urgente: entre ya https://otra.test/x",
        "Último aviso, entre ya https://otra.test/x",
        "Tiene 24 horas, entre ya https://otra.test/x",
        "URGENTE ÚLTIMO AVISO 24 HORAS https://otra.test/x",
    ] {
        let report = check_default(text);
        assert!(message_codes(&report).is_empty(), "{text}: {report:#?}");
        assert_eq!(report.level, Level::NoMatch, "{text}");
    }
}

#[test]
fn asks_action_part_is_the_first_class_in_order() {
    for (text, class) in [
        ("Tarjeta sanitaria caducada", "health_card"),
        ("Multa pendiente. Su paquete esta retenido", "delivery"),
        ("Su cuenta bloqueada. Multa pendiente", "account"),
    ] {
        let report = check_default(&format!("{text} https://otra.test/x"));
        assert_eq!(ask(&report, "otra.test").as_deref(), Some(class), "{text}");
    }
}

#[test]
fn brand_named_elsewhere_by_ask_alone() {
    let report = check_default(
        "Hola, desde Paquetix le avisamos: su paquete esta retenido https://otra.test/x",
    );
    let i = item(&report, "otra.test");
    assert_eq!(part(i, SignalCode::BrandNamedElsewhere), "Paquetix");
    assert!(has(i, SignalCode::AsksAction));
    // Without the ask, a name in the middle stays silent.
    let report = check_default("Hola, desde Paquetix le saludamos https://otra.test/x");
    assert!(message_codes(&report).is_empty(), "{report:#?}");
}

// --- The holder's own users'-pages hosts -------------------------------------------------

/// Two invented holders, each with its users'-pages hosts as homonyms, those hosts exact
/// user-content entries of the hosting list.
const MARCAS_PAGINAS: &str = r#"{"version":1,"brands":[{"id":"pagix","tokens":["pagix"],"domains":["pagix.test"],"homonyms":["pagame.test"],"names":["Pagix"]},{"id":"mensajix","tokens":["mensajix"],"domains":["mensajix.test"],"homonyms":["mx.test","mensajix-me.test"],"names":["Mensajix"]}]}"#;

fn paginas() -> Data {
    Data {
        hosting: kfl(&[
            ("alojado.test", Suffix),
            ("pagame.test", Exact),
            ("mx.test", Exact),
            ("mensajix-me.test", Exact),
        ]),
        ..Data::brands(MARCAS_PAGINAS)
    }
}

/// Holder + its own users'-pages host ⇒ only `user_content_host`.
#[test]
fn holder_users_pages_host_gives_only_user_content_host() {
    let lists = paginas().load();
    for (text, host) in [
        (
            "Pagix: Juan te pide 10 EUR en https://pagame.test/juan",
            "pagame.test",
        ),
        ("Mensajix: unete al canal https://mx.test/canal", "mx.test"),
        (
            "Mensajix\nEl grupo: https://mensajix-me.test/grupo",
            "mensajix-me.test",
        ),
    ] {
        let report = check(text, &lists);
        let i = item(&report, host);
        assert!(has(i, SignalCode::UserContentHost), "{text}");
        assert!(message_codes(&report).is_empty(), "{text}: {report:#?}");
    }
}

/// Without the hosting list there is no exact match, so the signal comes back.
#[test]
fn holder_users_pages_host_without_hosting_list_signals() {
    let lists = paginas()
        .without(ListSlot::Hosting, MissingWhy::NotGiven)
        .load();
    let report = check(
        "Pagix: Juan te pide 10 EUR en https://pagame.test/juan",
        &lists,
    );
    let i = item(&report, "pagame.test");
    assert!(has(i, SignalCode::BrandNamedElsewhere), "{i:?}");
    assert!(!has(i, SignalCode::UserContentHost));
}

/// Per item and per brand.
#[test]
fn holder_users_pages_host_withholds_only_its_own_brand_on_its_own_item() {
    let lists = paginas().load();
    // A second, foreign link keeps its signal.
    let report = check(
        "Pagix: Juan te pide 10 EUR en https://pagame.test/juan o https://otra.test/x",
        &lists,
    );
    assert!(!has(
        item(&report, "pagame.test"),
        SignalCode::BrandNamedElsewhere
    ));
    assert_eq!(
        part(item(&report, "otra.test"), SignalCode::BrandNamedElsewhere),
        "Pagix"
    );
    // Another holder's homonym withholds nothing.
    let report = check("Mensajix: tu codigo en https://pagame.test/x", &lists);
    assert_eq!(
        part(
            item(&report, "pagame.test"),
            SignalCode::BrandNamedElsewhere
        ),
        "Mensajix"
    );
    // Two brands named: the other one still gives the signal, with its own name.
    let report = check("Pagix: Mensajix te espera en https://pagame.test/x", &lists);
    assert_eq!(
        part(
            item(&report, "pagame.test"),
            SignalCode::BrandNamedElsewhere
        ),
        "Mensajix"
    );
    // Under the homonym but not the exact entry: no `user_content_host`, the signal stays.
    let report = check(
        "Pagix: Juan te pide 10 EUR en https://www.pagame.test/juan",
        &lists,
    );
    let i = item(&report, "www.pagame.test");
    assert!(!has(i, SignalCode::UserContentHost));
    assert!(has(i, SignalCode::BrandNamedElsewhere));
}

/// `brand_in_path` stays on these hosts.
#[test]
fn holder_users_pages_host_keeps_brand_in_path() {
    let report = check(
        "Pagix: verifique en https://pagame.test/pppagix",
        &paginas().load(),
    );
    let i = item(&report, "pagame.test");
    assert_eq!(part(i, SignalCode::BrandInPath), "pppagix");
    assert!(!has(i, SignalCode::BrandNamedElsewhere));
}

// --- Round 1 of the review of commit 3 -------------------------------------------------------

/// Default-ignorable code points no Android text view draws (review I-1), beyond those of UTS-46
/// and the bidirectional controls: the invisible operators, the deprecated format characters, the
/// tags (and the variation selectors supplement inside that block), the shorthand format controls
/// the Khmer inherent vowels and the musical format controls.
const MORE_INVISIBLES: [char; 31] = [
    '\u{2061}',
    '\u{2062}',
    '\u{2063}',
    '\u{2064}',
    '\u{206A}',
    '\u{206B}',
    '\u{206C}',
    '\u{206D}',
    '\u{206E}',
    '\u{206F}',
    '\u{E0000}',
    '\u{E0001}',
    '\u{E0020}',
    '\u{E007F}',
    '\u{E0100}',
    '\u{E01EF}',
    '\u{E0FFF}',
    '\u{1BCA0}',
    '\u{1BCA1}',
    '\u{1BCA2}',
    '\u{1BCA3}',
    '\u{17B4}',
    '\u{17B5}',
    '\u{1D173}',
    '\u{1D174}',
    '\u{1D175}',
    '\u{1D176}',
    '\u{1D177}',
    '\u{1D178}',
    '\u{1D179}',
    '\u{1D17A}',
];

/// The hangul fillers: letters that show as blank (review I-1); a word ends at one, like at a space.
const HANGUL_FILLERS: [char; 4] = ['\u{115F}', '\u{1160}', '\u{3164}', '\u{FFA0}'];

/// Review I-1: a character that does not show, inside a word of column A or B, never hides the ask.
#[test]
fn invisible_code_points_never_hide_an_ask_word() {
    for c in MORE_INVISIBLES {
        for (text, class) in [
            (
                format!("Su paq{c}uete está retenido https://otra.test/x"),
                "delivery",
            ),
            (
                format!("Su paquete está rete{c}nido https://otra.test/x"),
                "delivery",
            ),
            (
                format!("Tiene una mul{c}ta pendi{c}ente https://otra.test/x"),
                "money",
            ),
            (
                format!("Su cuenta ha sido bloquea{c}da https://otra.test/x"),
                "account",
            ),
        ] {
            let report = check_default(&text);
            assert_eq!(
                ask(&report, "otra.test").as_deref(),
                Some(class),
                "{text:?}"
            );
        }
    }
}

/// Review I-1: the same characters inside a brand name never hide the name.
#[test]
fn invisible_code_points_never_hide_a_brand_name() {
    for c in MORE_INVISIBLES {
        let name = format!("Paque{c}tix");
        assert_eq!(fold_for_match(&name), fold_for_match("paquetix"), "{c:?}");
        let text = format!("{name}: su envio sale hoy https://otra.test/p");
        let report = check_default(&text);
        let i = item(&report, "otra.test");
        assert_eq!(
            fold_for_match(part(i, SignalCode::BrandNamedElsewhere)),
            "paquetix",
            "{text:?}"
        );
    }
}

/// Review I-2(a): a `.` between two digits (the Spanish thousands separator) does not end the
/// sentence; one with no digit on either side still does.
#[test]
fn a_dot_between_digits_does_not_end_the_sentence() {
    for text in [
        "Tiene una multa de 1.500 EUR pendiente https://otra.test/x",
        "Su multa de tráfico de 1.200 EUR sigue pendiente. Pague: https://otra.test/x",
        "Deuda de 12.345.678 EUR pendiente https://otra.test/x",
    ] {
        let report = check_default(text);
        assert_eq!(
            ask(&report, "otra.test").as_deref(),
            Some("money"),
            "{text}"
        );
    }
    for text in [
        "Multa de 1. Pendiente de nada https://otra.test/x",
        "Multa 1.a pendiente https://otra.test/x",
        "Multa a.5 pendiente https://otra.test/x",
    ] {
        let report = check_default(text);
        assert_eq!(ask(&report, "otra.test"), None, "{text}");
    }
}

/// Review m-3: the words of the asks fold like the names: a zero-width or bidirectional control,
/// a look-alike of another script or a full-width form inside a word of column A or B.
#[test]
fn ask_words_fold_like_names() {
    for text in [
        "Su paque\u{200B}te está retenido https://otra.test/x",
        "Su paquete está rete\u{202E}nido https://otra.test/x",
        "Su p\u{430}quete está retenid\u{43E} https://otra.test/x",
        "Su \u{FF50}\u{FF41}\u{FF51}\u{FF55}\u{FF45}\u{FF54}\u{FF45} está retenido https://otra.test/x",
        "Su PÁQUETE está RETENIDO https://otra.test/x",
    ] {
        let report = check_default(text);
        assert_eq!(
            ask(&report, "otra.test").as_deref(),
            Some("delivery"),
            "{text:?}"
        );
    }
}

/// Review m-3: `asks_action` also on an IP host (the brand signals only on a domain host).
#[test]
fn asks_action_on_an_ip_host() {
    let report = check_default("Su paquete está retenido http://10.0.0.1/pago");
    let i = item(&report, "10.0.0.1");
    assert_eq!(ask(&report, "10.0.0.1").as_deref(), Some("delivery"));
    assert!(has(i, SignalCode::IpHost));
    assert_eq!(report.level, Level::Caution);
}

/// Review m-1: the rule takes the homonym itself only, never a host under it: an exact user-content
/// entry below a holder's homonym is not the holder's own users' pages.
#[test]
fn holder_users_pages_rule_needs_the_homonym_itself() {
    let mut data = paginas();
    data.hosting = kfl(&[
        ("alojado.test", Suffix),
        ("pagame.test", Exact),
        ("sitios.pagame.test", Exact),
    ]);
    let report = check(
        "Pagix: verifique sus datos en https://sitios.pagame.test/acceso",
        &data.load(),
    );
    let i = item(&report, "sitios.pagame.test");
    assert!(has(i, SignalCode::UserContentHost), "{i:?}");
    assert_eq!(part(i, SignalCode::BrandNamedElsewhere), "Pagix");
}

/// A single line break joins two lines when the line before ends
/// in no `.`, `!`, `?` or `:` and the line after starts with a lowercase letter.
#[test]
fn a_line_break_before_a_lowercase_line_does_not_end_the_sentence() {
    for text in [
        "Su envío\nestá retenido en aduanas https://otra.test/x",
        "Su paquete \u{200B}\r\n  \u{200B}retenido https://otra.test/x",
        "Tiene una multa\nde 1.500 EUR\npendiente https://otra.test/x",
    ] {
        let report = check_default(text);
        assert!(ask(&report, "otra.test").is_some(), "{text:?}");
    }
    for text in [
        "Su pedido llega mañana\nIncidencias: escríbanos https://otra.test/x",
        "Su pedido llega mañana\n\nhubo una incidencia https://otra.test/x",
        "Su pedido llega mañana:\nhubo una incidencia https://otra.test/x",
        "Su pedido llega mañana.\nhubo una incidencia https://otra.test/x",
        "Su pedido llega mañana\n¿alguna incidencia? https://otra.test/x",
        "Su pedido llega mañana\n1 incidencia https://otra.test/x",
    ] {
        let report = check_default(text);
        assert_eq!(ask(&report, "otra.test"), None, "{text:?}");
    }
}

/// `¿` and `¡` still end a sentence (a legitimate «… llega mañana
/// ¿Alguna incidencia? …» would otherwise ask).
#[test]
fn inverted_marks_still_end_the_sentence() {
    let report =
        check_default("Su pedido llega mañana ¿Alguna incidencia? Responda en https://otra.test/x");
    assert_eq!(ask(&report, "otra.test"), None);
}

/// One single word between exclamation marks is no exception: shops write it too.
#[test]
fn one_word_between_exclamation_marks_ends_the_sentence() {
    for text in [
        "Tienes 10 euros en tu cuenta del club, tu cheque ¡CADUCA! mañana https://otra.test/x",
        "Entra en tu cuenta, tu cupón de 5 euros ¡caduca! hoy https://otra.test/x",
        "Devolución gratis y pago ¡pendiente! hasta enero https://otra.test/x",
        "Envío desde España, sin ¡aduanas! https://otra.test/x",
        "Tu pedido llega hoy, ¡incidencia! resuelta https://otra.test/x",
        "Su paquete ¡retenido! https://otra.test/x",
        "Su paquete ¡¡RETENIDO!! https://otra.test/x",
        "Su cuenta ¡bloqueada! https://otra.test/x",
    ] {
        let report = check_default(text);
        assert_eq!(ask(&report, "otra.test"), None, "{text:?}");
    }
}

/// A run of line breaks and blanks stays linear (the look around each break stops at the next
/// one).
#[test]
fn many_line_breaks_stay_fast() {
    let text = format!(
        "Su paquete{}retenido https://otra.test/x",
        " \n".repeat(30_000)
    );
    let start = Instant::now();
    let report = check_default(&text);
    assert!(
        start.elapsed() < Duration::from_secs(2),
        "{:?}",
        start.elapsed()
    );
    assert_eq!(ask(&report, "otra.test"), None);
}

/// Many signs in the path of an address, and many names across line breaks: each run and each break
/// is read once, not once for each name.
#[test]
fn many_signs_in_a_path_and_many_cut_names_stay_fast() {
    for (before, piece) in [
        ("otra.test/", "a\u{2122}"),
        ("otra.test/", "\u{5D0}\u{2122}."),
        ("ana@otra.test/", "@a\u{2122}"),
        ("", "@a\n"),
        ("ph", "%"),
        ("ph", "%."),
        ("", "a\nb.test "),
        ("https://otra.test/", "a\n@a\n"),
    ] {
        let text = format!("{before}{}", piece.repeat(65_000 / piece.len()));
        let start = Instant::now();
        let _ = check_default(&text);
        let took = start.elapsed();
        assert!(took < Duration::from_secs(5), "{piece:?}: {took:?}");
    }
}

/// `delivery` B gains «podido/pudo entregar» and «podido/pudo ser entregado»
/// (never a bare «entregar»), `health_card` B gains «renovacion».
#[test]
fn asks_action_words_added_by_the_director() {
    for (text, class) in [
        (
            "Su paquete no se ha podido entregar. Programe la entrega: https://otra.test/x",
            "delivery",
        ),
        (
            "No pudimos: su pedido no se pudo entregar https://otra.test/x",
            "delivery",
        ),
        (
            "Su envío no ha podido ser entregado https://otra.test/x",
            "delivery",
        ),
        (
            "El paquete no pudo ser entregado hoy https://otra.test/x",
            "delivery",
        ),
        (
            "Tarjeta Sanitaria: solicite la renovación en https://otra.test/x",
            "health_card",
        ),
    ] {
        let report = check_default(text);
        assert_eq!(ask(&report, "otra.test").as_deref(), Some(class), "{text}");
    }
    for text in [
        "Vamos a entregar tu paquete hoy https://otra.test/x",
        "Su pedido se va a entregar mañana https://otra.test/x",
    ] {
        let report = check_default(text);
        assert_eq!(ask(&report, "otra.test"), None, "{text}");
    }
}

/// The measured try: `money` B has no infinitive (`pagar`, `tramitar`,
/// `reclamar`: a town hall's or a shop's notice uses them), only the imperatives `pague`, `abone`,
/// `reclame` and `pendiente(s)`; never `tramite`, which folds like the noun «trámite» of a refund
/// notice (re-review).
#[test]
fn money_asks_by_imperative_never_by_infinitive() {
    for text in [
        "Ayuntamiento de Villatrunza: el plazo para pagar la multa acaba el día 30. Info: https://otra.test/x",
        "Tienda Rumbo: para tramitar su devolución entre en https://otra.test/x",
        "Recuerde: puede reclamar el reembolso del billete en https://otra.test/x",
        "Tienda Rumbo: su devolución está en trámite, el reembolso llegará en 5 días https://otra.test/x",
        "Su reembolso está en trámite. Consulte el estado en https://otra.test/x",
    ] {
        let report = check_default(text);
        assert_eq!(ask(&report, "otra.test"), None, "{text}");
    }
    for text in [
        "Multa sin abonar: pague hoy en https://otra.test/x",
        "Reclame su reembolso en https://otra.test/x",
        "Abone la sanción en https://otra.test/x",
    ] {
        let report = check_default(text);
        assert_eq!(
            ask(&report, "otra.test").as_deref(),
            Some("money"),
            "{text}"
        );
    }
}

/// `money`: a reduced amount that is asked for, and two more imperatives, only in a message that
/// says `denuncia`, `denunciado` or `denunciada`. `paga` is no word of the class (a shop's «paga en
/// 3 plazos, devolución gratis»), and the amount alone asks for nothing.
#[test]
fn money_asks_for_a_reduced_amount() {
    for text in [
        "Vehículo 0000 BBB denunciado. Pague el importe reducido en https://otra.test/x",
        "DENUNCIA 0000 BBB. ABONE EL IMPORTE REDUCIDO ANTES DEL 24: https://otra.test/x",
        "Moto denunciada. Liquide el importe reducido: https://otra.test/x",
        "Aproveche el importe reducido y evite el recargo https://otra.test/x\nDe\u{200B}nuncia 7",
        "Liquide la sanción de su denuncia en https://otra.test/x",
        "Denuncia. Multa de tráfico: evite el recargo https://otra.test/x",
    ] {
        let report = check_default(text);
        assert_eq!(
            ask(&report, "otra.test").as_deref(),
            Some("money"),
            "{text}"
        );
    }
    for text in [
        "Paga en 3 plazos, devolución gratis https://otra.test/x",
        "Paga la segunda matrícula con importe reducido hasta el 15. https://otra.test/x",
        "Puede pagar el importe reducido en 20 días https://otra.test/x",
        "Recibo 5512, importe reducido hasta el día 20 https://otra.test/x",
        "Evite el recargo: consulte los plazos en https://otra.test/x",
        "Pague cuando quiera, el importe no cambia https://otra.test/x",
        "Su coche fue denunciado. Consulte el importe reducido en https://otra.test/x",
        // The same words where nothing was reported.
        "Universidad: abone el importe reducido de la matrícula antes del 15 en https://otra.test/x",
        "Tiene un recibo pendiente con importe reducido por familia numerosa https://otra.test/x",
        "Comunidad: liquide su deuda con la comunidad antes de la junta https://otra.test/x",
        "Biblioteca: evite el recargo por devolución tardía https://otra.test/x",
        "Gestoría: evite el recargo y la sanción, envíenos las facturas https://otra.test/x",
        "Denuncias: abone el importe reducido https://otra.test/x",
    ] {
        let report = check_default(text);
        assert_eq!(ask(&report, "otra.test"), None, "{text}");
    }
}

/// The words of a true notice are no signal; a town hall that orders to pay the reduced amount gets the caution.
#[test]
fn messages_told_apart_by_nothing_in_their_words() {
    for text in [
        "Ayuntamiento de Villatrunza: abone la denuncia con el importe reducido antes del día 20 en https://villatrunza.test/multas",
        "Ayuntamiento de Villatrunza: vehículo denunciado, pague ahora con importe reducido o presente alegaciones. https://villatrunza.test/multas",
    ] {
        let report = check_default(text);
        assert_eq!(ask(&report, "villatrunza.test").as_deref(), Some("money"));
        assert_eq!(report.level, Level::Caution, "{text}");
    }
    for text in [
        "Ayuntamiento de Villatrunza: pague ahora con importe reducido o presente alegaciones. https://villatrunza.test/multas",
        "Tráfico: su permiso de conducir caduca. Renueve en https://otra.test/x",
        "Su tarjeta terminada en 4417 ha sido expuesta. Verifique sus datos: https://otra.test/x",
        "Sus datos fiscales han sido consultados. Protéjalos en https://otra.test/x",
        "Cambie su contraseña hoy: https://otra.test/x",
        "Has ganado una cesta de Navidad. Recógela en https://otra.test/x",
    ] {
        let report = check_default(text);
        assert!(message_codes(&report).is_empty(), "{text}: {report:#?}");
    }
}

/// `account`: the kind of card changes nothing. A town hall's «su tarjeta de residente caduca» gets
/// the caution (a written limit): no word tells it from a scam that says the same.
#[test]
fn a_card_of_any_kind_is_an_account() {
    for text in [
        "Su tarjeta de residente caduca el 31/12. https://otra.test/x",
        "Su tarjeta de socio Visa ha sido bloqueada https://otra.test/x",
        "Tarjeta de puntos Mastercard suspendida: confirme numero y CVV en https://otra.test/x",
        "Su tarjeta SIM ha sido suspendida https://otra.test/x",
        "Su tarjeta de transporte ha sido bloqueada, reactívela por 1,95 euros https://otra.test/x",
        "Tu tarjeta regalo de 500 euros caduca hoy, recógela en https://otra.test/x",
    ] {
        let report = check_default(text);
        assert_eq!(
            ask(&report, "otra.test").as_deref(),
            Some("account"),
            "{text}"
        );
    }
}

/// A hangul filler shows as blank: it separates like a space, never a joined pair.
#[test]
fn hangul_filler_separates_words() {
    for f in HANGUL_FILLERS {
        assert_eq!(
            fold_for_match(&format!("Paquetix{f}Envios")),
            fold_for_match("Paquetix Envios"),
            "{f:?}"
        );
        for text in [
            format!("Su paquete{f}retenido https://otra.test/x"),
            format!("Su{f}paquete{f}{f}está{f}retenido https://otra.test/x"),
        ] {
            let report = check_default(&text);
            assert_eq!(
                ask(&report, "otra.test").as_deref(),
                Some("delivery"),
                "{text:?}"
            );
        }
        let text = format!("Paquetix{f}: su envio sale hoy https://otra.test/p");
        let report = check_default(&text);
        assert_eq!(
            part(item(&report, "otra.test"), SignalCode::BrandNamedElsewhere),
            "Paquetix",
            "{text:?}"
        );
        // Inside a word too.
        let report = check_default(&format!("Su paq{f}uete está retenido https://otra.test/x"));
        assert_eq!(ask(&report, "otra.test"), None, "{f:?}");
    }
}
