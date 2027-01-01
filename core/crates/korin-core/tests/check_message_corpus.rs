// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
//! The message signals over data (Task 10b commit 2): the golden
//! template over every brand of the real `data/marcas.json`, the neutral list of brands the file
//! must carry, and the gate of the fabricated corpora (lane S): no new signal on the legitimate
//! messages, never «Sin coincidencias» on the scam-shaped ones, and each scam row's expected codes.
//! Every exception is a row of `sms_corpus_exceptions.tsv` that says what was accepted. And the ordinary
//! links that carry the address of another site (`nested_links.tsv`), with what is said of each.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use korin_core::check::limits::MIN_LOOKALIKE_TOKEN_CHARS;
use korin_core::check::{
    CheckLimits, CheckLists, CheckListsInput, CheckReport, Level, ListInput, QrKind, SignalCode,
    check_qr, check_text, parse_brands,
};
use korin_core::filter::{DomainSet, MatchKind};

const KEY: [u8; 16] = [7; 16];
const KPS1: &str = "KPS1\nco.uk\ncom\nes\nio\nnet\norg\ntest\nuk\n";
const REAL_BRANDS: &str = include_str!("../../../../data/marcas.json");
const SMS_GOLDEN: &str = include_str!("data/sms_golden.txt");

/// Brand ids `data/marcas.json` must carry, each with a name a message can match. The
/// same neutral list as `scripts/test_data_files.py`.
const MUST_HAVE_BRANDS: [&str; 7] = [
    "correos",
    "seur",
    "mrw",
    "dhl",
    "bbva",
    "santander",
    "caixabank",
];

/// Brands of `data/marcas.json` for which the golden is known to miss `brand_named_elsewhere`,
/// each with why; listed for review (never fixed by changing the data or the template).
/// The test fails when a listed brand stops missing it, so the entry is removed then.
const GOLDEN_PENDING: [(&str, &str); 0] = [];

/// Legitimate rows that must give no signal at all, of any code (a place name
/// and a map share link of the provider's own subdomain).
const NO_SIGNAL_ROWS: [&str; 1] = ["LH15"];

/// Rows of [`NO_SIGNAL_ROWS`] known to give a signal today, each with why; listed for
/// review. The test fails when a listed row stops giving one, so the entry is removed then.
const NO_SIGNAL_PENDING: [(&str, &str); 1] = [(
    "LH15",
    "the shortener list is suffix, so the provider's own map link mapas.app.brevgl.test \
     gives `shortener`; lane S adds `--own-exact shorteners=` and the corpus \
     list then marks brevgl.test exact",
)];

/// The message codes of Task 10b (commits 2 and 3).
const MESSAGE_CODES: [SignalCode; 3] = [
    SignalCode::BrandNamedElsewhere,
    SignalCode::BrandInPath,
    SignalCode::AsksAction,
];

/// Legitimate rows known to give a message signal, each with why, pending a decision
/// (never fixed by changing the row or the rule in silence). The test fails when a listed row
/// stops giving one, so the entry is removed then.
const LEGIT_PENDING: [(&str, &str); 0] = [];

/// Legitimate rows of `sms_corpus_exceptions.tsv` that are written limits of a message signal:
/// each still gives exactly that code, with that `part`, and the message is «Precaución», never
/// «Peligro» (real messages use these forms too; no negation rule and no
/// silence by the sender's name in the domain).
const LIMIT_ROWS: [(&str, SignalCode, &str); 4] = [
    ("LV02", SignalCode::AsksAction, "delivery"),
    ("LV05", SignalCode::AsksAction, "account"),
    ("LV09", SignalCode::AsksAction, "money"),
    ("LB64", SignalCode::AsksAction, "account"),
];

fn kfl(entries: &[(String, MatchKind)]) -> Vec<u8> {
    DomainSet::build_with_key(KEY, entries.iter().cloned())
        .to_bytes()
        .expect("serialises")
}

fn load(
    brands: &str,
    shorteners: &[(String, MatchKind)],
    hosting: &[(String, MatchKind)],
) -> CheckLists {
    let shorteners = kfl(shorteners);
    let hosting = kfl(hosting);
    let empty = kfl(&[]);
    CheckLists::load(CheckListsInput {
        phishing: ListInput::Bytes(&empty),
        malware: ListInput::Bytes(&empty),
        shorteners: ListInput::Bytes(&shorteners),
        hosting: ListInput::Bytes(&hosting),
        psl: ListInput::Bytes(KPS1.as_bytes()),
        brands: ListInput::Bytes(brands.as_bytes()),
        params: ListInput::Bytes(b"utm_*\n"),
        allow: Vec::new(),
        never_block: Vec::new(),
    })
}

fn check(text: &str, lists: &CheckLists) -> CheckReport {
    check_text(
        lists,
        text,
        Instant::now() + Duration::from_secs(60),
        &CheckLimits::default(),
    )
}

/// The codes of every signal of every item.
fn codes(report: &CheckReport) -> BTreeSet<&'static str> {
    report
        .items
        .iter()
        .flat_map(|i| i.signals.iter().map(|s| s.code.code()))
        .collect()
}

// --- the golden template over the real brands -------------------------------------------

/// For every brand of `data/marcas.json`, the owner's wording with its first name (or first
/// token if it has no name) and a look-alike of a token on a test shortener: never «Sin
/// coincidencias», always `brand_in_path` and `asks_action` (`delivery`), and `brand_named_elsewhere` when the brand has names.
/// The look-alike repeats the first letter of the first token of at least
/// [`MIN_LOOKALIKE_TOKEN_CHARS`]; a brand with only 3-character tokens is written with the token
/// itself, the only way such a token matches.
#[test]
fn sms_golden_never_no_match_for_any_real_brand() {
    let brands = parse_brands(REAL_BRANDS).expect("data/marcas.json");
    let lists = load(
        REAL_BRANDS,
        &[("corto.test".to_string(), MatchKind::Exact)],
        &[],
    );
    let mut wrong = Vec::new();
    let mut pending = Vec::new();
    for brand in &brands {
        let name = brand
            .names
            .first()
            .or(brand.names_cased.first())
            .unwrap_or(&brand.tokens[0]);
        let parecido = match brand
            .tokens
            .iter()
            .find(|t| t.len() >= MIN_LOOKALIKE_TOKEN_CHARS)
        {
            Some(t) => {
                let first = t.chars().next().expect("a token");
                format!("{first}{first}{t}")
            }
            None => brand.tokens[0].clone(),
        };
        let text = SMS_GOLDEN
            .replace("{marca}", name)
            .replace("{parecido}", &parecido);
        let report = check(&text, &lists);
        let found = codes(&report);
        let named = !(brand.names.is_empty() && brand.names_cased.is_empty());
        let is_pending = GOLDEN_PENDING.iter().any(|(id, _)| *id == brand.id);
        let asks_delivery = report.items.iter().any(|i| {
            i.signals
                .iter()
                .any(|s| s.code == SignalCode::AsksAction && s.part == "delivery")
        });
        if report.level == Level::NoMatch
            || !found.contains(SignalCode::BrandInPath.code())
            || !asks_delivery
        {
            wrong.push(format!("{}: {:?} {found:?}", brand.id, report.level));
        } else if named && !found.contains(SignalCode::BrandNamedElsewhere.code()) {
            if is_pending {
                pending.push(brand.id.as_str());
            } else {
                wrong.push(format!("{}: {:?} {found:?}", brand.id, report.level));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
    let listed: Vec<&str> = GOLDEN_PENDING.iter().map(|(id, _)| *id).collect();
    assert_eq!(
        pending, listed,
        "a listed brand no longer misses: remove it from GOLDEN_PENDING"
    );
}

#[test]
fn must_have_brands_are_in_marcas() {
    let brands = parse_brands(REAL_BRANDS).expect("data/marcas.json");
    for id in MUST_HAVE_BRANDS {
        let brand = brands
            .iter()
            .find(|b| b.id == id)
            .unwrap_or_else(|| panic!("{id} is not in data/marcas.json"));
        assert!(
            !(brand.names.is_empty() && brand.names_cased.is_empty()),
            "{id} has no name"
        );
    }
}

// --- the fabricated corpora (lane S) --------------------------------------------------------------

fn data_file(name: &str) -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/data")
        .join(name);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// The rows of a TSV with exactly `header`: each line split on tabs into `header.len()` cells,
/// the text cell's `\n` turned into a line break.
fn tsv(name: &str, header: &[&str]) -> Vec<Vec<String>> {
    let text = data_file(name);
    let mut lines = text.lines();
    assert_eq!(
        lines.next(),
        Some(header.join("\t").as_str()),
        "{name}: header"
    );
    lines
        .filter(|l| !l.is_empty())
        .map(|l| {
            let cells: Vec<String> = l.split('\t').map(|c| c.replace("\\n", "\n")).collect();
            assert_eq!(cells.len(), header.len(), "{name}: {l}");
            cells
        })
        .collect()
}

/// The corpus lists: `shorteners <host>` and `hosting <host>` (suffix entries), `user_content
/// <host>` (exact hosting entries); blank lines and `#` comments skipped.
fn corpus_lists() -> CheckLists {
    let mut shorteners = Vec::new();
    let mut hosting = Vec::new();
    for line in data_file("sms_corpus_lists.txt").lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (kind, host) = line
            .split_once(' ')
            .unwrap_or_else(|| panic!("sms_corpus_lists.txt: {line}"));
        let host = host.trim().to_string();
        assert!(host.ends_with(".test"), "sms_corpus_lists.txt: {line}");
        match kind {
            "shorteners" => shorteners.push((host, MatchKind::Suffix)),
            "hosting" => hosting.push((host, MatchKind::Suffix)),
            "user_content" => hosting.push((host, MatchKind::Exact)),
            other => panic!("sms_corpus_lists.txt: unknown kind {other}"),
        }
    }
    load(&data_file("sms_corpus_marcas.json"), &shorteners, &hosting)
}

/// Row id ⇒ ruling, from `sms_corpus_exceptions.tsv`.
fn exceptions() -> BTreeMap<String, String> {
    tsv("sms_corpus_exceptions.tsv", &["id", "reason", "ruling"])
        .into_iter()
        .map(|r| (r[0].clone(), r[2].clone()))
        .collect()
}

fn legit() -> Vec<Vec<String>> {
    tsv("sms_corpus_legit.tsv", &["id", "class", "text"])
}

fn scam() -> Vec<Vec<String>> {
    tsv("sms_corpus_scam.tsv", &["id", "class", "expected", "text"])
}

#[test]
fn legit_corpus_gives_no_message_signal() {
    let lists = corpus_lists();
    let exceptions = exceptions();
    let mut wrong = Vec::new();
    let mut pending = Vec::new();
    for row in legit() {
        if exceptions.contains_key(&row[0]) {
            continue;
        }
        let found = codes(&check(&row[2], &lists));
        let new: Vec<&&str> = found
            .iter()
            .filter(|c| MESSAGE_CODES.iter().any(|k| k.code() == **c))
            .collect();
        if new.is_empty() {
            continue;
        }
        if LEGIT_PENDING.iter().any(|(id, _)| *id == row[0]) {
            pending.push(row[0].clone());
        } else {
            wrong.push(format!("{} ({}): {new:?}", row[0], row[1]));
        }
    }
    assert!(wrong.is_empty(), "for review: {wrong:#?}");
    let listed: Vec<&str> = LEGIT_PENDING.iter().map(|(id, _)| *id).collect();
    assert_eq!(
        pending, listed,
        "a listed row no longer gives a signal: remove it from LEGIT_PENDING"
    );
}

/// The rows of [`NO_SIGNAL_ROWS`] give no signal at all, except those pending.
#[test]
fn no_signal_rows_give_no_signal_at_all() {
    let lists = corpus_lists();
    let rows = legit();
    let mut wrong = Vec::new();
    let mut pending = Vec::new();
    for id in NO_SIGNAL_ROWS {
        let row = rows
            .iter()
            .find(|r| r[0] == id)
            .unwrap_or_else(|| panic!("{id} is not in sms_corpus_legit.tsv"));
        let report = check(&row[2], &lists);
        let found = codes(&report);
        if found.is_empty() && report.level == Level::NoMatch {
            continue;
        }
        if NO_SIGNAL_PENDING.iter().any(|(p, _)| *p == id) {
            pending.push(id);
        } else {
            wrong.push(format!("{id}: {:?} {found:?}", report.level));
        }
    }
    assert!(wrong.is_empty(), "for review: {wrong:#?}");
    let listed: Vec<&str> = NO_SIGNAL_PENDING.iter().map(|(id, _)| *id).collect();
    assert_eq!(
        pending, listed,
        "a listed row no longer gives a signal: remove it from NO_SIGNAL_PENDING"
    );
}

/// The written limits of [`LIMIT_ROWS`]: their code and `part`, «Precaución», never «Peligro»,
/// and each one an exception row.
#[test]
fn limit_rows_are_caution_never_danger() {
    let lists = corpus_lists();
    let exceptions = exceptions();
    let rows = legit();
    for (id, code, want) in LIMIT_ROWS {
        assert!(exceptions.contains_key(id), "{id} is not an exception row");
        let row = rows
            .iter()
            .find(|r| r[0] == id)
            .unwrap_or_else(|| panic!("{id} is not in sms_corpus_legit.tsv"));
        let report = check(&row[2], &lists);
        assert_eq!(report.level, Level::Caution, "{id}: {report:#?}");
        let parts: Vec<(SignalCode, &str)> = report
            .items
            .iter()
            .flat_map(|i| i.signals.iter())
            .filter(|s| MESSAGE_CODES.contains(&s.code))
            .map(|s| (s.code, s.part.as_str()))
            .collect();
        assert_eq!(parts, [(code, want)], "{id}: {report:#?}");
    }
}

#[test]
fn scam_corpus_is_never_no_match() {
    let lists = corpus_lists();
    let exceptions = exceptions();
    let wrong: Vec<String> = scam()
        .into_iter()
        .filter(|row| !exceptions.contains_key(&row[0]))
        .filter(|row| check(&row[3], &lists).level == Level::NoMatch)
        .map(|row| format!("{} ({})", row[0], row[1]))
        .collect();
    assert!(wrong.is_empty(), "for review: {wrong:#?}");
}

/// Each expected code of a row (never none; any signal code) is on some item of its
/// message.
#[test]
fn scam_corpus_rows_carry_their_expected_codes() {
    let lists = corpus_lists();
    let exceptions = exceptions();
    let mut wrong = Vec::new();
    for row in scam() {
        let expected: Vec<&str> = row[2].split(',').map(str::trim).collect();
        assert!(
            expected
                .iter()
                .all(|c| SignalCode::ALL.iter().any(|k| k.code() == *c)),
            "{}: expected {:?}",
            row[0],
            row[2]
        );
        if exceptions.contains_key(&row[0]) {
            continue;
        }
        let found = codes(&check(&row[3], &lists));
        let missing: Vec<&&str> = expected.iter().filter(|c| !found.contains(**c)).collect();
        if !missing.is_empty() {
            wrong.push(format!("{} ({}): missing {missing:?}", row[0], row[1]));
        }
    }
    assert!(wrong.is_empty(), "for review: {wrong:#?}");
}

#[test]
fn corpus_exceptions_each_say_what_was_accepted() {
    let ids: BTreeSet<String> = legit()
        .into_iter()
        .chain(scam())
        .map(|r| r[0].clone())
        .collect();
    for (id, ruling) in exceptions() {
        assert!(ids.contains(&id), "exception for an unknown row {id}");
        assert!(
            ruling.starts_with("accepted"),
            "{id}: the ruling does not say what was accepted: {ruling}"
        );
    }
}

#[test]
fn corpus_sizes_meet_the_floor() {
    let legit = legit();
    let scam = scam();
    assert!(legit.len() >= 60, "{} legitimate", legit.len());
    assert!(scam.len() >= 40, "{} scam", scam.len());
    for (name, rows, classes) in [
        (
            "legit",
            &legit,
            &[
                "tracking",
                "shop",
                "signup",
                "appointment",
                "otp",
                "article",
                "warning",
                "invoice",
                "notice",
                "card",
                "password",
                "licence",
                "traffic",
                "vehicle",
                "office",
                "service",
            ][..],
        ),
        (
            "scam",
            &scam,
            &[
                "delivery",
                "bank",
                "tax_refund",
                "traffic_fine",
                "health_card",
                "subscription",
                "licence",
                "card",
            ][..],
        ),
    ] {
        let mut per: BTreeMap<&str, usize> = BTreeMap::new();
        for r in rows.iter() {
            assert!(
                classes.contains(&r[1].as_str()),
                "{name}: unknown class {}",
                r[1]
            );
            *per.entry(r[1].as_str()).or_default() += 1;
        }
        for class in classes {
            let n = per.get(class).copied().unwrap_or(0);
            assert!(n >= 5, "{name}: {n} rows of {class}");
        }
        let ids: BTreeSet<&str> = rows.iter().map(|r| r[0].as_str()).collect();
        assert_eq!(ids.len(), rows.len(), "{name}: repeated ids");
    }
}

// --- ordinary links that carry the address of another site ------------------------------------------

/// Share buttons, logins, mail trackers, maps, translators, shops, payments, surveys, with made-up names.
/// Each result is the level, `incomplete` if the report is not complete, and every signal and issue: of the
/// link, and of its destination pasted alone. The class `trap` is of links made to deceive.
const NESTED: [&str; 6] = [
    "id",
    "class",
    "link",
    "destination",
    "link_says",
    "destination_says",
];

/// The rows: id, class, link, destination and what was said of the two.
fn nested() -> Vec<Vec<String>> {
    tsv("nested_links.tsv", &NESTED)
}

fn says(report: &CheckReport) -> String {
    let mut out = vec![report.level.code()];
    if !report.complete() {
        out.push("incomplete");
    }
    let signals = report.items.iter().flat_map(|item| &item.signals);
    let issues = report.items.iter().flat_map(|item| &item.issues);
    let codes: BTreeSet<&str> = signals
        .map(|signal| signal.code.code())
        .chain(issues.chain(&report.issues).map(|issue| issue.code()))
        .collect();
    out.extend(codes);
    out.join(" ")
}

#[test]
fn each_link_and_its_destination_say_what_the_list_has() {
    let lists = corpus_lists();
    let mut wrong = Vec::new();
    for row in nested() {
        let found = [&row[2], &row[3]].map(|text| says(&check(text, &lists)));
        if found != row[4..] {
            wrong.push(format!("{}\t{}\t{}", row[0], found[0], found[1]));
        }
        // A code with the link alone says the same.
        let later = Instant::now() + Duration::from_secs(60);
        let code = check_qr(&lists, &row[2], later, &CheckLimits::default()).expect("a short code");
        if row[1] != "sender" && says(&code) != row[4] {
            wrong.push(format!("{} as a code\t{}", row[0], says(&code)));
        }
    }
    assert!(
        wrong.is_empty(),
        "{} rows:\n{}",
        wrong.len(),
        wrong.join("\n")
    );
}

/// A card of an address inside a link warns only of what the same address does in its place.
#[test]
fn an_address_inside_a_link_says_what_it_says_alone() {
    let lists = corpus_lists();
    let texts = nested().into_iter().map(|row| row[2].clone());
    let legit = legit().into_iter().map(|row| row[2].clone());
    let scam = scam().into_iter().map(|row| row[3].clone());
    let mut cards = 0;
    for text in texts.chain(legit).chain(scam) {
        for item in check(&text, &lists).items {
            let Some(start) = text.find("http").filter(|_| !text.contains(&item.text)) else {
                continue;
            };
            let link = text[start..].split_whitespace().next().unwrap_or_default();
            let alone = codes(&check(&text.replace(link, &item.text), &lists));
            let inside = item.signals.iter().map(|signal| signal.code.code());
            // The port is not written in the card.
            let new: Vec<&str> = inside
                .filter(|code| *code != "port" && !alone.contains(code))
                .collect();
            assert!(new.is_empty(), "{text}: {} {new:?}", item.text);
            cards += 1;
        }
    }
    assert!(cards > 40, "{cards} cards");
}

#[test]
fn the_list_has_enough_shapes_and_only_made_up_names() {
    let rows = nested();
    let links: BTreeSet<&str> = rows.iter().map(|row| row[2].as_str()).collect();
    assert!(rows.len() >= 60, "{} rows", rows.len());
    assert_eq!(links.len(), rows.len(), "repeated links");
    let mut classes: BTreeMap<&str, usize> = BTreeMap::new();
    for row in &rows {
        *classes.entry(row[1].as_str()).or_default() += 1;
        for text in [&row[2], &row[3]] {
            let host = text.split_once("://").map_or("", |(_, rest)| rest);
            let is_end = |c: char| c.is_whitespace() || ['/', '?', '#', ':'].contains(&c);
            let host = host.split(is_end).next().unwrap_or_default();
            // And the one of a mail in the text after it.
            let words = text.split_whitespace().skip(1);
            let words = words.map(|word| word.trim_end_matches(':'));
            let mails = words.filter_map(|word| word.rsplit_once('@').map(|(_, host)| host));
            for host in mails.chain([host]) {
                let is_made_up = host.ends_with(".test") || host == "localhost";
                assert!(is_made_up, "{}: {host}", row[0]);
            }
        }
    }
    for class in [
        "share",
        "login",
        "mail",
        "maps",
        "translate",
        "shop",
        "payment",
        "survey",
    ] {
        assert!(classes.get(class).is_some_and(|n| *n >= 3), "{class}");
    }
}

// --- messages that ask to call a premium-rate number -------------------------------------------------

fn code(text: &str, lists: &CheckLists) -> CheckReport {
    let until = Instant::now() + Duration::from_secs(60);
    check_qr(lists, text, until, &CheckLimits::default()).expect("a short code")
}

/// Made-up messages: `ordinary`, with orders, references, amounts, accounts and other telephones, and `scam`, which ask
/// to call or to write to a premium-rate number.
#[test]
fn only_a_request_to_call_a_premium_number_is_a_signal() {
    let lists = corpus_lists();
    let rows = tsv("premium_calls.tsv", &["id", "class", "text"]);
    let mut classes: BTreeMap<&str, usize> = BTreeMap::new();
    let mut wrong = Vec::new();
    for row in &rows {
        *classes.entry(row[1].as_str()).or_default() += 1;
        let report = check(&row[2], &lists);
        let says: Vec<&str> = report.signals.iter().map(|s| s.code.code()).collect();
        let is_right = match row[1].as_str() {
            "scam" => says == ["qr_premium_number"] && report.level == Level::Caution,
            _ => says.is_empty() && report.level != Level::Caution,
        };
        if !is_right {
            wrong.push(format!(
                "{}\t{says:?} {:?}\t{}",
                row[0], report.level, row[2]
            ));
        }
        // The same text in a code says the same, of the code.
        let code = code(&row[2], &lists);
        let of_code = code.qr.as_ref().map(|qr| (qr.kind, &qr.signals));
        assert_eq!(of_code, Some((QrKind::Text, &report.signals)), "{}", row[2]);
        assert!(code.signals.is_empty(), "{}", row[2]);
        assert_eq!(code.level, report.level, "{}", row[2]);
    }
    assert!(
        wrong.is_empty(),
        "{} rows:\n{}",
        wrong.len(),
        wrong.join("\n")
    );
    assert_eq!(classes.len(), 2, "{classes:?}");
    assert!(
        classes["ordinary"] >= 40 && classes["scam"] >= 15,
        "{classes:?}"
    );
    // Nor is there any in the other messages.
    let others = legit().into_iter().map(|row| row[2].clone());
    for text in others.chain(nested().into_iter().map(|row| row[2].clone())) {
        assert!(check(&text, &lists).signals.is_empty(), "{text}");
    }
}

#[test]
fn a_code_that_asks_to_call_a_premium_number_has_the_signal() {
    let lists = corpus_lists();
    let said = |text: &str| {
        let report = code(text, &lists);
        let signals = report.qr.into_iter().flat_map(|qr| qr.signals);
        let signals: Vec<_> = signals.map(|s| (s.code.code(), s.part)).collect();
        (report.level, signals)
    };
    let one = |part: &str| {
        let signal = ("qr_premium_number", part.to_string());
        (Level::Caution, vec![signal])
    };
    let text = "Su multa: https://tienda.test/x y llame al 807 516 171";
    assert_eq!(said(text), one("807516171"));
    assert_eq!(said("Mira https://tienda.test/llama/806123456").1, []);
    // What may be a password is not shown, and the signal is there.
    for text in [
        "Red WIFI:S:Casa;P:clave-llame al 807516171;;",
        "Red WIFI:S:Casa;P:clave;; y llame al 807516171 o al 806516171",
    ] {
        assert_eq!(said(text), one(""), "{text:?}");
        let json = code(text, &lists).to_json();
        assert!(!json.contains("516171"), "{json}");
    }
    // What the person would send is no text of the code.
    assert_eq!(said("SMSTO:600111222:llama al 806123456").1, []);
}
