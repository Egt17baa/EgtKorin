// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
//! The whole check (`check::run`): text and QR content to a [`CheckReport`], its JSON
//! (`docs/formats.md`, «Comprobador: configuración, informe y errores») and the invariant that
//! nothing unknown, old, incomplete or unverifiable reads as «Sin coincidencias».

use std::collections::BTreeSet;
use std::time::{Duration, Instant};

use korin_core::check::{
    CheckLimits, CheckLists, CheckListsInput, CheckReport, CleanOutcome, IssueCode, ItemReport,
    ItemSource, Level, ListInput, ListSlot, MAX_REPORT_BYTES, MissingWhy, NOTES, QrKind, Severity,
    Signal, SignalCode, check_qr, check_text,
};
use korin_core::dns::{AllowEntry, Category};
use korin_core::filter::{DomainSet, MatchKind};
use serde_json::Value;

use MatchKind::{Exact, Suffix};

#[path = "support/check_growth.rs"]
mod check_growth;
use check_growth::assert_grows_as_the_text;

const KEY: [u8; 16] = [7; 16];
const KPS1: &str = "KPS1\nco.uk\ncom\nexample\ntest\nuk\n";
const BRANDS: &str =
    r#"{"version":1,"brands":[{"id":"ejemplo","tokens":["ejemplo"],"domains":["ejemplo.test"]}]}"#;
const PARAMS: &str = "utm_*\nfbclid\n";

fn kfl(entries: &[(&str, MatchKind)]) -> Vec<u8> {
    DomainSet::build_with_key(KEY, entries.iter().map(|(n, k)| (n.to_string(), *k)))
        .to_bytes()
        .expect("serialises")
}

/// The owned bytes of every slot, so that a test changes one thing and loads.
struct Data {
    phishing: Vec<u8>,
    malware: Vec<u8>,
    shorteners: Vec<u8>,
    hosting: Vec<u8>,
    psl: Vec<u8>,
    brands: Vec<u8>,
    params: Vec<u8>,
    allow: Vec<AllowEntry>,
    absent: Vec<(ListSlot, MissingWhy)>,
}

impl Default for Data {
    fn default() -> Self {
        Data {
            phishing: kfl(&[("phish.test", Suffix)]),
            malware: kfl(&[("malware.test", Suffix)]),
            shorteners: kfl(&[("bit.ly", Exact)]),
            hosting: kfl(&[("github.io", Suffix)]),
            psl: KPS1.as_bytes().to_vec(),
            brands: BRANDS.as_bytes().to_vec(),
            params: PARAMS.as_bytes().to_vec(),
            allow: Vec::new(),
            absent: Vec::new(),
        }
    }
}

impl Data {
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
        CheckLists::load(CheckListsInput {
            phishing: self.input(ListSlot::Phishing, &self.phishing),
            malware: self.input(ListSlot::Malware, &self.malware),
            shorteners: self.input(ListSlot::Shorteners, &self.shorteners),
            hosting: self.input(ListSlot::Hosting, &self.hosting),
            psl: self.input(ListSlot::Psl, &self.psl),
            brands: self.input(ListSlot::Brands, &self.brands),
            params: self.input(ListSlot::Params, &self.params),
            allow: self.allow.clone(),
            never_block: Vec::new(),
        })
    }
}

fn later() -> Instant {
    Instant::now() + Duration::from_secs(60)
}

fn text(lists: &CheckLists, t: &str) -> CheckReport {
    check_text(lists, t, later(), &CheckLimits::default())
}

fn qr(lists: &CheckLists, payload: &str) -> CheckReport {
    check_qr(lists, payload, later(), &CheckLimits::default()).expect("within the limit")
}

fn json(report: &CheckReport) -> Value {
    let s = report.to_json();
    assert!(s.len() <= MAX_REPORT_BYTES, "{} bytes", s.len());
    serde_json::from_str(&s).expect("the report is JSON")
}

fn item<'a>(report: &'a CheckReport, text: &str) -> &'a ItemReport {
    report
        .items
        .iter()
        .find(|i| i.text == text)
        .unwrap_or_else(|| panic!("no item {text:?} in {report:#?}"))
}

fn has(item: &ItemReport, code: SignalCode) -> bool {
    item.signals.iter().any(|s| s.code == code)
}

fn keys(v: &Value) -> BTreeSet<&str> {
    v.as_object()
        .expect("an object")
        .keys()
        .map(String::as_str)
        .collect()
}

// --- The level of a check ---------------------------------------------------------------------

#[test]
fn phishing_list_hit_is_danger_with_registrable() {
    let lists = Data::default().load();
    let r = text(
        &lists,
        "Entra en https://login.phish.test/cuenta para seguir",
    );
    let it = item(&r, "https://login.phish.test/cuenta");
    assert_eq!(it.level, Level::Danger);
    assert!(has(it, SignalCode::ListPhishing), "{it:?}");
    assert_eq!(it.host.as_deref(), Some("login.phish.test"));
    assert_eq!(it.registrable.as_deref(), Some("phish.test"));
    assert!(!it.allowed_by_user);
    assert_eq!(r.level, Level::Danger);
    assert!(r.complete(), "{r:#?}");
    let v = json(&r);
    assert_eq!(v["level"], "danger");
    assert_eq!(v["items"][0]["registrable"], "phish.test");
    assert_eq!(v["items"][0]["signals"][0]["code"], "list_phishing");
    assert_eq!(v["items"][0]["signals"][0]["severity"], "danger");
}

#[test]
fn allowed_by_user_keeps_danger() {
    let data = Data {
        allow: vec![AllowEntry::new("phish.test", &[Category::Phishing])],
        ..Data::default()
    };
    let lists = data.load();
    let r = text(&lists, "https://login.phish.test/");
    let it = item(&r, "https://login.phish.test/");
    assert!(it.allowed_by_user, "{it:?}");
    assert_eq!(it.level, Level::Danger);
    assert_eq!(r.level, Level::Danger);
    assert_eq!(json(&r)["items"][0]["allowed_by_user"], true);
    // Granted for another category only: no note.
    let data = Data {
        allow: vec![AllowEntry::new("phish.test", &[Category::Ads])],
        ..Data::default()
    };
    let r = text(&data.load(), "https://login.phish.test/");
    assert!(!r.items[0].allowed_by_user);
}

#[test]
fn missing_list_report_is_incomplete_never_nomatch() {
    let clean = "Mira https://tienda.test/oferta";
    let full = text(&Data::default().load(), clean);
    assert_eq!(full.level, Level::NoMatch, "{full:#?}");
    assert!(full.complete());
    for slot in [
        ListSlot::Phishing,
        ListSlot::Malware,
        ListSlot::Shorteners,
        ListSlot::Hosting,
        ListSlot::Psl,
        ListSlot::Brands,
    ] {
        for why in [MissingWhy::NotGiven, MissingWhy::Unreadable] {
            let lists = Data::default().without(slot, why).load();
            let r = text(&lists, clean);
            assert!(!r.complete(), "{slot:?} {why:?}: {r:#?}");
            assert_eq!(r.level, Level::Unchecked, "{slot:?} {why:?}");
            let missing = IssueCode::missing(slot, why).expect("an issue");
            assert!(
                r.items.iter().any(|i| i.issues.contains(&missing)),
                "{slot:?} {why:?}: {r:#?}"
            );
            let v = json(&r);
            assert_eq!(v["complete"], false);
            assert_ne!(v["level"], "nomatch");
        }
    }
    // Without a PSL the bare domains of the text were not searched: even a text with no link is
    // incomplete, never «nothing to check».
    let lists = Data::default()
        .without(ListSlot::Psl, MissingWhy::NotGiven)
        .load();
    let r = text(&lists, "escribe a tienda.test cuando puedas");
    assert!(
        r.issues.contains(&IssueCode::BareDomainsNotSearched),
        "{r:#?}"
    );
    assert_eq!(r.level, Level::Unchecked);
    assert!(!r.complete());
}

/// Plan 5c Task FP-7 (amendment 66): `malware` absent by the installed manifest is outside
/// what the generation checks. A link with no signal, every other list loaded, is «Sin
/// coincidencias», complete, with no issue and the note `no_list:malware`.
#[test]
fn malware_absent_by_manifest_allows_no_match_with_note() {
    let lists = Data::default()
        .without(ListSlot::Malware, MissingWhy::AbsentByManifest)
        .load();
    assert_eq!(
        lists.missing_why(ListSlot::Malware),
        Some(MissingWhy::AbsentByManifest)
    );
    let r = text(&lists, "Mira https://tienda.test/oferta");
    assert_eq!(r.level, Level::NoMatch, "{r:#?}");
    assert!(r.complete(), "{r:#?}");
    assert!(r.issues.is_empty() && r.items.iter().all(|i| i.issues.is_empty()));
    assert_eq!(r.notes, ["no_list:malware"]);
    let v = json(&r);
    assert_eq!(v["notes"], serde_json::json!(["no_list:malware"]));
    assert_eq!(v["level"], "nomatch");
    assert_eq!(v["complete"], true);
    // Every result carries it: «Peligro», «Precaución», nothing to check, a QR, a text too long.
    let danger = text(&lists, "https://login.phish.test/");
    assert_eq!(
        (danger.level, danger.notes.as_slice()),
        (Level::Danger, &["no_list:malware"][..])
    );
    let caution = text(&lists, "http://bit.ly/abc");
    assert_eq!(caution.level, Level::Caution, "{caution:#?}");
    assert_eq!(caution.notes, ["no_list:malware"]);
    assert_eq!(text(&lists, "nada").notes, ["no_list:malware"]);
    assert_eq!(
        qr(&lists, "https://tienda.test/").notes,
        ["no_list:malware"]
    );
    let long = text(&lists, &"a".repeat(CheckLimits::default().text_bytes + 1));
    assert_eq!(long.notes, ["no_list:malware"]);
    // A list that is there, or missing for any other reason, gives no note.
    assert!(
        text(&Data::default().load(), "https://tienda.test/")
            .notes
            .is_empty()
    );
    for why in [MissingWhy::NotGiven, MissingWhy::Unreadable] {
        let lists = Data::default().without(ListSlot::Malware, why).load();
        let r = text(&lists, "https://tienda.test/");
        assert!(r.notes.is_empty(), "{why:?}");
        assert_ne!(r.level, Level::NoMatch, "{why:?}");
    }
}

/// Plan 5c Task FP-7: only `malware` may be absent by the manifest. `phishing` (and any
/// «Precaución» list or data) given as absent is a missing list, as before: never «Sin
/// coincidencias», and no note.
#[test]
fn phishing_absent_by_manifest_is_still_unchecked() {
    for slot in [
        ListSlot::Phishing,
        ListSlot::Shorteners,
        ListSlot::Hosting,
        ListSlot::Psl,
        ListSlot::Brands,
    ] {
        let lists = Data::default()
            .without(slot, MissingWhy::AbsentByManifest)
            .load();
        assert_eq!(
            lists.missing_why(slot),
            Some(MissingWhy::NotGiven),
            "{slot:?}"
        );
        let r = text(&lists, "Mira https://tienda.test/oferta");
        assert_eq!(r.level, Level::Unchecked, "{slot:?}: {r:#?}");
        assert!(!r.complete());
        assert!(r.notes.is_empty(), "{slot:?}");
        let missing = IssueCode::ListMissing(slot);
        assert!(
            r.items.iter().any(|i| i.issues.contains(&missing)),
            "{slot:?}: {r:#?}"
        );
        let v = json(&r);
        assert_ne!(v["level"], "nomatch");
    }
    let lists = Data::default()
        .without(ListSlot::Phishing, MissingWhy::AbsentByManifest)
        .load();
    let r = text(&lists, "https://tienda.test/");
    assert!(
        r.items[0]
            .issues
            .contains(&IssueCode::ListMissing(ListSlot::Phishing))
    );
    assert_eq!(json(&r)["items"][0]["issues"][0], "list_missing:phishing");
}

#[test]
fn parameter_list_missing_only_stops_cleaning() {
    let lists = Data::default()
        .without(ListSlot::Params, MissingWhy::Unreadable)
        .load();
    let r = text(&lists, "https://tienda.test/?utm_source=x");
    assert_eq!(r.level, Level::NoMatch, "{r:#?}");
    assert!(r.complete());
    assert_eq!(r.items[0].clean, CleanOutcome::NotCleaned);
}

#[test]
fn unreadable_links_are_unchecked_never_nomatch() {
    let lists = Data::default().load();
    let long = format!("https://tienda.test/{}", "a".repeat(5000));
    for (t, issue) in [
        ("https://a!b.test/", IssueCode::BadHost),
        ("https://[::1/", IssueCode::Unparsable),
        (long.as_str(), IssueCode::LinkTooLong),
    ] {
        // `https://a!b.test/` also gives the bare domain `b.test`, read again after the name.
        let r = text(&lists, t);
        // The link as written (cut in the report when it is long).
        let it = r
            .items
            .iter()
            .find(|i| i.text.starts_with("https://") && t.starts_with(i.text.as_str()))
            .expect("the link");
        assert_eq!(it.issues, vec![issue], "{t}");
        assert_eq!(it.level, Level::Unchecked, "{t}");
        assert!(it.host.is_none());
        assert_eq!(r.level, Level::Unchecked, "{t}");
        assert!(!r.complete());
    }
    // The text of a long item is cut in the report, on a character boundary.
    let r = text(&lists, &format!("https://tienda.test/{}", "ñ".repeat(3000)));
    assert!(r.items[0].text.len() <= CheckLimits::default().link_bytes);
    assert!(r.items[0].issues.contains(&IssueCode::LinkTooLong));
}

#[test]
fn time_limit_marks_remaining_items() {
    let lists = Data::default().load();
    let t = "https://uno.test/ https://login.phish.test/ dos.test";
    let r = check_text(&lists, t, Instant::now(), &CheckLimits::default());
    assert_eq!(r.items.len(), 3, "every item is reported: {r:#?}");
    for it in &r.items {
        assert_eq!(it.issues, vec![IssueCode::TimeLimit], "{it:?}");
        assert_eq!(it.level, Level::Unchecked);
        assert!(it.signals.is_empty());
        assert!(it.host.is_none());
    }
    assert!(r.issues.contains(&IssueCode::TimeLimit));
    assert_eq!(r.level, Level::Unchecked);
    assert!(!r.complete());
    assert_eq!(json(&r)["items"][1]["issues"][0], "time_limit");
}

/// Texts that made the check read the rest of the text again from each link: a sign that UTS-46 maps
/// or ignores, `www.` and a script written without spaces. And one with a line break and something
/// that is no name by turns.
const REPEATED: [&str; 4] = [
    "\u{2122}www.a\u{4E2D}.b",
    "\u{2122}www.\u{E01}.b\u{4E2D}",
    "\u{2064}www.\u{E01}.b\u{4E2D}",
    "_\t%",
];

/// Eight times the text takes some eight times as long, never sixty-four.
#[test]
fn the_work_grows_as_the_text_does() {
    let lists = Data::default().load();
    let limits = CheckLimits::default();
    for piece in REPEATED {
        assert_grows_as_the_text(
            piece,
            64 * 1024,
            |bytes| piece.repeat(bytes / piece.len()),
            |text| {
                let _ = check_text(&lists, text, later(), &limits);
            },
        );
    }
}

/// A domain that is written again is not asked again to every brand: with eight times the text and eight times the
/// domains of the brands, the work is some eight times as much, never sixty-four.
#[test]
fn a_repeated_domain_is_asked_to_the_brands_once() {
    const SIZE: usize = 16 * 1024;
    const BRANDS: usize = 128;
    let with_brands = |count: usize| {
        let brand = |i: usize| {
            let domains: Vec<String> = (0..8).map(|n| format!("\"d{n}.marca{i}.test\"")).collect();
            let domains = domains.join(",");
            format!(r#"{{"id":"marca{i}","tokens":["marca{i}"],"domains":[{domains}]}}"#)
        };
        let brands: Vec<String> = (0..count).map(brand).collect();
        let brands = format!(r#"{{"version":1,"brands":[{}]}}"#, brands.join(","));
        let data = Data {
            brands: brands.into_bytes(),
            ..Data::default()
        };
        let lists = data.load();
        assert!(lists.missing().is_empty(), "{:?}", lists.missing());
        lists
    };
    let few = with_brands(BRANDS / check_growth::TIMES as usize);
    let many = with_brands(BRANDS);
    assert_grows_as_the_text(
        "a.test",
        SIZE,
        |bytes| "a.test ".repeat(bytes / 7),
        |text| {
            let lists = if text.len() > SIZE / 2 { &many } else { &few };
            let _ = check_text(lists, text, later(), &CheckLimits::default());
        },
    );
}

/// The name of a brand, again and again before a colon: whether one is the sender costs the same however many they
/// are.
#[test]
fn a_repeated_name_grows_as_the_text_does() {
    let brands = r#"{"version":1,"brands":[{"id":"zot","tokens":["zot"],"domains":["zot.test"],"names":["Zot"]}]}"#;
    let data = Data {
        brands: brands.as_bytes().to_vec(),
        ..Data::default()
    };
    let lists = data.load();
    assert!(lists.missing().is_empty(), "{:?}", lists.missing());
    assert_grows_as_the_text(
        "Zot",
        64 * 1024 - 1,
        |bytes| format!("{}:", "Zot ".repeat(bytes / 4)),
        |text| {
            let _ = check_text(&lists, text, later(), &CheckLimits::default());
        },
    );
}

/// The search for links looks at the clock too: once the time has passed it stops, and says so.
#[test]
fn the_search_stops_at_the_deadline() {
    let lists = Data::default().load();
    let limits = CheckLimits::default();
    let names: String = (0..5_000).map(|i| format!("a{i}.test ")).collect();
    let across: String = (0..2_500)
        .map(|i| format!("https://a{i}\nb.test "))
        .collect();
    for t in [names, across] {
        let whole = text(&lists, &t);
        assert!(whole.more > 2_000, "{}", whole.more);
        let cut = check_text(&lists, &t, Instant::now(), &limits);
        assert!(cut.more < whole.more / 4, "{} {}", cut.more, whole.more);
        assert!(!cut.items.is_empty() && !cut.complete());
        assert!(
            cut.issues.contains(&IssueCode::TimeLimit),
            "{:?}",
            cut.issues
        );
        assert_eq!(cut.level, Level::Unchecked);
    }
}

#[test]
fn more_than_twenty_is_incomplete() {
    let lists = Data::default().load();
    let t: Vec<String> = (0..21)
        .map(|i| format!("https://s{i}.tienda.test/"))
        .collect();
    let r = text(&lists, &t.join(" "));
    assert_eq!(r.items.len(), 20);
    assert_eq!(r.more, 1);
    assert!(r.issues.contains(&IssueCode::TooManyItems), "{r:#?}");
    assert!(!r.complete());
    assert_eq!(r.level, Level::Unchecked);
    let v = json(&r);
    assert_eq!(v["more"], 1);
    assert_eq!(v["complete"], false);
}

#[test]
fn no_link_is_empty_and_complete() {
    let r = text(&Data::default().load(), "hola, ¿quedamos mañana?");
    assert_eq!(r.level, Level::Empty);
    assert!(r.complete());
    assert!(r.items.is_empty());
}

#[test]
fn text_over_the_limit_is_never_read() {
    let lists = Data::default().load();
    let limits = CheckLimits::default();
    let t = format!(
        "https://login.phish.test/ {}",
        "a".repeat(limits.text_bytes)
    );
    let r = check_text(&lists, &t, later(), &limits);
    assert!(r.items.is_empty());
    assert_eq!(r.issues, vec![IssueCode::TextTooLong]);
    assert_eq!(r.level, Level::Unchecked);
    assert!(!r.complete());
}

// --- Items ------------------------------------------------------------------------------------

#[test]
fn bare_domain_is_reported_as_written_without_http() {
    let lists = Data::default().load();
    let r = text(
        &lists,
        "escribe a soporte@ayuda.test o entra en tienda.test",
    );
    let domain = item(&r, "tienda.test");
    assert_eq!(domain.source, ItemSource::Domain);
    assert!(domain.signals.is_empty(), "{domain:?}");
    assert_eq!(domain.clean, CleanOutcome::NotApplicable);
    assert_eq!(domain.level, Level::NoMatch);
    let email = item(&r, "ayuda.test");
    assert_eq!(email.source, ItemSource::Email);
    assert!(!has(email, SignalCode::Http));
    let v = json(&r);
    let sources: Vec<&str> = v["items"]
        .as_array()
        .expect("items")
        .iter()
        .map(|i| i["source"].as_str().expect("source"))
        .collect();
    assert_eq!(sources, ["email", "domain"]);
}

#[test]
fn bare_domain_in_a_danger_list_is_danger() {
    let r = text(&Data::default().load(), "visita cuenta.phish.test hoy");
    let it = item(&r, "cuenta.phish.test");
    assert_eq!(it.level, Level::Danger);
    assert_eq!(it.registrable.as_deref(), Some("phish.test"));
}

#[test]
fn public_suffix_host_highlights_the_whole_host() {
    let r = text(&Data::default().load(), "https://co.uk/");
    let it = &r.items[0];
    assert_eq!(it.host.as_deref(), Some("co.uk"));
    assert_eq!(it.registrable.as_deref(), Some("co.uk"));
}

#[test]
fn unicode_host_is_shown_beside_ascii() {
    let r = text(&Data::default().load(), "https://bücher.test/");
    let it = &r.items[0];
    assert_eq!(it.host.as_deref(), Some("xn--bcher-kva.test"));
    assert_eq!(it.host_unicode.as_deref(), Some("bücher.test"));
    assert_eq!(it.registrable.as_deref(), Some("xn--bcher-kva.test"));
}

#[test]
fn link_without_host_has_no_host() {
    let r = text(&Data::default().load(), "javascript:alert(1)");
    let it = &r.items[0];
    assert!(it.host.is_none() && it.host_unicode.is_none() && it.registrable.is_none());
    assert!(has(it, SignalCode::SchemeDangerous));
    assert_eq!(it.level, Level::Caution);
    assert_eq!(it.clean, CleanOutcome::NotApplicable);
}

#[test]
fn tracking_parameters_are_cleaned_apart_from_the_level() {
    let r = text(
        &Data::default().load(),
        "https://tienda.test/p?id=7&utm_source=sms&fbclid=x",
    );
    let it = &r.items[0];
    assert_eq!(it.level, Level::NoMatch);
    assert_eq!(
        it.clean,
        CleanOutcome::Cleaned {
            url: "https://tienda.test/p?id=7".into(),
            removed: vec!["utm_source".into(), "fbclid".into()],
        }
    );
    let v = json(&r);
    assert_eq!(v["items"][0]["clean"]["status"], "cleaned");
    assert_eq!(v["items"][0]["clean"]["url"], "https://tienda.test/p?id=7");
    assert_eq!(v["items"][0]["clean"]["removed"][1], "fbclid");
    let r = text(&Data::default().load(), "https://tienda.test/p?id=7");
    let v = json(&r);
    assert_eq!(v["items"][0]["clean"]["status"], "unchanged");
    assert_eq!(v["items"][0]["clean"]["url"], Value::Null);
    assert_eq!(v["items"][0]["clean"]["removed"], serde_json::json!([]));
}

#[test]
fn signals_are_cut_with_danger_kept_first() {
    let limits = CheckLimits {
        part_bytes: 4,
        signals_per_item: 1,
        ..CheckLimits::default()
    };
    let lists = Data::default().load();
    // `list_phishing`, `http`, `port`: one is kept, the danger one, and the level stays danger.
    let r = check_text(&lists, "http://ñañañaña.phish.test:8080/", later(), &limits);
    let it = &r.items[0];
    assert_eq!(it.signals.len(), 1, "{it:?}");
    assert_eq!(it.signals[0].code, SignalCode::ListPhishing);
    assert!(it.signals[0].part.len() <= 4);
    assert_eq!(it.signals[0].part, "ña");
    assert_eq!(it.level, Level::Danger);
}

// --- The JSON ---------------------------------------------------------------------------------

#[test]
fn report_json_round_trips_schema() {
    let lists = Data::default().load();
    let r = text(
        &lists,
        "https://login.phish.test/?utm_source=x http://bit.ly/abc ayuda@tienda.test",
    );
    let v = json(&r);
    assert_eq!(
        keys(&v),
        BTreeSet::from([
            "version", "level", "complete", "issues", "more", "qr", "signals", "items", "notes"
        ])
    );
    assert_eq!(v["version"], 1);
    assert_eq!(v["level"], r.level.code());
    assert_eq!(v["complete"], r.complete());
    assert_eq!(v["more"], r.more);
    assert_eq!(v["qr"], Value::Null);
    let issues: Vec<&str> = r.issues.iter().map(|i| i.code()).collect();
    assert_eq!(v["issues"], serde_json::json!(issues));
    let items = v["items"].as_array().expect("items");
    assert_eq!(items.len(), r.items.len());
    for (j, it) in items.iter().zip(&r.items) {
        assert_eq!(
            keys(j),
            BTreeSet::from([
                "text",
                "source",
                "level",
                "host",
                "host_unicode",
                "registrable",
                "signals",
                "issues",
                "allowed_by_user",
                "clean",
            ])
        );
        assert_eq!(j["text"], it.text.as_str());
        assert_eq!(j["level"], it.level.code());
        assert_eq!(j["host"], serde_json::json!(it.host));
        assert_eq!(j["host_unicode"], serde_json::json!(it.host_unicode));
        assert_eq!(j["registrable"], serde_json::json!(it.registrable));
        assert_eq!(j["allowed_by_user"], it.allowed_by_user);
        let issues: Vec<&str> = it.issues.iter().map(|i| i.code()).collect();
        assert_eq!(j["issues"], serde_json::json!(issues));
        let signals = j["signals"].as_array().expect("signals");
        assert_eq!(signals.len(), it.signals.len());
        for (s, sig) in signals.iter().zip(&it.signals) {
            assert_eq!(keys(s), BTreeSet::from(["code", "severity", "part"]));
            assert_eq!(s["code"], sig.code.code());
            assert_eq!(s["severity"], sig.code.severity().code());
            assert_eq!(s["part"], sig.part.as_str());
        }
        assert_eq!(
            keys(&j["clean"]),
            BTreeSet::from(["status", "url", "removed"])
        );
        assert_eq!(j["clean"]["status"], it.clean.code());
    }
    assert_eq!(v["signals"], serde_json::json!([]));
    // The signals of the text itself, with no item.
    let r = text(
        &lists,
        "Llama al (+34) 806 12 34 56 o al 807-123-456, o al 806123456",
    );
    assert_eq!((r.level, r.items.len()), (Level::Caution, 0));
    let signal = |part: &str| serde_json::json!({"code": "qr_premium_number", "severity": "caution", "part": part});
    assert_eq!(
        json(&r)["signals"],
        serde_json::json!([
            signal("+34806123456"),
            signal("807123456"),
            signal("806123456")
        ])
    );
    assert!(r.complete());
    // A QR report: `qr` is an object with exactly these keys.
    let r = qr(&lists, "WIFI:T:nopass;S:Cafe;;");
    let v = json(&r);
    assert_eq!(
        keys(&v["qr"]),
        BTreeSet::from(["kind", "fields", "signals", "redacted"])
    );
    assert_eq!(v["qr"]["redacted"], true);
    assert_eq!(v["qr"]["kind"], "wifi");
    assert_eq!(v["qr"]["fields"]["ssid"], serde_json::json!(["Cafe"]));
    assert_eq!(v["qr"]["signals"][0]["code"], "qr_wifi_open");
    assert_eq!(v["qr"]["signals"][0]["severity"], "caution");
    assert_eq!(v["qr"]["signals"][0]["part"], "Cafe");
    // A text with a `WIFI` marker behind an invisible filler: the engine says it redacted, so a
    // screen never shows the raw content (review of Task 22, C-1); a plain text says it did not.
    let v = json(&qr(&lists, "W\u{3164}IFI:S:red;T:WPA;P:secreto;;"));
    assert_eq!(v["qr"]["kind"], "text");
    assert_eq!(v["qr"]["redacted"], true);
    assert!(!v.to_string().contains("secreto"));
    let v = json(&qr(&lists, "how I find it"));
    assert_eq!(v["qr"]["redacted"], false);
}

#[test]
fn hostile_text_stays_valid_escaped_json() {
    let lists = Data::default().load();
    let t = "https://tienda.test/\u{1}\"\\\u{202e}x?\u{7}%22=1&utm_\u{202e}=2";
    let r = text(&lists, t);
    let s = r.to_json();
    let v: Value = serde_json::from_str(&s).expect("valid JSON");
    assert_eq!(v["items"][0]["text"], r.items[0].text.as_str());
    assert!(!s.contains('\u{1}') && !s.contains('\u{7}'), "{s}");
}

#[test]
fn oversized_report_drops_last_items_and_says_so() {
    let it = ItemReport {
        text: "\u{1}".repeat(4096),
        source: ItemSource::Link,
        level: Level::Caution,
        host: Some("tienda.test".into()),
        host_unicode: Some("tienda.test".into()),
        registrable: Some("tienda.test".into()),
        signals: vec![Signal {
            code: SignalCode::Http,
            part: "http".into(),
        }],
        issues: Vec::new(),
        allowed_by_user: false,
        clean: CleanOutcome::Cleaned {
            url: "\u{2}".repeat(4096),
            removed: vec!["\u{3}".repeat(4096)],
        },
    };
    // Only the check of a text makes a complete report.
    let mut report = text(&Data::default().load(), "hola");
    assert!(report.complete());
    report.level = Level::Caution;
    report.items = vec![it; 20];
    report.notes = vec!["no_list:malware"];
    let s = report.to_json();
    assert!(s.len() <= MAX_REPORT_BYTES, "{} bytes", s.len());
    let v: Value = serde_json::from_str(&s).expect("JSON");
    let kept = v["items"].as_array().expect("items").len();
    assert!(kept < 20 && kept > 0, "{kept}");
    assert_eq!(v["more"], 20 - kept);
    assert_eq!(v["complete"], false);
    assert_eq!(v["level"], "caution");
    assert_eq!(v["issues"], serde_json::json!(["report_too_large"]));
    // A cut report keeps its notes (plan 5c Task FP-7).
    assert_eq!(v["notes"], serde_json::json!(["no_list:malware"]));
    // A small report is written whole.
    report.items = Vec::new();
    assert_eq!(
        serde_json::from_str::<Value>(&report.to_json()).expect("JSON")["complete"],
        true
    );
}

/// A card of `host`, with `level`.
fn card(host: &str, level: Level) -> ItemReport {
    ItemReport {
        text: format!("https://{host}"),
        source: ItemSource::Link,
        level,
        host: Some(host.into()),
        host_unicode: Some(host.into()),
        registrable: Some(host.into()),
        signals: Vec::new(),
        issues: Vec::new(),
        allowed_by_user: false,
        clean: CleanOutcome::Unchanged,
    }
}

/// A report whose cards are `items`, with `level`, that had no doubt.
fn report_of(items: Vec<ItemReport>, level: Level) -> CheckReport {
    let mut report = text(&Data::default().load(), "hola");
    assert!(report.complete());
    report.level = level;
    report.items = items;
    report
}

/// The report of `r`, which has more cards than a report shows: 100 of them, the others in `more`, its own
/// issues and `report_too_large`, and its own level, never a clean one.
fn assert_cut_to_100(r: &CheckReport) -> Value {
    assert!(r.items.len() > 100, "{} cards", r.items.len());
    let v = json(r);
    assert_eq!(v["items"].as_array().expect("items").len(), 100);
    assert_eq!(v["more"], r.more + r.items.len() - 100);
    assert_eq!(v["complete"], false);
    let level = if r.level == Level::NoMatch {
        Level::Unchecked
    } else {
        r.level
    };
    assert_eq!(v["level"], level.code());
    let mut issues: Vec<&str> = r.issues.iter().map(|issue| issue.code()).collect();
    issues.push("report_too_large");
    assert_eq!(v["issues"], serde_json::json!(issues));
    v
}

/// 20 items with 4 addresses inside each are 100 cards: no report within those limits is cut.
#[test]
fn a_report_of_100_cards_is_whole() {
    let link = |n: usize| {
        let inside = (0..4).map(|k| format!("u{k}=https%3A%2F%2Fb{k}.c{n}.test"));
        format!(
            "https://a{n}.test/r?{}",
            inside.collect::<Vec<_>>().join("&")
        )
    };
    let t: Vec<String> = (0..20).map(link).collect();
    let r = text(&Data::default().load(), &t.join(" "));
    assert_eq!(r.items.len(), 100);
    assert_eq!((r.level, r.complete()), (Level::NoMatch, true));
    let v = json(&r);
    assert_eq!(v["items"].as_array().expect("items").len(), 100);
    assert_eq!((&v["level"], &v["more"]), (&"nomatch".into(), &0.into()));
    assert_eq!(v["complete"], true);
    assert_eq!(v["issues"], serde_json::json!([]));
}

#[test]
fn a_report_of_101_cards_loses_the_last_one_and_says_so() {
    for level in [
        Level::NoMatch,
        Level::Unchecked,
        Level::Caution,
        Level::Danger,
    ] {
        let cards = |n| (0..n).map(|n| card(&format!("a{n}.test"), level)).collect();
        let v = json(&report_of(cards(100), level));
        assert_eq!(v["items"].as_array().expect("items").len(), 100);
        assert_eq!((&v["complete"], &v["more"]), (&true.into(), &0.into()));
        assert_eq!(v["level"], level.code());
        let v = assert_cut_to_100(&report_of(cards(101), level));
        assert_eq!(v["items"][0]["host"], "a0.test");
        assert_eq!(v["items"][99]["host"], "a99.test");
    }
}

/// The cards that stay are the worst ones, in the order of the text.
#[test]
fn a_report_of_many_cards_keeps_the_worst_ones() {
    let mut cards: Vec<ItemReport> = (0..1000)
        .map(|n| card(&format!("a{n}.test"), Level::NoMatch))
        .collect();
    cards.push(card("phish.test", Level::Danger));
    let v = assert_cut_to_100(&report_of(cards.clone(), Level::Danger));
    assert_eq!(v["items"][98]["host"], "a98.test");
    assert_eq!(v["items"][99]["host"], "phish.test");
    cards.insert(500, card("unread.test", Level::Unchecked));
    cards.insert(700, card("corto.test", Level::Caution));
    let v = assert_cut_to_100(&report_of(cards, Level::Danger));
    let last: Vec<&Value> = (96..100).map(|n| &v["items"][n]["host"]).collect();
    assert_eq!(
        last,
        ["a96.test", "unread.test", "corto.test", "phish.test"]
    );
}

/// The longest texts with the most cards: one link that goes on in another way each time it is written, and names
/// of a listed site.
#[test]
fn a_text_with_a_thousand_cards_gives_100() {
    let lists = Data::default().load();
    let max = CheckLimits::default().text_bytes;
    let fill = |piece: &dyn Fn(usize) -> String| {
        let mut out = String::new();
        for piece in (0..3000).map(piece) {
            if out.len() + piece.len() > max {
                break;
            }
            out.push_str(&piece);
        }
        out
    };
    let glued = fill(&|n| format!("https://a.test/r?u=https%3A%2F%2Fb.test中.c{n}.test "));
    let r = text(&lists, &glued);
    assert!(r.items.len() > 1000, "{} cards", r.items.len());
    let v = assert_cut_to_100(&r);
    assert_eq!(v["level"], "unchecked");

    let r = text(&lists, &fill(&|n| format!("a{n}.phish.test ")));
    assert!(r.items.len() > 2000, "{} cards", r.items.len());
    let v = assert_cut_to_100(&r);
    assert_eq!(v["level"], "danger");
    for item in v["items"].as_array().expect("items") {
        assert_eq!(item["level"], "danger", "{item}");
    }
}

// --- QR ---------------------------------------------------------------------------------------

#[test]
fn qr_wifi_report_has_no_password() {
    let lists = Data::default().load();
    let r = qr(&lists, "WIFI:T:WPA;S:Casa;P:SuperSecreto99;;");
    let s = r.to_json();
    assert!(!s.contains("SuperSecreto99"), "{s}");
    let v = json(&r);
    assert_eq!(v["qr"]["kind"], "wifi");
    assert_eq!(v["qr"]["fields"]["ssid"], serde_json::json!(["Casa"]));
    assert_eq!(v["qr"]["fields"]["security"], serde_json::json!(["WPA"]));
    assert!(!format!("{r:?}").contains("SuperSecreto99"));
}

#[test]
fn qr_wifi_open_is_caution() {
    let r = qr(&Data::default().load(), "WIFI:T:nopass;S:Cafe;;");
    assert_eq!(r.level, Level::Caution);
    let q = r.qr.as_ref().expect("qr");
    assert_eq!(q.kind, QrKind::Wifi);
    assert_eq!(q.signals[0].code, SignalCode::QrWifiOpen);
    assert_eq!(q.signals[0].code.severity(), Severity::Caution);
}

#[test]
fn repeated_qr_fields_keep_every_value() {
    let lists = Data::default().load();
    let r = qr(
        &lists,
        "BEGIN:VCARD\nVERSION:3.0\nFN:Ana\nTEL:600111222\nEMAIL:ana@uno.test\nTEL:600333444\n\
         EMAIL:ana@dos.test\nEND:VCARD",
    );
    let v = json(&r);
    assert_eq!(v["qr"]["kind"], "contact");
    assert_eq!(
        v["qr"]["fields"]["tel"],
        serde_json::json!(["600111222", "600333444"])
    );
    assert_eq!(
        v["qr"]["fields"]["email"],
        serde_json::json!(["ana@uno.test", "ana@dos.test"])
    );
    assert_eq!(v["qr"]["fields"]["name"], serde_json::json!(["Ana"]));
    // The e-mail domains are checked as items.
    assert!(r.items.iter().any(|i| i.text == "uno.test"), "{r:#?}");
}

#[test]
fn wifi_password_address_is_a_report_issue() {
    let lists = Data::default().load();
    let r = qr(&lists, "WIFI:S:net;T:WPA;P:https://evil.example/login;;");
    let s = r.to_json();
    let v = json(&r);
    assert_eq!(
        v["issues"],
        serde_json::json!(["wifi_password_holds_address"])
    );
    assert_eq!(v["complete"], false);
    assert_ne!(v["level"], "nomatch");
    assert_eq!(r.level, Level::Unchecked);
    assert!(!s.contains("evil.example"), "{s}");
    assert!(!s.contains("https://evil.example/login"), "{s}");
}

#[test]
fn qr_link_is_checked_like_a_text() {
    let r = qr(&Data::default().load(), "https://login.phish.test/x");
    assert_eq!(r.level, Level::Danger);
    assert_eq!(r.qr.as_ref().expect("qr").kind, QrKind::Url);
    assert_eq!(r.items[0].text, "https://login.phish.test/x");
}

#[test]
fn qr_over_the_limit_is_an_error() {
    let payload = "a".repeat(CheckLimits::default().qr_bytes + 1);
    assert!(
        check_qr(
            &Data::default().load(),
            &payload,
            later(),
            &CheckLimits::default()
        )
        .is_err()
    );
}

// --- the codes of the report -------------------------------------------------------------------------------------

/// Every code that crosses JNI in the report, by field, is in the table «Códigos del informe» of
/// `docs/formats.md`, and the table has nothing else. The Kotlin test
/// `every_engine_code_has_a_kotlin_mapping` (Task 20) reads the same table.
#[test]
fn codes_match_formats_md() {
    let doc = include_str!("../../../../docs/formats.md");
    let start = doc
        .find("#### Códigos del informe")
        .expect("the table of codes in docs/formats.md");
    let rest = &doc[start..];
    let body = &rest[rest.find('\n').expect("heading line")..];
    let end = body.find("\n#").unwrap_or(body.len());
    let mut table = BTreeSet::new();
    for line in body[..end].lines() {
        let cells: Vec<&str> = line.split('|').map(str::trim).collect();
        if let [_, field, code, ..] = cells.as_slice()
            && field.starts_with('`')
        {
            table.insert((
                field.trim_matches('`').to_string(),
                code.trim_matches('`').to_string(),
            ));
        }
    }
    let mut engine = BTreeSet::new();
    let mut add = |field: &str, code: &str| {
        engine.insert((field.to_string(), code.to_string()));
    };
    for level in [
        Level::Danger,
        Level::Caution,
        Level::NoMatch,
        Level::Unchecked,
        Level::Empty,
    ] {
        add("level", level.code());
    }
    for severity in [Severity::Danger, Severity::Caution] {
        add("severity", severity.code());
    }
    for code in SignalCode::ALL {
        add("signals[].code", code.code());
    }
    for issue in IssueCode::all() {
        add("issues[]", issue.code());
    }
    for kind in QrKind::ALL {
        add("qr.kind", kind.code());
    }
    for clean in [
        CleanOutcome::Cleaned {
            url: String::new(),
            removed: Vec::new(),
        },
        CleanOutcome::Unchanged,
        CleanOutcome::NotCleaned,
        CleanOutcome::NotApplicable,
    ] {
        add("clean.status", clean.code());
    }
    for source in ItemSource::ALL {
        add("source", source.code());
    }
    for note in NOTES {
        add("notes[]", note);
    }
    let missing: Vec<_> = engine.difference(&table).collect();
    let extra: Vec<_> = table.difference(&engine).collect();
    assert!(missing.is_empty(), "not in the table: {missing:?}");
    assert!(
        extra.is_empty(),
        "in the table, not in the engine: {extra:?}"
    );
}

#[test]
fn issue_codes_are_unique() {
    let all = IssueCode::all();
    let codes: BTreeSet<&str> = all.iter().map(|i| i.code()).collect();
    assert_eq!(codes.len(), all.len());
}

/// Review M1: when the report is cut, the item that decided its level is kept. Here 19 links
/// with 3 200 control characters each (6 JSON bytes apiece) come before the phishing link, which
/// a cut by text order alone would drop.
#[test]
fn oversized_report_keeps_the_item_that_decided_the_level() {
    let lists = Data::default().load();
    let mut t: String = (0..19)
        .map(|n| format!("https://a{n}.test/{} ", "\u{1}".repeat(3200)))
        .collect();
    t.push_str("https://login.phish.test/x");
    let r = text(&lists, &t);
    assert_eq!(r.level, Level::Danger);
    let v = json(&r);
    assert_eq!(v["level"], "danger");
    assert_eq!(v["complete"], false);
    assert_eq!(v["issues"], serde_json::json!(["report_too_large"]));
    let items = v["items"].as_array().expect("items");
    assert!(
        items.len() < 20,
        "{} items: the report was not cut",
        items.len()
    );
    assert_eq!(v["more"], 20 - items.len());
    let last = items.last().expect("an item");
    let last_text = last["text"].as_str().expect("text");
    assert!(
        last_text == "https://login.phish.test/x",
        "the danger item is kept, last in text order: {last_text:.40}"
    );
    assert_eq!(last["registrable"], "phish.test");
    assert_eq!(last["signals"][0]["code"], "list_phishing");
    // The other kept items are the first ones, still in text order.
    for (n, it) in items[..items.len() - 1].iter().enumerate() {
        let text = it["text"].as_str().expect("text");
        assert!(
            text.starts_with(&format!("https://a{n}.test/")),
            "{n}: {text:.30}"
        );
    }
}

/// Review N1 of task 10: an «Unchecked» item ranks above the items with no match, so a cut
/// report keeps the item that made it «Sin comprobar». Here the unreadable link comes last, after
/// 19 links of 3 200 control characters each, which a cut by text order alone would keep instead.
#[test]
fn oversized_report_keeps_the_unchecked_item_that_decided_the_level() {
    let lists = Data::default().load();
    let mut t: String = (0..19)
        .map(|n| format!("https://a{n}.test/{} ", "\u{1}".repeat(3200)))
        .collect();
    t.push_str("https://[::1/");
    let r = text(&lists, &t);
    assert_eq!(r.level, Level::Unchecked);
    let v = json(&r);
    assert_eq!(v["level"], "unchecked");
    assert_eq!(v["complete"], false);
    let items = v["items"].as_array().expect("items");
    assert!(
        items.len() < 20,
        "{} items: the report was not cut",
        items.len()
    );
    assert_eq!(v["more"], 20 - items.len());
    let last = items.last().expect("an item");
    let last_text = last["text"].as_str().expect("text");
    assert!(
        last_text == "https://[::1/",
        "the unchecked item is kept, last in text order: {last_text:.40}"
    );
    assert_eq!(last["level"], "unchecked");
    assert_eq!(last["issues"], serde_json::json!(["unparsable"]));
}

/// A text, its level, whether the check is complete, and its items with their levels.
type Row<'a> = (&'a str, Level, bool, &'a [(&'a str, Level)]);

/// Rows of names written with an escape or with a character a browser maps or ignores, alone and in
/// a link nobody can read: the level, whether it is complete, and every item with its own level.
/// `phish.test` is a suffix entry and `exacto.test` an exact one. A QR code's text gives the same.
#[test]
fn disguised_names_are_read_whole_or_not_checked() {
    use Level::{Caution, Danger, NoMatch, Unchecked};
    let lists = Data {
        phishing: kfl(&[("phish.test", Suffix), ("exacto.test", Exact)]),
        ..Data::default()
    }
    .load();
    let rows: &[Row] = &[
        // Read as a browser reads the host of a link.
        (
            "%70hish.test/acceso",
            Danger,
            false,
            &[("%70hish.test", Danger)],
        ),
        (
            "Entra en %65xacto.test hoy",
            Danger,
            false,
            &[("%65xacto.test", Danger)],
        ),
        ("phish%2Etest/a", Danger, false, &[("phish%2Etest", Danger)]),
        ("x@%70hish.test", Danger, false, &[("%70hish.test", Danger)]),
        (
            "%70hish.test.Gracias",
            Danger,
            false,
            &[("%70hish.test", Danger)],
        ),
        (
            "ph\u{2064}ish.test",
            Danger,
            false,
            &[("ph\u{2064}ish.test", Danger)],
        ),
        (
            "https://%70hish.test/x",
            Danger,
            false,
            &[("https://%70hish.test/x", Danger)],
        ),
        (
            "%74ienda.test/a",
            Unchecked,
            false,
            &[("%74ienda.test", NoMatch)],
        ),
        // Not readable: never a clean result, and nothing said about a part.
        (
            "%2570hish.test/a",
            Unchecked,
            false,
            &[("%2570hish.test", Unchecked)],
        ),
        (
            "phish\u{2024}test",
            Unchecked,
            false,
            &[("phish\u{2024}test", Unchecked)],
        ),
        (
            "https://exa%20mple.test/",
            Unchecked,
            false,
            &[("https://exa%20mple.test/", Unchecked)],
        ),
        (
            "https://banco.test@[::01.2.3.4]/x",
            Unchecked,
            false,
            &[("https://banco.test@[::01.2.3.4]/x", Unchecked)],
        ),
        (
            "http://[::ffff:01.2.3.4]/x",
            Unchecked,
            false,
            &[("http://[::ffff:01.2.3.4]/x", Unchecked)],
        ),
        // The lists are asked about the labels that can be read: a suffix entry covers them…
        (
            "exa%20mple.%70hish.test/a",
            Danger,
            false,
            &[("exa%20mple.%70hish.test", Danger)],
        ),
        (
            "https://exa%20mple.phish%2Etest/a",
            Danger,
            false,
            &[("https://exa%20mple.phish%2Etest/a", Danger)],
        ),
        (
            "https://www.banco.com%20x.%70hish.test/a",
            Danger,
            false,
            &[("https://www.banco.com%20x.%70hish.test/a", Danger)],
        ),
        // … an exact one only a whole host.
        (
            "https://exa%20mple.exacto.test/",
            Unchecked,
            false,
            &[("https://exa%20mple.exacto.test/", Unchecked)],
        ),
        (
            "https://%65xacto.test:99999/",
            Danger,
            false,
            &[("https://%65xacto.test:99999/", Danger)],
        ),
        // A reading of an unreadable link that has something to say is still shown.
        (
            "https://phish.test@[::01.2.3.4]/x",
            Danger,
            false,
            &[
                ("https://phish.test@[::01.2.3.4]/x", Unchecked),
                ("https://phish.test", Danger),
            ],
        ),
        // … and so is the same name written elsewhere in the text.
        (
            "https://banco.test@[::01.2.3.4]/x https://banco.test",
            Unchecked,
            false,
            &[
                ("https://banco.test@[::01.2.3.4]/x", Unchecked),
                ("https://banco.test", NoMatch),
            ],
        ),
        // A symbol beside a name ends it; the name with it is shown only when a list names it.
        (
            "\u{1F449}phish.test",
            Danger,
            false,
            &[("phish.test", Danger)],
        ),
        (
            "\u{AB}tienda.test\u{BB}",
            NoMatch,
            true,
            &[("tienda.test", NoMatch)],
        ),
        (
            "a\u{2013}b.phish.test",
            Danger,
            false,
            &[("b.phish.test", Danger), ("a\u{2013}b.phish.test", Danger)],
        ),
        // The escapes make it no host and hide nothing: it is read as the decoded text.
        (
            "exa%20mple.test/a",
            Unchecked,
            false,
            &[("mple.test", NoMatch)],
        ),
        // Not escapes, and names with no dot, as before.
        (
            "50%off.example",
            Unchecked,
            false,
            &[("off.example", NoMatch)],
        ),
        (
            "50%de descuento en tienda.test",
            NoMatch,
            true,
            &[("tienda.test", NoMatch)],
        ),
        (
            "tienda.test/foto%20playa.jpg",
            NoMatch,
            true,
            &[("tienda.test", NoMatch)],
        ),
        (
            "http://tienda.test",
            Caution,
            true,
            &[("http://tienda.test", Caution)],
        ),
    ];
    for (t, level, complete, items) in rows {
        for r in [text(&lists, t), qr(&lists, t)] {
            let got: Vec<(&str, Level)> =
                r.items.iter().map(|i| (i.text.as_str(), i.level)).collect();
            assert_eq!(
                (r.level, r.complete(), got.as_slice()),
                (*level, *complete, *items),
                "{t:?}"
            );
            for i in r.items.iter().filter(|i| i.host.is_none()) {
                assert!(i.registrable.is_none(), "{t:?}");
                assert!(!i.issues.is_empty(), "{t:?}");
                assert!(!matches!(i.clean, CleanOutcome::Cleaned { .. }), "{t:?}");
            }
        }
    }
}

/// The rule of `check::readings`: bad news from any reading of a name, good news only from the
/// whole. Each row: the listed name (a suffix entry; none if empty), the text, the level and
/// whether the check is complete, pasted and as a QR code.
#[test]
fn bad_news_comes_from_any_reading_and_good_news_from_the_whole() {
    use Level::{Danger, NoMatch, Unchecked};
    let long = |before: usize, sign: char, after: usize, rest: &str| {
        let ignored = |n| "\u{AD}".repeat(n);
        format!("i{}{sign}{}{rest}", ignored(before), ignored(after))
    };
    let rows: &[(&str, &str, Level, bool)] = &[
        // A sign that UTS-46 maps, glued to the name: the piece is looked up, the whole is the item.
        ("phish.test", "\u{2122}phish.test", Danger, false),
        ("phish.test", "phish.test\u{2122}", Danger, false),
        ("phish.test", "\u{2121}phish.test", Danger, false),
        ("phish.test", "\u{2116}phish.test", Danger, false),
        ("phish.test", "\u{2033}phish.test", Danger, false),
        ("phish.test", "\u{FFEB}phish.test", Danger, false),
        ("phish.test", "\u{FFE5}phish.test", Danger, false),
        (
            "phish.test",
            "Banco\u{2122}phish.test/acceso",
            Danger,
            false,
        ),
        ("phish.test", "\u{2033}phish.test\u{2033}", Danger, false),
        (
            "phish.test",
            "https://phish.tes%74\u{770B}\u{770B}",
            Danger,
            false,
        ),
        ("", "\u{2122}phish.test", Unchecked, false),
        ("", "phish.test\u{2122}", Unchecked, false),
        ("", "https://phish.tes%74\u{770B}\u{770B}", Unchecked, false),
        // Userinfo with no scheme.
        (
            "ph-ish.test",
            "banco.test@ph\u{FF0D}ish.test/a",
            Danger,
            false,
        ),
        ("ph-ish.test", "soporte@ph\u{FF0D}ish.test", Danger, false),
        (
            "xn--imal-lw4b.test",
            "user@i\u{2764}mal.test/acceso",
            Danger,
            false,
        ),
        (
            "xn--mal-u68dy61b.test",
            "soporte@\u{4E2D}\u{56FD}mal.test/acceso",
            Danger,
            false,
        ),
        ("phish.test", "ana@correo.test", NoMatch, true),
        // Glued text.
        (
            "ph-ish.test",
            "\u{1F449}ph\u{FF0D}ish.test/acceso",
            Danger,
            false,
        ),
        ("ph-ish.test", "\u{A1}ph\u{FF0D}ish.test!", Danger, false),
        (
            "ph-ish.test",
            "\u{2014}ph\u{FF0D}ish.test\u{2014}",
            Danger,
            false,
        ),
        (
            "ph-ish.test",
            "https://ph\u{FF0D}ish.test, mira",
            Danger,
            false,
        ),
        ("ph-ish.test", "(https://ph\u{FF0D}ish.test)", Danger, false),
        ("ph-ish.test", "https://ph\u{FF0D}ish.test!", Danger, false),
        (
            "xn--imal-lw4b.test",
            "\u{1F449}i\u{2764}mal.test/acceso",
            Danger,
            false,
        ),
        // A tab or a line break inside a name.
        ("phish.test", "https://phi\nsh.test/acceso", Danger, false),
        ("phish.test", "https://phi\tsh.test/acceso", Danger, false),
        ("phish.test", "https://phish\n.test/acceso", Danger, false),
        ("phish.test", "https://phish.\ntest/acceso", Danger, false),
        ("phish.test", "phi\nsh.test/acceso", Danger, false),
        ("phish.test", "phish.\ntest/acceso", Danger, false),
        ("phish.test", "phish\r\n.test", Danger, false),
        ("phish.test", "Mira https://phi\nsh.test hoy", Danger, false),
        ("", "https://phi\nsh.test/acceso", Unchecked, false),
        ("", "phish.\ntest/a", Unchecked, false),
        ("", "phi\nsh.test/acceso", Unchecked, false),
        // In an ordinary message the name across a line break is looked up too, and nothing more.
        ("phish.test", "Mira phi\nsh.test hoy", Danger, true),
        ("phish.test", "Mira phish.\ntest hoy", Danger, true),
        (
            "phish.test",
            "Entra en banco.test/a?b=phi\tsh.test y ya",
            Danger,
            true,
        ),
        ("", "Mira phi\nsh.test hoy", NoMatch, true),
        ("", "https://tienda.test\nGracias por todo", NoMatch, true),
        ("", "Hola Ana\ntienda.test", NoMatch, true),
        ("", "https://a.test\nhttps://b.test", NoMatch, true),
        // After the first `/`, `?` or `#` an escape says nothing about the host; a listed link is found.
        (
            "",
            "banco.test/r?u=https%3A%2F%2Fsocio.test%2Fpromo",
            NoMatch,
            true,
        ),
        ("", "tienda.example/buscar?q=camisa%20roja", NoMatch, true),
        (
            "phish.test",
            "banco.test/r?u=https%3A%2F%2Fphish.test%2Fa",
            Danger,
            true,
        ),
        (
            "phish.test",
            "banco.test/r?u=https://phish.test%2Facceso",
            Danger,
            false,
        ),
        (
            "phish.test",
            "banco.test/r?u=phish.test%26x=1",
            Danger,
            true,
        ),
        (
            "phish.test",
            "banco.test/r?u=https%3A%2F%2Fphish%2Etest%2Flogin.php",
            Danger,
            true,
        ),
        // The escapes make the whole no host.
        ("descuento.test", "Ahorra 50%descuento.test", Danger, false),
        ("", "Ahorra 50%descuento.test", Unchecked, false),
        ("", "100%fabrica.test", Unchecked, false),
        ("", "factura%202026.zip", Unchecked, false),
        ("phish.test", "phish.test%2Facceso", Danger, false),
        ("phish.test", "phish.test%20hoy", Danger, false),
        ("phish.test", "phish.test%40banco.test", Danger, false),
        ("phish.test", "%70hish.test%20hoy", Danger, false),
        ("", "%70hish.test%20hoy", Unchecked, false),
        // A `%` that is no escape, or no text, after a letter: nobody can read the name.
        ("", "ph%zish.test", Unchecked, false),
        ("zish.test", "ph%zish.test", Danger, false),
        ("", "Mira ph%zish.test/a hoy", Unchecked, false),
        ("", "ana@ph%zish.test", Unchecked, false),
        ("", "ph%deish.test", Unchecked, false),
        ("", "phish%2.test", Unchecked, false),
        ("", "ph%%ish.test", Unchecked, false),
        ("", "ph%.%ish.test", Unchecked, false),
        ("", "Mira ph%%%%zish.test/a hoy", Unchecked, false),
        ("", "ph%\u{2122}ish.test", Unchecked, false),
        ("", "50%%off.test", Unchecked, false),
        ("", "phish%.test", Unchecked, false),
        ("", "phish.tes%7", Unchecked, false),
        ("", "https://ph%zish.test/", Unchecked, false),
        // With digits before it, or nothing, it is a percent sign.
        ("", "50%off.test", Unchecked, false),
        ("off.test", "50%off.test", Danger, false),
        ("", "Oferta%2050%descuento.test", Unchecked, false),
        ("", "%zzphish.test", Unchecked, false),
        ("", "tienda.test/x%zish.test", NoMatch, true),
        // Longer than a host may be written.
        (
            "xn--imal-lw4b.test",
            &long(1030, '\u{2764}', 1030, "mal.test/acceso"),
            Unchecked,
            false,
        ),
        (
            "xn--imal-gga.test",
            &format!("https://{}", long(0, '\u{AB}', 2040, "mal.test/x")),
            Danger,
            false,
        ),
        (
            "xn--imal-gga.test",
            &format!("https://{}", long(0, '\u{AB}', 2100, "mal.test/x")),
            Unchecked,
            false,
        ),
        // Something that decodes to a name is never «nothing found».
        ("phish.test", "phish%252Etest", Unchecked, false),
        ("", "phish%2Etest%2Fa.html", Unchecked, false),
        ("", "%70hish%2etest%23.html", Unchecked, false),
        (
            "",
            "https%3A%2F%2Fphish%2Etest%2Flogin.php",
            Unchecked,
            false,
        ),
        (
            "phish.test",
            "https%3A%2F%2Fphish%2Etest%2Flogin.php",
            Danger,
            false,
        ),
        // A piece of a text that nobody opens, with a symbol in it.
        ("mple.test", "exa%20b\u{1F449}mple.test", Danger, false),
        ("", "exa%20b\u{1F449}mple.test", Unchecked, false),
    ];
    for (listed, t, level, complete) in rows {
        let entries = [(*listed, Suffix)];
        let lists = Data {
            phishing: kfl(entries.get(usize::from(listed.is_empty())..).unwrap_or(&[])),
            psl: b"KPS1\nexample\ntest\nzip\n".to_vec(),
            ..Data::default()
        }
        .load();
        // The long ones do not fit in a QR code; and two links there are one address.
        let as_qr = (t.len() < 2_000 && !t.contains("\nhttps://")).then(|| qr(&lists, t));
        for r in [text(&lists, t)].into_iter().chain(as_qr) {
            assert_eq!(
                (r.level, r.complete()),
                (*level, *complete),
                "{listed:?} {t:?}: {:?}",
                r.items
            );
        }
    }
}

/// A card names what the escapes say, never a text cut in the middle of one: nobody wrote
/// `202026.zip`. A space or a `/` ends a name when it is written as an escape too.
#[test]
fn a_card_shows_the_decoded_piece() {
    use Level::{Danger, NoMatch, Unchecked};
    let lists = Data {
        psl: b"KPS1\nes\nexample\nmd\ntest\nzip\n".to_vec(),
        ..Data::default()
    }
    .load();
    let rows: &[(&str, &[(&str, Level)])] = &[
        ("factura%202026.zip", &[("2026.zip", NoMatch)]),
        ("exa%20mple.test/a", &[("mple.test", NoMatch)]),
        ("Baja manual%20de%20uso.md", &[("uso.md", NoMatch)]),
        ("reunion.pdf%20adjunto.test", &[("adjunto.test", NoMatch)]),
        ("tienda.test%20", &[("tienda.test", NoMatch)]),
        ("ana%20lopez@correo.test", &[("correo.test", NoMatch)]),
        ("ana@correo.test%20hoy", &[("correo.test", NoMatch)]),
        ("uno.test%40banco.test", &[("banco.test", NoMatch)]),
        ("50%descuento.test", &[("descuento.test", NoMatch)]),
        (
            "tienda.test/r?u=https%3A%2F%2Fsocio.test%2Fpromo",
            &[("tienda.test", NoMatch), ("socio.test", NoMatch)],
        ),
        (
            "tienda.test/r?u=x%20phi%73h.example",
            &[("tienda.test", NoMatch)],
        ),
        (
            "%70hish.test%20hoy",
            &[("%70hish.test%20hoy", Unchecked), ("phish.test", Danger)],
        ),
        (
            "tienda.test/r?u=https%3A%2F%2Fphish%2Etest%2Fa",
            &[("tienda.test", NoMatch), ("phish.test", Danger)],
        ),
    ];
    for (t, items) in rows {
        for r in [text(&lists, t), qr(&lists, t)] {
            let got: Vec<_> = r.items.iter().map(|i| (i.text.as_str(), i.level)).collect();
            assert_eq!(got, *items, "{t:?}");
        }
    }
}

/// Any number of percent signs in a row leaves the name as unreadable as one.
#[test]
fn many_percent_signs_in_a_name_are_never_clean() {
    let lists = Data::default().load();
    for signs in ["%", "%."] {
        for n in [1, 15, 31, 32, 33, 64, 65, 1_000] {
            let t = format!("ph{}zish.test", signs.repeat(n));
            let r = text(&lists, &t);
            assert_eq!(r.level, Level::Unchecked, "{signs:?} {n}");
        }
    }
}

/// Whoever writes the text chooses how many names go across a line break: past the bound on them
/// the check is not complete, wherever the listed one is.
#[test]
fn too_many_names_across_line_breaks_are_never_complete() {
    let lists = Data::default().load();
    let many: String = (0..900).map(|n| format!("a{n}\nb.test ")).collect();
    for t in [
        many.clone(),
        format!("{many}phi\nsh.test"),
        format!("{}phi\nsh.test hoy", "a\nb ".repeat(15_000)),
        format!("{} fin", "%61.\nb".repeat(9_000)),
    ] {
        let r = text(&lists, &t);
        assert!(
            !r.complete() || r.level == Level::Danger,
            "{t:.20}: {:?}",
            r.level
        );
    }
    // A long ordinary message is not near it.
    let prose = "Hola Ana, te escribo\nporque el pedido.\nSaludos de tu tienda\n";
    let r = text(&lists, &prose.repeat(1_000));
    assert_eq!((r.level, r.complete()), (Level::Empty, true));
}

/// The values of a QR card are written one in a line, and are not one address: only a listed name
/// is looked for across them.
#[test]
fn the_values_of_a_qr_card_are_not_joined() {
    let lists = Data::default().load();
    let r = qr(
        &lists,
        "MECARD:N:phish;URL:tienda.test;EMAIL:ana@correo.test;;",
    );
    assert_eq!(
        (r.level, r.complete()),
        (Level::NoMatch, true),
        "{:?}",
        r.items
    );
}

/// Ordinary messages with percent signs, symbols and escapes: each has the level it has without
/// any rule about disguises, and the check is complete when every address is written plainly.
#[test]
fn ordinary_messages_stay_clean() {
    use Level::{Empty, NoMatch, Unchecked};
    let lists = Data {
        psl: b"KPS1\nde\nes\nexample\nmd\ntest\nzip\n".to_vec(),
        ..Data::default()
    }
    .load();
    let rows = [
        (
            "Hoy 50% de descuento en tienda.test, solo hasta el domingo",
            NoMatch,
        ),
        ("IVA 21%incluido en tienda.test/ofertas", NoMatch),
        ("Precio 19,99\u{20AC} en tienda.test/oferta?id=3", NoMatch),
        ("\u{AB}tienda.test\u{BB} es nuestra web", NoMatch),
        (
            "Escribe a ana.lopez+web@correo.test o a info@tienda.test",
            NoMatch,
        ),
        (
            "Mira https://tienda.test/buscar?q=zapatos%20rojos&desc=50%25",
            NoMatch,
        ),
        ("Mira tienda.test/buscar?q=zapatos%20rojos", NoMatch),
        (
            "https://www.tienda.test/r?url=https%3A%2F%2Fsocio.test%2Fpromo",
            NoMatch,
        ),
        (
            "tienda.test/r?url=https%3A%2F%2Fsocio.test%2Fpromo",
            NoMatch,
        ),
        (
            "https://wa.example/34600000000?text=Hola%20tienda.test%20quiero",
            NoMatch,
        ),
        ("\u{2026}tienda.test", NoMatch),
        ("Hola.Es Ana. Nos vemos.Ok", NoMatch),
        ("Tu c\u{F3}digo es 123456. No lo compartas.", Empty),
        ("Quedamos a las 20:30 en C/ Mayor 5, 2\u{BA}B", Empty),
        ("https://tienda.test/oferta%20verano.", NoMatch),
        ("https://tienda.test:443/a%20b", NoMatch),
        ("mailto:info@tienda.test?subject=Hola%20Ana", NoMatch),
        (
            "Web:tienda.test, de 9.00-14.00 por 12.50\u{20AC}/mes",
            NoMatch,
        ),
        ("El 3.\u{BA} de la lista, v1.2.3 al 5.99%", Empty),
    ];
    for (t, level) in rows {
        let r = text(&lists, t);
        assert_eq!(
            (r.level, r.complete()),
            (level, true),
            "{t:?}: {:?}",
            r.items
        );
    }
    // One that is not written plainly is never complete (`check::gate`), and nothing more is said.
    let not_plain = [
        "Ahorra un 20%dto.test en toda la web",
        "50%descuento.test te espera",
        "100%fabrica.test muebles a medida",
        "Rebajas 30%de.descuento en zapatos",
        "Un 10%calzado.test m\u{E1}s barato",
        "El 5%electro.example de regalo",
        "Somos 100%bebe.test, ropa ecol\u{F3}gica",
        "Llevate un 25%extra.example hoy",
        "Precio:19.99\u{20AC}tienda.test",
        "\u{2705}tienda.test \u{1F449}reservas.hotel.test \u{1F4DE}600000000",
        "\u{1F449}https://tienda.test/oferta\u{1F448}",
        "La web\u{2014}tienda.test\u{2014}ya funciona",
        "Escribe a ana%20lopez@correo.test",
        "Te mando informe%20final.pdf y foto%20playa.jpg",
        "Te mando factura%202026.zip",
        "Descarga manual%20de%20uso.md",
        "Entra en tienda.test%20 y compra",
        "Producto\u{AE}.test no es una web",
        "N\u{BA}3.test",
        "Caf\u{E9}Marca\u{2122}.example",
        "Temperatura 20\u{BA}C.test una prueba",
        "1\u{BA}A.test la clase",
        "\u{BD}kg.de patatas",
        "reunion.pdf%20adjunto.test",
        "Tel.\u{2121}600000000.test",
    ];
    for t in not_plain {
        let r = text(&lists, t);
        assert_eq!((r.level, r.complete()), (Unchecked, false), "{t:?}");
        assert_eq!(r.issues, [IssueCode::Unparsable], "{t:?}");
        assert!(
            r.items.iter().all(|i| i.level == NoMatch),
            "{t:?}: {:?}",
            r.items
        );
    }
    // A browser reads `marca.testtm`, no public name: nothing good is said
    // about the piece before the sign.
    let r = text(
        &lists,
        "Marca\u{2122} registrada: visita marca.test\u{2122}",
    );
    assert_eq!((r.level, r.complete()), (Level::Unchecked, false));
}

/// An address with a symbol, or an escape, in the hidden password of a wifi still raises its issue.
#[test]
fn disguised_address_in_a_wifi_password_is_a_report_issue() {
    let lists = Data::default().load();
    for password in [
        "%70hish.test",
        "ph%2Eish.test",
        "ph\u{AB}ish.test",
        "phi\tsh.test",
    ] {
        let r = qr(&lists, &format!("WIFI:S:net;T:WPA;P:{password};;"));
        assert_eq!(
            r.issues,
            vec![IssueCode::WifiPasswordHoldsAddress],
            "{password}"
        );
        assert!(!r.complete(), "{password}");
    }
}
