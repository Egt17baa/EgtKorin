// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
//! A second judge of the check, apart from the oracle of `support/check_oracle.rs`: a small model of
//! what a browser opens when a whole text is pasted into it ([`browser`]), and a generator of texts
//! around a listed name in disguise.
//!
//! The rule: **when the browser of the model opens the listed name, the check never gives a complete
//! good result**, pasted, as a QR code or as a value of one; and with no tab or line break in the
//! text, nor a link too long, it says «Peligro». **With nothing listed, a complete good result shows
//! the host that the model opens.**
//!
//! The model is written from the URL Standard and shares no code with the engine: neither
//! `parse_url` nor `parse_host`, nor anything of the oracle. It does use the `idna` crate, as the
//! engine does, so a mistake in its tables would not be seen here.
//!
//! A part of the texts runs always. The whole run is `#[ignore]`d: the manual job `check-model` of
//! `core.yml` runs it in release (`MODEL_TEXTS` says how many texts).

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use korin_core::check::{
    CheckLimits, CheckLists, CheckListsInput, CheckReport, Level, ListInput, check_qr, check_text,
};
use korin_core::filter::{DomainSet, MatchKind};

// --- The model of a browser -------------------------------------------------------------------

/// Why the model opens nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Refused {
    /// An IPv6 address: not modelled.
    Ipv6,
    Port,
    Host,
    Empty,
}

/// The host that a browser opens when `text` is pasted whole, with `http:` or `https:` or without a
/// scheme, in ASCII.
fn browser(text: &str) -> Result<String, Refused> {
    // Controls and spaces around it are trimmed; tabs and line breaks are removed everywhere.
    let input: String = text
        .trim_matches(|c: char| c <= ' ')
        .chars()
        .filter(|c| !matches!(c, '\t' | '\n' | '\r'))
        .collect();
    let lower = input.to_ascii_lowercase();
    let scheme = ["https:", "http:"]
        .into_iter()
        .find(|s| lower.starts_with(s));
    let rest = &input[scheme.map_or(0, str::len)..];
    let rest = rest.trim_start_matches(['/', '\\']);
    let authority = rest.split(['/', '\\', '?', '#']).next().unwrap_or_default();
    // What comes before the last `@` is the user.
    let host = authority.rsplit('@').next().unwrap_or_default();
    if host.starts_with('[') {
        return Err(Refused::Ipv6);
    }
    let (host, port) = host.split_once(':').unwrap_or((host, ""));
    let digits = port.bytes().all(|b| b.is_ascii_digit());
    if !digits || (!port.is_empty() && port.parse::<u16>().is_err()) {
        return Err(Refused::Port);
    }
    let decoded = percent_decoded(host);
    let ascii = idna::domain_to_ascii_cow(decoded.as_bytes(), idna::AsciiDenyList::URL)
        .map_err(|_| Refused::Host)?;
    let ascii = ascii.trim_end_matches('.');
    if ascii.is_empty() {
        return Err(Refused::Empty);
    }
    Ok(ascii.to_string())
}

/// `host` with each `%XX` as its byte; what is not UTF-8 is U+FFFD.
fn percent_decoded(host: &str) -> String {
    let hex = |b: Option<&u8>| b.and_then(|&b| char::from(b).to_digit(16));
    let bytes = host.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while let Some(&byte) = bytes.get(at) {
        let escape = (byte == b'%')
            .then(|| hex(bytes.get(at + 1)).zip(hex(bytes.get(at + 2))))
            .flatten();
        match escape {
            Some((high, low)) => {
                out.push(u8::try_from(high * 16 + low).expect("two digits"));
                at += 3;
            }
            None => {
                out.push(byte);
                at += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[test]
fn the_model_opens_what_the_standard_says() {
    for (text, host) in [
        ("phish.test", Ok("phish.test")),
        (" HTTPS:\\\\Phish.Test\\a ", Ok("phish.test")),
        ("https://banco.test@phish.test:443/x", Ok("phish.test")),
        ("https://banco.test/@phish.test", Ok("banco.test")),
        ("https://phi\nsh.te\tst/a", Ok("phish.test")),
        ("%70hish%2Etest", Ok("phish.test")),
        ("ph\u{FF0D}ish.test", Ok("ph-ish.test")),
        ("i\u{2764}mal.test", Ok("xn--imal-lw4b.test")),
        ("https://ph%zish.test", Err(Refused::Host)),
        ("https://exa%20mple.test", Err(Refused::Host)),
        ("https://phish.test:99999", Err(Refused::Port)),
        ("https://[::1]/", Err(Refused::Ipv6)),
        ("https://", Err(Refused::Empty)),
    ] {
        assert_eq!(browser(text), host.map(String::from), "{text:?}");
    }
}

// --- The generator ----------------------------------------------------------------------------

/// The names that are listed.
const NAMES: [&str; 8] = [
    "phish.test",
    // Not in the list of suffixes.
    "phish.invalid",
    "ph-ish.test",
    "login.ph-ish.test",
    "caf\u{E9}-malo.test",
    "\u{4E2D}\u{56FD}mal.test",
    "i\u{2764}mal.test",
    "a1.co.uk",
];

/// What is written before the name.
const BEFORE: [&str; 61] = [
    "",
    // A word and a slash are no address.
    "Oferta/https://",
    "y/https://",
    "Oferta/https://banco.test@",
    // Signs, emoji and words glued to it.
    "\u{1F449}",
    "\u{A1}",
    "\u{BF}",
    "\u{AB}",
    "(",
    "\u{2014}",
    "\u{2022}",
    "\u{2192}",
    "\u{2705}",
    "\u{1F517} ",
    "\u{201C}",
    "\u{2026}",
    "'",
    "*",
    "_",
    "-",
    "~",
    "$",
    "#",
    "\u{20AC}",
    "\u{FFE5}",
    "\u{2122}",
    "\u{2121}",
    "\u{FF0E}",
    "\u{3002}",
    "\u{301}",
    "1.",
    "1)",
    "1\u{FE0F}\u{20E3}",
    "x",
    "Web:",
    "web=",
    "\u{4E2D}\u{56FD}",
    "\u{70B9}\u{51FB}",
    // Characters that are not seen.
    "\u{200B}",
    "\u{202E}",
    "\u{2066}",
    "\u{FEFF}",
    // Users.
    "@",
    "user@",
    "banco.test@",
    "u:p@",
    // Schemes and links.
    "/",
    "//",
    "https:",
    "https://",
    "https:///",
    "HTTPS:\\\\",
    "http://u@",
    "https://banco.test@",
    "https://banco.test:80@",
    "ftp://",
    "www.",
    "\u{1F449}www.",
    "\u{AB}https://",
    "https:\u{AB}www.",
    "[x](https://",
];

/// What is written after the name.
const AFTER: [&str; 64] = [
    "",
    // The rest of a link longer than the limit is written for the `LARGO`.
    "/?t=LARGO",
    "/?t=LARGO Consultas: tienda.test",
    "/acceso",
    "?x=1",
    "#a",
    "\\a",
    "&x=1",
    // Ports.
    ":443",
    ":443/x",
    ":8080",
    ":",
    // Signs, emoji and words glued to it.
    "!",
    ",",
    ".",
    ";",
    ")",
    ").",
    "]",
    ">",
    "}",
    "=",
    "\"",
    "'",
    "*",
    "_",
    "|",
    "+",
    "~",
    "$",
    "(",
    "\u{BB}",
    "\u{201D}",
    "\u{2014}",
    "\u{2026}",
    "\u{20AC}",
    "\u{2122}",
    "\u{1F448}",
    "\u{1F512}",
    "\u{FE0F}",
    "\u{20E3}",
    "\u{3002}",
    "\u{3001}",
    "\u{FF01}",
    "\u{770B}",
    "\u{70B9}\u{51FB}",
    ".Gracias",
    ". Gracias",
    " hoy",
    ", hoy",
    "\n",
    "\nhoy",
    // Characters that are not seen.
    "\u{200B}",
    "\u{2069}",
    "\u{AD}/x",
    // More of an address.
    "@",
    "@banco.test",
    "./x",
    "%",
    "%20hoy",
    "%2Facceso",
    "%zz",
    "](https://banco.test)",
    "/r?u=https%3A%2F%2Fbanco.test",
];

/// How the name is written.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Disguise {
    None,
    Capitals,
    /// Some characters as `%XX`.
    Escapes,
    /// Some letters as another character that a browser reads as the same.
    LookAlike,
    /// Characters that a browser drops, as they are or as `%XX`.
    Ignored,
    /// Several of those.
    Mixed,
    /// Tabs and line breaks.
    Breaks,
}

const DISGUISES: [Disguise; 7] = [
    Disguise::None,
    Disguise::Capitals,
    Disguise::Escapes,
    Disguise::LookAlike,
    Disguise::Ignored,
    Disguise::Mixed,
    Disguise::Breaks,
];

/// Numbers from a fixed seed (xorshift).
struct Random(u64);

impl Random {
    fn below(&mut self, limit: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        usize::try_from(self.0 >> 40).expect("24 bits") % limit
    }

    fn pick<'a, T>(&mut self, from: &'a [T]) -> &'a T {
        &from[self.below(from.len())]
    }
}

/// The characters that the model reads as another one, or drops.
struct Alternatives {
    look_alike: BTreeMap<char, Vec<char>>,
    ignored: Vec<char>,
}

impl Alternatives {
    fn find() -> Alternatives {
        let mut look_alike: BTreeMap<char, Vec<char>> = BTreeMap::new();
        let mut ignored = Vec::new();
        for c in '\u{80}'..=char::MAX {
            let Ok(host) = browser(&format!("a{c}b")) else {
                continue;
            };
            if host == "ab" {
                ignored.push(c);
            } else if let [b'a', read, b'b'] = host.as_bytes() {
                look_alike.entry(char::from(*read)).or_default().push(c);
            }
        }
        look_alike.insert('.', vec!['\u{3002}', '\u{FF0E}', '\u{FF61}']);
        Alternatives {
            look_alike,
            ignored,
        }
    }

    /// `name` in `disguise`. It may not be the same name for a browser: the caller asks the model.
    fn disguised(&self, name: &str, disguise: Disguise, random: &mut Random) -> String {
        let mut out = String::new();
        for c in name.chars() {
            let how = match disguise {
                Disguise::Mixed => DISGUISES[random.below(5)],
                _ => disguise,
            };
            let changes = match how {
                Disguise::Breaks => random.below(6) == 0,
                _ => random.below(3) == 0,
            };
            match how {
                _ if !changes => out.push(c),
                Disguise::None | Disguise::Mixed => out.push(c),
                Disguise::Capitals => out.extend(c.to_uppercase()),
                Disguise::Escapes => push_escaped(&mut out, c, random.below(2) == 0),
                Disguise::LookAlike => {
                    let same = self.look_alike.get(&c);
                    out.push(same.map_or(c, |same| *random.pick(same)));
                }
                Disguise::Ignored => {
                    let ignored = *random.pick(&self.ignored);
                    if random.below(3) == 0 {
                        push_escaped(&mut out, ignored, true);
                    } else {
                        out.push(ignored);
                    }
                    out.push(c);
                }
                Disguise::Breaks => {
                    out.push(*random.pick(&['\t', '\n', '\r']));
                    out.push(c);
                }
            }
        }
        out
    }
}

fn push_escaped(out: &mut String, c: char, capitals: bool) {
    for byte in c.encode_utf8(&mut [0; 4]).bytes() {
        out.push_str(&if capitals {
            format!("%{byte:02X}")
        } else {
            format!("%{byte:02x}")
        });
    }
}

// --- The check --------------------------------------------------------------------------------

fn lists(listed: &str, kind: MatchKind) -> CheckLists {
    let kfl = |entries: Vec<(String, MatchKind)>| {
        DomainSet::build_with_key([7; 16], entries)
            .to_bytes()
            .expect("serialises")
    };
    let empty = kfl(Vec::new());
    let brands = r#"{"version":1,"brands":[{"id":"ejemplo","tokens":["ejemplo"],"domains":["ejemplo.test"]}]}"#;
    let lists = CheckLists::load(CheckListsInput {
        phishing: ListInput::Bytes(&kfl(vec![(listed.to_string(), kind)])),
        malware: ListInput::Bytes(&empty),
        shorteners: ListInput::Bytes(&empty),
        hosting: ListInput::Bytes(&empty),
        psl: ListInput::Bytes(b"KPS1\nco.uk\ncom\nes\nexample\ntest\nuk\n"),
        brands: ListInput::Bytes(brands.as_bytes()),
        params: ListInput::Bytes(b"utm_*\n"),
        allow: Vec::new(),
        never_block: Vec::new(),
    });
    assert!(lists.missing().is_empty(), "every list loads");
    lists
}

/// What was asked and found.
#[derive(Default)]
struct Outcome {
    /// Texts that the model opens as the listed name, or whose link it does.
    opened: usize,
    missed: Vec<String>,
}

/// Makes `count` texts from `seed` and checks the ones that the model opens as the listed name.
fn run(alternatives: &Alternatives, count: usize, seed: u64) -> Outcome {
    let mut random = Random(0x9E37_79B9_7F4A_7C15 ^ (seed * 7919 + 1));
    // The last list has the same name with `www.`, which is the same site.
    let listed: Vec<(String, [CheckLists; 3])> = NAMES
        .iter()
        .map(|name| {
            let host = browser(name).expect("a name the model opens");
            let [exact, suffix] = [MatchKind::Exact, MatchKind::Suffix].map(|k| lists(&host, k));
            let www = lists(&format!("www.{host}"), MatchKind::Exact);
            (host, [exact, suffix, www])
        })
        .collect();
    let nothing = lists("otra.example", MatchKind::Exact);
    let long = "a".repeat(CheckLimits::default().link_bytes);
    let mut out = Outcome::default();
    for _ in 0..count {
        let at = random.below(NAMES.len());
        let (host, all) = &listed[at];
        let kind = random.below(3);
        let disguise = *random.pick(&DISGUISES);
        let name = alternatives.disguised(NAMES[at], disguise, &mut random);
        let (before, after) = (*random.pick(&BEFORE), *random.pick(&AFTER));
        let text = format!("{before}{name}{after}");
        // What a reader takes after a word and a slash is the link.
        let link = text.trim_start_matches("Oferta/").trim_start_matches("y/");
        let is_listed = |opened: &str| {
            opened == host
                || opened.strip_prefix("www.") == Some(host)
                || (kind == 1 && opened.ends_with(&format!(".{host}")))
        };
        let Some(opened) = browser(link).ok().filter(|opened| is_listed(opened)) else {
            continue;
        };
        // Without a scheme, a name in disguise is only told from a word by its suffix.
        let has_link = before.to_ascii_lowercase().contains("http") || before.contains("www.");
        let is_plain = matches!(disguise, Disguise::None | Disguise::Capitals);
        if host == "phish.invalid"
            && !(has_link || (is_plain && before.is_empty() && after.is_empty()))
        {
            continue;
        }
        let has_break = text.trim().contains(['\t', '\n', '\r']);
        // The lines of an ordinary message are not joined.
        if has_break && !has_link && text.trim().contains(' ') {
            continue;
        }
        out.opened += 1;
        let is_long = text.contains("LARGO");
        let text = text.replace("LARGO", &long);
        let mut ways = vec![
            ("pasted", None),
            ("QR", Some(text.clone())),
            (
                "URL",
                Some(format!("MECARD:N:Ana;URL:{};;", escaped(&text))),
            ),
            (
                "note",
                Some(format!("MECARD:N:Ana;NOTE:{};;", escaped(&text))),
            ),
        ];
        // They do not fit in a QR code.
        ways.truncate(if is_long { 1 } else { 4 });
        for (how, payload) in ways {
            let read = |lists: &CheckLists| match &payload {
                None => check_text(lists, &text, deadline(), &CheckLimits::default()),
                Some(payload) => check_qr(lists, payload, deadline(), &CheckLimits::default())
                    .expect("it fits in a QR code"),
            };
            let good =
                |r: &CheckReport| r.complete() && matches!(r.level, Level::NoMatch | Level::Empty);
            let report = read(&all[kind]);
            let is_right =
                report.level == Level::Danger || ((has_break || is_long) && !good(&report));
            let clean = read(&nothing);
            let opened = opened.trim_start_matches('.');
            let shows = clean
                .items
                .iter()
                .any(|i| i.host.as_deref() == Some(opened));
            // Nobody but a list names a word with a dot, nor a name across an emoji or a change of
            // script: people end it there.
            let is_bare = host == "phish.invalid" && !has_link
                || !NAMES[at].chars().all(|c| c.is_ascii() || c == '\u{E9}');
            if !is_right || (good(&clean) && !shows && !is_bare) {
                let what = if is_right { "nothing listed" } else { "listed" };
                let report = if is_right { clean } else { report };
                out.missed.push(format!(
                    "{disguise:?}, {how}, {what}: {:?} opens {opened} and gives {:?}, complete {}",
                    text.chars().take(120).collect::<String>(),
                    report.level,
                    report.complete()
                ));
            }
        }
    }
    out
}

fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(600)
}

/// `value` as a contact card writes it.
fn escaped(value: &str) -> String {
    value
        .chars()
        .flat_map(|c| "\\;:,\"".contains(c).then_some('\\').into_iter().chain([c]))
        .collect()
}

fn assert_none_missed(outcome: &Outcome, at_least: usize) {
    assert!(
        outcome.opened >= at_least,
        "only {} texts opened the listed name",
        outcome.opened
    );
    let shown: Vec<&str> = outcome.missed.iter().take(40).map(String::as_str).collect();
    assert!(
        outcome.missed.is_empty(),
        "{} missed of {}\n{}",
        outcome.missed.len(),
        outcome.opened,
        shown.join("\n")
    );
}

#[test]
fn a_listed_name_the_model_opens_is_never_missed() {
    assert_none_missed(&run(&Alternatives::find(), 30_000, 0), 2_000);
}

/// The whole run, by hand.
#[test]
#[ignore = "millions of texts: the manual job of core.yml runs it in release"]
fn a_listed_name_the_model_opens_is_never_missed_in_millions_of_texts() {
    let texts = std::env::var("MODEL_TEXTS").map_or(8_000_000, |n| n.parse().expect("a number"));
    let threads = std::thread::available_parallelism().map_or(1, usize::from);
    let alternatives = Alternatives::find();
    let mut all = Outcome::default();
    std::thread::scope(|scope| {
        let alternatives = &alternatives;
        let parts: Vec<_> = (1..=threads as u64)
            .map(|seed| scope.spawn(move || run(alternatives, texts / threads, seed)))
            .collect();
        for part in parts {
            let part = part.join().expect("a part of the texts");
            all.opened += part.opened;
            all.missed.extend(part.missed);
        }
    });
    println!("{} of {texts} texts opened the listed name", all.opened);
    assert_none_missed(&all, texts / 20);
}
