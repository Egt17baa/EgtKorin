// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
//! The message signals (Task 10b, director §93): what the text of a message says about its links.
//! Three signals, all [`Severity::Caution`](super::Severity::Caution), per link or domain item of
//! [`check_text`](super::check_text), never of an e-mail item and never in
//! [`check_qr`](super::check_qr):
//!
//! - [`SignalCode::BrandNamedElsewhere`]: the message names a brand of `marcas.json`, the item's
//!   host is not official of **any** brand it names, and either a named brand is in the sender
//!   position, or the host is in the shortener, hosting or user content lists, or the message has
//!   an ask. `part` is the name as written: the sender's, otherwise the first in the text.
//! - [`SignalCode::AsksAction`] (commit 3): one sentence of the masked text (split at `.`, `!`,
//!   `?`, `¿`, `¡` and line breaks, but not at the `¡` of «¡one-word!») holds a word of column A and
//!   one of column B of the same [`AskClass`], on an item whose host is not official of a brand
//!   named for it. `part` is the code of the first class in [`AskClass::ALL`] order. Needs no
//!   `marcas.json`.
//! - [`SignalCode::BrandInPath`]: only on a host of those lists, a piece of the path is a brand
//!   token: equal, equal after [`skeleton`], or equal once repeated letters are collapsed on both
//!   sides; a token shorter than [`MIN_LOOKALIKE_TOKEN_CHARS`] only equal (director §100.2).
//!   The piece is read with its `%XX` decoded and without the characters that do not show, and
//!   `part` is the piece so read.
//!
//! **Matching a name** ([`message_context`], one pass): the text with the item spans of
//! [`item_spans`](super::item_spans) masked; its words are the maximal runs of letters (Unicode
//! alphabetic) and ASCII digits, running across the characters that do not show
//! ([`is_invisible_in_text`], with the bidirectional controls: director §106.1) and combining
//! accents; each word is compared by [`fold_for_match`]. A name of `n` words matches `n` words in a
//! row whose folded forms are its own (whole words, never a substring), with no masked span
//! between them (review m-1). A `names_cased` name also needs its first word to start with a capital or be all
//! in capitals; one written all in capitals matches only words all in capitals. An index of
//! first folded words keeps the pass linear in the text for a given `marcas.json`.
//!
//! **An official domain names its brand** (director §105.1): a link or domain item whose host is
//! official of a brand ([`is_official`], never a homonym) and in no shortener or hosting list
//! names that brand, the item as written (without its trailing punctuation) being the name, for
//! the other items: never for itself (§108.1).
//!
//! **Sender position** (director §106.2, §105.2; see [`sender_of`]): on the first line with
//! something on it (masked, trimmed of white space and invisible characters), the name is the
//! whole line (a final `.`, `!` or `:` allowed); or it is in brackets at the very start; or it is
//! before the first `:` with at
//! most four words there, a `names` name with only lead-in words before it, a `names_cased` name
//! as the whole text before it. An official item is in the sender position when it is the whole first line
//! with something on it (unmasked), or starts that line with a `:` next after it.
//!
//! **Official of a named brand:** for each item, the brands named by the text or by **another**
//! item ([`MessageContext::for_item`], director §108.1). The host is one of the brand's `domains`
//! or under one (never
//! its `homonyms`: [`is_official`]), and it is in none of the shortener, hosting or user content
//! lists (§96.1.5). With either list missing, no host is official: a missing list never makes a
//! link look like the brand's own.
//!
//! Without `marcas.json`, or with it unreadable, the analyzers add its issue and no signal; a
//! missing shortener or hosting list is named the same way.

use std::collections::{HashMap, HashSet};
use std::ops::Range;
use std::sync::LazyLock;

use super::clock::Clock;
use super::confusables::skeleton;
use super::data::{Brand, is_name_alnum};
use super::extract::{Extracted, ItemSource, ItemSpan, Scan, extract_with_spans};
use super::fold::{fold_for_match, is_combining_accent, is_hangul_filler, is_invisible_in_text};
use super::limits::{CheckLimits, MIN_LOOKALIKE_TOKEN_CHARS};
use super::lists::{CheckLists, ListSlot};
use super::run::parse_item;
use super::signals::{CheckedItem, Findings, SignalCode, is_official, token_skeleton};
use super::url::{HostKind, percent_decode};

/// Words before the first `:` of the first line, at most, for a name among them to be in the
/// sender position.
const SENDER_WORDS: usize = 4;

/// One name of a brand, compiled for matching.
#[derive(Debug)]
struct CompiledName {
    /// Index of the brand in `marcas.json`.
    brand: usize,
    /// The name's words, folded.
    words: Vec<String>,
    /// From `names_cased`: the first word needs a capital.
    cased: bool,
    /// From `names_cased` and written all in capitals: every word all in capitals.
    all_caps: bool,
}

/// The names and tokens of every brand, compiled once when `marcas.json` loads
/// ([`CheckLists::load`]).
#[derive(Debug, Default)]
pub(crate) struct BrandNames {
    names: Vec<CompiledName>,
    /// First folded word ⇒ indices in `names`.
    by_first: HashMap<String, Vec<usize>>,
    /// Every token.
    tokens: HashSet<String>,
    /// [`token_skeleton`] of every token of at least [`MIN_LOOKALIKE_TOKEN_CHARS`].
    skeletons: HashSet<String>,
    /// [`collapse`] of every token of at least [`MIN_LOOKALIKE_TOKEN_CHARS`].
    collapsed: HashSet<String>,
    /// For each brand, in order, its tokens that are one of its names written without spaces: the
    /// only ones that count when joined to a word in a domain (see `signals`).
    named_tokens: Vec<Vec<String>>,
}

impl BrandNames {
    pub(crate) fn compile(brands: &[Brand]) -> BrandNames {
        let mut out = BrandNames::default();
        for (brand, b) in brands.iter().enumerate() {
            let lists = [(&b.names, false), (&b.names_cased, true)];
            for (list, cased) in lists {
                for name in list {
                    let words: Vec<String> = words(name)
                        .map(|r| fold_for_match(name.get(r).unwrap_or_default()))
                        .collect();
                    let Some(first) = words.first().cloned() else {
                        continue;
                    };
                    out.by_first.entry(first).or_default().push(out.names.len());
                    out.names.push(CompiledName {
                        brand,
                        words,
                        cased,
                        all_caps: cased && is_all_caps(name),
                    });
                }
            }
            for t in &b.tokens {
                out.tokens.insert(t.clone());
                if t.len() >= MIN_LOOKALIKE_TOKEN_CHARS {
                    out.skeletons.insert(token_skeleton(t));
                    out.collapsed.insert(collapse(t));
                }
            }
            let joined: HashSet<String> = b
                .names
                .iter()
                .chain(&b.names_cased)
                .map(|name| {
                    words(name)
                        .map(|r| fold_for_match(name.get(r).unwrap_or_default()))
                        .collect()
                })
                .collect();
            out.named_tokens.push(
                b.tokens
                    .iter()
                    .filter(|t| joined.contains(&fold_for_match(t)))
                    .cloned()
                    .collect(),
            );
        }
        out
    }

    /// The tokens of the brand at `brand` in `marcas.json` that are one of its names.
    pub(crate) fn named_tokens(&self, brand: usize) -> &[String] {
        self.named_tokens.get(brand).map_or(&[], Vec::as_slice)
    }

    /// A piece of a path is a token, or written like one (see the [module](self)).
    fn path_part_matches(&self, part: &str) -> bool {
        let lower = part.to_ascii_lowercase();
        self.tokens.contains(&lower)
            || self.skeletons.contains(&skeleton(&lower))
            || self.collapsed.contains(&collapse(&lower))
    }
}

/// `s` with every run of one repeated character written once (`pppaquetix` ⇒ `paquetix`).
fn collapse(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut last = None;
    for c in s.chars() {
        if last != Some(c) {
            out.push(c);
        }
        last = Some(c);
    }
    out
}

/// Some letter in capitals and none in lower case.
fn is_all_caps(s: &str) -> bool {
    s.chars().any(char::is_uppercase) && !s.chars().any(char::is_lowercase)
}

/// The byte ranges of the words of `s` (see the [module](self)): a word starts at a letter or an
/// ASCII digit and runs over letters, digits, invisible characters ([`is_invisible_in_text`]) and
/// combining accents; it ends after its last letter, digit or accent (an invisible character
/// after it is not part of it), and at a hangul filler ([`is_hangul_filler`]), which shows as
/// blank and separates words like a space.
fn words(s: &str) -> impl Iterator<Item = Range<usize>> + '_ {
    let mut chars = s.char_indices().peekable();
    std::iter::from_fn(move || {
        let (first, mut end) = loop {
            let (i, c) = chars.next()?;
            if is_name_alnum(c) && !is_hangul_filler(c) {
                break (i, i + c.len_utf8());
            }
        };
        while let Some(&(i, c)) = chars.peek() {
            if is_hangul_filler(c) {
                break;
            } else if is_name_alnum(c) || is_combining_accent(c) {
                end = i + c.len_utf8();
            } else if !is_invisible_in_text(c) {
                break;
            }
            chars.next();
        }
        Some(first..end)
    })
}

/// One of the four asks of a message (director §93.1, Task 10b commit 3): a closed set of
/// concept pairs, in Spanish, compiled into the engine (no data channel). A sentence asks one when
/// it holds a word of its column A and a word of its column B (see [`AskClass::words`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AskClass {
    /// A health card that expires or must be renewed.
    HealthCard,
    /// A parcel with a problem.
    Delivery,
    /// An account or card blocked, suspended or expired.
    Account,
    /// Money owed or due.
    Money,
}

impl AskClass {
    /// Every class, in the order of `part` (the first one that matches is shown).
    pub const ALL: [AskClass; 4] = [
        AskClass::HealthCard,
        AskClass::Delivery,
        AskClass::Account,
        AskClass::Money,
    ];

    /// The class's code, the `part` of [`SignalCode::AsksAction`]: `health_card`, `delivery`,
    /// `account` or `money`.
    #[must_use]
    pub fn code(self) -> &'static str {
        match self {
            AskClass::HealthCard => "health_card",
            AskClass::Delivery => "delivery",
            AskClass::Account => "account",
            AskClass::Money => "money",
        }
    }

    /// The class's columns A and B, as the brief fixes them with the director's §113.2 (compared
    /// folded, whole words; a word of several words, in a row).
    #[must_use]
    pub fn words(self) -> (&'static [&'static str], &'static [&'static str]) {
        match self {
            AskClass::HealthCard => (
                &["tarjeta sanitaria"],
                &[
                    "caduca",
                    "caducada",
                    "caducado",
                    "renovar",
                    "renueve",
                    "actualizar",
                    "actualice",
                    "renovacion",
                ],
            ),
            AskClass::Delivery => (
                &[
                    "paquete", "paquetes", "envio", "envios", "pedido", "pedidos", "entrega",
                ],
                &[
                    "incidencia",
                    "incidencias",
                    "no entregado",
                    "no entregada",
                    "retenido",
                    "retenida",
                    "aduana",
                    "aduanas",
                    "tasas",
                    "falta de datos",
                    "direccion incompleta",
                    "direccion incorrecta",
                    "direccion erronea",
                    "podido entregar",
                    "pudo entregar",
                    "podido ser entregado",
                    "pudo ser entregado",
                ],
            ),
            AskClass::Account => (
                &["cuenta", "tarjeta", "acceso", "banca"],
                &[
                    "bloqueada",
                    "bloqueado",
                    "suspendida",
                    "suspendido",
                    "desactivada",
                    "desactivado",
                    "no autorizado",
                    "no autorizada",
                    "caduca",
                    "caducada",
                ],
            ),
            AskClass::Money => (
                &[
                    "multa",
                    "sancion",
                    "deuda",
                    "impago",
                    "reembolso",
                    "devolucion",
                    "importe reducido",
                ],
                &[
                    "pendiente",
                    "pendientes",
                    "pague",
                    "abone",
                    "liquide",
                    "reclame",
                    "evite el recargo",
                ],
            ),
        }
    }
}

/// One word of an ask, compiled: its class, its column (`false` for A, `true` for B) and its
/// folded words.
struct AskWord {
    class: AskClass,
    column_b: bool,
    words: Vec<String>,
}

/// The ask words, compiled once: first folded word ⇒ the ask words that start with it.
static ASK_WORDS: LazyLock<HashMap<String, Vec<AskWord>>> = LazyLock::new(|| {
    let mut out: HashMap<String, Vec<AskWord>> = HashMap::new();
    for class in AskClass::ALL {
        let (a, b) = class.words();
        for (column, column_b) in [(a, false), (b, true)] {
            for phrase in column {
                let words: Vec<String> = phrase.split(' ').map(fold_for_match).collect();
                let Some(first) = words.first().cloned() else {
                    continue;
                };
                out.entry(first).or_default().push(AskWord {
                    class,
                    column_b,
                    words,
                });
            }
        }
    }
    out
});

/// The words that, right after «tarjeta», make it a card that is not for paying: it is then no word
/// of [`AskClass::Account`] («su tarjeta de residente caduca» is a town hall's ordinary notice).
const NOT_A_PAYMENT_CARD: [&str; 8] = [
    "de residente",
    "regalo",
    "de transporte",
    "de socio",
    "de fidelidad",
    "de puntos",
    "sim",
    "de embarque",
];

/// [`NOT_A_PAYMENT_CARD`], each phrase as its folded words.
static NOT_A_PAYMENT_CARD_WORDS: LazyLock<Vec<Vec<String>>> = LazyLock::new(|| {
    NOT_A_PAYMENT_CARD
        .iter()
        .map(|p| p.split(' ').map(fold_for_match).collect())
        .collect()
});

/// Blank inside a line, for [`ends_sentence`]: a space, a tab, `\r`, a hangul filler or a
/// character that does not show ([`is_invisible_in_text`]).
fn is_line_blank(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\r') || is_invisible_in_text(c) || is_hangul_filler(c)
}

/// `after`, the text after a `¡`, starts with one single word and a `!` («¡retenido!»), with nothing
/// else between them but characters that do not show. Reads one word at most.
fn is_one_word_exclaimed(after: &str) -> bool {
    let after = after.trim_start_matches(is_invisible_in_text);
    if !after.starts_with(|c: char| is_name_alnum(c) && !is_hangul_filler(c)) {
        return false;
    }
    words(after)
        .next()
        .and_then(|word| after.get(word.end..))
        .is_some_and(|rest| {
            rest.trim_start_matches(is_invisible_in_text)
                .starts_with('!')
        })
}

/// What ends a sentence for the asks (director §113.1): `.`, `!`, `?`, `¿` and `¡`, except a `¡`
/// before one single word and its `!` ([`is_one_word_exclaimed`]; that `!` ends it); a `.`
/// between two ASCII digits (the thousands separator of «1.500 EUR»: (a)); and a line break,
/// except one between a line that ends in no `.`, `!`, `?` or `:` and a line that starts with a
/// lowercase letter («Su envío\nestá retenido»: (c), narrowed; a blank line always ends). `i` is
/// the byte index of `c` in `s`. The look around a line break stops at the next one, so the whole
/// text is read a bounded number of times.
fn ends_sentence(s: &str, i: usize, c: char) -> bool {
    match c {
        '.' => {
            let digit = |j: Option<usize>| {
                j.and_then(|j| s.as_bytes().get(j))
                    .is_some_and(u8::is_ascii_digit)
            };
            !(digit(i.checked_sub(1)) && digit(i.checked_add(1)))
        }
        '\n' => {
            let before = s
                .get(..i)
                .unwrap_or_default()
                .trim_end_matches(is_line_blank);
            let after = s
                .get(i + 1..)
                .unwrap_or_default()
                .trim_start_matches(is_line_blank);
            before.is_empty()
                || before.ends_with(['\n', '.', '!', '?', ':'])
                || !after.starts_with(char::is_lowercase)
        }
        '\u{A1}' => !is_one_word_exclaimed(s.get(i + c.len_utf8()..).unwrap_or_default()),
        '!' | '?' | '\u{BF}' => true,
        _ => false,
    }
}

/// The classes asked in the masked text (see [`AskClass`]): a sentence holds a word of column A
/// and one of column B of the same class, whole words in a row within one sentence and with no
/// masked span between them. In the order of [`AskClass::ALL`].
fn asks_of(
    masked: &str,
    ranges: &[Range<usize>],
    folded: &[String],
    segment: &[usize],
) -> Vec<AskClass> {
    // The sentence of each word: how many sentence ends come before it.
    let ends: Vec<usize> = masked
        .char_indices()
        .filter(|&(i, c)| ends_sentence(masked, i, c))
        .map(|(i, _)| i)
        .collect();
    let mut seen = 0;
    let sentence: Vec<usize> = ranges
        .iter()
        .map(|r| {
            while ends.get(seen).is_some_and(|&e| e < r.start) {
                seen += 1;
            }
            seen
        })
        .collect();
    // The word at `i` is «tarjeta» and the next ones, with only blanks between them, are of
    // `NOT_A_PAYMENT_CARD`.
    let not_for_paying = |i: usize| {
        folded[i] == "tarjeta"
            && NOT_A_PAYMENT_CARD_WORDS.iter().any(|kind| {
                let last = i + kind.len();
                folded.get(i + 1..=last) == Some(kind.as_slice())
                    && sentence[i] == sentence[last]
                    && segment[i] == segment[last]
                    && (i..last).all(|k| {
                        masked
                            .get(ranges[k].end..ranges[k + 1].start)
                            .is_some_and(|gap| gap.chars().all(|c| c == '\n' || is_line_blank(c)))
                    })
            })
    };
    // (sentence, class) ⇒ [column A seen, column B seen].
    let mut columns: HashMap<(usize, AskClass), [bool; 2]> = HashMap::new();
    for (i, first) in folded.iter().enumerate() {
        let Some(candidates) = ASK_WORDS.get(first) else {
            continue;
        };
        for w in candidates {
            let last = i + w.words.len() - 1;
            if folded.get(i..=last) != Some(w.words.as_slice())
                || sentence[i] != sentence[last]
                || segment[i] != segment[last]
                || (w.class == AskClass::Account && !w.column_b && not_for_paying(i))
            {
                continue;
            }
            columns.entry((sentence[i], w.class)).or_default()[usize::from(w.column_b)] = true;
        }
    }
    AskClass::ALL
        .into_iter()
        .filter(|&class| {
            columns
                .iter()
                .any(|(&(_, c), seen)| c == class && seen[0] && seen[1])
        })
        .collect()
}

/// What the text of a message says, for the [`MessageAnalyzer`]s: the brands it names and the
/// name to show.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MessageContext {
    /// Every name found: in the words of the text or by an official item.
    namings: Vec<Naming>,
    /// Indices in `marcas.json` of the brands the message names, each once, in ascending order.
    named: Vec<usize>,
    /// A named brand is in the sender position.
    sender: bool,
    /// The name to show, as written: the first one in the sender position, otherwise the first one
    /// in the text.
    part: Option<String>,
    /// The classes of the asks of the message, in the order of [`AskClass::ALL`].
    asks: Vec<AskClass>,
}

/// One name of the message: its brand, where it starts, as written, whether it is in the sender
/// position, and the index of the official item that names it (`None` for a name in the words of
/// the text).
#[derive(Debug, Clone, PartialEq, Eq)]
struct Naming {
    brand: usize,
    start: usize,
    part: String,
    sender: bool,
    item: Option<usize>,
}

impl MessageContext {
    /// The context of these names.
    fn from_namings(namings: Vec<Naming>, asks: Vec<AskClass>) -> MessageContext {
        let shown = namings
            .iter()
            .filter(|n| n.sender)
            .min_by_key(|n| n.start)
            .or_else(|| namings.iter().min_by_key(|n| n.start));
        let mut named: Vec<usize> = namings.iter().map(|n| n.brand).collect();
        named.sort_unstable();
        named.dedup();
        MessageContext {
            sender: namings.iter().any(|n| n.sender),
            part: shown.map(|n| n.part.clone()),
            named,
            namings,
            asks,
        }
    }

    /// The classes of the asks of the message ([`AskClass`]), each once, in the order of
    /// [`AskClass::ALL`].
    #[must_use]
    pub fn asks(&self) -> &[AskClass] {
        &self.asks
    }

    /// The context as the item at `item` (its index among the items of the text) reads it: without
    /// the name that item gives itself as an official item (director §108.1). An official item
    /// names its brand for the other items, never for itself: «<official>: hola» says nothing
    /// about that item, and an open redirect on an official domain under another brand's sender
    /// is not silenced by its own domain.
    #[must_use]
    pub fn for_item(&self, item: usize) -> MessageContext {
        MessageContext::from_namings(
            self.namings
                .iter()
                .filter(|n| n.item != Some(item))
                .cloned()
                .collect(),
            self.asks.clone(),
        )
    }

    /// The context without the names of `brands` (director §112: for one item, the brands whose
    /// own users'-pages host it is).
    fn without_brands(&self, brands: &[usize]) -> MessageContext {
        MessageContext::from_namings(
            self.namings
                .iter()
                .filter(|n| !brands.contains(&n.brand))
                .cloned()
                .collect(),
            self.asks.clone(),
        )
    }

    /// Indices in `marcas.json` of the brands the message names, ascending.
    #[must_use]
    pub fn named_brands(&self) -> &[usize] {
        &self.named
    }

    /// A named brand is in the sender position.
    #[must_use]
    pub fn has_sender(&self) -> bool {
        self.sender
    }

    /// The name to show, as written (see [`MessageContext`]).
    #[must_use]
    pub fn part(&self) -> Option<&str> {
        self.part.as_deref()
    }

    /// `host` (ASCII) is official of a brand the message names (see the [module](self)).
    #[must_use]
    pub fn is_official_of_named(&self, host: &str, lists: &CheckLists) -> bool {
        let (Some(brands), Some(shorteners), Some(hosting)) =
            (lists.brands(), lists.shorteners(), lists.hosting())
        else {
            return false;
        };
        if shorteners.matches_normalized(host).is_some()
            || hosting.matches_proper_parent(host).is_some()
            || hosting.matches_exact_entry(host)
        {
            return false;
        }
        self.named
            .iter()
            .filter_map(|&b| brands.get(b))
            .any(|brand| is_official(brand, host, lists.psl()))
    }
}

/// One name found in the text: its brand, its byte range (first word to last), and whether it is
/// a `names_cased` name.
struct Found {
    brand: usize,
    range: Range<usize>,
    cased: bool,
    /// The official item that names the brand; `None` for a name in the words.
    item: Option<usize>,
}

/// The context of `text` (see the [module](self)): its items found by the scanner of
/// [`extract`](super::extract) with `limits`, then read as [`check_text`](super::check_text) reads
/// them. Empty without `marcas.json`.
#[must_use]
pub fn message_context(text: &str, lists: &CheckLists, limits: &CheckLimits) -> MessageContext {
    let scan = extract_with_spans(text, lists.psl(), limits, &mut Clock::endless());
    context_of(text, &scan, lists, limits)
}

/// [`message_context`] from the items of `text` already found.
pub(crate) fn context_of(
    text: &str,
    scan: &Scan,
    lists: &CheckLists,
    limits: &CheckLimits,
) -> MessageContext {
    let (extracted, spans) = (&scan.extracted, scan.spans.as_slice());
    let masked = mask(text, spans);
    let ranges: Vec<Range<usize>> = words(&masked).collect();
    let folded: Vec<String> = ranges
        .iter()
        .map(|r| fold_for_match(masked.get(r.clone()).unwrap_or_default()))
        .collect();
    let word = |i: usize| masked.get(ranges[i].clone()).unwrap_or_default();
    // The number of masked spans before each word: the words of one name never cross one
    // (review m-1), so a name is never shown with a link inside it.
    let mut before = 0;
    let segment: Vec<usize> = ranges
        .iter()
        .map(|r| {
            while spans.get(before).is_some_and(|s| s.range.end <= r.start) {
                before += 1;
            }
            before
        })
        .collect();
    // The asks need no `marcas.json`.
    let asks = asks_of(&masked, &ranges, &folded, &segment);
    let (Some(names), Some(brands)) = (lists.brand_names(), lists.brands()) else {
        return MessageContext::from_namings(Vec::new(), asks);
    };
    let mut found = Vec::new();
    for (i, first) in folded.iter().enumerate() {
        let Some(candidates) = names.by_first.get(first) else {
            continue;
        };
        for &n in candidates {
            let name = &names.names[n];
            let len = name.words.len();
            let Some(window) = folded.get(i..i + len) else {
                continue;
            };
            if window != name.words.as_slice() || segment[i] != segment[i + len - 1] {
                continue;
            }
            if name.cased {
                let w = word(i);
                if !(w.chars().next().is_some_and(char::is_uppercase) || is_all_caps(w)) {
                    continue;
                }
            }
            if name.all_caps && (i..i + len).any(|k| word(k).chars().any(char::is_lowercase)) {
                continue;
            }
            found.push(Found {
                brand: name.brand,
                range: ranges[i].start..ranges[i + len - 1].end,
                cased: name.cased,
                item: None,
            });
        }
    }
    let official = official_items(text, extracted, spans, brands, lists, limits);
    let senders = sender_of(&masked, &ranges, &folded, &found);
    let official_senders = official_sender(text, &official);
    let namings = found
        .iter()
        .enumerate()
        .map(|(k, f)| (f, senders.contains(&k)))
        .chain(
            official
                .iter()
                .enumerate()
                .map(|(k, f)| (f, official_senders.contains(&k))),
        )
        .map(|(f, sender)| Naming {
            brand: f.brand,
            start: f.range.start,
            part: text.get(f.range.clone()).unwrap_or_default().to_string(),
            sender,
            item: f.item,
        })
        .collect();
    MessageContext::from_namings(namings, asks)
}

/// The link and domain items whose host is official of a brand ([`is_official`], never its
/// homonyms) and in no shortener or hosting list: each names that brand, its range the item's
/// text without its trailing punctuation (director §105.1).
fn official_items(
    text: &str,
    extracted: &Extracted,
    spans: &[ItemSpan],
    brands: &[Brand],
    lists: &CheckLists,
    limits: &CheckLimits,
) -> Vec<Found> {
    let mut out = Vec::new();
    for span in spans {
        let range = without_trailing_punctuation(text, span.range.clone());
        for &i in &span.items {
            let Some(raw) = extracted.items.get(i) else {
                continue;
            };
            if !matches!(raw.source, ItemSource::Link | ItemSource::Domain) {
                continue;
            }
            let Ok(url) = parse_item(raw, limits) else {
                continue;
            };
            let Some(host) = url.host.filter(|h| matches!(h.kind, HostKind::Domain)) else {
                continue;
            };
            if in_link_lists(&host.ascii, lists) {
                continue;
            }
            for (brand, b) in brands.iter().enumerate() {
                if is_official(b, &host.ascii, lists.psl())
                    && !out
                        .iter()
                        .any(|f: &Found| f.brand == brand && f.item == Some(i))
                {
                    out.push(Found {
                        brand,
                        range: range.clone(),
                        cased: false,
                        item: Some(i),
                    });
                }
            }
        }
    }
    out
}

/// `host` (ASCII) is in the shortener list, a subdomain of a hosting entry or an exact user
/// content entry. A missing list matches nothing here.
fn in_link_lists(host: &str, lists: &CheckLists) -> bool {
    lists
        .shorteners()
        .is_some_and(|s| s.matches_normalized(host).is_some())
        || lists
            .hosting()
            .is_some_and(|h| h.matches_proper_parent(host).is_some() || h.matches_exact_entry(host))
}

/// Punctuation that may end a sentence after an item, left out when an item is compared with a
/// sender line.
const TRAILING: [char; 12] = ['.', ',', ';', ':', '!', '?', ')', ']', '}', '»', '"', '\''];

/// White space or a character that does not show ([`is_invisible_in_text`]): what the sender
/// line is trimmed of (review I-1: a BOM or U+200B before the name).
fn is_blank(c: char) -> bool {
    c.is_whitespace() || is_invisible_in_text(c)
}

/// `range` of `text` without [`is_blank`] characters at either end, nor combining accents at its
/// start (an accent ends a word, it never starts one).
fn trim_blank(text: &str, range: Range<usize>) -> Range<usize> {
    let Some(s) = text.get(range.clone()) else {
        return range;
    };
    let start = s.trim_start_matches(|c| is_blank(c) || is_combining_accent(c));
    let lead = s.len() - start.len();
    let kept = start.trim_end_matches(is_blank);
    range.start + lead..range.start + lead + kept.len()
}

/// `range` of `text` trimmed as [`trim_blank`], and of [`TRAILING`] punctuation at its end.
fn without_trailing_punctuation(text: &str, range: Range<usize>) -> Range<usize> {
    let range = trim_blank(text, range);
    let Some(s) = text.get(range.clone()) else {
        return range;
    };
    let kept = s.trim_end_matches(|c| is_blank(c) || TRAILING.contains(&c));
    range.start..range.start + kept.len()
}

/// The first line of `text` with something on it (more than [`is_blank`] characters), as a range.
fn first_line(text: &str) -> Option<Range<usize>> {
    let mut start = 0;
    text.split('\n')
        .map(|l| {
            let range = start..start + l.len();
            start += l.len() + 1;
            range
        })
        .find(|r| !trim_blank(text, r.clone()).is_empty())
}

/// The indices of the official items in the sender position: it is the whole first line with something on
/// it, or it starts that line and the next thing after it is a `:` (the whole text before the
/// first `:` written outside an item; director §105.1).
fn official_sender(text: &str, official: &[Found]) -> Vec<usize> {
    let Some(line) = first_line(text) else {
        return Vec::new();
    };
    let whole = without_trailing_punctuation(text, line.clone());
    official
        .iter()
        .enumerate()
        .filter(|(_, f)| {
            f.range == whole
                || (f.range.start == whole.start
                    && f.range.end <= line.end
                    && text
                        .get(f.range.end..line.end)
                        .is_some_and(|after| after.trim_start_matches(is_blank).starts_with(':')))
        })
        .map(|(k, _)| k)
        .collect()
}

/// `text` with each span replaced by as many spaces (byte offsets kept).
fn mask(text: &str, spans: &[ItemSpan]) -> String {
    let mut out = String::with_capacity(text.len());
    let mut at = 0;
    for span in spans {
        let (start, end) = (span.range.start.max(at), span.range.end.min(text.len()));
        if start >= end || !text.is_char_boundary(start) || !text.is_char_boundary(end) {
            continue;
        }
        out.push_str(text.get(at..start).unwrap_or_default());
        out.extend(std::iter::repeat_n(' ', end - start));
        at = end;
    }
    out.push_str(text.get(at..).unwrap_or_default());
    out
}

/// The words that may come before a `names` name before the colon of the sender line (director
/// §106.2), as written; compared folded.
const LEAD_IN: [&str; 10] = [
    "aviso",
    "avisos",
    "info",
    "informacion",
    "notificacion",
    "alerta",
    "mensaje",
    "comunicado",
    "de",
    "del",
];

/// The indices of the names found in the sender position (director §106.2, §108.2, §105.2). On the
/// first line
/// with something on it (masked, trimmed of [`is_blank`] characters), one of:
///
/// - the name is the whole line, with or without a final `.`, `!` or `:`;
/// - the line starts with `[` or `(` and the name, closed right after by `]` or `)`;
/// - the line has a `:` with at most [`SENDER_WORDS`] words before it, and the name is before it:
///   a `names_cased` name as the whole text before it; a `names` name with only words of
///   [`LEAD_IN`] before it in the line.
fn sender_of(
    masked: &str,
    words: &[Range<usize>],
    folded: &[String],
    found: &[Found],
) -> Vec<usize> {
    let Some(line) = first_line(masked) else {
        return Vec::new();
    };
    let trimmed = trim_blank(masked, line.clone());
    let get = |r: Range<usize>| masked.get(r).unwrap_or_default();
    let colon = get(line.clone()).find(':').map(|c| line.start + c);
    let lead_in: Vec<String> = LEAD_IN.iter().map(|w| fold_for_match(w)).collect();
    let is_sender = |f: &Found| {
        let after = get(f.range.end..trimmed.end);
        let before = get(trimmed.start..f.range.start);
        // The whole line.
        if f.range.start == trimmed.start
            && matches!(after.trim_matches(is_blank), "" | "." | "!" | ":")
        {
            return true;
        }
        // In brackets at the very start.
        let opened = before.trim_end_matches(is_blank);
        let closed = after.trim_start_matches(is_blank);
        if (opened == "[" && closed.starts_with(']')) || (opened == "(" && closed.starts_with(')'))
        {
            return true;
        }
        // Before the colon.
        let Some(colon) = colon else {
            return false;
        };
        if f.range.end > colon {
            return false;
        }
        let in_prefix = |w: &&Range<usize>| w.start >= line.start && w.start < colon;
        if words.iter().filter(in_prefix).count() > SENDER_WORDS {
            return false;
        }
        if f.cased {
            return f.range == trim_blank(masked, line.start..colon);
        }
        words
            .iter()
            .zip(folded)
            .filter(|(w, _)| w.start >= line.start && w.start < f.range.start)
            .all(|(_, folded)| lead_in.contains(folded))
    };
    found
        .iter()
        .enumerate()
        .filter(|(_, f)| f.range.start >= trimmed.start && f.range.end <= trimmed.end)
        .filter(|(_, f)| is_sender(f))
        .map(|(k, _)| k)
        .collect()
}

/// One family of message signals. Like an [`Analyzer`](super::Analyzer), it only **appends** to
/// `out`, and adds at most one signal of each of its codes.
pub trait MessageAnalyzer: Send + Sync {
    /// A stable, unique name, in snake case.
    fn id(&self) -> &'static str;

    /// Appends to `out` what this analyzer finds for `item` in the message `msg`.
    fn analyze(
        &self,
        msg: &MessageContext,
        item: &CheckedItem,
        lists: &CheckLists,
        out: &mut Findings,
    );
}

static MESSAGE_ANALYZERS: [&dyn MessageAnalyzer; 3] =
    [&BrandNamedElsewhere, &BrandInPath, &AsksAction];

/// The message analyzers, in the order they run: `brand_named_elsewhere`, `brand_in_path`,
/// `asks_action`.
#[must_use]
pub fn message_analyzers() -> &'static [&'static dyn MessageAnalyzer] {
    &MESSAGE_ANALYZERS
}

/// The host (ASCII) is in the shortener list, or a subdomain of a hosting entry, or an exact
/// user content entry. Each missing list is named in `out`.
fn listed(host: &str, lists: &CheckLists, out: &mut Findings) -> bool {
    let mut listed = false;
    if !out.missing(lists, ListSlot::Shorteners) {
        listed |= lists
            .shorteners()
            .is_some_and(|s| s.matches_normalized(host).is_some());
    }
    if !out.missing(lists, ListSlot::Hosting) {
        listed |= lists.hosting().is_some_and(|h| {
            h.matches_proper_parent(host).is_some() || h.matches_exact_entry(host)
        });
    }
    listed
}

/// [`SignalCode::BrandNamedElsewhere`] (see the [module](self)).
struct BrandNamedElsewhere;

impl MessageAnalyzer for BrandNamedElsewhere {
    fn id(&self) -> &'static str {
        "brand_named_elsewhere"
    }

    fn analyze(
        &self,
        msg: &MessageContext,
        item: &CheckedItem,
        lists: &CheckLists,
        out: &mut Findings,
    ) {
        let Some(host) = item.domain() else {
            return;
        };
        if out.missing(lists, ListSlot::Brands) {
            return;
        }
        // Director §112: a brand one of whose homonyms is this very host (the exact match of
        // §112, never a host under it: review m-1 of commit 3), when this same item got
        // `user_content_host` (the exact entry match of the hosting analyzer, read from `out`, not
        // a second lookup), is not «named elsewhere» here: the link is the holder's own users'
        // pages. Without the hosting list there is no such match, and the signal stays.
        let own_pages = out
            .signals
            .iter()
            .any(|s| s.code == SignalCode::UserContentHost);
        let holders: Vec<usize> = match lists.brands() {
            Some(brands) if own_pages => msg
                .named_brands()
                .iter()
                .copied()
                .filter(|&b| {
                    brands
                        .get(b)
                        .is_some_and(|brand| brand.homonyms.contains(&host.ascii))
                })
                .collect(),
            _ => Vec::new(),
        };
        let view;
        let msg = if holders.is_empty() {
            msg
        } else {
            view = msg.without_brands(&holders);
            &view
        };
        let Some(part) = msg.part() else {
            return;
        };
        let listed = listed(&host.ascii, lists, out);
        if msg.is_official_of_named(&host.ascii, lists) {
            return;
        }
        if msg.has_sender() || listed || !msg.asks().is_empty() {
            out.signal(SignalCode::BrandNamedElsewhere, part);
        }
    }
}

/// Times the `%XX` of a piece of a path are read, at most: one more than an escaped escape.
const PATH_ESCAPE_ROUNDS: usize = 3;

/// A piece of a path as it shows: its `%XX` read up to [`PATH_ESCAPE_ROUNDS`] times, each only if
/// the result is UTF-8, then without control characters and characters that do not show
/// ([`is_invisible_in_text`]).
fn as_shown(piece: &str) -> String {
    let mut text = piece.to_string();
    for _ in 0..PATH_ESCAPE_ROUNDS {
        match String::from_utf8(percent_decode(text.as_bytes()).into_owned()) {
            Ok(read) if read != text => text = read,
            _ => break,
        }
    }
    text.retain(|c| !c.is_control() && !is_invisible_in_text(c));
    text
}

/// [`SignalCode::BrandInPath`] (see the [module](self)).
struct BrandInPath;

impl MessageAnalyzer for BrandInPath {
    fn id(&self) -> &'static str {
        "brand_in_path"
    }

    fn analyze(
        &self,
        _msg: &MessageContext,
        item: &CheckedItem,
        lists: &CheckLists,
        out: &mut Findings,
    ) {
        let Some(host) = item.domain() else {
            return;
        };
        if out.missing(lists, ListSlot::Brands) {
            return;
        }
        let Some(names) = lists.brand_names() else {
            return;
        };
        if !listed(&host.ascii, lists, out) {
            return;
        }
        for piece in item.url.path().split(['/', '\\']) {
            let shown = as_shown(piece);
            // An escape may hide a separator (`%2F`), so it is split again.
            for piece in shown.split(['/', '\\', '.']) {
                let parts =
                    std::iter::once(piece).chain(piece.split('-').filter(|_| piece.contains('-')));
                if let Some(part) = parts
                    .filter(|p| !p.is_empty())
                    .find(|p| names.path_part_matches(p))
                {
                    out.signal(SignalCode::BrandInPath, part);
                    return;
                }
            }
        }
    }
}

/// [`SignalCode::AsksAction`] (see the [module](self)).
struct AsksAction;

impl MessageAnalyzer for AsksAction {
    fn id(&self) -> &'static str {
        "asks_action"
    }

    fn analyze(
        &self,
        msg: &MessageContext,
        item: &CheckedItem,
        lists: &CheckLists,
        out: &mut Findings,
    ) {
        let Some(host) = &item.url.host else {
            return;
        };
        let Some(first) = msg.asks().first() else {
            return;
        };
        // Whether the host is official of a named brand needs these lists: each missing one is
        // named, and then no host is official (the ask is shown).
        out.missing(lists, ListSlot::Brands);
        listed(&host.ascii, lists, out);
        if msg.is_official_of_named(&host.ascii, lists) {
            return;
        }
        out.signal(SignalCode::AsksAction, first.code());
    }
}
