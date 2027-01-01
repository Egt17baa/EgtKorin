// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
//! A message that asks to call or to write to a Spanish premium-rate number, with no link needed: a number of nine
//! digits of the `803`, `806`, `807` or `905` ranges and, in the same sentence, a word of calling or writing.
//!
//! - **The number** may have `+34` or `0034` before, and blanks, `-`, `.` and brackets between its digits.
//! - **The word** is one of a closed list in Spanish, folded as the other words of a message.
//! - The list is closed and the words around the number are read without their meaning: a text with no signal is not
//!   a text that is safe to answer.

use std::collections::HashSet;
use std::ops::Range;
use std::sync::LazyLock;

use super::fold::{fold_for_match, is_hangul_filler, is_invisible_in_text};
use super::message::{ends_sentence, words};
use super::qr::is_premium;
use super::signals::{Signal, SignalCode};

/// Digits of a national number.
const NATIONAL: usize = 9;
/// Separators between two groups of digits at most: `(+34) 806`, `806 - 12`.
const MAX_SEPARATORS: usize = 3;
/// Words looked at before a number, and after it, to know if it is a reference.
const NEAR_WORDS: usize = 5;

/// Words folded as those of a message are.
type Words = LazyLock<HashSet<String>>;

fn folded(words: &[&str]) -> HashSet<String> {
    words.iter().map(|word| fold_for_match(word)).collect()
}

/// What asks to call or to write, whatever is next to the number.
static CALLS: Words = LazyLock::new(|| {
    folded(&[
        "llama",
        "llamad",
        "llamada",
        "llamadas",
        "llamala",
        "llamalo",
        "llamame",
        "llamando",
        "llamanos",
        "llamar",
        "llamarme",
        "llamarnos",
        "llamas",
        "llame",
        "llameme",
        "llamen",
        "llamenos",
        "llames",
        "telefonea",
        "telefonear",
        "telefonee",
        "marcando",
        "marcar",
        "marque",
        "contacta",
        "contactanos",
        "contactar",
        "contacte",
        "contacten",
        "contactenos",
        "contactando",
        "escribame",
        "escribanos",
        "escribeme",
        "escribenos",
        "telefoneando",
        "telefoneanos",
        "telefoneenos",
        "marquen",
    ])
});

/// The ones that say other things too.
static MAY_BE_CALLS: Words = LazyLock::new(|| {
    folded(&[
        "comunicate",
        "comunicar",
        "comuniquese",
        "contacto",
        "marca",
        "marcad",
        "escriba",
        "escriban",
        "escribe",
        "escribiendo",
        "escribir",
        "envia",
        "enviando",
        "enviar",
        "envianos",
        "envie",
        "envien",
        "envienos",
        "manda",
        "mandando",
        "mandanos",
        "mandar",
        "mande",
        "responda",
        "responde",
        "responder",
        "contesta",
        "conteste",
        "sms",
        "mensaje",
        "whatsapp",
    ])
});

/// What says that a number is a telephone.
static PHONES: Words = LazyLock::new(|| {
    folded(&[
        "linea",
        "tel",
        "telefono",
        "telefonos",
        "telf",
        "tfno",
        "tlf",
    ])
});

/// With one of these right before it too.
static TO: Words = LazyLock::new(|| folded(&["a", "al"]));

/// What may be right before a number that is where to call, and says other things too: `el 806…` may be an order.
static MAY_BE_TO: Words = LazyLock::new(|| folded(&["del", "el"]));

/// What may be between one of those and the number.
static NUMBER: Words = LazyLock::new(|| folded(&["n", "num", "numero"]));

/// What a number that is no telephone is.
static REFERENCES: Words = LazyLock::new(|| {
    folded(&[
        "afiliado",
        "asunto",
        "citando",
        "identificacion",
        "indicando",
        "interna",
        "pieza",
        "recambio",
        "abonado",
        "albaran",
        "articulo",
        "averia",
        "billete",
        "bono",
        "caso",
        "cif",
        "guia",
        "historia",
        "parte",
        "prestamo",
        "rma",
        "siniestro",
        "ccc",
        "clave",
        "cliente",
        "clinica",
        "codigo",
        "contador",
        "contrato",
        "cuenta",
        "cups",
        "cupon",
        "dni",
        "encargo",
        "envio",
        "euros",
        "expediente",
        "factura",
        "iban",
        "id",
        "identificador",
        "imei",
        "importe",
        "incidencia",
        "justificante",
        "localizador",
        "lote",
        "matricula",
        "modelo",
        "movimiento",
        "nif",
        "operacion",
        "orden",
        "pago",
        "paquete",
        "pedido",
        "pin",
        "poliza",
        "producto",
        "puntos",
        "recibo",
        "ref",
        "referencia",
        "registro",
        "reserva",
        "saldo",
        "seguimiento",
        "serie",
        "sku",
        "socio",
        "solicitud",
        "tarjeta",
        "ticket",
        "total",
        "tramite",
        "transferencia",
        "turno",
        "usuario",
    ])
});

/// What makes a number an amount of something.
static UNITS: Words = LazyLock::new(|| {
    folded(&[
        "dolares", "eur", "euro", "euros", "pesos", "puntos", "unidades", "uds",
    ])
});

/// Short words whose full stop ends no sentence.
static SHORT: Words = LazyLock::new(|| {
    folded(&[
        "dr", "dra", "n", "num", "ref", "sr", "sra", "tel", "telf", "tfno", "tlf",
    ])
});

/// The signals of the premium-rate numbers that `text` asks to call or to write to, each number once and at most
/// `max`. `text` has blanks in the place of its links.
pub(crate) fn premium_calls(text: &str, max: usize) -> Vec<Signal> {
    let numbers = premium_numbers(text);
    let mut out: Vec<Signal> = Vec::new();
    if numbers.is_empty() {
        return out;
    }
    let said = Said::of(text);
    for (range, number) in numbers {
        if out.len() == max {
            break;
        }
        if !out.iter().any(|said| said.part == number) && said.asks_for(&range) {
            out.push(Signal {
                code: SignalCode::QrPremiumNumber,
                part: number,
            });
        }
    }
    out
}

/// The words of a text, looked at once for all its numbers.
struct Said<'a> {
    text: &'a str,
    /// Each word, folded.
    words: Vec<(Range<usize>, String)>,
    /// Where the sentences end.
    ends: Vec<usize>,
    /// The places in `words` of those of [`CALLS`].
    calls: Vec<usize>,
    /// And of those of [`MAY_BE_CALLS`].
    may_be_calls: Vec<usize>,
}

impl Said<'_> {
    fn of(text: &str) -> Said<'_> {
        let all: Vec<(Range<usize>, String)> = words(text)
            .map(|range| {
                let word = text.get(range.clone()).unwrap_or_default();
                (range, fold_for_match(word))
            })
            .collect();
        let places = |list: &HashSet<String>| {
            let words = all.iter().enumerate();
            words
                .filter(|(_, (_, word))| list.contains(word))
                .map(|(at, _)| at)
                .collect()
        };
        Said {
            text,
            ends: sentence_ends(text, &all),
            calls: places(&CALLS),
            may_be_calls: places(&MAY_BE_CALLS),
            words: all,
        }
    }

    /// The sentence of the number at `range` asks to call it or to write to it.
    fn asks_for(&self, range: &Range<usize>) -> bool {
        let first = self
            .words
            .partition_point(|(word, _)| word.end <= range.start);
        let next = self
            .words
            .partition_point(|(word, _)| word.start < range.end);
        // An end right before the number does not count: `¡Llama ya! 806…`.
        let last = first.checked_sub(1).and_then(|last| self.words.get(last));
        let start = last.map_or(0, |(word, _)| {
            let ends = self.ends.partition_point(|end| *end < word.start);
            let end = ends.checked_sub(1).and_then(|end| self.ends.get(end));
            end.map_or(0, |end| {
                self.words.partition_point(|(word, _)| word.start < *end)
            })
        });
        let end = self
            .ends
            .get(self.ends.partition_point(|end| *end < range.end));
        let end = end.map_or(self.words.len(), |end| {
            self.words.partition_point(|(word, _)| word.start < *end)
        });
        let near = |words: Range<usize>| {
            let words = self.words.get(words).unwrap_or_default().iter();
            words.map(|(_, word)| word.as_str())
        };
        // `al cliente` is who calls.
        let is_reference = |(word, next): (&str, Option<&str>)| {
            REFERENCES.contains(word) && !(word == "cliente" && next == Some("al"))
        };
        // The words before the number, from the nearest one.
        let before = || near(start..first).rev();
        let is_number = |word: &&str| NUMBER.contains(*word);
        let to = before().find(|word| !is_number(word));
        let to_at = before().take_while(is_number).count();
        // Each one with the one before it in the text.
        let pairs = || before().zip(before().skip(1).map(Some).chain([None]));

        let is_phone = to.is_some_and(|word| PHONES.contains(word) || TO.contains(word))
            || self.is_told_as_a_phone(start..first, range.start);
        // `su pedido es el 806…` says what it is, and not where to call.
        let is_to = is_phone
            || (to.is_some_and(|word| MAY_BE_TO.contains(word))
                && before().nth(to_at + 1) != Some("es"));
        if !is_phone {
            // `pedido 806…`, `pedido es el 806…`.
            let words: Vec<_> = pairs().skip(to_at).take(NEAR_WORDS).collect();
            let skipped = match words.as_slice() {
                [("el", Some("es")), ..] => 2,
                [("es", _), ..] => 1,
                _ => 0,
            };
            let mut named = words.into_iter().skip(skipped);
            if named
                .find(|(word, _)| !is_number(word))
                .is_some_and(is_reference)
            {
                return false;
            }
        }
        let mut after = near(next..end).take(NEAR_WORDS);
        if after.next() == Some("es") && after.any(|word| is_reference((word, None))) {
            return false;
        }
        if !is_phone {
            // `806…, llame ya`, and not `806…, llame al 900…`.
            let mut after = near(next..end);
            if after.next().is_some_and(|word| CALLS.contains(word))
                && !matches!(after.next(), Some("a" | "al" | "con"))
            {
                return true;
            }
            let is_call =
                |word: &str| CALLS.contains(word) || (is_to && MAY_BE_CALLS.contains(word));
            let mut before = pairs().take(NEAR_WORDS);
            if before
                .by_ref()
                .take_while(|(word, _)| !is_call(word))
                .any(is_reference)
            {
                return false;
            }
        }
        let is_there = |places: &[usize]| {
            let place = places.get(places.partition_point(|place| *place < start));
            place.is_some_and(|place| *place < end)
        };
        is_there(&self.calls) || (is_to && is_there(&self.may_be_calls))
    }

    /// One of [`PHONES`] among `words`, the ones before the number at `number`, is of it: nothing but words is between
    /// them (`el teléfono de su envío es el 806…`). In `llama por teléfono` it is how to call.
    fn is_told_as_a_phone(&self, words: Range<usize>, number: usize) -> bool {
        let words = self.words.get(words).unwrap_or_default();
        let mut end = number;
        for (at, (range, word)) in words.iter().enumerate().rev() {
            let between = self.text.get(range.end..end).unwrap_or_default();
            if between.contains(|c| matches!(c, ',' | ';' | ':') || is_digit(c)) {
                return false;
            }
            let before = at.checked_sub(1).and_then(|at| words.get(at));
            if PHONES.contains(word) && before.is_none_or(|(_, word)| word != "por") {
                return true;
            }
            end = range.end;
        }
        false
    }
}

/// Where the sentences of `text`, whose words are `all`, end.
fn sentence_ends(text: &str, all: &[(Range<usize>, String)]) -> Vec<usize> {
    let ends = text.char_indices();
    ends.filter(|&(at, c)| {
        let is_short = || {
            let before = all.partition_point(|(range, _)| range.end <= at);
            let word = before.checked_sub(1).and_then(|last| all.get(last));
            word.is_some_and(|(range, word)| range.end == at && SHORT.contains(word))
        };
        ends_sentence(text, at, c) && !(c == '.' && is_short())
    })
    .map(|(at, _)| at)
    .collect()
}

/// One group of digits, as written.
struct Group {
    range: Range<usize>,
    digits: String,
    /// Only blanks, or a bracket that opens, are between the one before and it.
    after_blank: bool,
}

/// The premium-rate numbers of nine digits in `text`, with the prefix that each one has, and where they are.
fn premium_numbers(text: &str) -> Vec<(Range<usize>, String)> {
    let mut out = Vec::new();
    let mut at = 0;
    while let Some(start) = text.get(at..).and_then(|rest| rest.find(is_digit)) {
        let start = at + start;
        let groups = groups_from(text, start);
        at = groups.last().map_or(text.len(), |last| last.range.end);
        let before = text.get(..start).unwrap_or_default();
        let (before, plus) = match before.strip_suffix(['+', '\u{FF0B}']) {
            Some(before) => (before, "+"),
            None => (before, ""),
        };
        if is_glued_before(before.trim_end_matches('(')) {
            continue;
        }
        let mut number = plus.to_string();
        for (index, group) in groups.iter().enumerate() {
            number += &group.digits;
            let rest = groups.get(index + 1..).unwrap_or_default();
            // `806 12 34 56 24 horas`, `806 12 34 56 (1,21 €/min)`.
            let is_whole = match rest {
                [] => !is_glued_after(text.get(group.range.end..).unwrap_or_default()),
                [next] => next.after_blank && next.digits.len() <= 2,
                _ => false,
            };
            if is_whole && number.len() >= NATIONAL && is_premium(&number) {
                out.push((start..group.range.end, number));
                break;
            }
        }
    }
    out
}

/// The groups of digits that are one number for who reads `text`, from the digit at `start`. None is empty.
fn groups_from(text: &str, start: usize) -> Vec<Group> {
    let mut groups: Vec<Group> = Vec::new();
    let (mut separators, mut after_blank) = (0, true);
    for (at, c) in text.get(start..).unwrap_or_default().char_indices() {
        let at = start + at;
        let end = at + c.len_utf8();
        if let Some(digit) = digit_of(c) {
            match groups.last_mut() {
                Some(group) if separators == 0 => {
                    group.digits.push(digit);
                    group.range.end = end;
                }
                _ => groups.push(Group {
                    range: at..end,
                    digits: digit.to_string(),
                    after_blank,
                }),
            }
            (separators, after_blank) = (0, true);
        } else if is_invisible_in_text(c) {
            // It does not show.
        } else if separators < MAX_SEPARATORS && is_separator(text, at, c) {
            separators += 1;
            after_blank &= is_gap(c) || c == '(';
        } else {
            break;
        }
    }
    groups
}

/// A blank inside a line.
fn is_gap(c: char) -> bool {
    (c.is_whitespace() && !matches!(c, '\n' | '\r' | '\u{2028}' | '\u{2029}'))
        || is_hangul_filler(c)
}

/// `c`, at `at` in `text`, may be between two groups of a number. A full stop only right between two digits.
fn is_separator(text: &str, at: usize, c: char) -> bool {
    let next = || {
        text.get(at + c.len_utf8()..)
            .and_then(|rest| rest.chars().next())
    };
    match c {
        '.' => next().is_some_and(is_digit),
        '-' | '(' | ')' | '\u{2010}'..='\u{2015}' => true,
        _ => is_gap(c),
    }
}

/// The ASCII digit that `c` is, or shows as in full width.
fn digit_of(c: char) -> Option<char> {
    let code = match c {
        '\u{FF10}'..='\u{FF19}' => u32::from(c) - 0xFF10,
        _ => c.to_digit(10)?,
    };
    char::from_digit(code, 10)
}

fn is_digit(c: char) -> bool {
    digit_of(c).is_some()
}

/// What is right before a number makes it a part of something else: `ref-806…`, `n=806…`, `1,806…`, `€806…`.
fn is_glued_before(before: &str) -> bool {
    let before = before.trim_end_matches(is_invisible_in_text);
    let mut chars = before.chars().rev();
    match chars.next() {
        None => false,
        Some(c) if c.is_alphanumeric() => true,
        Some(',' | '.' | ':') => chars.next().is_some_and(is_digit),
        Some('-') => chars.next().is_none_or(|c| !is_gap(c)),
        Some(c) => "_/\\=#@%&*+$€£".contains(c),
    }
}

/// What is right after a number makes it a part of something else, or an amount: `806…-A`, `806…/2026`, `806…,50`, `806… €`.
fn is_glued_after(after: &str) -> bool {
    let after = after.trim_start_matches(is_invisible_in_text);
    let mut chars = after.chars();
    let is_part = match chars.next() {
        None => false,
        Some(c) if c.is_alphanumeric() => true,
        Some(',' | ':') => chars.next().is_some_and(is_digit),
        Some('-' | '/' | '\\') => chars.next().is_some_and(char::is_alphanumeric),
        Some(c) => "_=#@%&*+".contains(c),
    };
    let next = after.trim_start_matches(is_gap);
    let word = next
        .split(|c: char| !c.is_alphanumeric())
        .next()
        .unwrap_or_default();
    is_part || next.starts_with(['€', '$', '£', '%']) || UNITS.contains(&fold_for_match(word))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn numbers(text: &str) -> Vec<String> {
        let signals = premium_calls(text, 32);
        signals.into_iter().map(|signal| signal.part).collect()
    }

    #[test]
    fn a_number_may_be_written_in_many_ways() {
        for (text, number) in [
            ("llama 803123456", "803123456"),
            ("llama 806.123.456", "806123456"),
            ("llama 807-12-34-56", "807123456"),
            ("llama 905 - 12 34 56", "905123456"),
            ("llama (+34) 806 123 456", "+34806123456"),
            ("llama +34806123456", "+34806123456"),
            ("llama 0034 806123456", "0034806123456"),
            ("llama \u{FF18}\u{FF10}\u{FF16}123456", "806123456"),
            ("llama 806\u{200B}123456", "806123456"),
            ("llama 806\u{A0}123\u{2011}456", "806123456"),
            ("llama (806123456)", "806123456"),
            ("llama 806123456 24 horas", "806123456"),
            ("llama 806123456.", "806123456"),
            ("LL\u{C1}MAME:806123456", "806123456"),
        ] {
            assert_eq!(numbers(text), [number], "{text:?}");
        }
    }

    #[test]
    fn a_part_of_something_else_is_no_number() {
        for text in ["806123456", "806123457", "806 123 456"] {
            assert_eq!(numbers(text), [""; 0], "{text:?}");
            assert_eq!(numbers(&format!("llama {text}")).len(), 1, "{text:?}");
            for (before, after) in [
                ("x", ""),
                ("casa-", ""),
                ("n=", ""),
                ("a/", ""),
                ("#", ""),
                ("1,", ""),
                ("1.", ""),
                ("12:", ""),
                ("1 ", ""),
                ("\u{20AC}", ""),
                ("+44 ", ""),
                ("34 ", ""),
                ("", "x"),
                ("", "-A"),
                ("", "/2026"),
                ("", ",50"),
                ("", ":80"),
                ("", "_1"),
                ("", "7"),
                ("", " 7890"),
                ("", " 12 34"),
                ("", "-12"),
                ("", " \u{20AC}"),
                ("", " euros"),
                ("", " puntos"),
            ] {
                let text = format!("llama {before}{text}{after}");
                assert_eq!(numbers(&text), [""; 0], "{text:?}");
            }
        }
        for text in [
            "llama 805123456",
            "llama 11822",
            "llama 806",
            "llama 80612345",
            "llama 906123456",
        ] {
            assert_eq!(numbers(text), [""; 0], "{text:?}");
        }
    }

    #[test]
    fn the_word_is_in_the_sentence_of_the_number() {
        for (text, is_one) in [
            ("Llama a tu madre. Son 806112233 pasos.", false),
            ("Son 806112233 pasos. Llama a tu madre.", false),
            ("Llama a tu madre\nSon 806112233 pasos", false),
            ("Llama al Sr. Mora, 806112233", true),
            ("806112233, llama", true),
            ("\u{A1}Llama ya! 806112233", true),
            ("Llama\n806112233", true),
            // A word that says something else too.
            ("Env\u{ED}a tu talla, 806112233", false),
            ("Env\u{ED}a tu talla al 806112233", true),
            ("Env\u{ED}a tu talla al n\u{FA}mero 806112233", true),
            // A reference, unless it is where to call.
            ("Llama y di tu pedido, 806112233", false),
            ("Llama por tu pedido al 806112233", true),
            ("Llama, 806112233 es tu pedido", false),
            ("Por el pedido de Ana, 806112233, llama con tu DNI", false),
            ("Por el pedido de Ana, 806112233, llama ya", true),
            // It is a telephone if the sentence says so of it.
            (
                "El tel\u{E9}fono para el pedido de Ana 806112233 si llamas",
                true,
            ),
            (
                "El tel\u{E9}fono para el pedido de Ana, 806112233, si llamas",
                false,
            ),
            (
                "Tel\u{E9}fono 912 345 678 y pedido de Ana 806112233 si llamas",
                false,
            ),
            ("Llama: el pedido es 806112233, llama ya", false),
        ] {
            assert_eq!(numbers(text).len(), usize::from(is_one), "{text:?}");
        }
    }

    /// The words that are looked for as they are.
    #[test]
    fn the_short_words_are_the_same_once_folded() {
        for word in ["a", "al", "cliente", "con", "el", "es", "por"] {
            assert_eq!(fold_for_match(word), word);
        }
    }

    #[test]
    fn each_number_is_told_once_and_not_without_end() {
        assert_eq!(
            numbers("llama 806112233 o 806 11 22 33 o 807112233"),
            ["806112233", "807112233"]
        );
        let many: String = (0..5_000).map(|n| format!("llama 806{n:06} ")).collect();
        assert_eq!(premium_calls(&many, 32).len(), 32);
        assert!(premium_calls(&"8 ".repeat(30_000), 32).is_empty());
    }
}
