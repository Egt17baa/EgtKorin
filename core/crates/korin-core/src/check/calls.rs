// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
//! A message that asks to call or to write to a Spanish premium-rate number, with no link needed: a number of nine
//! digits of the `803`, `806`, `807` or `905` ranges and, in the same sentence, a word of calling or writing, or words
//! that give the number as a telephone.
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
/// Words of a price after a number, at most.
const PRICE_WORDS: usize = 12;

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

/// `me llama la atención`, `nos llama el jefe`: after one of [`US`] it asks for nothing.
static CALLS_US: Words = LazyLock::new(|| folded(&["llama"]));
static US: Words = LazyLock::new(|| folded(&["me", "nos"]));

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

/// The short ones, which before a number are of nothing but it.
static PHONE_SHORT: Words = LazyLock::new(|| folded(&["tel", "telf", "tfno", "tlf"]));

/// Before `en el 806…`, what says where something is, and not where to call.
static IS_WRITTEN: Words = LazyLock::new(|| {
    folded(&[
        "aparece", "aparecen", "consta", "constan", "esta", "estan", "figura", "figuran",
    ])
});

/// With one of these right before it too.
static TO: Words = LazyLock::new(|| folded(&["a", "al"]));

/// What may be right before a number that is where to call, and says other things too: `el 806…` may be an order.
static MAY_BE_TO: Words = LazyLock::new(|| folded(&["del", "el"]));

/// What ends as a verb and is whom to call, or where: `llame al taller`.
static NO_VERBS: Words = LazyLock::new(|| {
    folded(&[
        "alquiler",
        "auxiliar",
        "escolar",
        "familiar",
        "hogar",
        "lugar",
        "militar",
        "particular",
        "primer",
        "taller",
        "titular",
    ])
});

/// What a price is written with, between a number and what is said of it.
static PRICE: Words = LazyLock::new(|| {
    folded(&[
        "cent", "centimos", "coste", "eur", "euro", "euros", "h", "horas", "incluido", "iva",
        "max", "maximo", "min", "minuto", "minutos", "precio",
    ])
});

/// What may be between one of those and the number.
static NUMBER: Words = LazyLock::new(|| folded(&["n", "num", "numero"]));

/// Of a telephone too, if what it is for is next: `el número para pedir cita es el 806…`.
static NUMBER_FOR: Words = LazyLock::new(|| folded(&["numero", "numeros"]));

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

/// Several of them: `de sus pedidos, en el 806…`.
static MANY_REFERENCES: Words = LazyLock::new(|| {
    let many = REFERENCES
        .iter()
        .flat_map(|word| [format!("{word}s"), format!("{word}es")]);
    many.filter(|word| !REFERENCES.contains(word)).collect()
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
    /// The places in `words` of those of [`CALLS`], and of `en contacto`.
    calls: Vec<usize>,
    /// Of those of [`MAY_BE_CALLS`].
    may_be_calls: Vec<usize>,
    /// Of the ones of both lists that do not say whom to call.
    open_calls: Vec<usize>,
    /// Of those of [`MANY_REFERENCES`].
    many_references: Vec<usize>,
}

impl Said<'_> {
    fn of(text: &str) -> Said<'_> {
        let all: Vec<(Range<usize>, String)> = words(text)
            .map(|range| {
                let word = text.get(range.clone()).unwrap_or_default();
                (range, fold_for_match(word))
            })
            .collect();
        let ends = sentence_ends(text, &all);
        let word = |at: usize| all.get(at).map(|(_, word)| word.as_str());
        // The word at `at` if it is in the sentence of the one before it.
        let same_sentence = |at: usize| {
            let (before, _) = all.get(at.checked_sub(1)?)?;
            let (range, word) = all.get(at)?;
            let end = ends.get(ends.partition_point(|end| *end < before.end));
            end.is_none_or(|end| *end >= range.start)
                .then_some(word.as_str())
        };
        let in_contact = |at: usize| {
            word(at) == Some("contacto")
                && at.checked_sub(1).and_then(word) == Some("en")
                && same_sentence(at).is_some()
        };
        // `llame al 900…`, `llama a tu madre`, `contacta con Ana`.
        let says_whom = |at: usize| match same_sentence(at + 1) {
            Some("a") => !matches!(same_sentence(at + 2), Some("este" | "esta" | "ese")),
            Some("al") => !same_sentence(at + 2).is_some_and(is_infinitive),
            Some("con") => word(at).is_some_and(|word| word.starts_with("contact")),
            _ => false,
        };
        let is_in = |list: &HashSet<String>, at: usize| word(at).is_some_and(|w| list.contains(w));
        let calls_us = |at: usize| {
            is_in(&CALLS_US, at)
                && same_sentence(at).is_some()
                && at.checked_sub(1).is_some_and(|before| is_in(&US, before))
        };
        let is_call = |at: usize| is_in(&CALLS, at) && !calls_us(at);
        let places =
            |is_one: &dyn Fn(usize) -> bool| (0..all.len()).filter(|at| is_one(*at)).collect();
        Said {
            text,
            calls: places(&|at| is_call(at) || in_contact(at)),
            may_be_calls: places(&|at| is_in(&MAY_BE_CALLS, at)),
            open_calls: places(&|at| (is_call(at) || is_in(&MAY_BE_CALLS, at)) && !says_whom(at)),
            many_references: places(&|at| is_in(&MANY_REFERENCES, at)),
            ends,
            words: all,
        }
    }

    /// The sentence of the number at `range` asks to call it or to write to it, or gives it as a telephone.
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
        if self.is_given_as_a_phone(start..first, range.start) {
            return true;
        }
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
        let is_to = is_phone || to.is_some_and(|word| MAY_BE_TO.contains(word));
        if !is_phone {
            // `su pedido es el 806…` says what it is, and not where to call.
            let mut words = before().skip(to_at);
            let nearest = words.next();
            if nearest == Some("es")
                || (matches!(nearest, Some("el" | "la")) && words.next() == Some("es"))
            {
                return false;
            }
            // `pedido 806…`.
            let named = pairs().skip(to_at).take(NEAR_WORDS);
            if named.take(1).any(is_reference) {
                return false;
            }
        }
        let mut after = near(next..end).take(NEAR_WORDS);
        if after.next() == Some("es") && after.any(|word| is_reference((word, None))) {
            return false;
        }
        if !is_phone {
            // `806…, llame ya`, `806… (1,21 €/min), llame ya`, and not `806…, llame al 900…`.
            let is_price = |(range, word): &&(Range<usize>, String)| {
                let written = self.text.get(range.clone()).unwrap_or_default();
                PRICE.contains(word) || written.chars().all(is_digit)
            };
            let after = self.words.get(next..end).unwrap_or_default();
            let price = after.iter().take(PRICE_WORDS).take_while(is_price).count();
            let at = next + price;
            if at < end
                && is_one_in(&self.calls, at..at + 1)
                && is_one_in(&self.open_calls, at..at + 1)
            {
                return true;
            }
            let is_call = |at: usize| {
                is_one_in(&self.calls, at..at + 1)
                    || (is_to && is_one_in(&self.may_be_calls, at..at + 1))
            };
            let mut before = pairs().zip((start..first).rev()).take(NEAR_WORDS);
            if before
                .by_ref()
                .take_while(|(_, at)| !is_call(*at))
                .any(|(pair, _)| is_reference(pair))
            {
                return false;
            }
        }
        // Before the number any of them counts. After it, in `su presupuesto 806…, llame a la tienda`, the number says
        // what it is of, and it is not where to call.
        if is_one_in(&self.calls, start..first)
            || (is_to && is_one_in(&self.may_be_calls, start..first))
        {
            return true;
        }
        let after = next..end;
        if is_phone {
            is_one_in(&self.calls, after.clone()) || is_one_in(&self.may_be_calls, after)
        } else {
            (is_to || start == first) && is_one_in(&self.open_calls, after)
        }
    }

    /// `words`, the ones before the number at `number`, give it as a telephone, with no word of calling: `tel. 806…`,
    /// `infórmese en el 806…`, `Teléfono de pagos: 806…`.
    fn is_given_as_a_phone(&self, words: Range<usize>, number: usize) -> bool {
        let word = |back: usize| {
            let at = words.end.checked_sub(back + 1)?;
            let (range, word) = self.words.get(at).filter(|_| at >= words.start)?;
            Some((range.clone(), word.as_str()))
        };
        let is_in =
            |list: &HashSet<String>, back| word(back).is_some_and(|(_, w)| list.contains(w));
        // What is written from the word to the number, or to the last word before it.
        let between = |back: usize, end: usize| {
            let start = word(back).map_or(end, |(range, _)| range.end);
            self.text.get(start..end).unwrap_or_default()
        };
        let to = (0..words.len())
            .take_while(|back| is_in(&NUMBER, *back))
            .count();
        if is_in(&PHONE_SHORT, to) {
            return true;
        }
        let el = to + usize::from(is_in(&PHONES, to));
        if word(el).is_some_and(|(_, word)| word == "el")
            && word(el + 1).is_some_and(|(_, word)| word == "en")
            && !between(el, number).contains([',', ';', ':'])
        {
            return !is_in(&IS_WRITTEN, el + 2) && !is_one_in(&self.many_references, words);
        }
        let Some(phone) = (0..to + NEAR_WORDS).find(|back| is_in(&PHONES, *back)) else {
            return false;
        };
        let last = word(0).map_or(number, |(range, _)| range.start);
        let is_first = word(phone + 1).is_none_or(|(range, _)| {
            let end = word(phone).map_or(number, |(range, _)| range.start);
            let before = self.text.get(range.end..end).unwrap_or_default();
            before.contains([
                '.', ',', ';', ':', '!', '?', '(', ')', '\n', '-', '\u{2013}', '\u{2014}',
            ])
        });
        is_first
            && !between(phone, number).contains(|c| matches!(c, ',' | ';') || is_digit(c))
            && (phone == 0 || !between(phone, last).contains(':'))
            && !(0..phone).any(|back| is_in(&REFERENCES, back))
    }

    /// One of [`PHONES`], or what says it of a number, among `words`, the ones before the number at `number`, is of it: nothing but words is between
    /// them (`el teléfono de su envío es el 806…`). In `llama por teléfono` it is how to call.
    fn is_told_as_a_phone(&self, words: Range<usize>, number: usize) -> bool {
        let words = self.words.get(words).unwrap_or_default();
        let mut end = number;
        for (at, (range, word)) in words.iter().enumerate().rev() {
            let between = self.text.get(range.end..end).unwrap_or_default();
            if between.contains(|c| matches!(c, ',' | ';' | ':') || is_digit(c)) {
                return false;
            }
            // `el número para dar de baja el cargo es el 806…`, and not `el número de su mesa`.
            let next = words.get(at + 1).map(|(_, word)| word.as_str());
            let is_number =
                NUMBER_FOR.contains(word) && next.is_some_and(|next| !matches!(next, "de" | "del"));
            if word == "atencion" || is_number {
                return true;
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

/// One of `places`, in order, is among `words`.
fn is_one_in(places: &[usize], words: Range<usize>) -> bool {
    let place = places.get(places.partition_point(|place| *place < words.start));
    place.is_some_and(|place| *place < words.end)
}

/// `al recibir` is when to call, and not whom.
fn is_infinitive(word: &str) -> bool {
    word.len() > 4
        && !NO_VERBS.contains(word)
        && ["ar", "er", "ir"].iter().any(|end| word.ends_with(end))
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
            ("Por el pedido de Ana, 806112233, contacta con Luis", false),
            ("Tu pedido: en contacto con Ana, 806112233", true),
            ("Tu pedido: contacto de Ana, 806112233", false),
            ("El tel\u{E9}fono es el 806112233, escribe ya", true),
            ("El aviso es el 806112233, escribe ya", false),
            (
                "Por el pedido de Ana, 806112233, contacta al recibir el aviso",
                true,
            ),
            ("Por el pedido de Ana, 806112233, llama al taller", false),
            ("Por el pedido de Ana, 806112233, llama a este", true),
            ("Por el pedido de Ana, 806112233, llama. A las 3", true),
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
            // `me` is of the sentence before.
            ("Dice que no me. Llama 806112233", true),
            ("Dice que no me llama 806112233", false),
            ("806112233 es donde me llama Ana", false),
            // It is not right after `en el`.
            ("Hay m\u{E1}s en el: 806112233", false),
            ("Hay m\u{E1}s en el 806112233", true),
        ] {
            assert_eq!(numbers(text).len(), usize::from(is_one), "{text:?}");
        }
    }

    /// The words that are looked for as they are.
    #[test]
    fn the_short_words_are_the_same_once_folded() {
        for word in [
            "a", "al", "ar", "atencion", "cliente", "con", "contact", "contacto", "de", "del",
            "el", "en", "er", "es", "ese", "esta", "este", "ir", "la", "por",
        ] {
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
