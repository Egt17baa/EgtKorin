// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
//! The content of a QR code once read (spec 5c §2.3, «QR que no es un enlace»): what it is, the
//! fields worth showing, the signals it raises and the text whose links the checker analyzes
//! (`docs/formats.md`, «Contenido de un QR»). Reading the QR from the image is not done here
//! (ZXing, in the app's isolated process): this module gets its text, as untrusted as any other.
//!
//! | Starts with (letter case ignored) | Kind |
//! |---|---|
//! | `WIFI:` | [`QrKind::Wifi`] |
//! | `MECARD:`, a first line `BEGIN:VCARD` | [`QrKind::Contact`] |
//! | `SMSTO:`, `MMSTO:`, `sms:`, `mms:` | [`QrKind::Sms`] |
//! | `tel:` | [`QrKind::Tel`] |
//! | `mailto:` | [`QrKind::Email`] |
//! | `geo:` | [`QrKind::Geo`] |
//! | `bitcoin:`, `ethereum:`, a first line `BCD` (SEPA, EPC069-12) | [`QrKind::Payment`] |
//! | `http://`, `https://`, with no space after | [`QrKind::Url`] |
//!
//! White space and a byte order mark around the content are not looked at to tell the kind.
//! Anything else is [`QrKind::Text`], and so is any of the forms above that does not read as one:
//! the safe side is a text, all of which goes to [`QrSummary::text_for_links`].
//!
//! **The wifi password (`P`) is never returned**, in no field, signal, text for links, `Debug`
//! output or error, whatever form carries the wifi text:
//!
//! - A `WIFI:` content with a segment of a wifi key but that does not read as a wifi is a text
//!   whose links are only its leading `S`, `T` and `H` segments; the first segment of any other
//!   kind ends it. One with no segment of a wifi key (`Wifi: gratis…`) is a plain text.
//! - When the content holds a `WIFI` marker (`wifi:` in any letter case, with spaces, backslashes
//!   and invisible characters anywhere in it, after any words), each `P` key ([`redact`]) loses
//!   its segment, up to the `;` that ends it or the end. The cut is made on each value as its
//!   form's parser has it, before that parser unescapes or decodes it, so an escaped `;` stays
//!   inside the password; and once more on every value that leaves [`classify_qr`]. This narrows
//!   the plan's «Text: whole content to the links» (plan 5c amendment of Task 9, fix round 1):
//!   removing too much is accepted, a password is not.
//! - The redaction never takes a link's user info or port for a key, never a vCard phone type
//!   (`TYPE=voip`) and never a premium-rate signal: a phone number dropped as a possible password
//!   still raises it, with no part.
//! - What is left out because it may be a password is still searched with [`extract`]: a link, a
//!   domain or an e-mail address in it raises [`IssueCode::WifiPasswordHoldsAddress`], with no
//!   content, so that the level is never «Sin coincidencias» (plan 5c amendment 71, §89).
//!
//! Values are kept as written (after their own escapes): they can hold bidirectional or control
//! characters, and whoever shows them must escape or isolate them.
//!
//! The work is linear in the content, which [`CheckLimits::qr_bytes`] bounds before anything else.

use super::extract::extract;
use super::limits::CheckLimits;
use super::psl::PublicSuffixes;
use super::signals::{IssueCode, Signal, SignalCode, cut};
use std::borrow::Cow;

/// Values of one repeated key ([`QrSummary::fields`]) at most: the phones, e-mails and URLs of a
/// contact, the numbers of an SMS, the addresses of an e-mail. The rest are not shown, but still
/// go to the text for links and still raise their signals.
pub const MAX_REPEATED_FIELD: usize = 5;

/// Digits of a phone number at most, its international prefix included (E.164 allows 15 after
/// the country code's `+`; `00` and some slack on top).
const MAX_NUMBER_DIGITS: usize = 20;

/// Spanish premium-rate numbers that can be told without a network: the first digits of the
/// national number and its length.
///
/// Source: «Plan nacional de numeración telefónica», annex of Real Decreto 2296/2004 (BOE-A-2004-
/// 21841), appendix «Listado de atribuciones y adjudicaciones vigentes del plan nacional de
/// numeración telefónica», consolidated text at <https://www.boe.es/buscar/act.php?id=BOE-A-2004-21841>,
/// read on 2026-12-20: `803`, `806` and `807` «Servicio de tarificación adicional» (adult,
/// entertainment and professional services) and `905` «Servicio de llamadas masivas», nine digits;
/// `118` «Servicios de información sobre números de abonado», five digits (`118AB`). The CNMC
/// assigns these numbers under that plan:
/// <https://www.cnmc.es/sectores-que-regulamos/telecomunicaciones/registros-de-numeracion>, read on
/// 2026-12-20.
const PREMIUM_RANGES: [(&str, usize); 5] =
    [("803", 9), ("806", 9), ("807", 9), ("905", 9), ("118", 5)];

/// Keys of a `WIFI:` content: `S` (SSID), `T` (security), `P` (password), `H` (hidden), and the
/// WPA2-Enterprise and WPA3 ones (`E`, `A`, `I`, `PH2`, `R`, `K`), which are no fields but go to
/// the links. Any other key makes the content malformed.
const WIFI_KEYS: [&str; 10] = ["S", "T", "P", "H", "E", "A", "I", "PH2", "R", "K"];

/// What a QR code holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum QrKind {
    /// An `http` or `https` link.
    Url,
    /// A wifi network to join.
    Wifi,
    /// A contact card (MECARD or vCard).
    Contact,
    /// An SMS to send.
    Sms,
    /// A phone number to call.
    Tel,
    /// An e-mail to write.
    Email,
    /// A place on a map.
    Geo,
    /// A payment (Bitcoin, Ethereum or a SEPA transfer).
    Payment,
    /// Anything else.
    Text,
}

impl QrKind {
    /// Every kind, in declaration order.
    pub const ALL: [QrKind; 9] = [
        QrKind::Url,
        QrKind::Wifi,
        QrKind::Contact,
        QrKind::Sms,
        QrKind::Tel,
        QrKind::Email,
        QrKind::Geo,
        QrKind::Payment,
        QrKind::Text,
    ];

    /// The kind's code in the report, in snake case.
    #[must_use]
    pub fn code(self) -> &'static str {
        match self {
            QrKind::Url => "url",
            QrKind::Wifi => "wifi",
            QrKind::Contact => "contact",
            QrKind::Sms => "sms",
            QrKind::Tel => "tel",
            QrKind::Email => "email",
            QrKind::Geo => "geo",
            QrKind::Payment => "payment",
            QrKind::Text => "text",
        }
    }
}

/// What [`classify_qr`] found in a QR code's content.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QrSummary {
    /// What it is.
    pub kind: QrKind,
    /// The values worth showing, in order, each at most [`CheckLimits::part_bytes`] bytes (cut on
    /// a character boundary). A key repeats for the phones, e-mails and URLs of a contact, the
    /// numbers of an SMS and the addresses of an e-mail, at most [`MAX_REPEATED_FIELD`] times.
    /// The keys are listed in `docs/formats.md`, «Contenido de un QR».
    pub fields: Vec<(&'static str, String)>,
    /// QR signals only ([`SignalCode::QrWifiOpen`], [`SignalCode::QrWifiWeak`],
    /// [`SignalCode::QrPremiumNumber`]), each once, at most [`CheckLimits::signals_per_item`], each
    /// `part` at most [`CheckLimits::part_bytes`] bytes.
    pub signals: Vec<Signal>,
    /// The text whose links and domains the checker analyzes, never longer than the content: the
    /// whole content for a [`QrKind::Text`], the link for a [`QrKind::Url`], and otherwise the
    /// parts that may hold one (an SSID, a contact's URLs and e-mails, a message), one per line.
    pub text_for_links: String,
    /// The problems that keep the result from being the clean one: at most one,
    /// [`IssueCode::WifiPasswordHoldsAddress`].
    pub issues: Vec<IssueCode>,
}

/// Why a QR code's content was not classified.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum QrError {
    /// The content is longer than [`CheckLimits::qr_bytes`]. Nothing else was read.
    #[error("QR content longer than the limit")]
    TooLarge,
}

/// Classifies a QR code's content (`payload`, the text the QR reader gave).
///
/// # Errors
///
/// [`QrError::TooLarge`] when `payload` is longer than `limits.qr_bytes` bytes, before any other
/// work.
pub fn classify_qr(
    payload: &str,
    psl: Option<&PublicSuffixes>,
    limits: &CheckLimits,
) -> Result<QrSummary, QrError> {
    if payload.len() > limits.qr_bytes {
        return Err(QrError::TooLarge);
    }
    let body = payload.trim().trim_start_matches('\u{feff}').trim_start();
    let mut out = Out::new(limits, has_wifi_marker(payload));
    let read = if let Some(rest) = strip_prefix_ci(body, "WIFI:") {
        match wifi(rest, &mut out) {
            WifiRead::Wifi => Some(QrKind::Wifi),
            WifiRead::Malformed => return Ok(out.finish(QrKind::Text, payload, psl)),
            WifiRead::NotWifi => None,
        }
    } else if let Some(rest) = strip_prefix_ci(body, "MECARD:") {
        mecard(rest, &mut out).map(|()| QrKind::Contact)
    } else if first_line(body).eq_ignore_ascii_case("BEGIN:VCARD") {
        vcard(body, &mut out).map(|()| QrKind::Contact)
    } else if let Some(rest) =
        strip_prefix_ci(body, "SMSTO:").or_else(|| strip_prefix_ci(body, "MMSTO:"))
    {
        smsto(rest, &mut out).map(|()| QrKind::Sms)
    } else if let Some(rest) =
        strip_prefix_ci(body, "sms:").or_else(|| strip_prefix_ci(body, "mms:"))
    {
        sms_uri(rest, &mut out).map(|()| QrKind::Sms)
    } else if let Some(rest) = strip_prefix_ci(body, "tel:") {
        tel(rest, &mut out).map(|()| QrKind::Tel)
    } else if let Some(rest) = strip_prefix_ci(body, "mailto:") {
        mailto(rest, &mut out).map(|()| QrKind::Email)
    } else if let Some(rest) = strip_prefix_ci(body, "geo:") {
        geo(rest, &mut out).map(|()| QrKind::Geo)
    } else if let Some(rest) = strip_prefix_ci(body, "bitcoin:") {
        bitcoin(rest, &mut out).map(|()| QrKind::Payment)
    } else if let Some(rest) = strip_prefix_ci(body, "ethereum:") {
        ethereum(rest, &mut out).map(|()| QrKind::Payment)
    } else if first_line(body) == "BCD" {
        sepa(body, &mut out).map(|()| QrKind::Payment)
    } else if (strip_prefix_ci(body, "http://").is_some()
        || strip_prefix_ci(body, "https://").is_some())
        && !body.chars().any(char::is_whitespace)
    {
        let link = out.clean(body, End::Exact);
        out.link(&link);
        Some(QrKind::Url)
    } else {
        None
    };
    let kind = if let Some(kind) = read {
        kind
    } else {
        // What a reader collected before it gave up is dropped, but not what it hid.
        let mut text = Out::new(limits, out.armed);
        text.hidden = std::mem::take(&mut out.hidden);
        let link = text.clean(payload, End::Exact);
        text.link(&link);
        out = text;
        QrKind::Text
    };
    Ok(out.finish(kind, payload, psl))
}

/// What a reader collects, as read: fields, signals and the parts for the links, each already
/// redacted as its form's parser has it ([`Out::clean`]). [`Out::finish`] redacts them once more,
/// cuts and bounds them.
struct Out<'l> {
    limits: &'l CheckLimits,
    /// Whether the content holds a `WIFI` marker: then [`Out::clean`] cuts every `P` key.
    armed: bool,
    fields: Vec<(&'static str, String)>,
    signals: Vec<(SignalCode, String)>,
    links: Vec<String>,
    /// What was left out because it may be a wifi password: never returned, only searched for a
    /// link, a domain or an e-mail address ([`IssueCode::WifiPasswordHoldsAddress`]).
    hidden: Vec<String>,
}

impl<'l> Out<'l> {
    fn new(limits: &'l CheckLimits, armed: bool) -> Self {
        Out {
            limits,
            armed,
            fields: Vec::new(),
            signals: Vec::new(),
            links: Vec::new(),
            hidden: Vec::new(),
        }
    }

    /// Something left out because it may be a wifi password, as written: it is searched as it
    /// is, unescaped and percent-decoded.
    fn hide(&mut self, text: &str) {
        hide_into(&mut self.hidden, text);
    }

    /// `raw`, a value as its form's parser has it before unescaping or decoding it, without the
    /// segment of each `P` key when the content holds a `WIFI` marker ([`redact`], ending each
    /// segment as `end` says). What is cut is hidden.
    fn clean<'s>(&mut self, raw: &'s str, end: End) -> Cow<'s, str> {
        if !self.armed {
            return Cow::Borrowed(raw);
        }
        let mut removed = Vec::new();
        let kept = redact(raw, end, &mut removed);
        for piece in &removed {
            self.hide(piece);
        }
        kept
    }

    fn field(&mut self, key: &'static str, value: &str) {
        self.fields.push((key, value.to_string()));
    }

    /// A field of a repeated key, dropped past [`MAX_REPEATED_FIELD`] values of that key.
    fn repeated(&mut self, key: &'static str, value: &str) {
        if self.fields.iter().filter(|(k, _)| *k == key).count() < MAX_REPEATED_FIELD {
            self.field(key, value);
        }
    }

    fn signal(&mut self, code: SignalCode, part: &str) {
        self.signals.push((code, part.to_string()));
    }

    /// A part of the content for the links. Empty parts are dropped.
    fn link(&mut self, text: &str) {
        if !text.is_empty() {
            self.links.push(text.to_string());
        }
    }

    /// A phone number, normalized when it reads as one, with its premium-rate signal.
    fn phone(&mut self, key: &'static str, number: &str) {
        self.repeated(key, number);
        if is_premium(number) {
            self.signal(SignalCode::QrPremiumNumber, number);
        }
    }

    /// The summary: every value redacted once more ([`redact`], as it leaves, after its form's
    /// escapes), then cut to `part_bytes`; the signals once each and at most `signals_per_item`;
    /// the links joined by line breaks; and [`IssueCode::WifiPasswordHoldsAddress`] when anything
    /// left out as a possible password holds a link, a domain or an e-mail address
    /// ([`holds_address`]), so that a link hidden in a password never makes the result look clean.
    ///
    /// When the content or any of its values holds a `WIFI` marker (a percent-encoded one shows
    /// only once decoded), every value is redacted, wherever the marker is: the parse may have
    /// split the wifi text into several values. Each line of the content is redacted the same way,
    /// only to collect what is left out: a password segment that no parsed value kept (a MECARD
    /// segment with no key) is searched too, unless the text for links holds it as it is.
    fn finish(mut self, kind: QrKind, payload: &str, psl: Option<&PublicSuffixes>) -> QrSummary {
        let part = self.limits.part_bytes;
        let armed = self.armed
            || has_wifi_marker(payload)
            || self.fields.iter().any(|(_, v)| has_wifi_marker(v))
            || self.links.iter().any(|v| has_wifi_marker(v));
        let mut hidden = std::mem::take(&mut self.hidden);
        let scrub = |v: &str, hidden: &mut Vec<String>| -> String {
            if armed {
                redact(v, End::Exact, hidden).into_owned()
            } else {
                v.to_string()
            }
        };
        let fields = self
            .fields
            .iter()
            .map(|(k, v)| (*k, cut(&scrub(v, &mut hidden), part).to_string()))
            .collect();
        let mut signals: Vec<Signal> = Vec::new();
        for (code, raw) in &self.signals {
            let signal = Signal::new(*code, cut(&scrub(raw, &mut hidden), part));
            if signals.len() < self.limits.signals_per_item && !signals.contains(&signal) {
                signals.push(signal);
            }
        }
        let links: Vec<String> = self
            .links
            .iter()
            .map(|v| scrub(v, &mut hidden))
            .filter(|v| !v.is_empty())
            .collect();
        let text_for_links = links.join("\n");
        if armed {
            let mut raw = Vec::new();
            for line in payload.lines() {
                let _ = redact(line, End::Wide, &mut raw);
            }
            for piece in &raw {
                let mut variants = Vec::new();
                hide_into(&mut variants, piece);
                // A segment a value kept (a vCard `TYPE=VOIP:` URL) is analyzed as a link already.
                hidden.extend(
                    variants
                        .into_iter()
                        .filter(|v| !text_for_links.contains(v.as_str())),
                );
            }
        }
        let issues = if hidden.iter().any(|h| holds_address(h, psl, self.limits)) {
            vec![IssueCode::WifiPasswordHoldsAddress]
        } else {
            Vec::new()
        };
        QrSummary {
            kind,
            fields,
            signals,
            text_for_links,
            issues,
        }
    }
}

/// Appends to `hidden` a possible password as written, unescaped and percent-decoded.
fn hide_into(hidden: &mut Vec<String>, text: &str) {
    if !text.is_empty() {
        hidden.push(text.to_string());
        hidden.push(unescape(text));
        hidden.push(percent_decode(text));
    }
}

/// Whether `text`, a possible wifi password that is never shown, holds a link, a bare domain or
/// an e-mail address: what [`extract`] finds in it with the same PSL and limits, or, without a
/// PSL (no bare domain can be told), a word shaped like a domain (labels joined by dots, the
/// ideographic and full-width ones included, the last one of two or more letters). The safe side:
/// a password like `casa.pepe` raises it too.
fn holds_address(text: &str, psl: Option<&PublicSuffixes>, limits: &CheckLimits) -> bool {
    let found = extract(text, psl, limits);
    if !found.items.is_empty() || found.more > 0 {
        return true;
    }
    if psl.is_some() {
        return false;
    }
    let visible: String = text
        .chars()
        .filter(|&c| !is_skipped(c))
        .map(|c| match c {
            '\u{3002}' | '\u{ff0e}' | '\u{ff61}' => '.',
            c => c,
        })
        .collect();
    visible
        .split(|c: char| !(c.is_alphanumeric() || c == '-' || c == '.'))
        .any(|word| {
            let labels: Vec<&str> = word.trim_matches('.').split('.').collect();
            labels.len() >= 2
                && labels.iter().all(|l| !l.is_empty())
                && labels.last().is_some_and(|tld| {
                    tld.chars().count() >= 2 && tld.chars().all(char::is_alphabetic)
                })
        })
}

// --- Redaction of wifi passwords --------------------------------------------------------------

/// Where a password segment ends: at the first `;` after its key that…
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum End {
    /// … is not escaped (an even number of `\` right before it): the value is read as it is, or
    /// its parser has already split it at such a `;` (a `WIFI:` or MECARD segment).
    Exact,
    /// … has no `\` (nor `%5C`) right before it: the value's parser unescapes or decodes it
    /// after this (a vCard value, a URI), and `\\;` or `%5C;` would then be an escaped `;`.
    Wide,
}

impl End {
    /// The byte offset of the `;` that ends a segment, at or after `from`.
    fn find(self, s: &str, from: usize) -> Option<usize> {
        match self {
            End::Exact => next_unescaped(s, from, ';'),
            End::Wide => {
                let bytes = s.as_bytes();
                s.get(from..)?
                    .match_indices(';')
                    .map(|(i, _)| from + i)
                    .find(|&i| {
                        let backslash = i.checked_sub(1).and_then(|k| bytes.get(k)) == Some(&b'\\');
                        let percent = i
                            .checked_sub(3)
                            .and_then(|k| bytes.get(k..i))
                            .is_some_and(|b| b.eq_ignore_ascii_case(b"%5c"));
                        !backslash && !percent
                    })
            }
        }
    }
}

/// Skipped when looking for a `WIFI` marker or a `P` key: white space and control characters but
/// line breaks (a line break splits a vCard and a SEPA payment, and no reader reads a key across
/// one), backslashes (escapes) and invisible characters (format characters and the
/// default-ignorable ones), so that none of them hides a marker or a key a reader would still find.
fn is_skipped(c: char) -> bool {
    if c == '\n' || c == '\r' {
        return false;
    }
    c == '\\'
        || c.is_whitespace()
        || c.is_control()
        || matches!(c,
            '\u{00AD}'
            | '\u{034F}'
            | '\u{0600}'..='\u{0605}'
            | '\u{061C}'
            | '\u{06DD}'
            | '\u{070F}'
            | '\u{08E2}'
            | '\u{115F}'..='\u{1160}'
            | '\u{17B4}'..='\u{17B5}'
            | '\u{180B}'..='\u{180F}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{3164}'
            | '\u{FE00}'..='\u{FE0F}'
            | '\u{FEFF}'
            | '\u{FFA0}'
            | '\u{FFF0}'..='\u{FFFB}'
            | '\u{110BD}'
            | '\u{110CD}'
            | '\u{13430}'..='\u{1343F}'
            | '\u{1BCA0}'..='\u{1BCA3}'
            | '\u{1D173}'..='\u{1D17A}'
            | '\u{E0000}'..='\u{E0FFF}')
}

/// The characters of `s` that are not [`is_skipped`], ASCII lower-cased, with their byte offsets.
fn skeleton(s: &str) -> Vec<(usize, char)> {
    s.char_indices()
        .filter(|&(_, c)| !is_skipped(c))
        .map(|(i, c)| (i, c.to_ascii_lowercase()))
        .collect()
}

/// The index in `sk` just after the first `wifi:` marker.
fn marker_end(sk: &[(usize, char)]) -> Option<usize> {
    sk.windows(5)
        .position(|w| w.iter().map(|&(_, c)| c).eq("wifi:".chars()))
        .map(|i| i + 5)
}

/// Whether `s` holds a `WIFI` marker.
fn has_wifi_marker(s: &str) -> bool {
    marker_end(&skeleton(s)).is_some()
}

/// Whether `s` holds a `P` key ([`redact`]).
fn has_p_key(s: &str) -> bool {
    matches!(redact(s, End::Exact, &mut Vec::new()), Cow::Owned(_))
}

/// Whether a vCard property's head ends with the `P` of a key whose `:` the vCard took as the
/// property's own (`URL;P:secret`): its last parameter, ignoring the characters [`is_skipped`]
/// ignores, is `p` after its `=` (`X=P`), or, with no `=`, ends with `p` (`P`, `\P`, `XP`). A
/// parameter value that merely ends in `p`, like the phone type `TYPE=voip`, is no key.
fn head_ends_with_p_key(head: &str) -> bool {
    let last = head.rsplit(';').next().unwrap_or_default();
    let last: String = skeleton(last).into_iter().map(|(_, c)| c).collect();
    match last.rsplit_once('=') {
        Some((_, value)) => value == "p",
        None => last.ends_with('p'),
    }
}

/// The authorities of the `http://` and `https://` links in `s` (ASCII letter case ignored): the
/// byte offsets of their start, of the end of their user info (the last `@`; the start if there
/// is none) and of their end (the first `/`, `?`, `#`, `\`, `;`, white space or the end).
fn link_authorities(s: &str) -> Vec<(usize, usize, usize)> {
    // ASCII lower-casing keeps every byte offset.
    let lower = s.to_ascii_lowercase();
    let mut found = Vec::new();
    for scheme in ["http://", "https://"] {
        for (i, _) in lower.match_indices(scheme) {
            let start = i + scheme.len();
            let rest = s.get(start..).unwrap_or_default();
            let len = rest
                .find(|c: char| matches!(c, '/' | '?' | '#' | '\\' | ';') || c.is_whitespace())
                .unwrap_or(rest.len());
            let user_end = rest
                .get(..len)
                .and_then(|a| a.rfind('@'))
                .map_or(start, |at| start + at);
            found.push((start, user_end, start + len));
        }
    }
    found
}

/// Whether the `p` at byte `p` and the `:` at byte `colon` of `s` belong to a link's authority:
/// the `p` is in its user info (`https://wifi:p:@host`), or the `:` starts its port
/// (`https://evil.shop:443`). A link's own user info and port are not a wifi password.
fn in_link_authority(
    authorities: &[(usize, usize, usize)],
    s: &str,
    p: usize,
    colon: usize,
) -> bool {
    authorities.iter().any(|&(start, user_end, end)| {
        (start..user_end).contains(&p)
            || ((start..end).contains(&p)
                && colon < end
                && s.get(colon + 1..end)
                    .is_some_and(|port| port.bytes().all(|b| b.is_ascii_digit())))
    })
}

/// `s` without the segment of each `P` key in it: from the `p` to the `;` that ends the segment
/// (kept), as `end` says, or the end of `s`. Each removed value (what follows the key's `:`) is
/// appended to `removed`.
///
/// A `P` key is a `p` and a `:`, with only characters that [`is_skipped`] ignores between them,
/// letter case ignored, that starts a segment: first in `s`, or right after a `;`, a `:` or a line
/// break (those characters ignored too, so `\P:` and `P\:` after a `;` are keys). An upper-case
/// `P` right before a `:` is a key anywhere (`XP:`, `AP:Office`), as ZXing's reader, which looks
/// for the text `P:` anywhere, finds it; but not when `//` follows and it starts no segment
/// (`HTTP://`, and so `XP://…`: a password that starts with `//` there is kept), nor when it is in
/// a link's authority ([`in_link_authority`]). A lower-case `p:` inside a word (`help:`, `shop:`)
/// is no key.
fn redact<'s>(s: &'s str, end: End, removed: &mut Vec<String>) -> Cow<'s, str> {
    let sk = skeleton(s);
    let authorities = link_authorities(s);
    let ch = |j: usize| sk.get(j).map(|&(_, c)| c);
    let at = |j: usize| sk.get(j).map_or(s.len(), |&(i, _)| i);
    let mut cuts: Vec<(usize, usize)> = Vec::new();
    let mut j = 0;
    while j + 1 < sk.len() {
        if ch(j) == Some('p') && ch(j + 1) == Some(':') {
            let (p, colon) = (at(j), at(j + 1));
            let segment_start = j
                .checked_sub(1)
                .is_none_or(|k| matches!(ch(k), Some(';' | ':' | '\n' | '\r')));
            let literal = s.get(p..).is_some_and(|rest| rest.starts_with("P:"));
            let scheme = ch(j + 2) == Some('/') && ch(j + 3) == Some('/');
            if (segment_start || (literal && !scheme))
                && !in_link_authority(&authorities, s, p, colon)
            {
                let colon_end = colon + 1;
                let to = end.find(s, colon_end).unwrap_or(s.len());
                if let Some(value) = s.get(colon_end..to).filter(|v| !v.is_empty()) {
                    removed.push(value.to_string());
                }
                cuts.push((p, to));
                while sk.get(j).is_some_and(|&(i, _)| i < to) {
                    j += 1;
                }
                continue;
            }
        }
        j += 1;
    }
    if cuts.is_empty() {
        return Cow::Borrowed(s);
    }
    let mut out = String::with_capacity(s.len());
    let mut kept_from = 0;
    for (from, to) in cuts {
        out.push_str(s.get(kept_from..from).unwrap_or_default());
        kept_from = to;
    }
    out.push_str(s.get(kept_from..).unwrap_or_default());
    Cow::Owned(out)
}

/// The byte offset of the first `sep` at or after `from` that is not escaped by a `\`.
fn next_unescaped(s: &str, from: usize, sep: char) -> Option<usize> {
    let mut escaped = false;
    for (i, c) in s.get(from..)?.char_indices() {
        if escaped {
            escaped = false;
        } else if c == '\\' {
            escaped = true;
        } else if c == sep {
            return Some(from + i);
        }
    }
    None
}

// --- Wifi -------------------------------------------------------------------------------------

/// What [`wifi`] made of a `WIFI:` content.
enum WifiRead {
    /// A wifi.
    Wifi,
    /// A content with a segment of a wifi key that does not read as a wifi: a text, whose links
    /// [`wifi`] has left in the output.
    Malformed,
    /// A content with no segment of a wifi key before its end (`Wifi: gratis…`): a plain text,
    /// nothing left in the output.
    NotWifi,
}

/// `WIFI:` (the ZXing format): `KEY:VALUE` segments separated by `;`, with `\` escaping the next
/// character, up to the first empty segment (the `;;` that ends it). `S` is required and not
/// empty; a key is one of [`WIFI_KEYS`] and appears once. An escaped `;` is part of a value, so
/// `S:net\;P:x` is an SSID the author wrote, not a `P` key, and the content is a wifi (the SSID
/// still loses its `P:` part, [`Out::clean`], before it is unescaped). The password is only
/// searched for an address ([`Out::hide`]); the WPA2-Enterprise and WPA3 values go to the links.
/// What follows the end goes to the links, redacted as wifi text. A malformed content leaves in
/// `out` its leading `S`, `T` and `H` segments for the links, and hides the rest.
fn wifi(rest: &str, out: &mut Out<'_>) -> WifiRead {
    let ranges = split_ranges(rest, ';');
    let end = ranges
        .iter()
        .position(|&(a, b)| a == b)
        .unwrap_or(ranges.len());
    let body: Vec<&str> = ranges
        .iter()
        .take(end)
        .map(|&(a, b)| rest.get(a..b).unwrap_or_default())
        .collect();
    let tail = ranges
        .get(end)
        .and_then(|&(a, _)| rest.get(a + 1..))
        .unwrap_or_default();
    if !body
        .iter()
        .any(|segment| split_key(segment).is_some_and(|(key, _)| is_wifi_key(key)))
    {
        return WifiRead::NotWifi;
    }
    let mut seen: Vec<String> = Vec::new();
    let mut ssid = None;
    let mut security = None;
    let mut hidden = None;
    let mut enterprise: Vec<String> = Vec::new();
    let mut malformed = false;
    for segment in &body {
        let Some((key, value)) = split_key(segment) else {
            malformed = true;
            break;
        };
        let key = key.to_ascii_uppercase();
        if !WIFI_KEYS.contains(&key.as_str()) || seen.contains(&key) {
            malformed = true;
            break;
        }
        if key == "P" {
            out.hide(value);
        } else {
            let value = unescape(&out.clean(value, End::Exact));
            match key.as_str() {
                "S" => ssid = Some(value),
                "T" => security = Some(value),
                "H" => hidden = Some(value),
                _ => enterprise.push(value),
            }
        }
        seen.push(key);
    }
    let ssid = match ssid {
        Some(ssid) if !malformed && !ssid.is_empty() => ssid,
        _ => {
            let kept = wifi_fallback(&body);
            let text: Vec<String> = kept
                .iter()
                .map(|segment| unescape(&out.clean(segment, End::Exact)))
                .collect();
            out.link(&text.join("\n"));
            for segment in body.iter().skip(kept.len()) {
                out.hide(segment);
            }
            out.hide(tail);
            return WifiRead::Malformed;
        }
    };
    out.field("ssid", &ssid);
    out.link(&ssid);
    match security.as_deref() {
        None | Some("") => out.signal(SignalCode::QrWifiOpen, &ssid),
        Some(t) => {
            out.field("security", t);
            if t.eq_ignore_ascii_case("nopass") {
                out.signal(SignalCode::QrWifiOpen, &ssid);
            } else if t.eq_ignore_ascii_case("WEP") {
                out.signal(SignalCode::QrWifiWeak, &ssid);
            }
        }
    }
    if let Some(h) = hidden {
        out.field("hidden", &h);
    }
    for value in &enterprise {
        out.link(value);
    }
    let tail = out.clean(tail, End::Exact);
    out.link(&tail);
    WifiRead::Wifi
}

/// Whether `key`, ignoring the characters [`is_skipped`] ignores and letter case, is one of
/// [`WIFI_KEYS`] (` P `, `\P` count: the content is then a wifi, malformed).
fn is_wifi_key(key: &str) -> bool {
    let key: String = skeleton(key).into_iter().map(|(_, c)| c).collect();
    WIFI_KEYS.iter().any(|k| k.eq_ignore_ascii_case(&key))
}

/// What a malformed `WIFI:` content keeps for the links: its leading segments whose key is exactly
/// `S`, `T` or `H` (letter case ignored). The first segment of any other kind ends it: a near-miss
/// key (`\P:`, `XP:`, `PASS:`, `P=`) may still hold a password.
fn wifi_fallback<'a>(body: &[&'a str]) -> Vec<&'a str> {
    body.iter()
        .take_while(|segment| {
            split_key(segment)
                .is_some_and(|(key, _)| ["S", "T", "H"].iter().any(|k| key.eq_ignore_ascii_case(k)))
        })
        .copied()
        .collect()
}

// --- Contacts ---------------------------------------------------------------------------------

/// A contact's name, phones, e-mails and URLs, in that order.
#[derive(Default)]
struct Contact {
    name: Option<String>,
    tels: Vec<String>,
    emails: Vec<String>,
    urls: Vec<String>,
    /// A premium-rate phone number was dropped as a possible wifi password: its signal is still
    /// raised, with no part.
    hidden_premium: bool,
}

impl Contact {
    /// Writes the contact out, or `None` when it has nothing of the four and no signal.
    fn emit(self, out: &mut Out<'_>) -> Option<()> {
        if self.name.is_none()
            && self.tels.is_empty()
            && self.emails.is_empty()
            && self.urls.is_empty()
            && !self.hidden_premium
        {
            return None;
        }
        if let Some(name) = &self.name {
            out.field("name", name);
        }
        for tel in &self.tels {
            match normalize_number(tel) {
                Some(n) => out.phone("tel", &n),
                None => out.repeated("tel", tel),
            }
        }
        if self.hidden_premium {
            out.signal(SignalCode::QrPremiumNumber, "");
        }
        for email in &self.emails {
            out.repeated("email", email);
            out.link(email);
        }
        for url in &self.urls {
            out.repeated("url", url);
            out.link(url);
        }
        Some(())
    }

    fn add(list: &mut Vec<String>, value: &str) {
        let value = value.trim();
        if !value.is_empty() {
            list.push(value.to_string());
        }
    }
}

/// `MECARD:`: `KEY:VALUE` segments separated by `;`, escaped like `WIFI:`. `N` (the first one),
/// `TEL`, `EMAIL` and `URL` are read; every other key, and a segment with no key, is skipped.
fn mecard(rest: &str, out: &mut Out<'_>) -> Option<()> {
    let mut contact = Contact::default();
    for segment in split_unescaped(rest, ';') {
        let Some((key, value)) = split_key(segment) else {
            continue;
        };
        let value = unescape(&out.clean(value, End::Exact));
        match key.to_ascii_uppercase().as_str() {
            "N" if contact.name.is_none() && !value.trim().is_empty() => {
                contact.name = Some(value.trim().to_string());
            }
            "TEL" => Contact::add(&mut contact.tels, &value),
            "EMAIL" => Contact::add(&mut contact.emails, &value),
            "URL" => Contact::add(&mut contact.urls, &value),
            _ => {}
        }
    }
    contact.emit(out)
}

/// A vCard (2.1, 3.0 or 4.0): lines unfolded (a line starting with a space or a tab continues the
/// one before), a group prefix (`item1.`) and parameters (`;TYPE=…`) dropped. `FN`, else `N` (its
/// non-empty components joined by spaces), `TEL` (without a `tel:` prefix), `EMAIL` and `URL` are
/// read. Without an `END:VCARD` line it is malformed. With a `WIFI` marker in it (its lines
/// unfolded), a property whose head ends with a `P` key ([`head_ends_with_p_key`]) is hidden (a
/// premium-rate `TEL` still raises its signal), and each value is redacted before it is unescaped.
fn vcard(body: &str, out: &mut Out<'_>) -> Option<()> {
    let mut lines: Vec<String> = Vec::new();
    for raw in body.split('\n') {
        let raw = raw.strip_suffix('\r').unwrap_or(raw);
        match (raw.strip_prefix([' ', '\t']), lines.last_mut()) {
            (Some(more), Some(last)) => last.push_str(more),
            _ => lines.push(raw.to_string()),
        }
    }
    if !lines
        .iter()
        .any(|l| l.trim().eq_ignore_ascii_case("END:VCARD"))
    {
        return None;
    }
    // A marker split by a fold shows only in the unfolded line.
    out.armed = out.armed || lines.iter().any(|l| has_wifi_marker(l));
    let mut contact = Contact::default();
    let mut n_name = None;
    for line in &lines {
        let Some((head, value)) = line.split_once(':') else {
            continue;
        };
        let name = head.split(';').next().unwrap_or_default();
        let name = name
            .rsplit('.')
            .next()
            .unwrap_or_default()
            .to_ascii_uppercase();
        if out.armed && head_ends_with_p_key(head) {
            out.hide(value);
            if name == "TEL" {
                let v = vcard_unescape(value);
                let v = strip_prefix_ci(v.trim(), "tel:").unwrap_or(v.trim());
                contact.hidden_premium |= normalize_number(v).is_some_and(|n| is_premium(&n));
            }
            continue;
        }
        let value = out.clean(value, End::Wide);
        match name.as_str() {
            "FN" if contact.name.is_none() => {
                let v = vcard_unescape(&value);
                if !v.trim().is_empty() {
                    contact.name = Some(v.trim().to_string());
                }
            }
            "N" if n_name.is_none() => {
                let parts: Vec<String> = split_unescaped(&value, ';')
                    .into_iter()
                    .map(|p| vcard_unescape(p).trim().to_string())
                    .filter(|p| !p.is_empty())
                    .collect();
                if !parts.is_empty() {
                    n_name = Some(parts.join(" "));
                }
            }
            "TEL" => {
                let v = vcard_unescape(&value);
                let v = strip_prefix_ci(v.trim(), "tel:")
                    .unwrap_or(v.trim())
                    .to_string();
                Contact::add(&mut contact.tels, &v);
            }
            "EMAIL" => Contact::add(&mut contact.emails, &vcard_unescape(&value)),
            "URL" => Contact::add(&mut contact.urls, &vcard_unescape(&value)),
            _ => {}
        }
    }
    if contact.name.is_none() {
        contact.name = n_name;
    }
    contact.emit(out)
}

/// vCard escapes: `\n` and `\N` are a line break, `\` before anything else is that character.
fn vcard_unescape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('n' | 'N') => out.push('\n'),
                Some(next) => out.push(next),
                None => {}
            }
        } else {
            out.push(c);
        }
    }
    out
}

// --- SMS and phone numbers --------------------------------------------------------------------

/// `SMSTO:number:message` (also `MMSTO:`). The message is optional. Redacted as written.
fn smsto(rest: &str, out: &mut Out<'_>) -> Option<()> {
    let cleaned = out.clean(rest, End::Exact);
    let rest: &str = &cleaned;
    let (number, message) = match rest.split_once(':') {
        Some((n, m)) => (n, Some(m)),
        None => (rest, None),
    };
    let number = normalize_number(number)?;
    out.phone("number", &number);
    if let Some(message) = message.filter(|m| !m.is_empty()) {
        out.field("message", message);
        out.link(message);
    }
    Some(())
}

/// `sms:number[,number…][?body=…]` (RFC 5724; also `mms:`). Each number may carry `;` parameters,
/// which are dropped. Every number must read as one. A URI is redacted whole before it is split
/// and decoded ([`End::Wide`]): its `?`, `&` and `=` end no password.
fn sms_uri(rest: &str, out: &mut Out<'_>) -> Option<()> {
    let cleaned = out.clean(rest, End::Wide);
    let rest: &str = &cleaned;
    let (recipients, query) = rest.split_once('?').unwrap_or((rest, ""));
    let mut numbers = Vec::new();
    for recipient in recipients.split(',') {
        let number = recipient.split(';').next().unwrap_or_default();
        numbers.push(normalize_number(&percent_decode(number))?);
    }
    for number in &numbers {
        out.phone("number", number);
    }
    if let Some(body) = param(query, "body").filter(|b| !b.is_empty()) {
        out.field("message", &body);
        out.link(&body);
    }
    Some(())
}

/// `tel:number[;parameters]` (RFC 3966).
fn tel(rest: &str, out: &mut Out<'_>) -> Option<()> {
    let cleaned = out.clean(rest, End::Wide);
    let rest: &str = &cleaned;
    let number = rest.split(';').next().unwrap_or_default();
    let number = normalize_number(&percent_decode(number))?;
    out.phone("number", &number);
    Some(())
}

/// A phone number without its visual separators (spaces, `-`, `.`, `(`, `)`): an optional `+`
/// first, then 1 to [`MAX_NUMBER_DIGITS`] ASCII digits. Anything else (`*`, `#`, letters) is not
/// a number.
fn normalize_number(raw: &str) -> Option<String> {
    let mut out = String::new();
    let mut digits = 0usize;
    for c in raw.trim().chars() {
        match c {
            '0'..='9' => {
                digits += 1;
                out.push(c);
            }
            '+' if out.is_empty() => out.push(c),
            ' ' | '-' | '.' | '(' | ')' => {}
            _ => return None,
        }
    }
    (1..=MAX_NUMBER_DIGITS).contains(&digits).then_some(out)
}

/// Whether a normalized number is a Spanish premium-rate one of [`PREMIUM_RANGES`]: with `+34`,
/// `0034` or no international prefix, and the exact length of its range. A number with another
/// international prefix is not Spanish.
fn is_premium(number: &str) -> bool {
    let national = if let Some(n) = number.strip_prefix("+34") {
        n
    } else if let Some(n) = number.strip_prefix("0034") {
        n
    } else if number.starts_with('+') || number.starts_with("00") {
        return false;
    } else {
        number
    };
    PREMIUM_RANGES
        .iter()
        .any(|(prefix, len)| national.len() == *len && national.starts_with(prefix))
}

// --- E-mail and geo ---------------------------------------------------------------------------

/// `mailto:address[,address…][?to=…&subject=…&body=…]` (RFC 6068). At least one address, and
/// every address has an `@`.
fn mailto(rest: &str, out: &mut Out<'_>) -> Option<()> {
    let cleaned = out.clean(rest, End::Wide);
    let rest: &str = &cleaned;
    let (addresses, query) = rest.split_once('?').unwrap_or((rest, ""));
    let mut to: Vec<String> = Vec::new();
    let mut add = |list: &str| {
        for a in list.split(',') {
            let a = a.trim();
            if !a.is_empty() {
                to.push(a.to_string());
            }
        }
    };
    add(&percent_decode(addresses));
    for (key, value) in params(query) {
        if key.eq_ignore_ascii_case("to") {
            add(&percent_decode(value));
        }
    }
    if to.is_empty() || to.iter().any(|a| !a.contains('@')) {
        return None;
    }
    for a in &to {
        out.repeated("to", a);
        out.link(a);
    }
    if let Some(subject) = param(query, "subject").filter(|s| !s.is_empty()) {
        out.field("subject", &subject);
        out.link(&subject);
    }
    if let Some(body) = param(query, "body") {
        out.link(&body);
    }
    Some(())
}

/// `geo:latitude,longitude[,altitude][;parameters][?q=…]` (RFC 5870, with the `q` of Android).
/// Each coordinate is `-?digits[.digits]`; the latitude is within ±90 and the longitude within
/// ±180.
fn geo(rest: &str, out: &mut Out<'_>) -> Option<()> {
    let cleaned = out.clean(rest, End::Wide);
    let rest: &str = &cleaned;
    let (path, query) = rest.split_once('?').unwrap_or((rest, ""));
    let coordinates = path.split(';').next().unwrap_or_default();
    let parts: Vec<&str> = coordinates.split(',').collect();
    if !(2..=3).contains(&parts.len()) || !parts.iter().all(|p| is_decimal(p)) {
        return None;
    }
    let lat: f64 = parts.first()?.parse().ok()?;
    let lon: f64 = parts.get(1)?.parse().ok()?;
    if lat.abs() > 90.0 || lon.abs() > 180.0 {
        return None;
    }
    out.field("coordinates", coordinates);
    if let Some(q) = param(query, "q").filter(|q| !q.is_empty()) {
        out.field("query", &q);
        out.link(&q);
    }
    Some(())
}

/// `-?digits[.digits]`.
fn is_decimal(s: &str) -> bool {
    let s = s.strip_prefix('-').unwrap_or(s);
    let (whole, frac) = match s.split_once('.') {
        Some((w, f)) => (w, Some(f)),
        None => (s, None),
    };
    let digits = |d: &str| !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit());
    digits(whole) && frac.is_none_or(digits)
}

// --- Payments ---------------------------------------------------------------------------------

/// `bitcoin:address[?…]` (BIP 21): the address, ASCII letters and digits only. The query's values
/// (a label, a message, a payment request URL) go to the links, never to the fields.
fn bitcoin(rest: &str, out: &mut Out<'_>) -> Option<()> {
    let cleaned = out.clean(rest, End::Wide);
    let rest: &str = &cleaned;
    let (address, query) = rest.split_once('?').unwrap_or((rest, ""));
    if address.is_empty()
        || address.len() > 128
        || !address.bytes().all(|b| b.is_ascii_alphanumeric())
    {
        return None;
    }
    out.field("method", "bitcoin");
    out.field("recipient", address);
    query_links(query, out);
    Some(())
}

/// `ethereum:[pay-]target[@chain][/function][?…]` (EIP-681). The recipient is the target, or the
/// `address` parameter of a `transfer` (an ERC-20 token's target is its contract).
fn ethereum(rest: &str, out: &mut Out<'_>) -> Option<()> {
    let cleaned = out.clean(rest, End::Wide);
    let rest = cleaned.strip_prefix("pay-").unwrap_or(&cleaned);
    let (path, query) = rest.split_once('?').unwrap_or((rest, ""));
    let end = path.find(['@', '/']).unwrap_or(path.len());
    let target = path.get(..end)?;
    let function = path.split_once('/').map(|(_, f)| f);
    let recipient = match (function, param(query, "address")) {
        (Some("transfer"), Some(address)) => address,
        _ => target.to_string(),
    };
    let valid = |s: &str| {
        !s.is_empty()
            && s.len() <= 255
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
    };
    if !valid(target) || !valid(&recipient) {
        return None;
    }
    out.field("method", "ethereum");
    out.field("recipient", &recipient);
    query_links(query, out);
    Some(())
}

/// The SEPA credit transfer QR (EPC069-12, «Quick Response Code: guidelines to enable data
/// capture for the initiation of a SEPA credit transfer»): lines `BCD`, version `001` or `002`,
/// character set, `SCT` or `INST`, BIC, the recipient's name (not empty), the IBAN (letters and
/// digits, at most 34), then amount, purpose, reference, text and information. The text and the
/// information go to the links. Each line is redacted on its own.
fn sepa(body: &str, out: &mut Out<'_>) -> Option<()> {
    let lines: Vec<String> = body
        .split('\n')
        .map(|l| l.strip_suffix('\r').unwrap_or(l))
        .map(|l| out.clean(l, End::Exact).into_owned())
        .collect();
    let line = |i: usize| lines.get(i).map(String::as_str);
    if !matches!(line(1)?, "001" | "002") || !matches!(line(3)?, "SCT" | "INST") {
        return None;
    }
    let name = line(5)?.trim();
    let iban = line(6)?.trim();
    if name.is_empty()
        || iban.is_empty()
        || iban.len() > 34
        || !iban.bytes().all(|b| b.is_ascii_alphanumeric())
    {
        return None;
    }
    out.field("method", "sepa");
    out.field("recipient", name);
    out.field("account", iban);
    for i in [10, 11] {
        if let Some(text) = line(i) {
            out.link(text.trim());
        }
    }
    Some(())
}

// --- Small readers ----------------------------------------------------------------------------

/// `s` without `prefix`, compared ignoring ASCII letter case.
fn strip_prefix_ci<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    let head = s.as_bytes().get(..prefix.len())?;
    if head.eq_ignore_ascii_case(prefix.as_bytes()) {
        // `prefix` is ASCII, so its length in `s` ends on a character boundary.
        s.get(prefix.len()..)
    } else {
        None
    }
}

/// The first line of `s`, without its `\r`.
fn first_line(s: &str) -> &str {
    let line = s.split('\n').next().unwrap_or_default();
    line.strip_suffix('\r').unwrap_or(line)
}

/// `s` split at each `sep` not escaped by a `\`. The pieces keep their escapes.
fn split_unescaped(s: &str, sep: char) -> Vec<&str> {
    split_ranges(s, sep)
        .into_iter()
        .map(|(a, b)| s.get(a..b).unwrap_or_default())
        .collect()
}

/// The byte ranges of [`split_unescaped`]'s pieces.
fn split_ranges(s: &str, sep: char) -> Vec<(usize, usize)> {
    let mut pieces = Vec::new();
    let mut start = 0;
    let mut escaped = false;
    for (i, c) in s.char_indices() {
        if escaped {
            escaped = false;
        } else if c == '\\' {
            escaped = true;
        } else if c == sep {
            pieces.push((start, i));
            start = i + c.len_utf8();
        }
    }
    pieces.push((start, s.len()));
    pieces
}

/// A `KEY:VALUE` segment split at its first unescaped `:`.
fn split_key(segment: &str) -> Option<(&str, &str)> {
    let mut pieces = split_unescaped(segment, ':').into_iter();
    let key = pieces.next()?;
    let value = segment.get(key.len() + 1..)?;
    Some((key, value))
}

/// `\` before a character is that character; a `\` at the end is dropped.
fn unescape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            if let Some(next) = chars.next() {
                out.push(next);
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// `%XX` decoded (a `%` not followed by two hex digits stays), the bytes read as lossy UTF-8.
/// Never longer than `s`: three bytes decode to one byte, or to one U+FFFD of three.
fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while let Some(&b) = bytes.get(i) {
        let hex = |j: usize| bytes.get(j).and_then(|&h| (h as char).to_digit(16));
        match (b, hex(i + 1), hex(i + 2)) {
            (b'%', Some(hi), Some(lo)) => {
                out.push(u8::try_from(hi * 16 + lo).unwrap_or_default());
                i += 3;
            }
            _ => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Every value of a query, percent-decoded, for the links. When the query, once decoded, holds a
/// `WIFI` marker, a value whose decoded name holds a `P` key (`xP%3A=secret`) is dropped: the `=`
/// split its password off the key. (A key written as it is, `P:=secret`, was cut before.)
fn query_links(query: &str, out: &mut Out<'_>) {
    let pairs: Vec<(String, String)> = params(query)
        .map(|(k, v)| (percent_decode(k), percent_decode(v)))
        .collect();
    let armed = has_wifi_marker(query)
        || pairs
            .iter()
            .any(|(k, v)| has_wifi_marker(k) || has_wifi_marker(v));
    for (name, value) in &pairs {
        if armed && has_p_key(name) {
            out.hide(value);
        } else {
            out.link(value);
        }
    }
}

/// The `key=value` pairs of a query (a pair with no `=` has an empty value), not decoded.
fn params(query: &str) -> impl Iterator<Item = (&str, &str)> {
    query
        .split('&')
        .filter(|p| !p.is_empty())
        .map(|p| p.split_once('=').unwrap_or((p, "")))
}

/// The first value of `key` (letter case ignored) in a query, percent-decoded.
fn param(query: &str, key: &str) -> Option<String> {
    params(query)
        .find(|(k, _)| k.eq_ignore_ascii_case(key))
        .map(|(_, v)| percent_decode(v))
}
