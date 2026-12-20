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
//! output or error. A `WIFI:` content that does not read as a wifi is a text whose links are only
//! those of the segments before the first `P` segment: an unescaped `;` in a password makes the
//! rest of it look like more segments, so nothing after `P` is kept.
//!
//! Values are kept as written (after their own escapes): they can hold bidirectional or control
//! characters, and whoever shows them must escape or isolate them.
//!
//! The work is linear in the content, which [`CheckLimits::qr_bytes`] bounds before anything else.

use super::limits::CheckLimits;
use super::signals::{Signal, SignalCode, cut};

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
/// WPA2-Enterprise and WPA3 ones (`E`, `A`, `I`, `PH2`, `R`, `K`), which are read and dropped. Any
/// other key makes the content malformed.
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
pub fn classify_qr(payload: &str, limits: &CheckLimits) -> Result<QrSummary, QrError> {
    if payload.len() > limits.qr_bytes {
        return Err(QrError::TooLarge);
    }
    let body = payload.trim().trim_start_matches('\u{feff}').trim_start();
    let mut out = Out::new(limits);
    let read = if let Some(rest) = strip_prefix_ci(body, "WIFI:") {
        match wifi(rest, &mut out) {
            Ok(()) => Some(QrKind::Wifi),
            Err(text) => {
                return Ok(QrSummary {
                    kind: QrKind::Text,
                    fields: Vec::new(),
                    signals: Vec::new(),
                    text_for_links: text,
                });
            }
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
        out.link(body);
        Some(QrKind::Url)
    } else {
        None
    };
    Ok(match read {
        Some(kind) => out.finish(kind),
        None => QrSummary {
            kind: QrKind::Text,
            fields: Vec::new(),
            signals: Vec::new(),
            text_for_links: payload.to_string(),
        },
    })
}

/// What a reader collects: bounded fields and signals, and the parts for the links.
struct Out<'l> {
    limits: &'l CheckLimits,
    fields: Vec<(&'static str, String)>,
    signals: Vec<Signal>,
    links: Vec<String>,
}

impl<'l> Out<'l> {
    fn new(limits: &'l CheckLimits) -> Self {
        Out {
            limits,
            fields: Vec::new(),
            signals: Vec::new(),
            links: Vec::new(),
        }
    }

    /// A field, cut to `part_bytes`.
    fn field(&mut self, key: &'static str, value: &str) {
        self.fields
            .push((key, cut(value, self.limits.part_bytes).to_string()));
    }

    /// A field of a repeated key, dropped past [`MAX_REPEATED_FIELD`] values of that key.
    fn repeated(&mut self, key: &'static str, value: &str) {
        if self.fields.iter().filter(|(k, _)| *k == key).count() < MAX_REPEATED_FIELD {
            self.field(key, value);
        }
    }

    /// A signal about `part` (cut to `part_bytes`), unless it is already there or the signals are
    /// full.
    fn signal(&mut self, code: SignalCode, part: &str) {
        let signal = Signal::new(code, cut(part, self.limits.part_bytes));
        if self.signals.len() < self.limits.signals_per_item && !self.signals.contains(&signal) {
            self.signals.push(signal);
        }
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

    fn finish(self, kind: QrKind) -> QrSummary {
        QrSummary {
            kind,
            fields: self.fields,
            signals: self.signals,
            text_for_links: self.links.join("\n"),
        }
    }
}

// --- Wifi -------------------------------------------------------------------------------------

/// `WIFI:` (the ZXing format): `KEY:VALUE` segments separated by `;`, with `\` escaping the next
/// character. `S` is required and not empty; a key is one of [`WIFI_KEYS`] and appears once. On a
/// malformed content, `Err` holds the text for links: the segments before the first `P` segment.
fn wifi(rest: &str, out: &mut Out<'_>) -> Result<(), String> {
    let segments = split_unescaped(rest, ';');
    let mut seen: Vec<String> = Vec::new();
    let mut ssid = None;
    let mut security = None;
    let mut hidden = None;
    let mut malformed = false;
    for segment in segments.iter().filter(|s| !s.is_empty()) {
        let Some((key, value)) = split_key(segment) else {
            malformed = true;
            break;
        };
        let key = key.to_ascii_uppercase();
        if !WIFI_KEYS.contains(&key.as_str()) || seen.contains(&key) {
            malformed = true;
            break;
        }
        match key.as_str() {
            "S" => ssid = Some(unescape(value)),
            "T" => security = Some(unescape(value)),
            "H" => hidden = Some(unescape(value)),
            _ => {}
        }
        seen.push(key);
    }
    let ssid = match ssid {
        Some(ssid) if !malformed && !ssid.is_empty() => ssid,
        _ => return Err(wifi_fallback(&segments)),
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
    Ok(())
}

/// The text for links of a malformed `WIFI:` content: its segments, unescaped, one per line, up
/// to the first one whose key (spaces around it ignored, letter case too) is `P`.
fn wifi_fallback(segments: &[&str]) -> String {
    let mut kept = Vec::new();
    for segment in segments.iter().filter(|s| !s.is_empty()) {
        if split_key(segment).is_some_and(|(key, _)| key.trim().eq_ignore_ascii_case("P")) {
            break;
        }
        kept.push(unescape(segment));
    }
    kept.join("\n")
}

// --- Contacts ---------------------------------------------------------------------------------

/// A contact's name, phones, e-mails and URLs, in that order.
#[derive(Default)]
struct Contact {
    name: Option<String>,
    tels: Vec<String>,
    emails: Vec<String>,
    urls: Vec<String>,
}

impl Contact {
    /// Writes the contact out, or `None` when it has nothing of the four.
    fn emit(self, out: &mut Out<'_>) -> Option<()> {
        if self.name.is_none()
            && self.tels.is_empty()
            && self.emails.is_empty()
            && self.urls.is_empty()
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
        let value = unescape(value);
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
/// read. Without an `END:VCARD` line it is malformed.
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
    let mut contact = Contact::default();
    let mut n_name = None;
    for line in &lines {
        let Some((head, value)) = line.split_once(':') else {
            continue;
        };
        let name = head.split(';').next().unwrap_or_default();
        let name = name.rsplit('.').next().unwrap_or_default();
        match name.to_ascii_uppercase().as_str() {
            "FN" if contact.name.is_none() => {
                let v = vcard_unescape(value);
                if !v.trim().is_empty() {
                    contact.name = Some(v.trim().to_string());
                }
            }
            "N" if n_name.is_none() => {
                let parts: Vec<String> = split_unescaped(value, ';')
                    .into_iter()
                    .map(|p| vcard_unescape(p).trim().to_string())
                    .filter(|p| !p.is_empty())
                    .collect();
                if !parts.is_empty() {
                    n_name = Some(parts.join(" "));
                }
            }
            "TEL" => {
                let v = vcard_unescape(value);
                let v = strip_prefix_ci(v.trim(), "tel:")
                    .unwrap_or(v.trim())
                    .to_string();
                Contact::add(&mut contact.tels, &v);
            }
            "EMAIL" => Contact::add(&mut contact.emails, &vcard_unescape(value)),
            "URL" => Contact::add(&mut contact.urls, &vcard_unescape(value)),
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

/// `SMSTO:number:message` (also `MMSTO:`). The message is optional.
fn smsto(rest: &str, out: &mut Out<'_>) -> Option<()> {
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
/// which are dropped. Every number must read as one.
fn sms_uri(rest: &str, out: &mut Out<'_>) -> Option<()> {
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
    let (address, query) = rest.split_once('?').unwrap_or((rest, ""));
    if address.is_empty()
        || address.len() > 128
        || !address.bytes().all(|b| b.is_ascii_alphanumeric())
    {
        return None;
    }
    out.field("method", "bitcoin");
    out.field("recipient", address);
    for (_, value) in params(query) {
        out.link(&percent_decode(value));
    }
    Some(())
}

/// `ethereum:[pay-]target[@chain][/function][?…]` (EIP-681). The recipient is the target, or the
/// `address` parameter of a `transfer` (an ERC-20 token's target is its contract).
fn ethereum(rest: &str, out: &mut Out<'_>) -> Option<()> {
    let rest = rest.strip_prefix("pay-").unwrap_or(rest);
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
    for (_, value) in params(query) {
        out.link(&percent_decode(value));
    }
    Some(())
}

/// The SEPA credit transfer QR (EPC069-12, «Quick Response Code: guidelines to enable data
/// capture for the initiation of a SEPA credit transfer»): lines `BCD`, version `001` or `002`,
/// character set, `SCT` or `INST`, BIC, the recipient's name (not empty), the IBAN (letters and
/// digits, at most 34), then amount, purpose, reference, text and information. The text and the
/// information go to the links.
fn sepa(body: &str, out: &mut Out<'_>) -> Option<()> {
    let lines: Vec<&str> = body
        .split('\n')
        .map(|l| l.strip_suffix('\r').unwrap_or(l))
        .collect();
    let line = |i: usize| lines.get(i).copied();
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
    let mut pieces = Vec::new();
    let mut start = 0;
    let mut escaped = false;
    for (i, c) in s.char_indices() {
        if escaped {
            escaped = false;
        } else if c == '\\' {
            escaped = true;
        } else if c == sep {
            pieces.push(s.get(start..i).unwrap_or_default());
            start = i + c.len_utf8();
        }
    }
    pieces.push(s.get(start..).unwrap_or_default());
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
