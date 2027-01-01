// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
//! The whole check (spec 5c §5, §7): a text or a QR code's content to a [`CheckReport`], and the
//! report to the JSON that crosses JNI ([`CheckReport::to_json`]; `docs/formats.md`,
//! «Comprobador: configuración, informe y errores»).
//!
//! - **Text** ([`check_text`]): a text longer than [`CheckLimits::text_bytes`] is not read
//!   ([`IssueCode::TextTooLong`]; the JNI layer refuses it first). Otherwise [`extract`] finds its
//!   links, bare domains and e-mail domains, and each one is checked in text order.
//! - **QR** ([`check_qr`]): [`classify_qr`] says what the content is; its fields, signals and
//!   issues go to the report, and each of its [`QrSummary::values`](super::QrSummary) is read alone:
//!   as a text, or as one address.
//!   A code that is only a text and asks to call a premium-rate number (`check::calls`) has that signal too.
//! - **Each item.** A link goes through [`parse_url`]; a bare domain or an e-mail domain through
//!   [`parse_host`] and is analyzed with no scheme of its own (never as an `http://` link, which
//!   would always raise [`SignalCode::Http`](super::SignalCode::Http)). One that does not parse is
//!   «unchecked», with [`IssueCode::LinkTooLong`], [`IssueCode::Unparsable`] or
//!   [`IssueCode::BadHost`], and so is a name written with an escape or a mapped character that
//!   nobody can read. The danger lists are still asked about the labels of its host that are valid,
//!   from the right up to the first one that is not: what comes before counts as one label, so a
//!   suffix entry covers it and an exact one only a whole valid host. A match is «Danger» and the
//!   issue stays. For any other item, the [`analyzers`](super::analyzers), the user's note
//!   ([`CheckLists::user_allows`]) and, for a link, [`clean_url`].
//! - **Nothing good about a part.** When the item of a stretch of the text cannot be read, the other
//!   items of that stretch (`https://banco.test` in `https://banco.test@[::01.2.3.4]/x`) are left out
//!   if they say [`Level::NoMatch`]; any other level is shown.
//! - **Bad news from any reading, good news only from the whole** (`check::readings`). Every other
//!   name the text can be read as is looked up too, and added after the items only when it says
//!   something: a piece, when a danger list names it; a whole name across a symbol or a change of
//!   script, when any list does. One card for each stretch, and none for a site already shown. With
//!   no item in the text, the whole readings are its items; if there are only pieces, one is an item
//!   that could not be read.
//! - **Not written plainly.** A text with a stretch that the gate does not find plain
//!   (`check::gate`) is never complete, whatever the rest of the check says, and the pieces of that
//!   stretch that a reader could take for its name are looked up in the danger lists, up to the first
//!   one that is there.
//! - **In view.** A check of a text with a listed name in view that no «Danger» card names
//!   (`check::net`) is never complete either. The name is not said.
//! - **Tabs and line breaks.** A browser removes them from an address, so the name across them is
//!   always looked up. When it is cut in the host of a link, or in a text without any space, nothing
//!   good is said about its pieces, unless they are whole names (`is_cut` in `check::extract`). In
//!   an address of a QR code nothing good is said about them.
//! - **What a QR code declares.** Each address of a QR code, as its readers give it to who opens it, and
//!   each link of its texts, has an item with its host, and with the warning of its user if it has one; if
//!   not, the check is not complete (`declared_addresses` and `linked_addresses` in `check::form`).
//! - **The path of an address without a scheme.** An item in it that cannot be read is left out: it
//!   says nothing about the address. A listed name in it is still found, a link that is too long is
//!   always said, and a word before a slash (`Oferta/`) is no address.
//! - **Inside a link.** An address written in the path, the query or the fragment of a link
//!   (`check::inside`) has its own card after those of the text, with its scheme and its host and every signal
//!   but the one of `http`; or it is a doubt. It is looked at once everything else has been said, and takes
//!   no doubt away. Of each link the four worst ones are shown, and the level counts all of them.
//! - **Deadline.** It is looked at while the text is searched and judged, in the context of the message, before
//!   each item and each other reading, and at the end. Once it has passed, the search stops, every item left is
//!   reported unchecked with [`IssueCode::TimeLimit`], and the report gets
//!   [`IssueCode::TimeLimit`] too. (What a QR code is, at most [`CheckLimits::qr_bytes`], is found
//!   without looking at it.)
//! - **Bounds.** An item's `text` is cut to [`CheckLimits::link_bytes`] (a longer one is
//!   [`IssueCode::LinkTooLong`] anyway); each signal's `part` to [`CheckLimits::part_bytes`], on a
//!   character boundary; at most [`CheckLimits::signals_per_item`] signals per item, the «Danger»
//!   ones first. The level is decided before any cut.
//! - **Levels.** Each item has the [`level_of`] its own signals and issues; the report has the
//!   level of every item's signals, the text's own ones, the QR's signals and every issue (the report's and the
//!   items'). [`CheckReport::complete`] is «every address is written plainly»
//!   (`check::gate`), «no listed name is in view that no card names» (`check::net`) and «no doubt was ever noted» (`check::doubts`): more items
//!   than the limit ([`IssueCode::TooManyItems`]), a missing list, a link that does not parse, the
//!   deadline… A doubt whose card is hidden is in the report's own issues, and so is one that is of no
//!   item, whatever the cards say. So nothing unknown, old, incomplete or unverifiable is ever
//!   [`Level::NoMatch`].
//! - **Notes** ([`CheckReport::notes`], plan 5c Task FP-7): what the context did not look at by
//!   design, [`CheckLists::notes`]. Every report of the context has them, whatever its level; they
//!   are not issues and never change the level or `complete`.

use std::collections::HashSet;
use std::time::Instant;

use serde::Serialize;
use serde::ser::{SerializeMap, Serializer};

use super::calls::premium_calls;
use super::clean::{CleanOutcome, clean_url};
use super::clock::Clock;
use super::doubts::Doubts;
use super::extract::{
    Asked, ItemSource, ItemSpan, QrValue, RawItem, Reading, Scan, extract_with_spans, read_name,
    scan_values,
};
use super::form::{Declared, declared_addresses, linked_addresses};
use super::gate::{Complete, Gate};
use super::inside::Inside;
use super::limits::CheckLimits;
use super::lists::{CheckLists, ListSlot};
use super::message::{MessageContext, context_of, mask, message_analyzers};
use super::net::{Lists, Net, Texts};
use super::qr::{Hidden, QrError, QrKind, classify_with};
use super::signals::{
    CheckedItem, Findings, IssueCode, Severity, Signal, SignalCode, analyze, cut, list_signals,
};
use super::url::{
    Host, HostKind, ParsedUrl, RejectedHost, Scheme, UrlError, link_has_ipv6_shape, parse_host,
    parse_url, rejected_host, rejected_link_host,
};
use super::verdict::{Level, level_of};
use crate::filter::www_pair;

/// Bytes of [`CheckReport::to_json`] at most.
pub const MAX_REPORT_BYTES: usize = 256 * 1024;

/// Cards in [`CheckReport::to_json`] at most: 20 items ([`CheckLimits::items`]) with 4 addresses inside each.
/// More are other readings of a hostile text.
const MAX_REPORT_CARDS: usize = 100;

/// `version` of the report's JSON.
pub const REPORT_VERSION: u32 = 1;

/// What one check found (see the [module](self)).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckReport {
    /// The level of the whole check.
    pub level: Level,
    /// See [`CheckReport::complete`]. Private: made only from what the gate and the net said.
    complete: Complete,
    /// Issues of the whole check, each once: [`IssueCode::TextTooLong`],
    /// [`IssueCode::BareDomainsNotSearched`], [`IssueCode::TooManyItems`],
    /// [`IssueCode::TimeLimit`], the QR's own issues, in this order.
    pub issues: Vec<IssueCode>,
    /// Distinct items found after the first [`CheckLimits::items`] and not checked.
    pub more: usize,
    /// The QR code's content, for [`check_qr`] only.
    pub qr: Option<QrReport>,
    /// The signals of the text itself, not of an item, for [`check_text`] only: a premium-rate number that it asks to
    /// call (`check::calls`). At most [`CheckLimits::signals_per_item`].
    pub signals: Vec<Signal>,
    /// The items, in text order; then the other readings that say something, and the addresses written
    /// inside the links.
    pub items: Vec<ItemReport>,
    /// The context's notes ([`CheckLists::notes`]): `no_list:malware` when the installed manifest
    /// does not name `malware` (plan 5c Task FP-7). Never an issue.
    pub notes: Vec<&'static str>,
}

/// What a QR code holds ([`classify_qr`]), as the report gives it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QrReport {
    /// What it is.
    pub kind: QrKind,
    /// The fields worth showing, each key once, in the order it first appears, with every value
    /// it has (a key repeats up to [`MAX_REPEATED_FIELD`](super::qr::MAX_REPEATED_FIELD) times),
    /// in order. The values are untrusted text.
    pub fields: Vec<(&'static str, Vec<String>)>,
    /// The QR's own signals (an open wifi, a premium number).
    pub signals: Vec<Signal>,
    /// Whether the raw content may hold a wifi password the report left out
    /// ([`QrSummary::redacted`](super::qr::QrSummary::redacted)): then it is never shown.
    pub redacted: bool,
}

/// One link, bare domain or e-mail domain, checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ItemReport {
    /// The item as found in the text, at most [`CheckLimits::link_bytes`] bytes.
    pub text: String,
    /// Where it was found.
    pub source: ItemSource,
    /// Its own level.
    pub level: Level,
    /// The host looked up in the lists (ASCII, punycode), if it has one and it was read.
    pub host: Option<String>,
    /// The host as shown (Unicode).
    pub host_unicode: Option<String>,
    /// The part of [`ItemReport::host`] to highlight, in ASCII: the registrable domain, the whole
    /// host when it has none (a public suffix) or no PSL was given, or the address.
    pub registrable: Option<String>,
    /// Its signals, «Danger» first, cut as the [module](self) says.
    pub signals: Vec<Signal>,
    /// Its problems.
    pub issues: Vec<IssueCode>,
    /// «Tú permitiste este dominio en el filtro» ([`CheckLists::user_allows`]). Never changes the
    /// level.
    pub allowed_by_user: bool,
    /// The link without its tracking parameters. Never changes the level.
    pub clean: CleanOutcome,
}

/// Checks `text` with `lists` until `deadline` (see the [module](self)).
#[must_use]
pub fn check_text(
    lists: &CheckLists,
    text: &str,
    deadline: Instant,
    limits: &CheckLimits,
) -> CheckReport {
    if text.len() > limits.text_bytes {
        let gate = Gate::of("", limits.link_bytes, &mut Clock::endless());
        let read = (&gate, &Net::unread());
        return assemble(
            Vec::new(),
            &[],
            0,
            Own::default(),
            read,
            Doubts::default(),
            lists.notes(),
        );
    }
    let mut clock = Clock::until(deadline);
    let mut scan = extract_with_spans(text, lists.psl(), limits, &mut clock);
    // Past the deadline no item is read, so the context says nothing.
    let msg = if clock.is_late() {
        None
    } else {
        context_of(text, &scan, lists, limits, &mut clock)
    };
    scan.look_inside(text, false, lists.psl(), limits, &mut clock);
    scan.join_breaks(text, false, lists.psl(), limits, &mut clock);
    // Past the deadline the report is not complete, and nothing more is read.
    let signals = if clock.is_late() {
        Vec::new()
    } else {
        premium_calls(&mask(text, &scan.spans), limits.signals_per_item)
    };
    let own = Own { signals, qr: None };
    let received = Received {
        texts: Texts {
            read: vec![text],
            ..Texts::default()
        },
        hidden: Hidden::default(),
        values: &[],
        declared: Vec::new(),
        linked: Vec::new(),
    };
    run(lists, received, scan, clock, limits, msg.as_ref(), own)
}

/// Checks a QR code's content `payload` with `lists` until `deadline` (see the
/// [module](self)).
///
/// # Errors
///
/// [`QrError::TooLarge`] when `payload` is longer than [`CheckLimits::qr_bytes`].
pub fn check_qr(
    lists: &CheckLists,
    payload: &str,
    deadline: Instant,
    limits: &CheckLimits,
) -> Result<CheckReport, QrError> {
    let mut clock = Clock::until(deadline);
    let (summary, hidden) = classify_with(payload, limits)?;
    let mut scan = scan_values(&summary.values, lists.psl(), limits, &mut clock);
    for folded in &summary.folded {
        let folded = scan_values(folded, lists.psl(), limits, &mut clock);
        scan.add_reading(folded, limits);
    }
    scan.gate.add(Gate::of_code(payload));
    for issue in summary.issues {
        scan.doubts.note(issue);
    }
    let mut signals = summary.signals;
    // Past the deadline nothing more is read.
    if summary.kind == QrKind::Text && !clock.is_late() {
        let found = extract_with_spans(payload, lists.psl(), limits, &mut clock);
        for call in premium_calls(&mask(payload, &found.spans), limits.signals_per_item) {
            // What may be a wifi password is not said.
            let part = if summary.redacted { "" } else { &call.part };
            let call = Signal::new(call.code, part);
            if signals.len() < limits.signals_per_item && !signals.contains(&call) {
                signals.push(call);
            }
        }
    }
    let qr = QrReport {
        kind: summary.kind,
        fields: group(summary.fields),
        signals,
        redacted: summary.redacted,
    };
    // The whole content too, so that nothing that was left out goes without the net.
    let values = summary.values.iter().chain(summary.folded.iter().flatten());
    let read = std::iter::once(payload).chain(values.map(|value| value.text.as_str()));
    let received = Received {
        texts: Texts {
            read: read.collect(),
            code: true,
            ..Texts::default()
        },
        hidden,
        values: &summary.values,
        declared: declared_addresses(payload),
        linked: linked_addresses(payload),
    };
    // No message analyzer runs, and its signals are of the code.
    let own = Own {
        signals: Vec::new(),
        qr: Some(qr),
    };
    Ok(run(lists, received, scan, clock, limits, None, own))
}

/// What the whole text or code says, and none of its items.
#[derive(Default)]
struct Own {
    /// The signals of a text.
    signals: Vec<Signal>,
    /// The content of a QR code.
    qr: Option<QrReport>,
}

/// What a check received.
struct Received<'a> {
    /// The texts for the net, without the hidden ones.
    texts: Texts<'a>,
    /// What a QR code hides because it may hold a wifi password.
    hidden: Hidden,
    /// The values of a QR code.
    values: &'a [QrValue],
    /// The addresses that a QR code declares, as its readers give them.
    declared: Vec<Declared>,
    /// The links that are written in the texts of a QR code, for who shows them.
    linked: Vec<String>,
}

/// The items of `scan` checked, then the report. `msg` is the context of a message, for the message
/// analyzers, and `own` what it says itself.
fn run(
    lists: &CheckLists,
    received: Received,
    scan: Scan,
    mut clock: Clock,
    limits: &CheckLimits,
    msg: Option<&MessageContext>,
    own: Own,
) -> CheckReport {
    let mut doubts = scan.doubts;
    let (mut extracted, mut asked, mut unread) = (scan.extracted, scan.asked, scan.unread);
    if extracted.items.is_empty() {
        // Nothing else to show: the names with a symbol are the items of the text. And if there
        // are only pieces, one is there to say that the text holds a name nobody read.
        let mut whole: Vec<RawItem> = Vec::new();
        for asked in asked.extract_if(.., |asked| asked.whole) {
            if whole.contains(&asked.raw) {
                continue;
            }
            if whole.len() < limits.items {
                whole.push(asked.raw);
            } else {
                extracted.more += 1;
                doubts.note(IssueCode::TooManyItems);
            }
        }
        extracted.items = whole;
        if let (true, Some(piece)) = (
            extracted.items.is_empty(),
            asked.iter().find(|asked| !asked.quiet),
        ) {
            extracted.items.push(piece.raw.clone());
            unread.insert(0);
        }
    }
    let mut left_out = HashSet::new();
    let mut items = Vec::with_capacity(extracted.items.len());
    let mut signals = Vec::new();
    // Looked at before each item and each reading, and once more at the end.
    let mut is_late = |doubts: &mut Doubts| {
        let late = clock.is_late();
        if late {
            doubts.note(IssueCode::TimeLimit);
        }
        late
    };
    for (index, raw) in extracted.items.into_iter().enumerate() {
        let (item, all) = if is_late(&mut doubts) {
            (unchecked(&raw, IssueCode::TimeLimit, limits), Vec::new())
        } else {
            // Each item reads the message without the name it gives itself.
            let own = msg.map(|m| m.for_item(index));
            match read_item(&raw, unread.contains(&index), limits) {
                Ok(url) => check_item(&raw, url, lists, limits, own.as_ref()),
                Err(issue) => {
                    unread.insert(index);
                    let (item, all) = check_unread(&raw, issue, lists, limits);
                    // The one thing that nobody can read and is no doubt: what is written in the
                    // path of an address that was read. A link that is too long is always one.
                    if scan.in_path.contains(&index)
                        && all.is_empty()
                        && issue != IssueCode::LinkTooLong
                    {
                        left_out.insert(index);
                    }
                    (item, all)
                }
            }
        };
        if !left_out.contains(&index) {
            doubts.note_item(&item.issues);
        }
        signals.extend(all);
        items.push(item);
    }
    let mut items = without_parts_of_unread(items, &scan.spans, &unread, &left_out, &scan.in_path);
    // Every other reading of the names of the text, shown only when a list names it.
    if !asked.is_empty() {
        doubts.note_item(&danger_list_issues(lists));
    }
    let mut shown_of = None;
    for asked in &asked {
        if is_late(&mut doubts) {
            break;
        }
        if shown_of == Some(asked.stretch) {
            continue;
        }
        if let Some((item, all)) = look_up(asked, &signals, lists, limits) {
            // One bad card is enough for a stretch; a lesser one does not hide it.
            shown_of = (item.level == Level::Danger).then_some(asked.stretch);
            doubts.note_item(&item.issues);
            signals.extend(all);
            items.push(item);
        }
    }
    // And the names of what the gate did not find plain, only for the danger lists.
    let mut seen = HashSet::new();
    if scan.gate.names().flatten().next().is_some() {
        doubts.note_item(&danger_list_issues(lists));
    }
    for names in scan.gate.names() {
        for name in names.filter(|name| seen.insert(name.to_string())) {
            if is_late(&mut doubts) {
                break;
            }
            if let Some((item, all)) = look_up_name(name, &signals, lists, limits) {
                doubts.note_item(&item.issues);
                signals.extend(all);
                items.push(item);
                break;
            }
        }
    }
    // And the hosts of the items past the limit. Asked now, before what is hidden takes the time, and shown the last,
    // so that they change no other card and take no doubt away.
    let (mut past, mut said) = (Vec::new(), signals.clone());
    if !scan.hosts.is_empty() {
        doubts.note_item(&danger_list_issues(lists));
    }
    for host in &scan.hosts {
        if is_late(&mut doubts) {
            break;
        }
        if let Some((item, all)) = look_up_name(host, &said, lists, limits) {
            doubts.note_item(&item.issues);
            said.extend(all.iter().cloned());
            past.push((item, all));
        }
    }
    // A browser opens a host that no card shows: the cards are of its pieces.
    let is_shown =
        |host: &Option<String>| host.is_some() && items.iter().any(|item| item.host == *host);
    if !scan.opened.iter().all(is_shown) {
        doubts.note(IssueCode::Unparsable);
    }
    let is_declared_told = |declared: &Declared| {
        let url = match parse_url(&declared.address, limits) {
            Ok(url) => url,
            // A browser opens nothing, unless it may be an IPv6 address.
            Err(error) => {
                return error == UrlError::Unparsable && !link_has_ipv6_shape(&declared.address);
            }
        };
        let has_user = has_user(&url) && !(declared.is_mail && !is_user_a_site(&url, lists));
        // A word that a person wrote, and no address in numbers.
        let is_word = |host: &Host| host.kind == HostKind::Domain && !host.ascii.contains('.');
        let is_word = declared.in_card && url.host.as_ref().is_some_and(is_word);
        (is_word && !has_user) || is_told(&url, has_user, &items)
    };
    let is_linked_told = |link: &String| {
        let url = parse_url(link, limits);
        url.map_or_else(
            |_| !link_has_ipv6_shape(link),
            |url| is_told(&url, has_user(&url), &items),
        )
    };
    if !received.declared.iter().all(is_declared_told) {
        doubts.note(IssueCode::Unparsable);
    }
    let are_links_told = received.linked.iter().all(is_linked_told);
    // What is hidden comes after the cards, so that a slow password takes no time from them. It is
    // never shown, so an address in it can only be said here.
    let is_listed = |host: &str| !list_signals(host, host, lists).is_empty();
    let Received {
        mut hidden,
        values,
        mut texts,
        ..
    } = received;
    if hidden.holds_address(values, lists.psl(), limits, &is_listed, &mut clock) {
        // It may be the link that no card tells.
        doubts.note(IssueCode::WifiPasswordHoldsAddress);
    } else if !are_links_told {
        doubts.note(IssueCode::Unparsable);
    }
    if clock.is_late() {
        doubts.note(IssueCode::TimeLimit);
    }
    texts.hidden = hidden.texts().collect();
    let asked = Lists {
        is_listed: &|name| lists.is_danger_entry(name),
        is_said: &|name| is_said(name, &signals),
        is_spared: &|name, listed| lists.is_spared(name, listed),
    };
    let net = Net::of(&texts, &asked, &mut clock);
    if net.asked() {
        doubts.note_item(&danger_list_issues(lists));
    }
    // What is written inside the links comes after everything else has been said, so that it takes no
    // doubt away: the ones above do not know of its cards.
    let shown = items.len();
    for inside in &scan.inside {
        if clock.is_late() {
            doubts.note(IssueCode::TimeLimit);
            break;
        }
        let own = msg.map(|m| m.for_item(inside.item));
        let (cards, is_whole) = cards_inside(inside, &items, shown, lists, limits, own.as_ref());
        if !is_whole {
            doubts.note(IssueCode::Unparsable);
        }
        // The ones that are not shown count for the level too.
        for (at, (item, all)) in cards.into_iter().enumerate() {
            doubts.note_item(&item.issues);
            signals.extend(all);
            if at < MAX_INSIDE {
                items.push(item);
            }
        }
    }
    for (item, all) in past {
        if !items.iter().any(|shown| shown.host == item.host) {
            signals.extend(all);
            items.push(item);
        }
    }
    let (more, read) = (extracted.more, (&scan.gate, &net));
    assemble(items, &signals, more, own, read, doubts, lists.notes())
}

/// Addresses inside one link that are shown, at most: the worst ones.
const MAX_INSIDE: usize = 4;

/// The cards of the addresses `inside` a link, and whether they are all it holds and no more than [`MAX_INSIDE`]. If
/// not all fit, the ones to show come first: the worst, in the order of the link. None for the site of
/// the link itself, nor for a host whose card, among `items`, says the same. The first `shown` of
/// `items` are of the text: if none of them is of the link, nobody could read it, and nothing good is
/// said of what is inside. Nor is it of an address that the end of the link cuts ([`Inside::cut`]).
fn cards_inside(
    inside: &Inside,
    items: &[ItemReport],
    shown: usize,
    lists: &CheckLists,
    limits: &CheckLimits,
    msg: Option<&MessageContext>,
) -> (Vec<(ItemReport, Vec<Signal>)>, bool) {
    let link = inside.link.clone().map(|url| CheckedItem::new(url, lists));
    let host_of = |item: &CheckedItem| item.url.host.as_ref().map(|host| host.ascii.clone());
    let own = link.as_ref().and_then(host_of);
    let mut of_text = items.iter().take(shown);
    let is_read = own.is_some() && of_text.any(|item| item.host == own);
    let mut cards: Vec<(ItemReport, Vec<Signal>)> = Vec::new();
    let mut is_whole = !inside.doubt;
    let found = inside.found.iter().map(|url| (url, is_read));
    // A piece of a host that the text cuts.
    let cut = inside.cut.iter().map(|url| (url, false));
    // Of the ones that are not read whole, a listed one.
    let is_listed = |url: &&ParsedUrl| {
        let host = url.host.as_ref();
        host.is_some_and(|host| !list_signals(&host.ascii, "", lists).is_empty())
    };
    let late = inside.late.iter().filter(is_listed).map(|url| (url, false));
    for (url, may_be_clean) in found.chain(cut).chain(late) {
        let item = CheckedItem::new(url.clone(), lists);
        let is_own_site = link.as_ref().is_some_and(|link| {
            host_of(&item) == own
                || (item.registrable.is_some() && item.registrable == link.registrable)
        });
        if is_own_site {
            continue;
        }
        is_whole &= cards.len() < MAX_INSIDE;
        let (item, all) = card_inside(url, lists, limits, msg);
        let is_said = |other: &ItemReport| {
            let has = |signal: &Signal| other.signals.iter().any(|own| own.code == signal.code);
            other.host == item.host && all.iter().all(has)
        };
        let is_known = items
            .iter()
            .chain(cards.iter().map(|card| &card.0))
            .any(is_said);
        if !is_known && (may_be_clean || item.level != Level::NoMatch) {
            cards.push((item, all));
        }
    }
    let mut order: Vec<usize> = (0..cards.len()).collect();
    order.sort_by_key(|&at| cards.get(at).map(|(item, _)| rank(item.level)));
    let shown: HashSet<usize> = order.into_iter().take(MAX_INSIDE).collect();
    let mut at = 0..;
    let is_shown = |_: &mut _| at.next().is_some_and(|at| shown.contains(&at));
    let mut all: Vec<_> = cards.extract_if(.., is_shown).collect();
    all.extend(cards);
    (all, is_whole)
}

/// The place of a card of this level among the ones to show, the first ones if not all fit.
fn rank(level: Level) -> u8 {
    match level {
        Level::Danger => 0,
        Level::Caution => 1,
        Level::Unchecked => 2,
        Level::NoMatch | Level::Empty => 3,
    }
}

/// The card of `url`, an address inside a link: its scheme and its host. Every signal but the one of
/// `http`, which nobody asked the person to open.
fn card_inside(
    url: &ParsedUrl,
    lists: &CheckLists,
    limits: &CheckLimits,
    msg: Option<&MessageContext>,
) -> (ItemReport, Vec<Signal>) {
    let scheme = if url.scheme == Scheme::Http {
        "http"
    } else {
        "https"
    };
    let host = url.host.as_ref().map_or("", |host| host.ascii.as_str());
    let raw = RawItem {
        text: format!("{scheme}://{host}"),
        source: ItemSource::Link,
    };
    let url = ParsedUrl {
        scheme: Scheme::Https,
        ..url.clone()
    };
    let (mut item, all) = check_item(&raw, url, lists, limits, msg);
    // Nobody copies a part of a link.
    item.clean = CleanOutcome::NotApplicable;
    (item, all)
}

/// One of `items` is of the host that a browser opens for `url`, and warns of its user if it `has_user`; or
/// it opens none.
fn is_told(url: &ParsedUrl, has_user: bool, items: &[ItemReport]) -> bool {
    let Some(host) = &url.host else { return true };
    let mut cards = items
        .iter()
        .filter(|item| item.host.as_deref() == Some(host.ascii.as_str()));
    let is_warning = |item: &ItemReport| {
        let mut codes = item.signals.iter().map(|signal| signal.code);
        item.level == Level::Danger || codes.any(|code| code == SignalCode::Userinfo)
    };
    cards.any(|item| !has_user || is_warning(item))
}

/// What is before the last `@` of the authority of `url`.
fn user_of(url: &ParsedUrl) -> Option<&str> {
    let (_, rest) = url.input.split_once(':')?;
    let rest = rest.trim_start_matches(['/', '\\']);
    let (user, _) = rest.split(['/', '\\', '?', '#']).next()?.rsplit_once('@')?;
    Some(user)
}

/// `url` has a user that a browser sends: `@` alone is none.
fn has_user(url: &ParsedUrl) -> bool {
    user_of(url).is_some_and(|user| !matches!(user, "" | ":"))
}

/// The user of `url` may be read as a site: a name with a known suffix, or nobody knows.
fn is_user_a_site(url: &ParsedUrl, lists: &CheckLists) -> bool {
    let user = user_of(url).unwrap_or_default();
    let is_other = |psl| read_name(user, psl) == Reading::Other;
    !lists.psl().is_some_and(is_other)
}

/// One of `signals` says that `name`, a subdomain of it, or the same with or without `www.`, which is
/// one site in the danger lists, is dangerous.
fn is_said(name: &str, signals: &[Signal]) -> bool {
    signals
        .iter()
        .filter(|signal| signal.code.severity() == Severity::Danger)
        .filter_map(|signal| parse_host(&signal.part).ok())
        .any(|host| {
            let before = host.ascii.strip_suffix(name);
            before.is_some_and(|before| before.is_empty() || before.ends_with('.'))
                || www_pair(&host.ascii).is_some_and(|pair| pair == name)
        })
}

/// The issues of the danger lists that are missing: a reading that is no card cannot say them.
fn danger_list_issues(lists: &CheckLists) -> Vec<IssueCode> {
    let mut findings = Findings::default();
    findings.missing(lists, ListSlot::Phishing);
    findings.missing(lists, ListSlot::Malware);
    findings.issues
}

/// The card of a reading that is no item: only if a danger list names it, or, for a whole stretch,
/// any list; and not if one of `signals` already names that site.
fn look_up(
    asked: &Asked,
    signals: &[Signal],
    lists: &CheckLists,
    limits: &CheckLimits,
) -> Option<(ItemReport, Vec<Signal>)> {
    let danger = !list_signals(&asked.host, &asked.host, lists).is_empty();
    if !danger && !asked.whole {
        return None;
    }
    let as_host = RawItem {
        text: asked.host.clone(),
        source: ItemSource::Domain,
    };
    let (raw, url) = match parse_item(&asked.raw, limits) {
        Ok(url) => (&asked.raw, url),
        // The link is longer than the limit; its host is not.
        Err(_) => (&as_host, parse_item(&as_host, limits).ok()?),
    };
    let shown = url.host.as_ref().map(|h| h.unicode.clone())?;
    let is_part = |a: &str, b: &str| {
        a.strip_suffix(b)
            .is_some_and(|a| a.is_empty() || a.ends_with('.'))
    };
    if signals.iter().any(|s| {
        is_list_match(s.code)
            && (!danger || s.code.severity() == Severity::Danger)
            && (is_part(&s.part, &shown) || is_part(&shown, &s.part))
    }) {
        return None;
    }
    let (item, all) = check_item(raw, url, lists, limits, None);
    all.iter()
        .any(|s| is_list_match(s.code))
        .then_some((item, all))
}

/// The card of `name`, a piece of a stretch that is not written plainly: only if a danger list names
/// it, as [`look_up`] says.
fn look_up_name(
    name: &str,
    signals: &[Signal],
    lists: &CheckLists,
    limits: &CheckLimits,
) -> Option<(ItemReport, Vec<Signal>)> {
    let asked = Asked {
        host: parse_host(name).ok()?.ascii,
        raw: RawItem {
            text: name.to_string(),
            source: ItemSource::Domain,
        },
        whole: false,
        quiet: false,
        stretch: 0,
    };
    look_up(&asked, signals, lists, limits)
}

/// `items` without the ones that say «Sin coincidencias» about a part of a stretch of the text
/// whose own item nobody could read (`unread`, indices in `items`): the part is not what a browser
/// opens. An item that another stretch gives too stays, and so does any other level. And without
/// the items of `left_out`: written in the path of an address, they say nothing about it. If a stretch
/// has no other unread item, the address keeps its card: the items of a stretch are in the order of the
/// text, so it is what comes before the first one of its path (`in_path`).
fn without_parts_of_unread(
    items: Vec<ItemReport>,
    spans: &[ItemSpan],
    unread: &HashSet<usize>,
    left_out: &HashSet<usize>,
    in_path: &HashSet<usize>,
) -> Vec<ItemReport> {
    let (mut hidden, mut elsewhere) = (HashSet::new(), HashSet::new());
    for span in spans {
        let mut unread = span.items.iter().filter(|i| unread.contains(i)).peekable();
        let is_read = unread.peek().is_none();
        let is_address_read = unread.all(|i| left_out.contains(i));
        let shown = if is_read {
            span.items.len()
        } else if is_address_read {
            let of_address = |i: &usize| !in_path.contains(i);
            span.items.iter().take_while(|i| of_address(i)).count()
        } else {
            0
        };
        let (shown, parts) = span.items.split_at(shown);
        elsewhere.extend(shown.iter().copied());
        hidden.extend(parts.iter().copied());
    }
    items
        .into_iter()
        .enumerate()
        .filter(|(i, item)| {
            !left_out.contains(i)
                && (item.level != Level::NoMatch || !hidden.contains(i) || elsewhere.contains(i))
        })
        .map(|(_, item)| item)
        .collect()
}

/// A signal that comes from a list of domains.
fn is_list_match(code: SignalCode) -> bool {
    matches!(
        code,
        SignalCode::ListPhishing
            | SignalCode::ListMalware
            | SignalCode::Shortener
            | SignalCode::Hosting
            | SignalCode::UserContentHost
    )
}

/// The report of these items, whose signals before any cut are `signals`. What the gate and the
/// net `read` in the texts may be one more doubt.
fn assemble(
    items: Vec<ItemReport>,
    signals: &[Signal],
    more: usize,
    Own { signals: own, qr }: Own,
    (gate, net): (&Gate, &Net),
    mut doubts: Doubts,
    notes: Vec<&'static str>,
) -> CheckReport {
    let mut all_signals = [signals, &own].concat();
    if let Some(qr) = &qr {
        all_signals.extend(qr.signals.iter().cloned());
    }
    let shown: Vec<IssueCode> = items.iter().flat_map(|i| i.issues.clone()).collect();
    let complete = Complete::of(gate, net, &mut doubts);
    let issues = doubts.issues(&shown);
    let all_issues = [issues.as_slice(), &shown].concat();
    CheckReport {
        level: level_of(&all_signals, &all_issues, items.len()),
        complete,
        issues,
        more,
        qr,
        signals: own,
        items,
        notes,
    }
}

/// `raw` parsed: a link by [`parse_url`]; a domain or an e-mail domain as a host with no scheme
/// of the user's (`https` raises no scheme signal).
pub(crate) fn parse_item(raw: &RawItem, limits: &CheckLimits) -> Result<ParsedUrl, UrlError> {
    match raw.source {
        ItemSource::Link => parse_url(&raw.text, limits),
        ItemSource::Domain | ItemSource::Email => parse_host(&raw.text).map(|host| ParsedUrl {
            scheme: Scheme::Https,
            userinfo: false,
            host: Some(host),
            port: None,
            query: None,
            input: raw.text.clone(),
        }),
    }
}

/// [`parse_item`], or the issue of an item that cannot be read: one that does not parse, or that
/// counts as such (`unread`, [`Scan::unread`]).
fn read_item(raw: &RawItem, unread: bool, limits: &CheckLimits) -> Result<ParsedUrl, IssueCode> {
    match parse_item(raw, limits) {
        Ok(_) if unread => Err(IssueCode::Unparsable),
        Ok(url) => Ok(url),
        Err(UrlError::TooLong) => Err(IssueCode::LinkTooLong),
        Err(UrlError::Unparsable) => Err(IssueCode::Unparsable),
        Err(UrlError::BadHost) => Err(IssueCode::BadHost),
    }
}

/// An item that cannot be read, for `issue`: unchecked, unless a danger list names what can still
/// be read of its host ([`RejectedHost`]). The labels before a tail count as one label that no
/// entry has, so a suffix entry matches as for any subdomain and an exact entry never does.
fn check_unread(
    raw: &RawItem,
    issue: IssueCode,
    lists: &CheckLists,
    limits: &CheckLimits,
) -> (ItemReport, Vec<Signal>) {
    let mut report = unchecked(raw, issue, limits);
    let host = match raw.source {
        ItemSource::Link => rejected_link_host(&raw.text, limits),
        ItemSource::Domain | ItemSource::Email => rejected_host(&raw.text),
    };
    let (name, shown) = match host {
        None => return (report, Vec::new()),
        Some(RejectedHost::Whole(host)) => (host.ascii, host.unicode),
        Some(RejectedHost::Tail(tail)) => {
            let shown = parse_host(&tail).map_or_else(|_| tail.clone(), |h| h.unicode);
            (format!("*.{tail}"), shown)
        }
    };
    let signals = list_signals(&name, &shown, lists);
    report.level = level_of(&signals, &report.issues, 1);
    report.signals = bounded(&signals, limits);
    (report, signals)
}

/// Checks one item, parsed as `url`; returns its report and its signals before any cut. With the
/// context of the message (`check_text` only), the message analyzers then append to a link or
/// domain item.
fn check_item(
    raw: &RawItem,
    url: ParsedUrl,
    lists: &CheckLists,
    limits: &CheckLimits,
    msg: Option<&MessageContext>,
) -> (ItemReport, Vec<Signal>) {
    let item = CheckedItem::new(url, lists);
    let mut findings = analyze(&item, lists);
    if let Some(msg) = msg
        && matches!(raw.source, ItemSource::Link | ItemSource::Domain)
    {
        for analyzer in message_analyzers() {
            analyzer.analyze(msg, &item, lists, &mut findings);
        }
    }
    let domain = item
        .url
        .host
        .as_ref()
        .filter(|h| matches!(h.kind, HostKind::Domain));
    let registrable = item
        .registrable
        .clone()
        .or_else(|| domain.map(|h| h.ascii.clone()));
    let clean = match raw.source {
        ItemSource::Link => clean_url(&item.url, lists.params(), limits),
        ItemSource::Domain | ItemSource::Email => CleanOutcome::NotApplicable,
    };
    let report = ItemReport {
        text: cut(&raw.text, limits.link_bytes).to_string(),
        source: raw.source,
        level: level_of(&findings.signals, &findings.issues, 1),
        host: item.url.host.as_ref().map(|h| h.ascii.clone()),
        host_unicode: item.url.host.as_ref().map(|h| h.unicode.clone()),
        registrable,
        signals: bounded(&findings.signals, limits),
        issues: findings.issues,
        allowed_by_user: domain.is_some_and(|h| lists.user_allows(&h.ascii)),
        clean,
    };
    (report, findings.signals)
}

/// An item that was not analyzed, for `issue`.
fn unchecked(raw: &RawItem, issue: IssueCode, limits: &CheckLimits) -> ItemReport {
    ItemReport {
        text: cut(&raw.text, limits.link_bytes).to_string(),
        source: raw.source,
        level: Level::Unchecked,
        host: None,
        host_unicode: None,
        registrable: None,
        signals: Vec::new(),
        issues: vec![issue],
        allowed_by_user: false,
        clean: match raw.source {
            ItemSource::Link => CleanOutcome::NotCleaned,
            ItemSource::Domain | ItemSource::Email => CleanOutcome::NotApplicable,
        },
    }
}

/// At most `signals_per_item` signals, «Danger» first (otherwise in order), each `part` cut to
/// `part_bytes` on a character boundary.
fn bounded(signals: &[Signal], limits: &CheckLimits) -> Vec<Signal> {
    let mut out = signals.to_vec();
    out.sort_by_key(|s| s.code.severity() != Severity::Danger);
    out.truncate(limits.signals_per_item);
    for s in &mut out {
        s.part = cut(&s.part, limits.part_bytes).to_string();
    }
    out
}

/// The QR's fields, each key once in the order it first appears, with all its values in order.
fn group(fields: Vec<(&'static str, String)>) -> Vec<(&'static str, Vec<String>)> {
    let mut out: Vec<(&'static str, Vec<String>)> = Vec::new();
    for (key, value) in fields {
        match out.iter_mut().find(|(k, _)| *k == key) {
            Some((_, values)) => values.push(value),
            None => out.push((key, vec![value])),
        }
    }
    out
}

#[derive(Serialize)]
struct ReportJson<'a> {
    version: u32,
    level: &'static str,
    complete: bool,
    issues: Vec<&'static str>,
    more: usize,
    qr: Option<QrJson<'a>>,
    signals: Vec<SignalJson<'a>>,
    items: &'a [&'a ItemJson<'a>],
    notes: &'a [&'static str],
}

#[derive(Serialize)]
struct QrJson<'a> {
    kind: &'static str,
    fields: FieldsJson<'a>,
    signals: Vec<SignalJson<'a>>,
    redacted: bool,
}

/// `{"<key>":["…",…]}`, keys in the order of [`QrReport::fields`].
struct FieldsJson<'a>(&'a [(&'static str, Vec<String>)]);

impl Serialize for FieldsJson<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut map = s.serialize_map(Some(self.0.len()))?;
        for (key, values) in self.0 {
            map.serialize_entry(key, values)?;
        }
        map.end()
    }
}

#[derive(Serialize)]
struct ItemJson<'a> {
    text: &'a str,
    source: &'static str,
    level: &'static str,
    host: Option<&'a str>,
    host_unicode: Option<&'a str>,
    registrable: Option<&'a str>,
    signals: Vec<SignalJson<'a>>,
    issues: Vec<&'static str>,
    allowed_by_user: bool,
    clean: CleanJson<'a>,
}

#[derive(Serialize)]
struct SignalJson<'a> {
    code: &'static str,
    severity: &'static str,
    part: &'a str,
}

#[derive(Serialize)]
struct CleanJson<'a> {
    status: &'static str,
    url: Option<&'a str>,
    removed: &'a [String],
}

fn signals_json(signals: &[Signal]) -> Vec<SignalJson<'_>> {
    signals
        .iter()
        .map(|s| SignalJson {
            code: s.code.code(),
            severity: s.code.severity().code(),
            part: &s.part,
        })
        .collect()
}

fn issues_json(issues: &[IssueCode]) -> Vec<&'static str> {
    issues.iter().map(|i| i.code()).collect()
}

impl<'a> From<&'a ItemReport> for ItemJson<'a> {
    fn from(i: &'a ItemReport) -> Self {
        let (url, removed): (Option<&str>, &[String]) = match &i.clean {
            CleanOutcome::Cleaned { url, removed } => (Some(url), removed),
            CleanOutcome::Unchanged | CleanOutcome::NotCleaned | CleanOutcome::NotApplicable => {
                (None, &[])
            }
        };
        ItemJson {
            text: &i.text,
            source: i.source.code(),
            level: i.level.code(),
            host: i.host.as_deref(),
            host_unicode: i.host_unicode.as_deref(),
            registrable: i.registrable.as_deref(),
            signals: signals_json(&i.signals),
            issues: issues_json(&i.issues),
            allowed_by_user: i.allowed_by_user,
            clean: CleanJson {
                status: i.clean.code(),
                url,
                removed,
            },
        }
    }
}

/// The JSON of a report whose fields are not all of one [`CheckReport`] (see
/// [`CheckReport::to_json`]).
struct Parts<'a> {
    level: Level,
    complete: bool,
    issues: &'a [IssueCode],
    more: usize,
    qr: Option<&'a QrReport>,
    signals: &'a [Signal],
    items: &'a [&'a ItemJson<'a>],
    notes: &'a [&'static str],
}

impl Parts<'_> {
    fn json(&self) -> String {
        let report = ReportJson {
            version: REPORT_VERSION,
            level: self.level.code(),
            complete: self.complete,
            issues: issues_json(self.issues),
            more: self.more,
            qr: self.qr.map(|q| QrJson {
                kind: q.kind.code(),
                fields: FieldsJson(&q.fields),
                signals: signals_json(&q.signals),
                redacted: q.redacted,
            }),
            signals: signals_json(self.signals),
            items: self.items,
            notes: self.notes,
        };
        // Only strings, numbers, booleans and string-keyed maps: serialising cannot fail. Were it
        // ever to, the fixed text keeps the result valid and never «complete»; the notes are fixed
        // codes and go with it.
        serde_json::to_string(&report).unwrap_or_else(|_| {
            let notes = serde_json::to_string(self.notes).unwrap_or_else(|_| "[]".to_string());
            format!(
                r#"{{"version":{REPORT_VERSION},"level":"unchecked","complete":false,"issues":["report_too_large"],"more":{},"qr":null,"signals":[],"items":[],"notes":{notes}}}"#,
                self.more.saturating_add(self.items.len())
            )
        })
    }
}

impl CheckReport {
    /// Every address of the text is written plainly (`check::gate`) and there is no doubt: no issue
    /// in [`CheckReport::issues`] nor in any item's.
    #[must_use]
    pub fn complete(&self) -> bool {
        self.complete.get()
    }

    /// The report as compact JSON (`docs/formats.md`, «Comprobador: configuración, informe y
    /// errores»), at most [`MAX_REPORT_BYTES`] bytes. Every string is escaped by `serde_json`, so
    /// the JSON stays valid whatever the untrusted text holds.
    ///
    /// When the whole report would be longer, or has more than 100 items, as many items as fit are
    /// kept, 100 at most: «Danger» items first, then «Caution» ones, then «Unchecked» ones, then
    /// the rest, each group from the start of the text, and written in text order (so the item that
    /// decided the level is kept). The others are added to `more`, the report gets
    /// [`IssueCode::ReportTooLarge`], `complete` is `false`, and a [`Level::NoMatch`] becomes
    /// [`Level::Unchecked`]. Any other level stays: it was decided with every item.
    #[must_use]
    pub fn to_json(&self) -> String {
        let items: Vec<ItemJson<'_>> = self.items.iter().map(ItemJson::from).collect();
        let all: Vec<&ItemJson<'_>> = items.iter().collect();
        let whole = Parts {
            level: self.level,
            complete: self.complete(),
            issues: &self.issues,
            more: self.more,
            qr: self.qr.as_ref(),
            signals: &self.signals,
            items: &all,
            notes: &self.notes,
        }
        .json();
        if items.len() <= MAX_REPORT_CARDS && whole.len() <= MAX_REPORT_BYTES {
            return whole;
        }
        let mut issues = self.issues.clone();
        if !issues.contains(&IssueCode::ReportTooLarge) {
            issues.push(IssueCode::ReportTooLarge);
        }
        let level = match self.level {
            Level::NoMatch | Level::Empty => Level::Unchecked,
            other => other,
        };
        // The kept items, written in text order: `kept` holds indices into `items`.
        let cut_to = |kept: &[usize]| {
            let mut sorted = kept.to_vec();
            sorted.sort_unstable();
            let subset: Vec<&ItemJson<'_>> = sorted.iter().filter_map(|&i| items.get(i)).collect();
            Parts {
                level,
                complete: false,
                issues: &issues,
                more: self.more.saturating_add(items.len() - subset.len()),
                qr: self.qr.as_ref(),
                signals: &self.signals,
                items: &subset,
                notes: &self.notes,
            }
            .json()
        };
        // Which items to keep, in priority order (review M1, N1): «Danger», then «Caution», then
        // «Unchecked», then the rest, so the item that decided the level is never the one
        // dropped; each group in text order.
        let mut order: Vec<usize> = (0..self.items.len()).collect();
        order.sort_by_key(|&i| (rank(self.items[i].level), i));
        // The report with no item, counted with every item in `more` (the most digits it can
        // have), plus each item and its comma while they fit.
        let mut total = cut_to(&[]).len();
        let mut kept = Vec::new();
        for i in order.into_iter().take(MAX_REPORT_CARDS) {
            let len = serde_json::to_string(&items[i]).map_or(usize::MAX, |s| s.len());
            total = total.saturating_add(len).saturating_add(1);
            if total > MAX_REPORT_BYTES {
                break;
            }
            kept.push(i);
        }
        loop {
            let json = cut_to(&kept);
            if json.len() <= MAX_REPORT_BYTES || kept.pop().is_none() {
                return json;
            }
        }
    }
}
