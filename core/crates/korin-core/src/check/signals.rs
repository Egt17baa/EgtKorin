// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
//! The link checker's analyzers (spec 5c §7, «Contrato de analizador»), one per family of
//! signals, and what they return (`docs/formats.md`, «Comprobador: señales y niveles»).
//!
//! An [`Analyzer`] reads one [`CheckedItem`] and the [`CheckLists`] and only **appends** to a
//! [`Findings`]: [`Signal`]s, each with a fixed [`Severity`], and [`IssueCode`]s, the problems
//! that leave the check incomplete. It never reads or changes what another analyzer added, so a
//! new analyzer is added to [`analyzers`] without touching the others. The level is decided apart,
//! by [`level_of`](super::verdict::level_of).
//!
//! **An analyzer that needs a missing list says so.** When the list it would have read for a
//! domain is missing, it appends [`IssueCode::ListMissing`] or [`IssueCode::ListUnreadable`] of
//! that list and adds no signal from it, so a list that failed to load never reads as a list in
//! which nothing matched (a missing `phishing` or `malware` list simply makes
//! `danger().blocking_entry` give `None`).
//!
//! **Never-block only counts for «Danger».** It is the danger context's allowlist and nothing
//! else: the brand, shortener and hosting rules run whatever never-block says. The user's own
//! exceptions never change a signal ([`CheckLists::user_allows`] is a note, spec 5c §11 bis.3).
//!
//! Every list here is read for a **domain** only ([`HostKind::Domain`]): an address has
//! [`SignalCode::IpHost`] and no list lookup, so it needs no list either.

use std::collections::HashMap;
use std::sync::LazyLock;

use super::confusables::skeleton;
use super::data::Brand;
use super::limits::{CheckLimits, MIN_LOOKALIKE_TOKEN_CHARS};
use super::lists::{CheckLists, ListSlot, MissingWhy};
use super::psl::PublicSuffixes;
use super::scripts::is_mixed_script;
use super::url::{DangerousScheme, Host, HostKind, ParsedUrl, Scheme};
use crate::dns::Category;

/// Labels to the left of the registrable domain from which [`SignalCode::ManySubdomains`] is
/// raised (plan 5c, «Límites», «Umbrales»).
pub const MANY_SUBDOMAINS_LABELS: usize = 4;
/// Bytes of [`Host::ascii`] past which [`SignalCode::LongHost`] is raised (plan 5c, «Límites»,
/// «Umbrales»: more than 80).
pub const LONG_HOST_BYTES: usize = 80;

/// How much a signal weighs in the level. Fixed per [`SignalCode`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Severity {
    /// A danger list matched: «Peligro».
    Danger,
    /// A sign of deceit: «Precaución».
    Caution,
}

impl Severity {
    /// The severity's code in the report.
    #[must_use]
    pub fn code(self) -> &'static str {
        match self {
            Severity::Danger => "danger",
            Severity::Caution => "caution",
        }
    }
}

/// What a signal says. Only the two list matches are [`Severity::Danger`]; every other signal is
/// [`Severity::Caution`] (spec 5c §4: only a list says «Peligro»).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SignalCode {
    /// The domain is in the `phishing` list, by the DNS filter's rules.
    ListPhishing,
    /// The domain is in the `malware` list, by the DNS filter's rules.
    ListMalware,
    /// `javascript:`, `data:`, `intent:` or `file:`.
    SchemeDangerous,
    /// A scheme other than `http` and `https` (and not dangerous).
    SchemeUnknown,
    /// `http`, without encryption.
    Http,
    /// An IP address instead of a name.
    IpHost,
    /// An `@` before the host: a fake user in the address.
    Userinfo,
    /// An explicit port that is not the scheme's default one.
    Port,
    /// A label typed as `xn--…`.
    Punycode,
    /// A label that mixes scripts.
    MixedScript,
    /// A brand's token appears in the host only once look-alike letters are folded.
    ConfusableBrand,
    /// A brand's token appears in a host that is not one of its official domains.
    BrandInDomain,
    /// A link shortener: where it leads cannot be seen without opening it.
    Shortener,
    /// A subdomain of a free hosting or dynamic DNS service.
    Hosting,
    /// A host where anyone can publish pages under a path (`sites.google.com`).
    UserContentHost,
    /// Many labels to the left of the registrable domain.
    ManySubdomains,
    /// A very long host.
    LongHost,
    /// QR: an open wifi network (Task 9).
    QrWifiOpen,
    /// QR: a wifi network with WEP (Task 9).
    QrWifiWeak,
    /// QR: an SMS or call to a premium-rate number (Task 9).
    QrPremiumNumber,
    /// The message names a brand of `marcas.json`, and this link does not go to an official
    /// domain of a brand it names (Task 10b; [`crate::check::message`]).
    BrandNamedElsewhere,
    /// The path of a link on a shortener, hosting or user content host is a brand's token, or
    /// written like one (Task 10b; [`crate::check::message`]).
    BrandInPath,
    /// The message asks one of four closed asks (health card, delivery, account, money) and this
    /// link does not go to an official domain of a brand it names (Task 10b commit 3;
    /// [`crate::check::message`]).
    AsksAction,
}

impl SignalCode {
    /// Every code, in declaration order.
    pub const ALL: [SignalCode; 23] = [
        SignalCode::ListPhishing,
        SignalCode::ListMalware,
        SignalCode::SchemeDangerous,
        SignalCode::SchemeUnknown,
        SignalCode::Http,
        SignalCode::IpHost,
        SignalCode::Userinfo,
        SignalCode::Port,
        SignalCode::Punycode,
        SignalCode::MixedScript,
        SignalCode::ConfusableBrand,
        SignalCode::BrandInDomain,
        SignalCode::Shortener,
        SignalCode::Hosting,
        SignalCode::UserContentHost,
        SignalCode::ManySubdomains,
        SignalCode::LongHost,
        SignalCode::QrWifiOpen,
        SignalCode::QrWifiWeak,
        SignalCode::QrPremiumNumber,
        SignalCode::BrandNamedElsewhere,
        SignalCode::BrandInPath,
        SignalCode::AsksAction,
    ];

    /// The signal's code in the report, in snake case.
    #[must_use]
    pub fn code(self) -> &'static str {
        match self {
            SignalCode::ListPhishing => "list_phishing",
            SignalCode::ListMalware => "list_malware",
            SignalCode::SchemeDangerous => "scheme_dangerous",
            SignalCode::SchemeUnknown => "scheme_unknown",
            SignalCode::Http => "http",
            SignalCode::IpHost => "ip_host",
            SignalCode::Userinfo => "userinfo",
            SignalCode::Port => "port",
            SignalCode::Punycode => "punycode",
            SignalCode::MixedScript => "mixed_script",
            SignalCode::ConfusableBrand => "confusable_brand",
            SignalCode::BrandInDomain => "brand_in_domain",
            SignalCode::Shortener => "shortener",
            SignalCode::Hosting => "hosting",
            SignalCode::UserContentHost => "user_content_host",
            SignalCode::ManySubdomains => "many_subdomains",
            SignalCode::LongHost => "long_host",
            SignalCode::QrWifiOpen => "qr_wifi_open",
            SignalCode::QrWifiWeak => "qr_wifi_weak",
            SignalCode::QrPremiumNumber => "qr_premium_number",
            SignalCode::BrandNamedElsewhere => "brand_named_elsewhere",
            SignalCode::BrandInPath => "brand_in_path",
            SignalCode::AsksAction => "asks_action",
        }
    }

    /// The signal's fixed severity.
    #[must_use]
    pub fn severity(self) -> Severity {
        match self {
            SignalCode::ListPhishing | SignalCode::ListMalware => Severity::Danger,
            SignalCode::SchemeDangerous
            | SignalCode::SchemeUnknown
            | SignalCode::Http
            | SignalCode::IpHost
            | SignalCode::Userinfo
            | SignalCode::Port
            | SignalCode::Punycode
            | SignalCode::MixedScript
            | SignalCode::ConfusableBrand
            | SignalCode::BrandInDomain
            | SignalCode::Shortener
            | SignalCode::Hosting
            | SignalCode::UserContentHost
            | SignalCode::ManySubdomains
            | SignalCode::LongHost
            | SignalCode::QrWifiOpen
            | SignalCode::QrWifiWeak
            | SignalCode::QrPremiumNumber
            | SignalCode::BrandNamedElsewhere
            | SignalCode::BrandInPath
            | SignalCode::AsksAction => Severity::Caution,
        }
    }
}

/// One signal: what it says and the fragment it is about.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Signal {
    /// What the signal says.
    pub code: SignalCode,
    /// The fragment it is about (a host, a label, a scheme, a port), at most
    /// [`CheckLimits::part_bytes`] bytes of the default limits.
    pub part: String,
}

impl Signal {
    /// A signal about `part`, cut on a character boundary to the default
    /// [`CheckLimits::part_bytes`] (the caller of a check with smaller limits cuts it again).
    #[must_use]
    pub fn new(code: SignalCode, part: &str) -> Signal {
        Signal {
            code,
            part: cut(part, CheckLimits::default().part_bytes).to_string(),
        }
    }
}

/// The longest prefix of `s` of at most `max` bytes that ends on a character boundary.
pub(crate) fn cut(s: &str, max: usize) -> &str {
    let mut end = s.len().min(max);
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    s.get(..end).unwrap_or_default()
}

/// A problem that leaves a check, or one item of it, incomplete.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IssueCode {
    /// The list was not given.
    ListMissing(ListSlot),
    /// The list was given but could not be read or does not validate.
    ListUnreadable(ListSlot),
    /// More links or domains than the limit: only the first ones were checked.
    TooManyItems,
    /// A link longer than the limit.
    LinkTooLong,
    /// A host the URL Standard accepts that is not a DNS name.
    BadHost,
    /// A link a browser would not open.
    Unparsable,
    /// The check ran out of time.
    TimeLimit,
    /// Bare domains in the text were not searched (no PSL).
    BareDomainsNotSearched,
    /// QR: a wifi password, never shown, holds a link, a domain or an e-mail address (Task 9).
    WifiPasswordHoldsAddress,
    /// The text is longer than [`CheckLimits::text_bytes`]: nothing in it was read (Task 10; the
    /// JNI layer refuses such a text before it reaches the check).
    TextTooLong,
    /// The report would be longer than [`MAX_REPORT_BYTES`](super::run::MAX_REPORT_BYTES), or have
    /// more than 100 items: some were left out of it, the least serious ones first, and counted in
    /// `more` (Task 10).
    ReportTooLarge,
}

impl IssueCode {
    /// Every issue, each slot's two list issues in [`ListSlot::ALL`] order first.
    #[must_use]
    pub fn all() -> Vec<IssueCode> {
        // One list makes both the exhaustive match and the array (review M3): a new variant does
        // not compile until it is named here, and once named it is in `all()`.
        macro_rules! every_fixed {
            ($($v:ident),* $(,)?) => {{
                let _exhaustive = |issue: IssueCode| match issue {
                    IssueCode::ListMissing(_) | IssueCode::ListUnreadable(_) $(| IssueCode::$v)* => (),
                };
                [$(IssueCode::$v),*]
            }};
        }
        let fixed = every_fixed![
            TooManyItems,
            LinkTooLong,
            BadHost,
            Unparsable,
            TimeLimit,
            BareDomainsNotSearched,
            WifiPasswordHoldsAddress,
            TextTooLong,
            ReportTooLarge,
        ];
        ListSlot::ALL
            .iter()
            .flat_map(|&s| [IssueCode::ListMissing(s), IssueCode::ListUnreadable(s)])
            .chain(fixed)
            .collect()
    }

    /// The issue for a list that is missing for `why`; `None` for a list absent by the manifest
    /// (plan 5c Task FP-7): that is a note of the report, never an issue.
    #[must_use]
    pub fn missing(slot: ListSlot, why: MissingWhy) -> Option<IssueCode> {
        match why {
            MissingWhy::NotGiven => Some(IssueCode::ListMissing(slot)),
            MissingWhy::Unreadable => Some(IssueCode::ListUnreadable(slot)),
            MissingWhy::AbsentByManifest => None,
        }
    }

    /// The issue's code in the report: `list_missing:<slot>`, `list_unreadable:<slot>` (with the
    /// slot's [`ListSlot::code`]) or a fixed snake case name.
    #[must_use]
    pub fn code(self) -> &'static str {
        match self {
            IssueCode::ListMissing(slot) => match slot {
                ListSlot::Phishing => "list_missing:phishing",
                ListSlot::Malware => "list_missing:malware",
                ListSlot::Shorteners => "list_missing:shorteners",
                ListSlot::Hosting => "list_missing:hosting",
                ListSlot::Psl => "list_missing:psl",
                ListSlot::Brands => "list_missing:brands",
                ListSlot::Params => "list_missing:params",
            },
            IssueCode::ListUnreadable(slot) => match slot {
                ListSlot::Phishing => "list_unreadable:phishing",
                ListSlot::Malware => "list_unreadable:malware",
                ListSlot::Shorteners => "list_unreadable:shorteners",
                ListSlot::Hosting => "list_unreadable:hosting",
                ListSlot::Psl => "list_unreadable:psl",
                ListSlot::Brands => "list_unreadable:brands",
                ListSlot::Params => "list_unreadable:params",
            },
            IssueCode::TooManyItems => "too_many_items",
            IssueCode::LinkTooLong => "link_too_long",
            IssueCode::BadHost => "bad_host",
            IssueCode::Unparsable => "unparsable",
            IssueCode::TimeLimit => "time_limit",
            IssueCode::BareDomainsNotSearched => "bare_domains_not_searched",
            IssueCode::WifiPasswordHoldsAddress => "wifi_password_holds_address",
            IssueCode::TextTooLong => "text_too_long",
            IssueCode::ReportTooLarge => "report_too_large",
        }
    }
}

/// What the analyzers found for one item, in the order they added it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Findings {
    /// The signals.
    pub signals: Vec<Signal>,
    /// The problems.
    pub issues: Vec<IssueCode>,
}

impl Findings {
    /// Appends a signal about `part`.
    pub fn signal(&mut self, code: SignalCode, part: &str) {
        self.signals.push(Signal::new(code, part));
    }

    /// Appends `issue` unless it is already there (two analyzers may need the same list).
    pub fn issue(&mut self, issue: IssueCode) {
        if !self.issues.contains(&issue) {
            self.issues.push(issue);
        }
    }

    /// Appends the issue for `slot` if `lists` has no such list, and says whether it has none. A
    /// list absent by the manifest has none and appends nothing (its note is the report's).
    pub fn missing(&mut self, lists: &CheckLists, slot: ListSlot) -> bool {
        match lists.missing_why(slot) {
            Some(why) => {
                if let Some(issue) = IssueCode::missing(slot, why) {
                    self.issue(issue);
                }
                true
            }
            None => false,
        }
    }
}

/// One link to analyze: the parsed URL and its registrable domain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckedItem {
    /// The link.
    pub url: ParsedUrl,
    /// The part of the host shown highlighted, «where the link really leads»:
    /// - for a domain, [`PublicSuffixes::registrable`](super::psl::PublicSuffixes::registrable),
    ///   `None` if the host is itself a public suffix; without a PSL, the whole host (and the
    ///   analyzers report the missing PSL);
    /// - for an address, the address;
    /// - `None` for a link without a host.
    pub registrable: Option<String>,
}

impl CheckedItem {
    /// The item for `url`, with its registrable domain from `lists`' PSL.
    #[must_use]
    pub fn new(url: ParsedUrl, lists: &CheckLists) -> CheckedItem {
        let registrable = url.host.as_ref().and_then(|host| match host.kind {
            HostKind::Domain => match lists.psl() {
                Some(psl) => psl.registrable(&host.ascii).map(str::to_string),
                None => Some(host.ascii.clone()),
            },
            HostKind::Ipv4(_) | HostKind::Ipv6(_) => Some(host.ascii.clone()),
        });
        CheckedItem { url, registrable }
    }

    /// The host, if it is a domain.
    #[must_use]
    pub fn domain(&self) -> Option<&Host> {
        self.url
            .host
            .as_ref()
            .filter(|h| matches!(h.kind, HostKind::Domain))
    }
}

/// One family of signals (spec 5c §7). See the module documentation for the contract.
pub trait Analyzer: Send + Sync {
    /// A stable, unique name, in snake case.
    fn id(&self) -> &'static str;

    /// Appends to `out` what this analyzer finds in `item`. Never reads or changes what is
    /// already in `out`, except to skip an issue that is already there ([`Findings::issue`]).
    fn analyze(&self, item: &CheckedItem, lists: &CheckLists, out: &mut Findings);
}

static ANALYZERS: [&dyn Analyzer; 7] = [
    &ListsAnalyzer,
    &SchemeAnalyzer,
    &AddressAnalyzer,
    &LettersAnalyzer,
    &BrandAnalyzer,
    &ShortenerAnalyzer,
    &HostingAnalyzer,
];

/// The built-in analyzers, in the order they run: `lists`, `scheme`, `address`, `letters`,
/// `brand`, `shortener`, `hosting`.
#[must_use]
pub fn analyzers() -> &'static [&'static dyn Analyzer] {
    &ANALYZERS
}

/// Runs the built-in [`analyzers`] on `item`.
#[must_use]
pub fn analyze(item: &CheckedItem, lists: &CheckLists) -> Findings {
    analyze_with(analyzers(), item, lists)
}

/// Runs `analyzers`, in order, on `item`.
#[must_use]
pub fn analyze_with(
    analyzers: &[&dyn Analyzer],
    item: &CheckedItem,
    lists: &CheckLists,
) -> Findings {
    let mut out = Findings::default();
    for analyzer in analyzers {
        analyzer.analyze(item, lists, &mut out);
    }
    out
}

/// `danger`: the `phishing` and `malware` lists, by the DNS filter's own rules
/// ([`DnsEngine::blocking_entries`](crate::dns::DnsEngine::blocking_entries), never-block
/// included), one signal per list that blocks the domain. A missing list is an issue (review M1 of
/// Task 6: without it `blocking_entry` gives `None`, which is not «no match»).
struct ListsAnalyzer;

impl Analyzer for ListsAnalyzer {
    fn id(&self) -> &'static str {
        "lists"
    }

    fn analyze(&self, item: &CheckedItem, lists: &CheckLists, out: &mut Findings) {
        let Some(host) = item.domain() else {
            return;
        };
        out.signals
            .extend(list_signals(&host.ascii, &host.unicode, lists));
        out.missing(lists, ListSlot::Phishing);
        out.missing(lists, ListSlot::Malware);
    }
}

/// The danger lists that block `name`, shown as `part`: each at most once, in priority order
/// (malware, phishing).
pub(crate) fn list_signals(name: &str, part: &str, lists: &CheckLists) -> Vec<Signal> {
    lists
        .danger()
        .blocking_entries(name)
        .filter_map(|(cat, _)| match cat {
            Category::Malware => Some(SignalCode::ListMalware),
            Category::Phishing => Some(SignalCode::ListPhishing),
            // The danger context has no other list.
            Category::Trackers | Category::Ads => None,
        })
        .map(|code| Signal::new(code, part))
        .collect()
}

/// The scheme: dangerous, unknown (any other than `http` and `https`, `ftp`, `ws` and `wss`
/// included) or `http`. The part is the scheme.
struct SchemeAnalyzer;

impl Analyzer for SchemeAnalyzer {
    fn id(&self) -> &'static str {
        "scheme"
    }

    fn analyze(&self, item: &CheckedItem, _lists: &CheckLists, out: &mut Findings) {
        match &item.url.scheme {
            Scheme::Https => {}
            Scheme::Http => out.signal(SignalCode::Http, "http"),
            Scheme::Dangerous(d) => out.signal(SignalCode::SchemeDangerous, dangerous_name(*d)),
            Scheme::Other(name) => out.signal(SignalCode::SchemeUnknown, name),
        }
    }
}

/// The scheme's name, as written in a link (lowercase, without its `:`).
fn dangerous_name(scheme: DangerousScheme) -> &'static str {
    match scheme {
        DangerousScheme::Javascript => "javascript",
        DangerousScheme::Data => "data",
        DangerousScheme::Intent => "intent",
        DangerousScheme::File => "file",
    }
}

/// The address: an IP, userinfo, a port, a long host, many subdomains. Many subdomains needs the
/// PSL; without it the registrable is the whole host, so the analyzer reports the missing PSL.
struct AddressAnalyzer;

impl Analyzer for AddressAnalyzer {
    fn id(&self) -> &'static str {
        "address"
    }

    fn analyze(&self, item: &CheckedItem, lists: &CheckLists, out: &mut Findings) {
        let Some(host) = &item.url.host else {
            return;
        };
        if matches!(host.kind, HostKind::Ipv4(_) | HostKind::Ipv6(_)) {
            out.signal(SignalCode::IpHost, &host.ascii);
        }
        if item.url.userinfo {
            out.signal(SignalCode::Userinfo, &host.unicode);
        }
        if let Some(port) = item.url.port {
            out.signal(SignalCode::Port, &port.to_string());
        }
        if host.ascii.len() > LONG_HOST_BYTES {
            out.signal(SignalCode::LongHost, &host.ascii);
        }
        // With the PSL, a domain without a registrable is itself a public suffix: nothing is to
        // the left of a registrable domain.
        if matches!(host.kind, HostKind::Domain)
            && !out.missing(lists, ListSlot::Psl)
            && let Some(registrable) = &item.registrable
            && label_count(&host.ascii).saturating_sub(label_count(registrable))
                >= MANY_SUBDOMAINS_LABELS
        {
            out.signal(SignalCode::ManySubdomains, &host.unicode);
        }
    }
}

fn label_count(name: &str) -> usize {
    name.split('.').count()
}

/// The letters: punycode typed as such ([`Host::typed_xn`], part the ASCII host) and each label
/// that mixes scripts ([`is_mixed_script`] on the label as shown, one signal per label).
struct LettersAnalyzer;

impl Analyzer for LettersAnalyzer {
    fn id(&self) -> &'static str {
        "letters"
    }

    fn analyze(&self, item: &CheckedItem, _lists: &CheckLists, out: &mut Findings) {
        let Some(host) = item.domain() else {
            return;
        };
        if host.typed_xn {
            out.signal(SignalCode::Punycode, &host.ascii);
        }
        for label in host.unicode.split('.') {
            if is_mixed_script(label) {
                out.signal(SignalCode::MixedScript, label);
            }
        }
    }
}

/// The brands of `marcas.json` (§63.5.6). For each brand whose official domains and homonyms
/// (director §100.3) neither are the host nor have it under them:
/// - [`SignalCode::BrandInDomain`] if a token is a whole label of the host as shown
///   ([`Host::unicode`], so never a part of an `xn--` form), or a part of one between hyphens; or
///   if a token that is a name of the brand, of at least [`MIN_JOINED_TOKEN_CHARS`] or one of
///   [`SHORT_JOINED_TOKENS`], is at one end of such a part and the rest is only words of a closed
///   list ([`joined_brands`]);
/// - otherwise [`SignalCode::ConfusableBrand`] if the [`skeleton`] of a token of at least
///   [`MIN_LOOKALIKE_TOKEN_CHARS`] characters is, with the same boundary, the skeleton of a label
///   as shown. A 3-character token is never a look-alike (director §100.2).
///
/// With the PSL, only the labels of the registrable domain and its subdomains are compared, never
/// those of the public suffix ([`brand_labels`]). At most one signal per brand; the part is the
/// label. A homonym silences only its own brand's
/// host signals: it is never official ([`is_official`]). An official domain or a homonym the PSL
/// calls a public suffix (`co.uk`) is ignored, so it never silences a whole suffix (review M2 of
/// Task 6); without the PSL that cannot be told, so the missing PSL is reported.
struct BrandAnalyzer;

/// Every part of a label that a token may be (§63.5.6): the label itself, or a part of it between
/// hyphens (the label split on `-`, which gives the label itself when it has none). Each part maps
/// to the leftmost label it comes from, the signal's part.
fn boundary_parts<'a, P>(labels: impl Iterator<Item = (&'a str, P)>) -> HashMap<String, &'a str>
where
    P: AsRef<str>,
{
    let mut parts = HashMap::new();
    for (label, text) in labels {
        for part in text.as_ref().split('-') {
            parts.entry(part.to_string()).or_insert(label);
        }
    }
    parts
}

/// The words that may be joined to a token, for [`joined_brands`]: a closed list, compiled into the
/// engine. The words that many sites of other people join to a token are not here; a few of these are
/// used by some, and those names are left out one by one ([`NOT_JOINED_PARTS`]).
const JOINED_WORDS: &[&str] = &[
    "acceso",
    "accesos",
    "account",
    "activacion",
    "activar",
    "actualiza",
    "actualizar",
    "aduana",
    "aduanas",
    "atencion",
    "aviso",
    "avisos",
    "bloqueo",
    "clave",
    "claves",
    "cliente",
    "clientes",
    "confirma",
    "confirmar",
    "cuenta",
    "cuentas",
    "datos",
    "denuncia",
    "denuncias",
    "desbloqueo",
    "devolucion",
    "devoluciones",
    "entrega",
    "entregas",
    "envio",
    "envios",
    "factura",
    "facturas",
    "identidad",
    "incidencia",
    "incidencias",
    "multa",
    "multas",
    "notificacion",
    "notificaciones",
    "oficial",
    "pagar",
    "pago",
    "pagos",
    "paquete",
    "paquetes",
    "particulares",
    "reactivar",
    "recibo",
    "recibos",
    "reembolso",
    "reembolsos",
    "renovacion",
    "renovar",
    "renueva",
    "sancion",
    "sanciones",
    "secure",
    "sede",
    "seguimiento",
    "segura",
    "seguridad",
    "seguro",
    "soporte",
    "support",
    "tarjeta",
    "tarjetas",
    "tasas",
    "tramite",
    "tramites",
    "valida",
    "validacion",
    "validar",
    "verifica",
    "verificacion",
    "verificar",
    "verify",
];

/// A shorter token is read joined to a word only if it is one of [`SHORT_JOINED_TOKENS`]: too many
/// other names hold it.
const MIN_JOINED_TOKEN_CHARS: usize = 6;

/// The shorter tokens that are read joined to a word: the names they make with [`JOINED_WORDS`]
/// were looked for one by one.
const SHORT_JOINED_TOKENS: &[&str] = &["bbva", "bizum", "seur"];

/// Tokens that are never read joined to a word: as ordinary words, places and surnames, or in names
/// of many kinds, they are at an end of names that have nothing to do with the brand.
const NOT_JOINED_TOKENS: &[&str] = &[
    "amazon",
    "bookingcom",
    "cajamar",
    "cajarural",
    "google",
    "guardiacivil",
    "lacaixa",
    "mediolanum",
    "myinvestor",
    "openbank",
    "orange",
    "policianacional",
    "sabadell",
    "seguridadsocial",
    "selfbank",
    "sergas",
    "sermas",
    "telefonica",
    "telegram",
    "tiktok",
    "twitter",
    "vodafone",
];

/// Parts that say nothing although they join a token to a word: names that somebody has already,
/// who may be the brand itself, with a site or without one.
const NOT_JOINED_PARTS: &[&str] = &[
    "abancacuenta",
    "abancaparticulares",
    "abancatarjetas",
    "accesoswhatsapp",
    "accountpaypal",
    "aduanascorreos",
    "airbnbsupport",
    "cetelemclientes",
    "clientesantander",
    "clientescofidis",
    "clientesnaturgy",
    "cuentaabanca",
    "cuentahotmail",
    "cuentasabanca",
    "dropboxsupport",
    "enviosdhlexpress",
    "facebookaccount",
    "facturawhatsapp",
    "hotmailaccount",
    "hotmailsupport",
    "hotmailverify",
    "icloudsecure",
    "instagramaccount",
    "instagramsupport",
    "instagramverify",
    "linkedinsupport",
    "masmovilseguridad",
    "microsoftaccount",
    "microsoftsecure",
    "microsoftsupport",
    "microsoftverify",
    "naturgyclientes",
    "office365support",
    "particularesabanca",
    "paypalaccount",
    "paypalsecure",
    "paypalsupport",
    "paypalverify",
    "renuevamovistar",
    "repsolfacturas",
    "santandercuenta",
    "securefacebook",
    "securehotmail",
    "securemicrosoft",
    "securepaypal",
    "seguridadsantander",
    "seguroabanca",
    "soportemicrosoft",
    "supportfacebook",
    "supportinstagram",
    "supportlinkedin",
    "supportmicrosoft",
    "tarjetasabanca",
    "verificawhatsapp",
    "verifyhotmail",
    "verifyinstagram",
    "verifypaypal",
    "whatsappaccount",
    "whatsappenvios",
    "whatsappsecure",
    "whatsappsupport",
    "whatsappverify",
];

/// The splits of `part` in two where one side is only [`JOINED_WORDS`], one or more, each with any
/// ASCII digits after it (`pago`, `pagoseguro24`): the other side of each split, not empty.
fn beside_words(part: &str) -> Vec<&str> {
    let bytes = part.as_bytes();
    let n = bytes.len();
    let digit = |i: usize| bytes.get(i).is_some_and(u8::is_ascii_digit);
    let words = || JOINED_WORDS.iter().map(|w| w.as_bytes());
    // `starts[i]`: `part[i..]` is words. `after[i]`: it is what may follow a word (nothing,
    // digits, more words).
    let (mut starts, mut after) = (vec![false; n + 1], vec![false; n + 1]);
    after[n] = true;
    for i in (0..n).rev() {
        starts[i] = words().any(|w| bytes[i..].starts_with(w) && after[i + w.len()]);
        after[i] = starts[i] || (digit(i) && after[i + 1]);
    }
    // `ends[i]`: `part[..i]` is words.
    let mut ends = vec![false; n + 1];
    for i in 1..=n {
        ends[i] = (digit(i - 1) && ends[i - 1])
            || words().any(|w| bytes[..i].ends_with(w) && (i == w.len() || ends[i - w.len()]));
    }
    (1..n)
        .flat_map(|i| {
            let before = starts[i].then(|| part.get(..i)).flatten();
            let rest = ends[i].then(|| part.get(i..)).flatten();
            [before, rest]
        })
        .flatten()
        .collect()
}

/// What each part of a label ([`boundary_parts`]) has at one end when the rest of it is only
/// [`JOINED_WORDS`], if it may be a token joined to a word ([`MIN_JOINED_TOKEN_CHARS`],
/// [`SHORT_JOINED_TOKENS`], [`NOT_JOINED_TOKENS`], [`NOT_JOINED_PARTS`]); mapped to the leftmost
/// label it comes from.
fn joined_brands<'a>(labels: &[&'a str]) -> HashMap<&'a str, &'a str> {
    let mut found = HashMap::new();
    for &label in labels {
        for part in label.split('-').filter(|p| !NOT_JOINED_PARTS.contains(p)) {
            for rest in beside_words(part) {
                let long = rest.len() >= MIN_JOINED_TOKEN_CHARS;
                if (long || SHORT_JOINED_TOKENS.contains(&rest))
                    && !NOT_JOINED_TOKENS.contains(&rest)
                {
                    found.entry(rest).or_insert(label);
                }
            }
        }
    }
    found
}

/// The skeleton of every ASCII character, from [`skeleton`].
static ASCII_SKELETONS: LazyLock<Vec<String>> = LazyLock::new(|| {
    (0u8..0x80)
        .map(|b| skeleton(char::from(b).encode_utf8(&mut [0; 4])))
        .collect()
});

/// [`skeleton`] of a token. [`skeleton`] maps each character on its own, so the skeleton of an
/// ASCII token is the skeletons of its characters joined, read from a table instead of the whole
/// confusables table per token: up to 500 brands × 32 tokens per link.
pub(crate) fn token_skeleton(token: &str) -> String {
    let table = &*ASCII_SKELETONS;
    let mut out = String::with_capacity(token.len());
    for b in token.bytes() {
        match table.get(usize::from(b)) {
            Some(s) if b.is_ascii() => out.push_str(s),
            // Not ASCII (a validated token never is): the whole function.
            _ => return skeleton(token),
        }
    }
    out
}

/// `host` is `domain` or a subdomain of it.
fn under(host: &str, domain: &str) -> bool {
    host.strip_suffix(domain)
        .is_some_and(|rest| rest.is_empty() || rest.ends_with('.'))
}

/// `host` (ASCII) is one of `domains` or under one, ignoring a domain the PSL calls a public
/// suffix.
fn under_any(host: &str, domains: &[String], psl: Option<&PublicSuffixes>) -> bool {
    domains
        .iter()
        .any(|d| !psl.is_some_and(|p| p.is_known_suffix(d)) && under(host, d))
}

/// `host` (ASCII) is official for `brand`: one of its [`Brand::domains`] or under one (never a
/// public suffix). Its [`Brand::homonyms`] never count (director §100.3).
pub(crate) fn is_official(brand: &Brand, host: &str, psl: Option<&PublicSuffixes>) -> bool {
    under_any(host, &brand.domains, psl)
}

/// `host` (ASCII) is one of `brand`'s [`Brand::homonyms`] or under one (never a public suffix):
/// that brand gives no host signal there, and nothing else follows from it.
pub(crate) fn is_homonym(brand: &Brand, host: &str, psl: Option<&PublicSuffixes>) -> bool {
    under_any(host, &brand.homonyms, psl)
}

/// The labels of `host` as shown that a brand token is compared with: with the PSL, those of the
/// registrable domain and its subdomains, never the labels that form the public suffix (a token
/// equal to an open TLD would mark the whole TLD: review m5 of the reader change). Without the
/// PSL, or when it gives no registrable domain for another reason (a one-label name the list
/// does not know), every label: a missing or silent list never gives a cleaner result. A host the
/// loaded list names as a suffix by one of its rules has no label to compare (review m-3: nobody
/// registers a suffix).
fn brand_labels<'h>(host: &'h Host, psl: Option<&PublicSuffixes>) -> Vec<&'h str> {
    let mut labels: Vec<&str> = host.unicode.split('.').collect();
    if psl.is_some_and(|p| p.is_known_suffix(&host.ascii)) {
        return Vec::new();
    }
    if let Some(registrable) = psl.and_then(|p| p.registrable(&host.ascii)) {
        // The registrable domain is the suffix and one label more; the unicode form has the same
        // labels as the ASCII one, one by one.
        let suffix_labels = registrable.split('.').count() - 1;
        labels.truncate(labels.len().saturating_sub(suffix_labels));
    }
    labels
}

impl Analyzer for BrandAnalyzer {
    fn id(&self) -> &'static str {
        "brand"
    }

    fn analyze(&self, item: &CheckedItem, lists: &CheckLists, out: &mut Findings) {
        let Some(host) = item.domain() else {
            return;
        };
        out.missing(lists, ListSlot::Psl);
        if out.missing(lists, ListSlot::Brands) {
            return;
        }
        let (Some(brands), Some(names)) = (lists.brands(), lists.brand_names()) else {
            return;
        };
        let psl = lists.psl();
        // The labels as shown, never the ASCII form: punycode puts a label's ASCII letters before
        // its last `-`, so `xn--ejemplo-4za` (`eñjemplo`) has a part `ejemplo` that is not in the
        // name (review N1). An ASCII label is the same in both forms.
        let labels = brand_labels(host, psl);
        let plain = boundary_parts(labels.iter().map(|&l| (l, l)));
        let joined = joined_brands(&labels);
        // The skeletons of the labels as shown; computed only if a brand needs them.
        let mut look_alikes: Option<HashMap<String, &str>> = None;
        for (index, brand) in brands.iter().enumerate() {
            if is_official(brand, &host.ascii, psl) || is_homonym(brand, &host.ascii, psl) {
                continue;
            }
            let whole = brand.tokens.iter().find_map(|t| plain.get(t.as_str()));
            let label = whole.or_else(|| {
                names
                    .named_tokens(index)
                    .iter()
                    .find_map(|t| joined.get(t.as_str()))
            });
            if let Some(label) = label {
                out.signal(SignalCode::BrandInDomain, label);
                continue;
            }
            let shown = look_alikes
                .get_or_insert_with(|| boundary_parts(labels.iter().map(|&l| (l, skeleton(l)))));
            if let Some(label) = brand
                .tokens
                .iter()
                .filter(|t| t.len() >= MIN_LOOKALIKE_TOKEN_CHARS)
                .find_map(|t| shown.get(&token_skeleton(t)))
            {
                out.signal(SignalCode::ConfusableBrand, label);
            }
        }
    }
}

/// The shortener list, by [`DomainSet::matches_normalized`](crate::filter::DomainSet::matches_normalized):
/// an exact entry is that name, a suffix entry also its subdomains.
struct ShortenerAnalyzer;

impl Analyzer for ShortenerAnalyzer {
    fn id(&self) -> &'static str {
        "shortener"
    }

    fn analyze(&self, item: &CheckedItem, lists: &CheckLists, out: &mut Findings) {
        let Some(host) = item.domain() else {
            return;
        };
        if out.missing(lists, ListSlot::Shorteners) {
            return;
        }
        if lists
            .shorteners()
            .is_some_and(|s| s.matches_normalized(&host.ascii).is_some())
        {
            out.signal(SignalCode::Shortener, &host.unicode);
        }
    }
}

/// The hosting list: [`SignalCode::Hosting`] for a subdomain of an entry
/// ([`DomainSet::matches_proper_parent`](crate::filter::DomainSet::matches_proper_parent): never
/// the entry itself), [`SignalCode::UserContentHost`] for a host that is itself an exact entry
/// ([`DomainSet::matches_exact_entry`](crate::filter::DomainSet::matches_exact_entry), the exact
/// user-content sites of Task 14; §63.5.1, R-128). Both run under a never-block name.
struct HostingAnalyzer;

impl Analyzer for HostingAnalyzer {
    fn id(&self) -> &'static str {
        "hosting"
    }

    fn analyze(&self, item: &CheckedItem, lists: &CheckLists, out: &mut Findings) {
        let Some(host) = item.domain() else {
            return;
        };
        if out.missing(lists, ListSlot::Hosting) {
            return;
        }
        let Some(hosting) = lists.hosting() else {
            return;
        };
        if hosting.matches_proper_parent(&host.ascii).is_some() {
            out.signal(SignalCode::Hosting, &host.unicode);
        }
        if hosting.matches_exact_entry(&host.ascii) {
            out.signal(SignalCode::UserContentHost, &host.unicode);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{IssueCode, ListSlot, skeleton, token_skeleton};

    /// Review M3: `IssueCode::all()` holds every variant, and each list variant for every slot.
    /// `kind` is exhaustive, so a new variant needs an arm here; `KINDS` is the number of arms.
    #[test]
    fn issue_code_all_misses_no_variant() {
        fn kind(issue: IssueCode) -> usize {
            match issue {
                IssueCode::ListMissing(_) => 0,
                IssueCode::ListUnreadable(_) => 1,
                IssueCode::TooManyItems => 2,
                IssueCode::LinkTooLong => 3,
                IssueCode::BadHost => 4,
                IssueCode::Unparsable => 5,
                IssueCode::TimeLimit => 6,
                IssueCode::BareDomainsNotSearched => 7,
                IssueCode::WifiPasswordHoldsAddress => 8,
                IssueCode::TextTooLong => 9,
                IssueCode::ReportTooLarge => 10,
            }
        }
        const KINDS: usize = 11;
        let all = IssueCode::all();
        let mut seen = [0usize; KINDS];
        for &issue in &all {
            seen[kind(issue)] += 1;
        }
        let slots = ListSlot::ALL.len();
        assert_eq!(seen[0], slots, "ListMissing for every slot");
        assert_eq!(seen[1], slots, "ListUnreadable for every slot");
        assert!(
            seen[2..].iter().all(|&n| n == 1),
            "every fixed issue once: {seen:?}"
        );
        assert_eq!(all.len(), 2 * slots + KINDS - 2);
    }

    /// The table gives what the whole function gives, for every character a token may have and
    /// for the rest of ASCII.
    #[test]
    fn token_skeleton_is_the_skeleton() {
        for b in 0u8..0x80 {
            let one = char::from(b).to_string();
            assert_eq!(token_skeleton(&one), skeleton(&one), "{b:#x}");
        }
        for token in ["ejemplo", "amazon", "correos", "b4nc0", "m1m1", "0000"] {
            assert_eq!(token_skeleton(token), skeleton(token), "{token}");
        }
        assert_eq!(token_skeleton("rnarca"), token_skeleton("marca"));
        // Not ASCII: the whole function.
        assert_eq!(token_skeleton("\u{435}jemplo"), skeleton("\u{435}jemplo"));
    }
}
