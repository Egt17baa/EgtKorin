// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
//! False-positive control of `korin lists build` (plan 5c, Tasks FP-1 and FP-2; decisions-7 §64.6,
//! §65.2, §65.4, §66.2, §69.2, §100.8): the rules that take out of the danger lists (`phishing`, `malware`) and of group (c)
//! (`ads`, `trackers`, `shorteners`) the entries of upstream sources that would touch legitimate
//! sites. Precision comes before coverage: a removed entry gives nothing (no alarm and no
//! «Caution»). The rules and their order are specified in `docs/formats.md`, «Control de falsos
//! positivos».
//!
//! Every reader here fails closed: a file of the control that cannot be read whole is an error,
//! so the build publishes nothing rather than skip a rule.

use korin_core::check::{HostKind, PublicSuffixes, parse_brands, parse_host};
use korin_core::domain::normalize;
use korin_core::filter::{MatchKind, www_pair};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

/// One entry of a source, already normalised (ASCII, lowercase, no final dot).
pub type Entry = (String, MatchKind);

/// The rule of the danger lists that removes an entry. The first rule that matches is the one
/// reported ([`FpRule::label`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum FpRule {
    /// «1»: a public suffix, or the apex of a `hosting` platform or of the tenancy file, or a
    /// suffix entry that is a parent of one or of an exact user-content host.
    SuffixOrPlatform,
    /// «1b»: an IP address (addresses are reassigned).
    IpLiteral,
    /// «2»: an exact user-content host (`data/alojamientos-exactos.txt`).
    ExactUserContent,
    /// «3»: a name of the chain is protected (never-block or an official brand domain), or a
    /// suffix entry is a parent of a protected name.
    Protected,
    /// «4»: the registrable domain is under a restricted suffix.
    Restricted,
    /// «5»: a name of the chain is within the first `--popularity-top` names of the popularity
    /// list (Task FP-2).
    Popular,
    /// «6»: an entry of a `community` source that no independent, not held danger source lists
    /// (Task FP-2).
    Confidence,
    /// «7»: the name or a parent is in `data/falsos-positivos.txt`.
    FalsePositive,
}

impl FpRule {
    /// The rule's number, as the report writes it.
    pub fn label(self) -> &'static str {
        match self {
            FpRule::SuffixOrPlatform => "1",
            FpRule::IpLiteral => "1b",
            FpRule::ExactUserContent => "2",
            FpRule::Protected => "3",
            FpRule::Restricted => "4",
            FpRule::Popular => "5",
            FpRule::Confidence => "6",
            FpRule::FalsePositive => "7",
        }
    }
}

/// The rule of group (c) (`ads`, `trackers`, `shorteners`) that removes an entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum GroupCRule {
    /// «c1»: a public suffix or the apex of a `hosting` platform.
    SuffixOrPlatform,
    /// «c3»: an official brand domain, or a suffix entry that is a parent of one (never its
    /// subdomains: the semantics of never-block in these kinds).
    BrandOfficial,
    /// «c4»: a name of `data/excepciones-anuncios-rastreo.txt` (director §126), in `ads` and
    /// `trackers` only: the entry of that exact name (a name entry or a suffix entry), never a more
    /// specific one.
    Exception,
}

impl GroupCRule {
    /// The rule's label, as the report writes it.
    pub fn label(self) -> &'static str {
        match self {
            GroupCRule::SuffixOrPlatform => "c1",
            GroupCRule::BrandOfficial => "c3",
            GroupCRule::Exception => "c4",
        }
    }
}

/// `data/sufijos-restringidos.txt`: `tld:<label>` rules (the name's last label) and `cc2:<label>`
/// rules (the second label under any two-letter top-level domain).
#[derive(Debug, Default, Clone)]
pub struct Restricted {
    pub tlds: HashSet<String>,
    pub cc2: HashSet<String>,
}

impl Restricted {
    /// `registrable` (a registrable domain) is under a restricted suffix.
    fn covers(&self, registrable: &str) -> bool {
        let mut labels = registrable.rsplit('.');
        let Some(tld) = labels.next() else {
            return false;
        };
        if self.tlds.contains(tld) {
            return true;
        }
        let two_letters = tld.len() == 2 && tld.bytes().all(|b| b.is_ascii_lowercase());
        // The registrable domain has a label of its own above `<label>.<cc>`.
        let second = labels.next();
        two_letters && labels.next().is_some() && second.is_some_and(|l| self.cc2.contains(l))
    }
}

/// The data of the control, read from its files.
#[derive(Debug, Default, Clone)]
pub struct FpData {
    /// The `hosting` set of the same build (own list and sources), apexes treated as suffixes.
    pub hosting: HashSet<String>,
    /// `data/plataformas-multiusuario.txt` (build-only), apexes treated as suffixes.
    pub tenancy: HashSet<String>,
    /// `data/never-block.txt`.
    pub never_block: HashSet<String>,
    /// The official domains of `data/marcas.json` (never its homonyms).
    pub brand_official: HashSet<String>,
    /// `data/alojamientos-exactos.txt`.
    pub exact_user_content: HashSet<String>,
    pub restricted: Restricted,
    /// `data/falsos-positivos.txt`: each line's name and the source ids of its fourth field.
    pub false_positives: Rule7,
    /// `data/excepciones-anuncios-rastreo.txt` (director §126): exact names that leave `ads` and
    /// `trackers` only.
    pub ads_trackers_exceptions: HashSet<String>,
}

/// Rule 5's names: every host of the popularity list and its registrable domain `R(host)`, with
/// the best (lowest) bucket that put it there. Empty while the popularity list is pending.
#[derive(Debug, Default, Clone)]
pub struct Popular {
    ranks: HashMap<String, u32>,
}

impl Popular {
    fn add(&mut self, name: &str, rank: u32) {
        let slot = self.ranks.entry(name.to_owned()).or_insert(rank);
        *slot = (*slot).min(rank);
    }

    /// The bucket of `name`, if the popularity list protects it.
    pub fn rank(&self, name: &str) -> Option<u32> {
        self.ranks.get(name).copied()
    }
}

/// The control's context: the real PSL and [`FpData`], with the parents of the protected names.
pub struct FpContext {
    psl: PublicSuffixes,
    data: FpData,
    /// Proper parents of never-block names and official brand domains (rule 3, suffix entries).
    protected_parents: HashSet<String>,
    /// Proper parents of the public suffixes, of the platform apexes and of the exact user-content
    /// hosts (rule 1, suffix entries).
    shared_parents: HashSet<String>,
    /// Rule 5 (empty while the popularity list is pending).
    popular: Popular,
    /// Proper parents of official brand domains (group (c)).
    brand_parents: HashSet<String>,
    /// Proper parent of a rule-7 name → the first such name (decisions-7 §116: a suffix entry on
    /// it covers a withdrawn name and is removed under rule 7).
    rule7_parents: HashMap<String, String>,
}

fn parents_of<'a>(names: impl Iterator<Item = &'a String>) -> HashSet<String> {
    names
        .flat_map(|n| proper_parents(n).map(str::to_owned))
        .collect()
}

/// Every proper parent of `name` (`a.b.c` → `b.c`, `c`).
fn proper_parents(name: &str) -> impl Iterator<Item = &str> {
    name.match_indices('.')
        .filter_map(|(i, _)| name.get(i + 1..))
}

impl FpContext {
    pub fn new(psl: PublicSuffixes, data: FpData) -> FpContext {
        let protected_parents =
            parents_of(data.never_block.iter().chain(data.brand_official.iter()));
        let mut shared_parents = parents_of(
            data.hosting
                .iter()
                .chain(data.tenancy.iter())
                .chain(data.exact_user_content.iter()),
        );
        shared_parents.extend(psl.suffix_parents().map(str::to_owned));
        let brand_parents = parents_of(data.brand_official.iter());
        let mut rule7_parents: HashMap<String, String> = HashMap::new();
        for line in data.false_positives.keys() {
            for p in proper_parents(line) {
                rule7_parents
                    .entry(p.to_owned())
                    .and_modify(|first| {
                        if line < first {
                            first.clone_from(line);
                        }
                    })
                    .or_insert_with(|| line.clone());
            }
        }
        FpContext {
            psl,
            data,
            protected_parents,
            shared_parents,
            brand_parents,
            rule7_parents,
            popular: Popular::default(),
        }
    }

    /// Adds one host of the popularity list (already normalised) with its bucket: the host and its
    /// registrable domain `R(host)` become popular. A platform apex or a public suffix adds only
    /// itself (`https://algo.pages.dev` protects `algo.pages.dev`, never `pages.dev`).
    pub fn add_popular(&mut self, host: &str, rank: u32) {
        if let Some(r) = registrable(self, host) {
            self.popular.add(&r, rank);
        }
        self.popular.add(host, rank);
    }

    pub fn popular(&self) -> &Popular {
        &self.popular
    }

    /// The lines of rule 7 (plan 5c Task FP-5c).
    pub fn false_positives(&self) -> &Rule7 {
        &self.data.false_positives
    }

    fn platform_apex(&self, name: &str) -> bool {
        self.data.hosting.contains(name) || self.data.tenancy.contains(name)
    }

    fn protected(&self, name: &str) -> bool {
        self.data.never_block.contains(name) || self.data.brand_official.contains(name)
    }
}

/// `R(E)`: the registrable domain of `name` under the PSL (ICANN and PRIVATE sections) plus the
/// `hosting` set plus the tenancy file, all as suffixes; the longest of them. `None` if `name` is
/// itself a suffix of any of them (or not a domain name: an address, one label).
pub fn registrable(ctx: &FpContext, name: &str) -> Option<String> {
    if ctx.psl.is_known_suffix(name) || ctx.platform_apex(name) {
        return None;
    }
    let by_psl = ctx.psl.registrable(name)?;
    // The first platform apex found among the parents, longest first, gives its child label.
    let mut start = 0usize;
    for (dot, _) in name.match_indices('.') {
        let parent = name.get(dot + 1..).unwrap_or_default();
        if ctx.platform_apex(parent) {
            let by_platform = name.get(start..).unwrap_or(name);
            let longest = if by_platform.len() > by_psl.len() {
                by_platform
            } else {
                by_psl
            };
            return Some(longest.to_owned());
        }
        start = dot + 1;
    }
    Some(by_psl.to_owned())
}

/// The chain of `name`: itself and its parents down to `registrable`, never above it.
pub fn chain<'a>(name: &'a str, registrable: &str) -> Vec<&'a str> {
    let mut out = vec![name];
    if name == registrable || !name.ends_with(&format!(".{registrable}")) {
        return out;
    }
    for p in proper_parents(name) {
        out.push(p);
        if p == registrable {
            break;
        }
    }
    out
}

/// A label the URL Standard reads as an IPv4 number: decimal digits, or `0x` and hexadecimal.
fn numeric_label(label: &str) -> bool {
    match label.strip_prefix("0x") {
        Some(hex) => hex.bytes().all(|b| b.is_ascii_hexdigit()),
        None => !label.is_empty() && label.bytes().all(|b| b.is_ascii_digit()),
    }
}

/// An IP literal (rule 1b): every label numeric (any IPv4 form a normalised name can hold), or an
/// IPv6 address (a `:`, which no domain name has).
pub fn is_ip_literal(name: &str) -> bool {
    name.contains(':') || name.split('.').all(numeric_label)
}

/// The first danger-list rule that removes `entry`, or `None` if it stays.
///
/// `corroborated` is `None` for a `confirmed` source (rule 6 does not apply) and, for a
/// `community` source, tells whether an independent, not held danger source lists the name
/// ([`corroborated`]).
#[cfg_attr(not(test), allow(dead_code))]
pub fn danger_rule(
    ctx: &FpContext,
    entry: &Entry,
    corroborated: Option<&dyn Fn(&Entry) -> bool>,
) -> Option<FpRule> {
    danger_removal(ctx, entry, corroborated).map(|r| r.rule)
}

/// Why the control removed an entry, for the report of Task FP-3 (`fp-report.tsv`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Removal {
    pub rule: FpRule,
    /// The name of the chain, or the line of a file, that removed it (for rule 4, the registrable
    /// domain under the restricted suffix; for rules 1, 1b, 2 and 6, the entry itself).
    pub matched: String,
    /// Rule 5's bucket (the best of the chain).
    pub rank: Option<u32>,
    /// The best bucket of the chain whatever the rule (the source alarm counts the removed
    /// entries among the first 10 000; `None` while the popularity list is pending).
    pub chain_rank: Option<u32>,
}

/// [`danger_rule`] with what matched (plan 5c Task FP-3).
///
/// The engine blocks a name and the same name with one `www.` as one site, so an entry also goes out
/// if rule 1, 1b, 2, 3, 5 or 7 removes its [`www_pair`]: without this, a withdrawal of one of the two
/// names would leave it blocked by the other. The pair is only that name, never its subdomains, so it
/// is judged as an exact entry. Rule 4 has the same registrable domain in both, and rule 6 asks who
/// lists the entry itself.
pub fn danger_removal(
    ctx: &FpContext,
    entry: &Entry,
    corroborated: Option<&dyn Fn(&Entry) -> bool>,
) -> Option<Removal> {
    own_removal(ctx, entry, corroborated).or_else(|| {
        let pair = www_pair(&entry.0)?.into_owned();
        own_removal(ctx, &(pair, MatchKind::Exact), None).filter(|r| r.rule != FpRule::Restricted)
    })
}

/// [`danger_removal`] of the entry alone, without its pair.
fn own_removal(
    ctx: &FpContext,
    entry: &Entry,
    corroborated: Option<&dyn Fn(&Entry) -> bool>,
) -> Option<Removal> {
    let (name, kind) = entry;
    let name = name.as_str();
    let removal = |rule, matched: &str, chain_rank| {
        Some(Removal {
            rule,
            matched: matched.to_owned(),
            rank: None,
            chain_rank,
        })
    };
    // An IP literal never has a registrable domain (its last label is a number, or it has a `:`), so rules 1
    // and 1b are told apart here.
    let Some(r) = registrable(ctx, name) else {
        let rule = if is_ip_literal(name) {
            FpRule::IpLiteral
        } else {
            FpRule::SuffixOrPlatform
        };
        return removal(rule, name, ctx.popular.rank(name));
    };
    let chain_rank = popularity_rank(ctx, name, &r);
    // A suffix entry above a public suffix, a platform or a user-content host would reach the sites of everyone under
    // it. An exact entry on the same name blocks only that name: it stays.
    if *kind == MatchKind::Suffix && ctx.shared_parents.contains(name) {
        return removal(FpRule::SuffixOrPlatform, name, chain_rank);
    }
    if ctx.data.exact_user_content.contains(name) {
        return removal(FpRule::ExactUserContent, name, chain_rank);
    }
    if let Some(p) = chain(name, &r).into_iter().find(|n| ctx.protected(n)) {
        return removal(FpRule::Protected, p, chain_rank);
    }
    if *kind == MatchKind::Suffix && ctx.protected_parents.contains(name) {
        return removal(FpRule::Protected, name, chain_rank);
    }
    if ctx.data.restricted.covers(&r) {
        return removal(FpRule::Restricted, &r, chain_rank);
    }
    if let Some(rank) = chain_rank {
        let best = chain(name, &r)
            .into_iter()
            .find(|n| ctx.popular.rank(n) == Some(rank))
            .unwrap_or(name);
        return Some(Removal {
            rule: FpRule::Popular,
            matched: best.to_owned(),
            rank: Some(rank),
            chain_rank,
        });
    }
    if corroborated.is_some_and(|f| !f(entry)) {
        return removal(FpRule::Confidence, name, chain_rank);
    }
    if let Some(fp) = std::iter::once(name)
        .chain(proper_parents(name))
        .find(|n| ctx.data.false_positives.contains_key(*n))
    {
        return removal(FpRule::FalsePositive, fp, chain_rank);
    }
    // Decisions-7 §116: a suffix entry above a withdrawn name would block it again; it goes too
    // (the parent stops being blocked while the line stands). An exact entry on the parent stays.
    if *kind == MatchKind::Suffix
        && let Some(line) = ctx.rule7_parents.get(name)
    {
        return removal(FpRule::FalsePositive, line, chain_rank);
    }
    None
}

/// A `hosting` entry of an upstream source that is a protected name (never-block or an official
/// brand domain) or a subdomain of one (review of FP-1, m-4): as a platform apex it would make
/// every name under it its own registrable domain, so rule 3's chain would stop below the
/// protected name and its subdomains would lose rule 3. The build drops such an entry from the
/// source (label `h3`), unless it is a public suffix already (then the platform set changes
/// nothing). A `hosting` entry that is a parent of a protected name is harmless: the protected
/// name is then the registrable domain of its own subdomains.
pub fn hosting_entry_hides_protected(
    never_block: &HashSet<String>,
    brand_official: &HashSet<String>,
    name: &str,
) -> Option<String> {
    std::iter::once(name)
        .chain(proper_parents(name))
        .find(|n| never_block.contains(*n) || brand_official.contains(*n))
        .map(str::to_owned)
}

/// Rule 5: the best bucket among the names of the chain of `name` (down to its registrable domain
/// `registrable`, never above it), or `None` if no name of the chain is popular. A page under a
/// platform is its own registrable domain, so the platform's rank never reaches it.
pub fn popularity_rank(ctx: &FpContext, name: &str, registrable: &str) -> Option<u32> {
    chain(name, registrable)
        .into_iter()
        .filter_map(|n| ctx.popular.rank(n))
        .min()
}

/// The names one danger source lists, for rule 6's corroboration: a name entry covers its name;
/// a suffix entry covers its name and every subdomain. A suffix entry is covered only by a suffix
/// entry (the same or a parent): a name entry backs that name, never its subdomains (review of
/// FP-2, m-5).
#[derive(Debug, Default, Clone)]
pub struct SourceIndex {
    names: HashSet<String>,
    suffixes: HashSet<String>,
}

impl SourceIndex {
    pub fn new<'a>(entries: impl IntoIterator<Item = &'a Entry>) -> SourceIndex {
        let mut ix = SourceIndex::default();
        for (name, kind) in entries {
            if *kind == MatchKind::Suffix {
                ix.suffixes.insert(name.clone());
            }
            ix.names.insert(name.clone());
        }
        ix
    }

    /// The source lists `entry`: a suffix entry that covers its name (itself or a parent), or,
    /// for a name entry, that name itself.
    pub fn covers(&self, entry: &Entry) -> bool {
        let (name, kind) = entry;
        let name = name.as_str();
        let own = if *kind == MatchKind::Suffix {
            self.suffixes.contains(name)
        } else {
            self.names.contains(name)
        };
        own || proper_parents(name).any(|p| self.suffixes.contains(p))
    }
}

/// One danger source as rule 6 sees it.
pub struct DangerSource<'a> {
    pub id: &'a str,
    /// Its `copies` relation (`sources.json`).
    pub copies: &'a [String],
    /// Held today (Task FP-3's `--hold`): it corroborates nothing (decisions-7 §65.4).
    pub held: bool,
    pub index: SourceIndex,
}

/// Rule 6: another danger source lists `entry` ([`SourceIndex::covers`]), and it
/// is independent of `of` (neither names the other in `copies`: the relation is symmetric) and is
/// not held.
pub fn corroborated(sources: &[DangerSource<'_>], of: &DangerSource<'_>, entry: &Entry) -> bool {
    sources.iter().any(|o| {
        o.id != of.id
            && !o.held
            && !of.copies.iter().any(|c| c == o.id)
            && !o.copies.iter().any(|c| c == of.id)
            && o.index.covers(entry)
    })
}

/// The first group (c) rule that removes `entry`, or `None` if it stays.
pub fn group_c_rule(ctx: &FpContext, entry: &Entry) -> Option<GroupCRule> {
    let (name, kind) = entry;
    let name = name.as_str();
    if ctx.psl.is_known_suffix(name) || ctx.data.hosting.contains(name) {
        return Some(GroupCRule::SuffixOrPlatform);
    }
    if ctx.data.brand_official.contains(name)
        || (*kind == MatchKind::Suffix && ctx.brand_parents.contains(name))
    {
        return Some(GroupCRule::BrandOfficial);
    }
    None
}

/// Director §126: `entry` of an `ads` or `trackers` source is a name of the exceptions file (the
/// entry of that exact name, whatever its match kind; a subdomain entry stays). The caller applies
/// it to those two kinds only, after [`group_c_rule`].
pub fn ads_trackers_exception(ctx: &FpContext, entry: &Entry) -> bool {
    ctx.data.ads_trackers_exceptions.contains(entry.0.as_str())
}

// ---------------------------------------------------------------------------
// Readers of the control's files
// ---------------------------------------------------------------------------

/// The lines of a file that are not empty and not a `#` comment, with their line numbers.
fn data_lines(text: &str) -> impl Iterator<Item = (usize, &str)> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    text.lines()
        .enumerate()
        .map(|(i, l)| (i + 1, l.trim_end_matches('\r')))
        .filter(|(_, l)| !l.trim().is_empty() && !l.trim_start().starts_with('#'))
}

/// `YYYY-MM-DD`, a real date.
pub fn valid_date(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 10 || b.get(4) != Some(&b'-') || b.get(7) != Some(&b'-') {
        return false;
    }
    let num = |r: std::ops::Range<usize>| -> Option<u32> {
        let part = s.get(r)?;
        if part.bytes().all(|c| c.is_ascii_digit()) {
            part.parse().ok()
        } else {
            None
        }
    };
    let (Some(y), Some(m), Some(d)) = (num(0..4), num(5..7), num(8..10)) else {
        return false;
    };
    let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    let days = match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return false,
    };
    (1..=days).contains(&d)
}

fn valid_label(l: &str) -> bool {
    !l.is_empty()
        && l.len() <= 63
        && l.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// `data/excepciones-anuncios-rastreo.txt` (director §126): one exact, normalised name of two
/// labels or more per line, nothing else on the line (no reason), each once. An empty file
/// removes nothing, so it is allowed.
pub fn read_ads_trackers_exceptions(text: &str) -> Result<HashSet<String>, String> {
    let mut out = HashSet::new();
    for (n, line) in data_lines(text) {
        if normalize(line).as_deref() != Some(line) || !line.contains('.') {
            return Err(format!(
                "line {n}: expected one normalised name of two labels or more, and nothing else"
            ));
        }
        if !out.insert(line.to_owned()) {
            return Err(format!("line {n}: a name given twice"));
        }
    }
    Ok(out)
}

/// `data/sufijos-restringidos.txt`. At least one rule: an empty file would turn rule 4 off.
pub fn read_restricted(text: &str) -> Result<Restricted, String> {
    let mut out = Restricted::default();
    for (n, line) in data_lines(text) {
        let bad = || format!("line {n}: expected tld:<label> or cc2:<label>");
        let (form, label) = line.trim().split_once(':').ok_or_else(bad)?;
        if !valid_label(label) {
            return Err(bad());
        }
        let set = match form {
            "tld" => &mut out.tlds,
            "cc2" => &mut out.cc2,
            _ => return Err(bad()),
        };
        if !set.insert(label.to_owned()) {
            return Err(format!("line {n}: {line:?} given twice"));
        }
    }
    if out.tlds.is_empty() && out.cc2.is_empty() {
        return Err("no rule: refusing to build without rule 4".into());
    }
    Ok(out)
}

/// The three header lines of `data/falsos-positivos.txt` (enmienda 73, texto (c)), literal.
pub const FALSE_POSITIVES_HEADER: [&str; 3] = [
    "# Regla 7: retiradas que decide el proyecto. Una línea: nombre, fecha, referencia y fuentes que lo listaban.",
    "# La referencia tiene siempre la forma retirada:<AAAA-MM-DD>-<n> y no dice el motivo. Una línea no es una",
    "# valoración del dominio. Sin datos personales.",
];

/// A name of an own file of the control: any case, a final dot, Unicode or `xn--`, compared in
/// its normalised ASCII form. `None` if it is not a domain name.
fn own_name(raw: &str) -> Option<String> {
    let host = parse_host(raw).ok()?;
    if host.kind != HostKind::Domain {
        return None;
    }
    normalize(&host.ascii).filter(|d| *d == host.ascii)
}

fn valid_reference(r: &str) -> bool {
    let Some(rest) = r.strip_prefix("retirada:") else {
        return false;
    };
    let (Some(date), Some(n)) = (rest.get(..10), rest.get(10..)) else {
        return false;
    };
    let Some(n) = n.strip_prefix('-') else {
        return false;
    };
    valid_date(date)
        && !n.is_empty()
        && !n.starts_with('0')
        && n.len() <= 9
        && n.bytes().all(|b| b.is_ascii_digit())
}

fn valid_source_ids(field: &str) -> bool {
    let mut seen = HashSet::new();
    !field.is_empty()
        && field
            .split(',')
            .all(|id| id.len() <= 32 && valid_label(id) && seen.insert(id))
}

/// The lines of rule 7 (`data/falsos-positivos.txt`): each name, normalised, with the source ids
/// of its fourth field (the sources that listed it when the line was written).
pub type Rule7 = HashMap<String, HashSet<String>>;

/// `data/falsos-positivos.txt` (§65.3.5, enmienda 73): the header, then
/// `<name>\t<YYYY-MM-DD>\tretirada:<YYYY-MM-DD>-<n>\t<source ids, comma-separated>`. A line that
/// is a public suffix, or lacks a field, invalidates the whole file. The file may have no line.
/// The fourth field never makes a line lapse (amendment 73): it only tells which sources are new
/// ([`rule7_relisted`]).
pub fn read_false_positives(text: &str, psl: &PublicSuffixes) -> Result<Rule7, String> {
    let header = FALSE_POSITIVES_HEADER.join("\n") + "\n";
    if !text.replace("\r\n", "\n").contains(&header) {
        return Err("the three header lines of rule 7 are missing or changed".into());
    }
    let mut out = Rule7::new();
    for (n, line) in data_lines(text) {
        let fields: Vec<&str> = line.split('\t').collect();
        let [name, date, reference, sources] = fields.as_slice() else {
            return Err(format!(
                "line {n}: expected name, date, reference and sources, separated by tabs"
            ));
        };
        let name = own_name(name).ok_or(format!("line {n}: {name:?} is not a domain name"))?;
        if psl.registrable(&name).is_none() {
            return Err(format!("line {n}: {name:?} is a public suffix"));
        }
        if !valid_date(date) {
            return Err(format!("line {n}: {date:?} is not a date YYYY-MM-DD"));
        }
        if !valid_reference(reference) {
            return Err(format!(
                "line {n}: the reference must be retirada:<YYYY-MM-DD>-<n>"
            ));
        }
        if !valid_source_ids(sources) {
            return Err(format!(
                "line {n}: the fourth field must name the sources that listed it (ids, comma-separated)"
            ));
        }
        if out.contains_key(&name) {
            return Err(format!("line {n}: {name:?} given twice"));
        }
        out.insert(name, sources.split(',').map(str::to_owned).collect());
    }
    Ok(out)
}

/// Plan 5c Task FP-5c (§65.3.5, amendment 73): a line of rule 7 that names a platform (an apex of
/// the build's `hosting` set or of the tenancy file) or a protected name (never-block or an
/// official brand domain) invalidates the file, as one that names a public suffix does: it would
/// take a whole platform out, or say of a protected name what rule 3 already does.
pub fn check_rule7_names(data: &FpData) -> Result<(), String> {
    let mut names: Vec<&String> = data.false_positives.keys().collect();
    names.sort();
    for name in names {
        if data.hosting.contains(name) || data.tenancy.contains(name) {
            return Err(format!(
                "{name:?}: a line of rule 7 may not name a platform"
            ));
        }
        if data.never_block.contains(name) || data.brand_official.contains(name) {
            return Err(format!(
                "{name:?}: a line of rule 7 may not name a protected name"
            ));
        }
    }
    Ok(())
}

/// The names of rule 7 that a source lists today (amendment 73, §95.4: the line holds, and the
/// build counts it). A source outside the line's fourth field lists a line's name when one of its
/// entries is that name, its [`www_pair`], or is under it; any source, fourth field or not, lists it with a suffix
/// entry above it (decisions-7 §116: rule 7 removes that entry too). `sources` are the danger
/// sources the control ran on today (`(id, entries)`). Name → the ids that re-list it: the names
/// go only to the local report (R-143); the build's output carries the total.
pub fn rule7_relisted(
    lines: &Rule7,
    sources: &[(&str, &[Entry])],
) -> BTreeMap<String, BTreeSet<String>> {
    let mut out: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for (id, entries) in sources {
        let new_for = |line: &str| lines.get(line).is_some_and(|ids| !ids.contains(*id));
        let mut suffixes = HashSet::new();
        for (name, kind) in entries.iter() {
            if *kind == MatchKind::Suffix {
                suffixes.insert(name.as_str());
            }
            let pair = www_pair(name);
            let names = std::iter::once(name.as_str()).chain(proper_parents(name));
            for n in names.chain(pair.as_deref()) {
                if new_for(n) {
                    out.entry(n.to_owned())
                        .or_default()
                        .insert((*id).to_owned());
                }
            }
        }
        // Decisions-7 §116: a suffix entry above a line's name is counted whatever its source,
        // fourth field or not (rule 7 removes it; the weekly look decides on the line).
        for line in lines.keys() {
            if proper_parents(line).any(|p| suffixes.contains(p)) {
                out.entry(line.clone())
                    .or_default()
                    .insert((*id).to_owned());
            }
        }
    }
    out
}

/// The rule-7 counts of a build (plan 5c Task FP-5c; §96.1.2–3), written as three lines of its
/// report and, by `publish_lists.py`, at the first level of `source-counts.json`. Totals and one
/// date: never a name (R-143).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetiradaCounts {
    /// Lines of `data/falsos-positivos.txt`.
    pub lines: usize,
    /// Names of those lines that a source outside the line's fourth field lists today.
    pub relisted: usize,
    /// The first day of the current unbroken run of builds with `relisted > 0`; `None` with 0.
    pub relisted_since: Option<String>,
}

impl RetiradaCounts {
    /// `retirada_lines <n>`, `retirada_relisted <n>`, `retirada_relisted_since <YYYY-MM-DD>|none`.
    pub fn report_lines(&self) -> [String; 3] {
        [
            format!("retirada_lines {}", self.lines),
            format!("retirada_relisted {}", self.relisted),
            format!(
                "retirada_relisted_since {}",
                self.relisted_since.as_deref().unwrap_or("none")
            ),
        ]
    }
}

/// What the previous publication's `source-counts.json` says of rule 7.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreviousRetirada {
    pub relisted: u64,
    pub relisted_since: Option<String>,
}

/// `retirada_relisted_since` of a build of day `today` (`YYYY-MM-DD`) with `relisted` names
/// re-listed: `None` with 0; the previous publication's date while its total was positive too (the
/// run goes on); otherwise `today`. A previous date that is absent, not a real date or after
/// `today` cannot be the start of this run: the run starts today.
pub fn relisted_since(
    relisted: usize,
    today: &str,
    previous: Option<&PreviousRetirada>,
) -> Option<String> {
    if relisted == 0 {
        return None;
    }
    let carried = previous
        .filter(|p| p.relisted > 0)
        .and_then(|p| p.relisted_since.as_deref())
        .filter(|d| valid_date(d) && *d <= today);
    Some(carried.unwrap_or(today).to_owned())
}

/// `data/plataformas-multiusuario.txt` (§66.2, build-only):
/// `<apex>\t<https URL of the platform's own page>\t<YYYY-MM-DD>`; no wildcard line; at least one line.
pub fn read_tenancy(text: &str) -> Result<HashSet<String>, String> {
    let mut out = HashSet::new();
    for (n, line) in data_lines(text) {
        let fields: Vec<&str> = line.split('\t').collect();
        let [apex, url, date] = fields.as_slice() else {
            return Err(format!(
                "line {n}: expected apex, URL and date, separated by tabs"
            ));
        };
        if normalize(apex).as_deref() != Some(*apex) || !apex.contains('.') {
            return Err(format!(
                "line {n}: {apex:?} is not a normalised name of two labels or more"
            ));
        }
        if !super::valid_https_url(url) {
            return Err(format!("line {n}: {url:?} is not an https URL"));
        }
        if !valid_date(date) {
            return Err(format!("line {n}: {date:?} is not a date YYYY-MM-DD"));
        }
        if !out.insert((*apex).to_owned()) {
            return Err(format!("line {n}: {apex:?} given twice"));
        }
    }
    // An empty file would turn the tenancy set off without a word (review FP-1, I-1).
    if out.is_empty() {
        return Err("no line: refusing to build without the tenancy set".into());
    }
    Ok(out)
}

/// The official domains of `data/marcas.json`, read with the checker's own rules
/// ([`parse_brands`]). Homonyms are never official, so never protected.
pub fn read_brand_official(json: &str) -> Result<HashSet<String>, String> {
    let brands = parse_brands(json).map_err(|e| e.to_string())?;
    Ok(brands.into_iter().flat_map(|b| b.domains).collect())
}

// ---------------------------------------------------------------------------
// Popularity list (rule 5) and dates
// ---------------------------------------------------------------------------

/// The attribution of the popularity list, literal (`docs/legal/fuentes-de-datos.md` §10.2,
/// condition 6; second opinion §2.4.6). The build report carries it.
pub const CRUX_ATTRIBUTION: &str = "Chrome UX Report (CrUX) by Google, licensed under CC BY 4.0 \
(https://developer.chrome.com/docs/crux/), top 1M origins via https://github.com/zakird/crux-top-lists; \
used only to exclude popular sites from EgtKorin's lists; the dataset itself is not redistributed";

/// The hosts of a `crux-csv` file within the first `top` (by bucket), with their bucket.
#[derive(Debug, Default)]
pub struct CruxRows {
    pub rows: Vec<(String, u32)>,
    /// Origins whose host is not a domain name (an address, an unparsable host): not counted.
    pub skipped: usize,
}

/// Reads a `crux-csv` file: the header `origin,rank`, then one `<origin>,<bucket>` row per line.
/// From the origin the host is taken: no scheme or port, lowercase, punycode, no final dot. A row
/// that does not have that shape (no scheme, no comma, a bucket that is not a positive whole
/// number) fails the whole file: a format change upstream is never read in part.
pub fn read_crux_csv(text: &str, top: u32) -> Result<CruxRows, String> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut lines = text.lines().map(|l| l.trim_end_matches('\r'));
    if lines.next() != Some("origin,rank") {
        return Err("the first line is not the header origin,rank".into());
    }
    let mut out = CruxRows::default();
    for (i, line) in lines.enumerate() {
        if line.is_empty() {
            continue;
        }
        let n = i + 2;
        let (origin, rank) = line
            .rsplit_once(',')
            .ok_or_else(|| format!("line {n}: not <origin>,<rank>"))?;
        let rank: u32 = rank
            .parse()
            .ok()
            .filter(|r| *r > 0)
            .ok_or_else(|| format!("line {n}: the rank is not a positive whole number"))?;
        let rest = origin
            .strip_prefix("https://")
            .or_else(|| origin.strip_prefix("http://"))
            .ok_or_else(|| format!("line {n}: the origin has no http or https scheme"))?;
        if rank > top {
            continue;
        }
        let authority = rest.split('/').next().unwrap_or_default();
        // An address in brackets is never a domain; a port is dropped.
        let host = if authority.starts_with('[') {
            None
        } else {
            let host = match authority.rsplit_once(':') {
                Some((h, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => {
                    h
                }
                _ => authority,
            };
            own_name(host)
        };
        match host {
            Some(h) => out.rows.push((h, rank)),
            None => out.skipped += 1,
        }
    }
    Ok(out)
}

/// The canaries of the popularity list (`--popularity-canaries`): one name per line, `#` comments
/// allowed. Any line that is not a domain name, or no name at all, is an error.
pub fn read_canaries(text: &str) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for (n, line) in data_lines(text) {
        let name = own_name(line.trim()).ok_or_else(|| format!("line {n}: not a domain name"))?;
        out.push(name);
    }
    if out.is_empty() {
        return Err("no canary: refusing to trust the popularity list without them".into());
    }
    Ok(out)
}

/// Days from 1970-01-01 to a proleptic Gregorian date (Howard Hinnant's `days_from_civil`).
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let m = i64::from(m);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + i64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn is_leap(y: i64) -> bool {
    (y % 4 == 0 && y % 100 != 0) || y % 400 == 0
}

fn last_day(y: i64, m: u32) -> u32 {
    match m {
        2 if is_leap(y) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// `YYYY-MM-DD` (a real date) as days from 1970-01-01.
pub fn date_days(s: &str) -> Option<i64> {
    if !valid_date(s) {
        return None;
    }
    let y = s.get(0..4)?.parse().ok()?;
    let m = s.get(5..7)?.parse().ok()?;
    let d = s.get(8..10)?.parse().ok()?;
    Some(days_from_civil(y, m, d))
}

/// `YYYY-MM` (month 01 to 12).
pub fn parse_month(s: &str) -> Option<(i64, u32)> {
    let b = s.as_bytes();
    if b.len() != 7
        || b.get(4) != Some(&b'-')
        || !s
            .bytes()
            .enumerate()
            .all(|(i, c)| i == 4 || c.is_ascii_digit())
    {
        return None;
    }
    let y: i64 = s.get(0..4)?.parse().ok()?;
    let m: u32 = s.get(5..7)?.parse().ok()?;
    (1..=12).contains(&m).then_some((y, m))
}

/// The data months a popularity file name carries, as `YYYY-MM`: every run of exactly six digits
/// (`202611.csv.gz` gives `2026-11`; review of FP-2, m-2). The month must come from the downloaded
/// file's name, never from the download date: a name that carries one must agree with
/// `--popularity-month`.
pub fn file_name_months(name: &str) -> Vec<String> {
    name.split(|c: char| !c.is_ascii_digit())
        .filter(|run| run.len() == 6)
        .filter_map(|run| Some(format!("{}-{}", run.get(0..4)?, run.get(4..6)?)))
        .collect()
}

/// Why a popularity list's data month cannot be used on `today` (`YYYY-MM-DD`), or `None`:
/// `future` for a month after the current one (a file named for the future would pass freshness
/// for ever, decisions-7 §69.5), `old` when more than `max_age_days` have passed since the last
/// day of the data month (§65.2), `month` when a date is unreadable.
pub fn popularity_month_problem(
    month: &str,
    today: &str,
    max_age_days: u32,
) -> Option<&'static str> {
    let (Some((y, m)), Some(now), Some(current)) = (
        parse_month(month),
        date_days(today),
        today.get(0..7).and_then(parse_month),
    ) else {
        return Some("month");
    };
    if (y, m) > current {
        return Some("future");
    }
    let end = days_from_civil(y, m, last_day(y, m));
    (now - end > i64::from(max_age_days)).then_some("old")
}

/// An entry dated `entry_date` (`YYYY-MM-DD`) is older than `max_age_days` on `today`; an
/// unreadable date is too old (it can never make an entry stay). For the formats with a date per
/// entry (`max_entry_age_days`, decisions-7 §64.6 rule 6). The one such format, `suricata-et`,
/// applies the field inside its reader's window (`formats::parse_suricata_et`, same rule: kept up
/// to `max_age_days` days old).
#[cfg_attr(not(test), allow(dead_code))]
pub fn entry_too_old(entry_date: &str, today: &str, max_age_days: u32) -> bool {
    match (date_days(entry_date), date_days(today)) {
        (Some(d), Some(t)) => t - d > i64::from(max_age_days),
        _ => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use korin_core::check::kps1_from_psl_dat;

    const PSL: &str = "// ===BEGIN ICANN DOMAINS===\ncom\nes\ngob.es\ncom.es\nuk\nac.uk\ngov\ntest\nexample\nio\ndev\napp\n// ===END ICANN DOMAINS===\n// ===BEGIN PRIVATE DOMAINS===\ngithub.io\n// ===END PRIVATE DOMAINS===\n";

    fn psl() -> PublicSuffixes {
        PublicSuffixes::from_kps1(&kps1_from_psl_dat(PSL).unwrap()).unwrap()
    }

    fn set(names: &[&str]) -> HashSet<String> {
        names.iter().map(|s| (*s).to_owned()).collect()
    }

    fn restricted() -> Restricted {
        read_restricted("tld:gov\ntld:edu\ntld:mil\ntld:int\ncc2:gov\ncc2:gob\ncc2:edu\ncc2:ac\n")
            .unwrap()
    }

    fn ctx(edit: impl FnOnce(&mut FpData)) -> FpContext {
        let mut data = FpData::default();
        edit(&mut data);
        FpContext::new(psl(), data)
    }

    fn exact(name: &str) -> Entry {
        (name.to_owned(), MatchKind::Exact)
    }

    fn suffix(name: &str) -> Entry {
        (name.to_owned(), MatchKind::Suffix)
    }

    fn header() -> String {
        format!(
            "# SPDX-License-Identifier: Apache-2.0\n{}\n",
            FALSE_POSITIVES_HEADER.join("\n")
        )
    }

    #[test]
    fn exact_protected_name_is_removed() {
        let c = ctx(|d| d.never_block = set(&["safe.test"]));
        assert_eq!(
            danger_rule(&c, &exact("safe.test"), None),
            Some(FpRule::Protected)
        );
        let empty = ctx(|_| {});
        assert_eq!(danger_rule(&empty, &exact("safe.test"), None), None);
    }

    #[test]
    fn subdomain_of_single_owner_name_is_removed() {
        let c = ctx(|d| d.brand_official = set(&["marca.example"]));
        assert_eq!(
            danger_rule(&c, &exact("login.marca.example"), None),
            Some(FpRule::Protected)
        );
        assert_eq!(
            danger_rule(&ctx(|_| {}), &exact("login.marca.example"), None),
            None
        );
    }

    #[test]
    fn official_brand_domain_is_removed_from_danger_kinds() {
        // §100.8: official brand domains are protected names in every domain kind, danger included.
        let c = ctx(|d| d.brand_official = set(&["marca.example"]));
        for e in [
            exact("marca.example"),
            exact("www.marca.example"),
            suffix("marca.example"),
        ] {
            assert_eq!(danger_rule(&c, &e, None), Some(FpRule::Protected), "{e:?}");
        }
        assert_eq!(danger_rule(&c, &exact("marca-login.example"), None), None);
    }

    #[test]
    fn entry_under_platform_suffix_is_kept() {
        let c = ctx(|d| {
            d.hosting = set(&["pages.dev"]);
            d.never_block = set(&["google.com"]);
        });
        assert_eq!(danger_rule(&c, &exact("evil.pages.dev"), None), None);
        assert_eq!(
            registrable(&c, "evil.pages.dev").as_deref(),
            Some("evil.pages.dev")
        );
    }

    #[test]
    fn public_suffix_or_platform_apex_is_removed() {
        let c = ctx(|d| {
            d.hosting = set(&["pages.dev"]);
            d.tenancy = set(&["web.app"]);
        });
        for name in ["com", "gob.es", "github.io", "pages.dev", "web.app"] {
            assert_eq!(
                danger_rule(&c, &suffix(name), None),
                Some(FpRule::SuffixOrPlatform),
                "{name}"
            );
        }
        // Without the hosting and tenancy lines the two platform apexes are ordinary names.
        let plain = ctx(|_| {});
        assert_eq!(danger_rule(&plain, &exact("pages.dev"), None), None);
        assert_eq!(danger_rule(&plain, &exact("web.app"), None), None);
    }

    #[test]
    fn suffix_entry_parent_of_a_public_suffix_or_platform_is_removed() {
        let psl = "// ===BEGIN ICANN DOMAINS===\ntest\n*.region.nube.test\n!libre.zona.test\n*.zona.test\n// ===END ICANN DOMAINS===\n// ===BEGIN PRIVATE DOMAINS===\nsitios.casa.test\n// ===END PRIVATE DOMAINS===\n";
        let psl = PublicSuffixes::from_kps1(&kps1_from_psl_dat(psl).unwrap()).unwrap();
        let data = FpData {
            hosting: set(&["blogs.uno.test"]),
            tenancy: set(&["apps.eu.dos.test"]),
            exact_user_content: set(&["fotos.tres.test"]),
            ..FpData::default()
        };
        let c = FpContext::new(psl, data);
        for name in [
            "casa.test",
            "nube.test",
            "region.nube.test",
            "zona.test",
            "uno.test",
            "dos.test",
            "eu.dos.test",
            "tres.test",
        ] {
            assert_eq!(
                danger_rule(&c, &suffix(name), None),
                Some(FpRule::SuffixOrPlatform),
                "{name}"
            );
            // An exact entry of the parent blocks only the parent itself: it stays, unless a wildcard
            // makes its pair with `www.` a suffix.
            let is_wildcard = ["region.nube.test", "zona.test"].contains(&name);
            let want = is_wildcard.then_some(FpRule::SuffixOrPlatform);
            assert_eq!(danger_rule(&c, &exact(name), None), want, "{name}");
        }
        // A name beside or under them has nothing shared below it.
        for name in [
            "otra.test",
            "ana.blogs.uno.test",
            "ana.sitios.casa.test",
            "ana.fotos.tres.test",
            "libre.zona.test",
        ] {
            assert_eq!(danger_rule(&c, &suffix(name), None), None, "{name}");
        }
    }

    #[test]
    fn suffix_entry_parent_of_protected_name_is_removed() {
        let c = ctx(|d| d.never_block = set(&["login.empresa.test"]));
        assert_eq!(
            danger_rule(&c, &suffix("empresa.test"), None),
            Some(FpRule::Protected)
        );
        // An exact entry of the parent blocks only the parent and its `www.`: it stays.
        assert_eq!(danger_rule(&c, &exact("empresa.test"), None), None);
    }

    #[test]
    fn restricted_suffix_entry_is_removed() {
        let c = ctx(|d| d.restricted = restricted());
        for name in ["x.gov", "ayto.gob.es", "uni.ac.uk", "a.b.uni.ac.uk"] {
            assert_eq!(
                danger_rule(&c, &exact(name), None),
                Some(FpRule::Restricted),
                "{name}"
            );
        }
        for name in [
            "gob.example",
            "ac.example",
            "x.gob.example",
            "gov.evil.test",
        ] {
            assert_eq!(danger_rule(&c, &exact(name), None), None, "{name}");
        }
        assert_eq!(danger_rule(&ctx(|_| {}), &exact("ayto.gob.es"), None), None);
    }

    #[test]
    fn exact_user_content_host_is_removed_from_danger_lists() {
        let c = ctx(|d| d.exact_user_content = set(&["sites.google.com"]));
        assert_eq!(
            danger_rule(&c, &exact("sites.google.com"), None),
            Some(FpRule::ExactUserContent)
        );
        // Only the host itself: a page under it is a path, an entry under it is another name.
        assert_eq!(danger_rule(&c, &exact("x.sites.google.com"), None), None);
    }

    #[test]
    fn false_positive_name_and_subdomains_are_removed() {
        let text = header() + "empresa.test\t2026-12-20\tretirada:2026-12-20-1\tcert-polska\n";
        let fps = read_false_positives(&text, &psl()).unwrap();
        let c = ctx(|d| d.false_positives = fps);
        for name in ["empresa.test", "a.b.empresa.test"] {
            assert_eq!(
                danger_rule(&c, &exact(name), None),
                Some(FpRule::FalsePositive),
                "{name}"
            );
        }
        assert_eq!(danger_rule(&c, &exact("otraempresa.test"), None), None);
    }

    #[test]
    fn false_positive_line_that_is_a_suffix_is_rejected() {
        for name in ["com", "gob.es", "github.io"] {
            let text = header() + &format!("{name}\t2026-12-20\tretirada:2026-12-20-1\tx\n");
            assert!(read_false_positives(&text, &psl()).is_err(), "{name}");
        }
    }

    #[test]
    fn false_positive_line_without_sources_field_is_rejected() {
        let ok = "empresa.test\t2026-12-20\tretirada:2026-12-20-1\tcert-polska,otra-fuente";
        assert!(read_false_positives(&(header() + ok + "\n"), &psl()).is_ok());
        for bad in [
            "empresa.test\t2026-12-20\tretirada:2026-12-20-1",
            "empresa.test\t2026-12-20\tretirada:2026-12-20-1\t",
            "empresa.test\t2026-12-20\tretirada:2026-12-20-1\ta,,b",
            "empresa.test\t2026-12-20\tretirada:2026-12-20-1\ta,a",
            "empresa.test\t2026-12-20",
            "empresa.test\t2026-02-30\tretirada:2026-12-20-1\ta",
            "empresa.test\t2026-12-20\taviso-17\ta",
            "empresa.test\t2026-12-20\tretirada:2026-12-20-01\ta",
            "empresa.test\t\tretirada:2026-12-20-1\ta",
        ] {
            assert!(
                read_false_positives(&(header() + bad + "\n"), &psl()).is_err(),
                "{bad}"
            );
        }
        // Without its header the file is refused, even with no line.
        assert!(read_false_positives("# SPDX-License-Identifier: Apache-2.0\n", &psl()).is_err());
        assert!(read_false_positives(&header(), &psl()).unwrap().is_empty());
    }

    #[test]
    fn names_compared_normalised() {
        let text = header()
            + "Empresa.COM.\t2026-12-20\tretirada:2026-12-20-1\tx\n"
            + "bücher.test\t2026-12-20\tretirada:2026-12-20-2\tx\n";
        let fps = read_false_positives(&text, &psl()).unwrap();
        assert_eq!(
            fps.keys().cloned().collect::<HashSet<_>>(),
            set(&["empresa.com", "xn--bcher-kva.test"])
        );
        let c = ctx(|d| d.false_positives = fps);
        // Source entries arrive normalised by the list parser: case and final dot folded.
        let parsed = korin_core::lists::parse_list(
            "EMPRESA.com.\nxn--bcher-kva.test\nwww.xn--bcher-kva.test\n",
            korin_core::lists::ListFormat::Domains,
        );
        assert_eq!(parsed.domains.len(), 3);
        for e in &parsed.domains {
            assert_eq!(
                danger_rule(&c, e, None),
                Some(FpRule::FalsePositive),
                "{e:?}"
            );
        }
    }

    #[test]
    fn first_matching_rule_is_the_one_reported() {
        // `sites.gob.es` matches rules 2, 3, 4 and 7: rule 2 is reported.
        let fps = read_false_positives(
            &(header() + "sites.gob.es\t2026-12-20\tretirada:2026-12-20-1\tx\n"),
            &psl(),
        )
        .unwrap();
        let mut c = ctx(|d| {
            d.exact_user_content = set(&["sites.gob.es"]);
            d.never_block = set(&["sites.gob.es"]);
            d.restricted = restricted();
            d.false_positives = fps.clone();
        });
        let e = exact("sites.gob.es");
        assert_eq!(danger_rule(&c, &e, None), Some(FpRule::ExactUserContent));
        c.data.exact_user_content.clear();
        assert_eq!(danger_rule(&c, &e, None), Some(FpRule::Protected));
        c = ctx(|d| {
            d.restricted = restricted();
            d.false_positives = fps.clone();
        });
        assert_eq!(danger_rule(&c, &e, None), Some(FpRule::Restricted));
        c = ctx(|d| d.false_positives = fps);
        assert_eq!(danger_rule(&c, &e, None), Some(FpRule::FalsePositive));
        // An IP literal is 1b before any later rule; a suffix is 1 before all.
        let all = ctx(|d| {
            d.never_block = set(&["gob.es"]);
            d.restricted = restricted();
        });
        assert_eq!(
            danger_rule(&all, &suffix("gob.es"), None),
            Some(FpRule::SuffixOrPlatform)
        );
        assert_eq!(FpRule::IpLiteral.label(), "1b");
    }

    #[test]
    fn registrable_uses_psl_not_label_count() {
        let c = ctx(|_| {});
        assert_eq!(
            registrable(&c, "x.github.io").as_deref(),
            Some("x.github.io")
        );
        assert_eq!(
            registrable(&c, "a.empresa.com.es").as_deref(),
            Some("empresa.com.es")
        );
        assert_eq!(registrable(&c, "com.es"), None);
        assert_eq!(
            chain("a.b.empresa.com.es", "empresa.com.es"),
            ["a.b.empresa.com.es", "b.empresa.com.es", "empresa.com.es"]
        );
    }

    #[test]
    fn tenant_of_listed_platform_is_its_own_registrable() {
        let with = ctx(|d| d.tenancy = set(&["firebaseio.com"]));
        assert_eq!(
            registrable(&with, "x.firebaseio.com").as_deref(),
            Some("x.firebaseio.com")
        );
        assert_eq!(
            registrable(&with, "a.x.firebaseio.com").as_deref(),
            Some("x.firebaseio.com")
        );
        let without = ctx(|_| {});
        assert_eq!(
            registrable(&without, "x.firebaseio.com").as_deref(),
            Some("firebaseio.com")
        );
        // A line may be a name under a PSL suffix (storage.googleapis.com, §69.2).
        let deep = ctx(|d| d.tenancy = set(&["storage.googleapis.com"]));
        assert_eq!(
            registrable(&deep, "bucket.storage.googleapis.com").as_deref(),
            Some("bucket.storage.googleapis.com")
        );
    }

    #[test]
    fn ip_literal_entry_is_dropped_and_counted() {
        let c = ctx(|_| {});
        for name in [
            "23.109.87.170",
            "0x7f.1",
            "2130706433",
            "::1",
            "2001:db8::1",
        ] {
            assert_eq!(
                danger_rule(&c, &exact(name), None),
                Some(FpRule::IpLiteral),
                "{name}"
            );
        }
        assert_eq!(danger_rule(&c, &exact("1.example"), None), None);
    }

    #[test]
    fn group_c_drops_public_suffix_and_platform_apex() {
        let c = ctx(|d| d.hosting = set(&["pages.dev"]));
        for e in [suffix("com"), exact("github.io"), suffix("pages.dev")] {
            assert_eq!(
                group_c_rule(&c, &e),
                Some(GroupCRule::SuffixOrPlatform),
                "{e:?}"
            );
        }
        assert_eq!(group_c_rule(&c, &exact("ads.pages.dev")), None);
        assert_eq!(group_c_rule(&ctx(|_| {}), &exact("pages.dev")), None);
    }

    /// An exact entry on a shared name goes as a suffix entry does, whatever the kind of the entry.
    #[test]
    fn group_c_drops_exact_entries_on_a_public_suffix_or_platform() {
        let c = ctx(|d| d.hosting = set(&["plataforma.test"]));
        for name in ["test", "com.es", "github.io", "plataforma.test"] {
            assert_eq!(
                group_c_rule(&c, &exact(name)),
                Some(GroupCRule::SuffixOrPlatform),
                "{name}"
            );
        }
        assert_eq!(group_c_rule(&c, &exact("a.plataforma.test")), None);
    }

    #[test]
    fn brand_official_removes_exact_and_parent_not_subdomain_in_ads() {
        let c = ctx(|d| d.brand_official = set(&["www.marca.test"]));
        assert_eq!(
            group_c_rule(&c, &exact("www.marca.test")),
            Some(GroupCRule::BrandOfficial)
        );
        assert_eq!(
            group_c_rule(&c, &suffix("marca.test")),
            Some(GroupCRule::BrandOfficial)
        );
        assert_eq!(group_c_rule(&c, &exact("marca.test")), None);
        assert_eq!(group_c_rule(&c, &exact("ads.www.marca.test")), None);
        // Never-block is not a group (c) rule here: it acts at the union, as before.
        let nb = ctx(|d| d.never_block = set(&["www.marca.test"]));
        assert_eq!(group_c_rule(&nb, &exact("www.marca.test")), None);
    }

    #[test]
    fn restricted_file_rules() {
        assert!(read_restricted("# only a comment\n").is_err());
        for bad in ["gov", "tld:", "tld:GOV", "xx:gov", "tld:gov\ntld:gov"] {
            assert!(read_restricted(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn ads_trackers_exceptions_file_rules() {
        let ok = read_ads_trackers_exceptions("# c\n\nweb.test\nsub.otra.test\n").unwrap();
        assert_eq!(ok, set(&["web.test", "sub.otra.test"]));
        assert!(
            read_ads_trackers_exceptions("# only a header\n")
                .unwrap()
                .is_empty()
        );
        for bad in [
            "web.test\tmotivo\n",
            "web.test motivo\n",
            " web.test\n",
            "*.web.test\n",
            "||web.test^\n",
            "Web.test\n",
            "web\n",
            "web.test\nweb.test\n",
        ] {
            assert!(read_ads_trackers_exceptions(bad).is_err(), "{bad:?}");
        }
        let c = ctx(|d| d.ads_trackers_exceptions = set(&["web.test"]));
        assert!(ads_trackers_exception(&c, &exact("web.test")));
        assert!(ads_trackers_exception(&c, &suffix("web.test")));
        assert!(!ads_trackers_exception(&c, &exact("sub.web.test")));
        assert!(!ads_trackers_exception(&c, &suffix("test")));
        assert_eq!(group_c_rule(&c, &exact("web.test")), None);
    }

    #[test]
    fn tenancy_file_rules() {
        let ok = "# c\nfirebaseio.com\thttps://firebase.example/docs\t2026-12-20\n";
        assert_eq!(read_tenancy(ok).unwrap(), set(&["firebaseio.com"]));
        // No line at all would turn the set off (review FP-1, I-1).
        assert!(read_tenancy("").is_err());
        assert!(read_tenancy("# only a comment\n").is_err());
        for bad in [
            "*.azurefd.net\thttps://a.example/\t2026-12-20",
            "com\thttps://a.example/\t2026-12-20",
            "Firebaseio.com\thttps://a.example/\t2026-12-20",
            "firebaseio.com\thttp://a.example/\t2026-12-20",
            "firebaseio.com\thttps://a.example/\t2026-13-01",
            "firebaseio.com\thttps://a.example/",
            "a.test\thttps://a.example/\t2026-12-20\na.test\thttps://a.example/\t2026-12-20",
        ] {
            assert!(read_tenancy(bad).is_err(), "{bad}");
        }
    }

    /// The shared vectors (`scripts/testdata/fp_vectors.tsv`), also read by the Python exit check of Task FP-4.
    #[test]
    fn fp_vectors_tsv_agrees() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../../scripts/testdata/fp_vectors.tsv"
        );
        let text = std::fs::read_to_string(path).unwrap();
        let mut psl_rules = Vec::new();
        let mut data = FpData::default();
        let mut restricted = Vec::new();
        let mut fps = Vec::new();
        let mut popular = Vec::new();
        let mut vectors = Vec::new();
        for line in text.lines().filter(|l| !l.starts_with('#')) {
            let fields: Vec<&str> = line.split('\t').collect();
            match fields.as_slice() {
                [set, value] => {
                    let v = (*value).to_owned();
                    match *set {
                        "@psl" => psl_rules.push(v),
                        "@hosting" => drop(data.hosting.insert(v)),
                        "@tenancy" => drop(data.tenancy.insert(v)),
                        "@never-block" => drop(data.never_block.insert(v)),
                        "@brand" => drop(data.brand_official.insert(v)),
                        "@exact" => drop(data.exact_user_content.insert(v)),
                        "@restricted" => restricted.push(v),
                        "@false-positive" => fps.push(v),
                        "@popular" => popular.push(v),
                        other => panic!("unknown set {other}"),
                    }
                }
                [entry, kind, want] => vectors.push((*entry, *kind, *want)),
                _ => panic!("bad line {line:?}"),
            }
        }
        data.restricted = read_restricted(&restricted.join("\n")).unwrap();
        let dat = format!(
            "// ===BEGIN ICANN DOMAINS===\n{}\n// ===END ICANN DOMAINS===\n// ===BEGIN PRIVATE DOMAINS===\n// ===END PRIVATE DOMAINS===\n",
            psl_rules.join("\n")
        );
        let psl = PublicSuffixes::from_kps1(&kps1_from_psl_dat(&dat).unwrap()).unwrap();
        let fp_text = header()
            + &fps
                .iter()
                .map(|n| format!("{n}\t2026-12-20\tretirada:2026-12-20-1\tx\n"))
                .collect::<String>();
        data.false_positives = read_false_positives(&fp_text, &psl).unwrap();
        let mut c = FpContext::new(psl, data);
        for host in &popular {
            c.add_popular(host, 1000);
        }
        assert!(vectors.len() >= 40, "only {} vectors", vectors.len());
        let mut wrong = Vec::new();
        for (entry, kind, want) in vectors {
            let e = match entry.strip_prefix("||").and_then(|r| r.strip_suffix('^')) {
                Some(name) => suffix(name),
                None => exact(entry),
            };
            let got = match kind {
                "phishing" | "malware" => danger_rule(&c, &e, None).map(FpRule::label),
                "ads" | "trackers" | "shorteners" => group_c_rule(&c, &e).map(GroupCRule::label),
                "hashes" | "hosting" | "psl" | "exclude" => None,
                other => panic!("unknown kind {other}"),
            }
            .unwrap_or("-");
            if got != want {
                wrong.push(format!("{entry} {kind}: got {got}, want {want}"));
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    /// Plan 5c Task FP-4: the 90 legitimate names of FP-0 (`scripts/testdata/fp0_regression.tsv`, also read by the
    /// Python exit gate) are each removed by their expected rule, with the repository's own data, the rules of the
    /// real PSL they fall under and a fabricated popularity file holding every one. A failure names a hash only.
    #[test]
    fn fp0_regression_tsv_agrees() {
        let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../../..");
        let read = |p: &str| std::fs::read_to_string(format!("{root}/{p}")).unwrap();
        let names = |text: String| -> HashSet<String> {
            text.lines()
                .map(str::trim)
                .filter(|l| !l.is_empty() && !l.starts_with('#'))
                .map(str::to_owned)
                .collect()
        };
        let rules = "co com es fi fr in io it jp live me ms net org pl ru site uk us gov ac.uk co.uk gob.es \
                     amplifyapp.com ind.in myjino.ru servebbs.org torino.it yolasite.com za.com *.ewp.live \
                     github.io githubusercontent.com googleapis.com pages.dev";
        let dat = format!(
            "// ===BEGIN ICANN DOMAINS===\n{}\n// ===END ICANN DOMAINS===\n// ===BEGIN PRIVATE DOMAINS===\n// ===END PRIVATE DOMAINS===\n",
            rules.split_whitespace().collect::<Vec<_>>().join("\n")
        );
        let kps1 = kps1_from_psl_dat(&dat).unwrap();
        let never_block = names(read("data/never-block.txt"));
        let brand_official = read_brand_official(&read("data/marcas.json")).unwrap();
        let hosting: HashSet<String> = names(read("data/alojamientos.txt"))
            .into_iter()
            .filter(|h| hosting_entry_hides_protected(&never_block, &brand_official, h).is_none())
            .collect();
        let data = FpData {
            hosting,
            tenancy: read_tenancy(&read("data/plataformas-multiusuario.txt")).unwrap(),
            never_block,
            brand_official,
            exact_user_content: names(read("data/alojamientos-exactos.txt")),
            restricted: read_restricted(&read("data/sufijos-restringidos.txt")).unwrap(),
            false_positives: read_false_positives(
                &read("data/falsos-positivos.txt"),
                &PublicSuffixes::from_kps1(&kps1).unwrap(),
            )
            .unwrap(),
            ads_trackers_exceptions: read_ads_trackers_exceptions(&read(
                "data/excepciones-anuncios-rastreo.txt",
            ))
            .unwrap(),
        };
        let mut c = FpContext::new(PublicSuffixes::from_kps1(&kps1).unwrap(), data);
        let tsv = read("scripts/testdata/fp0_regression.tsv");
        let mut lines = tsv.lines();
        assert_eq!(lines.next(), Some("name\texpected_rule\tcrux_2026_11"));
        let rows: Vec<(&str, &str)> = lines
            .map(|l| {
                let f: Vec<&str> = l.split('\t').collect();
                assert_eq!(f.len(), 3, "a line is not three columns");
                (f[0], f[1])
            })
            .collect();
        assert_eq!(rows.len(), 90);
        for (name, _) in &rows {
            c.add_popular(name, 1000);
        }
        let hash = |n: &str| {
            hex::encode(korin_core::hashset::sha256_reader(n.as_bytes()).unwrap())
                .get(..12)
                .unwrap_or_default()
                .to_owned()
        };
        let wrong: Vec<String> = rows
            .iter()
            .filter(|(n, want)| danger_rule(&c, &exact(n), None).map(FpRule::label) != Some(*want))
            .map(|(n, _)| hash(n))
            .collect();
        assert!(wrong.is_empty(), "{wrong:?}");
    }

    /// Rule 5's report rank is the CrUX bucket: the best bucket among the names of the chain.
    #[test]
    fn popularity_rank_is_the_crux_bucket() {
        let mut c = ctx(|d| d.hosting = set(&["pages.dev"]));
        c.add_popular("www.tienda.test", 5000);
        c.add_popular("tienda.test", 50_000);
        c.add_popular("pages.dev", 1000);
        assert_eq!(c.popular().rank("tienda.test"), Some(5000));
        assert_eq!(
            popularity_rank(&c, "login.tienda.test", "tienda.test"),
            Some(5000)
        );
        assert_eq!(
            danger_rule(&c, &exact("login.tienda.test"), None),
            Some(FpRule::Popular)
        );
        // The platform apex is popular, its tenant is its own registrable domain.
        assert_eq!(
            popularity_rank(&c, "evil.pages.dev", "evil.pages.dev"),
            None
        );
        assert_eq!(danger_rule(&c, &exact("evil.pages.dev"), None), None);
        // Rules 1 to 4 come first: a popular public suffix is rule 1.
        assert_eq!(
            danger_rule(&c, &exact("pages.dev"), None),
            Some(FpRule::SuffixOrPlatform)
        );
    }

    /// Rule 6 (decisions-7 §65.4): a held source corroborates nothing; a source in a `copies`
    /// relation (either way) is not a second source.
    #[test]
    fn held_source_corroborates_nothing() {
        let entries = [exact("estafa.test"), suffix("otra.test")];
        fn source<'a>(
            id: &'a str,
            copies: &'a [String],
            held: bool,
            e: &[Entry],
        ) -> DangerSource<'a> {
            DangerSource {
                id,
                copies,
                held,
                index: SourceIndex::new(e.iter()),
            }
        }
        let none: &[String] = &[];
        let community = DangerSource {
            id: "comunidad",
            copies: none,
            held: false,
            index: SourceIndex::new([exact("estafa.test")].iter()),
        };
        let held = [source("retenida", none, true, &entries)];
        assert!(!corroborated(&held, &community, &exact("estafa.test")));
        let free = [source("libre", none, false, &entries)];
        assert!(corroborated(&free, &community, &exact("estafa.test")));
        // A suffix entry covers the name and its subdomains, never a parent.
        assert!(corroborated(&free, &community, &exact("x.otra.test")));
        assert!(corroborated(&free, &community, &exact("otra.test")));
        assert!(!corroborated(&free, &community, &exact("test")));
        // Its own entries never count.
        assert!(!corroborated(
            std::slice::from_ref(&community),
            &community,
            &exact("estafa.test")
        ));
        // `copies`, in either direction.
        let copies_community = ["comunidad".to_owned()];
        let copier = [source("copia", &copies_community, false, &entries)];
        assert!(!corroborated(&copier, &community, &exact("estafa.test")));
        let copied = ["libre".to_owned()];
        let copying = DangerSource {
            copies: &copied,
            ..community
        };
        assert!(!corroborated(&free, &copying, &exact("estafa.test")));
        // In the rule: uncorroborated community entries are rule 6, after rules 1 to 5.
        let c = ctx(|_| {});
        let alone = |_: &Entry| false;
        let listed = |_: &Entry| true;
        assert_eq!(
            danger_rule(&c, &exact("estafa.test"), Some(&alone)),
            Some(FpRule::Confidence)
        );
        assert_eq!(danger_rule(&c, &exact("estafa.test"), Some(&listed)), None);
    }

    /// Review of FP-2, m-5: a community suffix entry blocks every subdomain, so only a suffix
    /// entry of another source (the same name or a parent) backs it; a name entry backs the name.
    #[test]
    fn community_suffix_needs_a_suffix_to_corroborate() {
        let none: &[String] = &[];
        let community = DangerSource {
            id: "comunidad",
            copies: none,
            held: false,
            index: SourceIndex::default(),
        };
        let other = |e: &[Entry]| DangerSource {
            id: "otra",
            copies: none,
            held: false,
            index: SourceIndex::new(e.iter()),
        };
        let exact_only = [other(&[exact("x.test")])];
        assert!(!corroborated(&exact_only, &community, &suffix("x.test")));
        assert!(corroborated(&exact_only, &community, &exact("x.test")));
        let same_suffix = [other(&[suffix("x.test")])];
        assert!(corroborated(&same_suffix, &community, &suffix("x.test")));
        assert!(corroborated(&same_suffix, &community, &suffix("a.x.test")));
        assert!(!corroborated(&same_suffix, &community, &suffix("test")));
        let sub_only = [other(&[suffix("a.x.test")])];
        assert!(!corroborated(&sub_only, &community, &suffix("x.test")));
    }

    /// An entry of a source that dates its entries is dropped after `max_entry_age_days`; an
    /// unreadable date never keeps it.
    #[test]
    fn entry_older_than_max_age_is_dropped() {
        assert!(!entry_too_old("2025-06-28", "2026-12-20", 540));
        assert!(entry_too_old("2025-06-27", "2026-12-20", 540));
        assert!(entry_too_old("2025-13-01", "2026-12-20", 540));
        assert!(entry_too_old("", "2026-12-20", 540));
    }

    #[test]
    fn popularity_month_from_the_file_name() {
        assert_eq!(file_name_months("202611.csv.gz"), ["2026-11"]);
        assert_eq!(file_name_months("crux-202611.csv"), ["2026-11"]);
        assert!(file_name_months("current.csv").is_empty());
        assert!(file_name_months("top1000000.csv").is_empty());
        assert_eq!(
            file_name_months("202611-202612.csv"),
            ["2026-11", "2026-12"]
        );
    }

    #[test]
    fn popularity_month_from_the_end_of_the_data_month() {
        assert_eq!(popularity_month_problem("2026-11", "2027-01-29", 60), None);
        assert_eq!(
            popularity_month_problem("2026-11", "2027-01-30", 60),
            Some("old")
        );
        assert_eq!(
            popularity_month_problem("2026-11", "2027-01-31", 60),
            Some("old")
        );
        assert_eq!(popularity_month_problem("2026-12", "2026-12-20", 60), None);
        assert_eq!(
            popularity_month_problem("2027-01", "2026-12-20", 60),
            Some("future")
        );
        assert_eq!(popularity_month_problem("2024-02", "2024-04-29", 60), None);
        assert_eq!(
            popularity_month_problem("2024-02", "2024-04-30", 60),
            Some("old")
        );
        for bad in ["2026-13", "2026-1", "26-11-01", "2026/11", "+026-11"] {
            assert_eq!(
                popularity_month_problem(bad, "2026-12-20", 60),
                Some("month"),
                "{bad}"
            );
        }
    }

    #[test]
    fn crux_csv_reader() {
        let r = read_crux_csv(
            "origin,rank\r\nhttps://www.Tienda.test,1000\nhttp://blog.test:8080,5000\nhttps://[::1],1000\n\
             https://192.0.2.1,1000\nhttps://lejos.test,5000000\n\n",
            1_000_000,
        )
        .unwrap();
        assert_eq!(
            r.rows,
            [
                ("www.tienda.test".to_owned(), 1000),
                ("blog.test".to_owned(), 5000)
            ]
        );
        assert_eq!(r.skipped, 2);
        for bad in [
            "",
            "rank,origin\nhttps://a.test,1000\n",
            "origin,rank\nhttps://a.test\n",
            "origin,rank\na.test,1000\n",
            "origin,rank\nhttps://a.test,0\n",
            "origin,rank\nhttps://a.test,mil\n",
        ] {
            assert!(read_crux_csv(bad, 1_000_000).is_err(), "{bad:?}");
        }
        assert_eq!(
            read_canaries("# x\nTienda.test.\n").unwrap(),
            ["tienda.test"]
        );
        assert!(read_canaries("# only a comment\n").is_err());
        assert!(read_canaries("no es un nombre\n").is_err());
    }

    #[test]
    fn dates() {
        for ok in ["2026-12-20", "2024-02-29", "2000-02-29"] {
            assert!(valid_date(ok), "{ok}");
        }
        for bad in [
            "2026-12-2",
            "2026-02-29",
            "1900-02-29",
            "2026-00-10",
            "2026-1a-01",
            "+026-12-20",
        ] {
            assert!(!valid_date(bad), "{bad}");
        }
    }

    // -----------------------------------------------------------------------------------------
    // Plan 5c Task FP-5c (amendment 73, §95.4, §96.1.2–3): rule-7 lines never lapse; a source
    // outside the fourth field that lists the name is counted, never named outside a local run.
    // -----------------------------------------------------------------------------------------

    fn rule7(lines: &[(&str, &[&str])]) -> Rule7 {
        lines
            .iter()
            .map(|(n, ids)| ((*n).to_owned(), set(ids)))
            .collect()
    }

    #[test]
    fn false_positive_lines_keep_their_fourth_field() {
        let text = header()
            + "empresa.test\t2026-12-20\tretirada:2026-12-20-1\tcert-polska,otra\n"
            + "tienda.test\t2026-12-21\tretirada:2026-12-21-1\tcert-polska\n";
        let fps = read_false_positives(&text, &psl()).unwrap();
        assert_eq!(
            fps,
            rule7(&[
                ("empresa.test", &["cert-polska", "otra"]),
                ("tienda.test", &["cert-polska"])
            ])
        );
    }

    #[test]
    fn rule7_line_holds_against_a_new_source() {
        // The line names only `cert-polska`; any other source, present or future, is removed too:
        // no line lapses (amendment 73 removed `override_lapsed`).
        let c = ctx(|d| d.false_positives = rule7(&[("empresa.test", &["cert-polska"])]));
        for name in ["empresa.test", "www.empresa.test"] {
            assert_eq!(
                danger_rule(&c, &exact(name), None),
                Some(FpRule::FalsePositive),
                "{name}"
            );
            assert_eq!(
                danger_rule(&c, &suffix(name), None),
                Some(FpRule::FalsePositive),
                "{name}"
            );
        }
    }

    #[test]
    fn suffix_entry_above_a_rule7_name_is_removed_under_rule7() {
        // §116: a suffix entry that covers a withdrawn name is removed, as rule 3 removes one above
        // a protected name; an exact entry on the parent or a sibling, or a suffix on a sibling,
        // stays.
        let c = ctx(|d| d.false_positives = rule7(&[("login.empresa.test", &["cert-polska"])]));
        let r = danger_removal(&c, &suffix("empresa.test"), None).unwrap();
        assert_eq!(
            (r.rule, r.matched.as_str()),
            (FpRule::FalsePositive, "login.empresa.test")
        );
        for kept in [
            exact("empresa.test"),
            exact("otra.empresa.test"),
            suffix("otra.empresa.test"),
        ] {
            assert_eq!(danger_rule(&c, &kept, None), None, "{kept:?}");
        }
    }

    // -----------------------------------------------------------------------------------------
    // The engine blocks a name and the same name with one `www.` as one site: an entry goes out if
    // its pair would by rule 1, 1b, 2, 3, 5 or 7.
    // -----------------------------------------------------------------------------------------

    #[test]
    fn a_withdrawal_takes_out_the_www_pair_both_ways() {
        for line in ["empresa.test", "www.empresa.test"] {
            let c = ctx(|d| d.false_positives = rule7(&[(line, &["cert-polska"])]));
            for name in ["empresa.test", "www.empresa.test"] {
                for e in [exact(name), suffix(name)] {
                    let r = danger_removal(&c, &e, None).unwrap();
                    let got = (r.rule, r.matched.as_str());
                    assert_eq!(got, (FpRule::FalsePositive, line), "{e:?}");
                }
            }
            assert_eq!(danger_rule(&c, &exact("www.otra.test"), None), None);
        }
        // Only the pair: another subdomain of the name stays.
        let c = ctx(|d| d.false_positives = rule7(&[("www.empresa.test", &["cert-polska"])]));
        assert_eq!(danger_rule(&c, &exact("mail.empresa.test"), None), None);
    }

    #[test]
    fn a_rule_on_the_www_pair_removes_the_entry() {
        let mut c = ctx(|d| {
            d.never_block = set(&["www.nunca.test"]);
            d.brand_official = set(&["www.marca.test"]);
            d.exact_user_content = set(&["fotos.test", "www.sitios.test"]);
            d.hosting = set(&["plataforma.test", "www.casa.test"]);
            d.tenancy = set(&["inquilinos.test"]);
        });
        c.popular.add("www.visitada.test", 5_000);
        for (name, rule, pair) in [
            ("nunca.test", FpRule::Protected, "www.nunca.test"),
            ("marca.test", FpRule::Protected, "www.marca.test"),
            ("www.fotos.test", FpRule::ExactUserContent, "fotos.test"),
            ("sitios.test", FpRule::ExactUserContent, "www.sitios.test"),
            (
                "www.plataforma.test",
                FpRule::SuffixOrPlatform,
                "plataforma.test",
            ),
            ("casa.test", FpRule::SuffixOrPlatform, "www.casa.test"),
            (
                "www.inquilinos.test",
                FpRule::SuffixOrPlatform,
                "inquilinos.test",
            ),
            ("www.github.io", FpRule::SuffixOrPlatform, "github.io"),
            ("visitada.test", FpRule::Popular, "www.visitada.test"),
        ] {
            let r = danger_removal(&c, &exact(name), None).expect(name);
            assert_eq!((r.rule, r.matched.as_str()), (rule, pair), "{name}");
        }
        // The alarm of the source counts the popularity of the pair.
        let r = danger_removal(&c, &exact("visitada.test"), None).unwrap();
        assert_eq!((r.rank, r.chain_rank), (Some(5_000), Some(5_000)));
        // Any other subdomain is no pair, and rule 6 does not ask for the pair.
        for name in ["mail.visitada.test", "ana.fotos.test", "malo.test"] {
            assert_eq!(danger_rule(&c, &exact(name), None), None, "{name}");
        }
        let only = |e: &Entry| e.0 == "malo.test";
        assert_eq!(danger_rule(&c, &exact("malo.test"), Some(&only)), None);
        // Group (c) has no pairs.
        assert_eq!(group_c_rule(&c, &exact("marca.test")), None);
    }

    #[test]
    fn an_entry_whose_www_pair_is_a_rule7_name_is_counted_as_relisted() {
        let lines = rule7(&[("www.empresa.test", &["cert-polska"])]);
        let entries = [exact("empresa.test"), exact("otra.test")];
        let got = rule7_relisted(&lines, &[("nueva", &entries[..])]);
        assert_eq!(got.keys().collect::<Vec<_>>(), ["www.empresa.test"]);
        assert!(rule7_relisted(&lines, &[("cert-polska", &entries[..])]).is_empty());
        let other = [exact("mail.empresa.test")];
        assert!(rule7_relisted(&lines, &[("nueva", &other[..])]).is_empty());
    }

    #[test]
    fn suffix_above_a_rule7_name_is_counted_from_any_source() {
        // §116: a suffix entry above the name is counted whether or not its source is in the
        // line's fourth field; an exact entry on the parent or a sibling is not.
        let lines = rule7(&[("login.empresa.test", &["cert-polska"])]);
        let above = [suffix("empresa.test")];
        for id in ["cert-polska", "nueva"] {
            let got = rule7_relisted(&lines, &[(id, &above[..])]);
            assert_eq!(
                got.keys().collect::<Vec<_>>(),
                ["login.empresa.test"],
                "{id}"
            );
        }
        let exacts = [exact("empresa.test"), exact("otra.empresa.test")];
        assert!(rule7_relisted(&lines, &[("nueva", &exacts[..])]).is_empty());
    }

    #[test]
    fn new_source_listing_a_rule7_name_is_counted_as_relisted() {
        let lines = rule7(&[
            ("empresa.test", &["cert-polska"]),
            ("tienda.test", &["cert-polska"]),
            ("otra.test", &["cert-polska"]),
            ("cuarta.test", &["nueva"]),
        ]);
        let cert = [exact("empresa.test"), exact("tienda.test")];
        // `nueva` lists empresa.test itself, a name under tienda.test and a suffix entry above
        // otra.test (which would block it); cuarta.test names `nueva` in its fourth field.
        let nueva = [
            exact("empresa.test"),
            exact("login.tienda.test"),
            suffix("otra.test"),
            exact("cuarta.test"),
            exact("ajeno.test"),
        ];
        let got = rule7_relisted(&lines, &[("cert-polska", &cert[..]), ("nueva", &nueva[..])]);
        let want: BTreeMap<String, BTreeSet<String>> = ["empresa.test", "otra.test", "tienda.test"]
            .iter()
            .map(|n| ((*n).to_owned(), ["nueva".to_owned()].into()))
            .collect();
        assert_eq!(got, want);
        // A source in the fourth field re-listing its own name is not counted.
        assert!(rule7_relisted(&lines, &[("cert-polska", &cert[..])]).is_empty());
        // A name entry above the line's name lists a different name: not counted.
        let sub = rule7(&[("login.banco.test", &["c"])]);
        let name_above = [exact("banco.test")];
        assert!(rule7_relisted(&sub, &[("x", &name_above[..])]).is_empty());
        let suffix_above = [suffix("banco.test")];
        assert_eq!(rule7_relisted(&sub, &[("x", &suffix_above[..])]).len(), 1);
    }

    #[test]
    fn reference_has_the_fixed_form() {
        for bad in [
            "revision-mensual:2026-12-20-1",
            "retirada:2026-12-20",
            "retirada:2026-12-20-1-reclamacion",
            "retirada:2026-12-20-1 reclamación",
            "Retirada:2026-12-20-1",
            "retirada:20261220-1",
            "§65.3",
            "aviso:17",
        ] {
            let line = format!("empresa.test\t2026-12-20\t{bad}\tcert-polska\n");
            assert!(
                read_false_positives(&(header() + &line), &psl()).is_err(),
                "{bad}"
            );
        }
        let ok = "empresa.test\t2026-12-20\tretirada:2026-12-20-12\tcert-polska\n";
        assert!(read_false_positives(&(header() + ok), &psl()).is_ok());
    }

    #[test]
    fn override_on_platform_or_protected_name_is_refused() {
        let base = |d: &mut FpData| {
            d.hosting = set(&["pages.dev"]);
            d.tenancy = set(&["plataforma.test"]);
            d.never_block = set(&["protegido.test"]);
            d.brand_official = set(&["marca.test"]);
        };
        for name in [
            "pages.dev",
            "plataforma.test",
            "protegido.test",
            "marca.test",
        ] {
            let mut d = FpData::default();
            base(&mut d);
            d.false_positives = rule7(&[(name, &["x"])]);
            assert!(check_rule7_names(&d).is_err(), "{name}");
        }
        // A name under a platform (its own registrable domain) or any other name is accepted.
        let mut d = FpData::default();
        base(&mut d);
        d.false_positives = rule7(&[("algo.pages.dev", &["x"]), ("empresa.test", &["x"])]);
        assert!(check_rule7_names(&d).is_ok());
    }

    #[test]
    fn run_summary_counts_rule7_lines() {
        let counts = RetiradaCounts {
            lines: 3,
            relisted: 1,
            relisted_since: Some("2026-12-18".into()),
        };
        assert_eq!(
            counts.report_lines(),
            [
                "retirada_lines 3",
                "retirada_relisted 1",
                "retirada_relisted_since 2026-12-18"
            ]
        );
        let none = RetiradaCounts {
            lines: 0,
            relisted: 0,
            relisted_since: None,
        };
        assert_eq!(
            none.report_lines(),
            [
                "retirada_lines 0",
                "retirada_relisted 0",
                "retirada_relisted_since none"
            ]
        );
    }

    #[test]
    fn relisted_since_is_carried_while_total_is_positive() {
        let prev = |n: u64, since: Option<&str>| PreviousRetirada {
            relisted: n,
            relisted_since: since.map(str::to_owned),
        };
        let today = "2026-12-20";
        // Total 0: null, whatever came before.
        assert_eq!(
            relisted_since(0, today, Some(&prev(4, Some("2026-12-01")))),
            None
        );
        // A run that goes on keeps its first day.
        assert_eq!(
            relisted_since(2, today, Some(&prev(4, Some("2026-12-01")))).as_deref(),
            Some("2026-12-01")
        );
        // A new run (previous total 0, or no previous counts) starts today.
        assert_eq!(
            relisted_since(2, today, Some(&prev(0, None))).as_deref(),
            Some(today)
        );
        assert_eq!(relisted_since(2, today, None).as_deref(), Some(today));
        // A previous date that cannot be the start of this run (absent, not a date, after today)
        // is not carried: the run starts today.
        for bad in [None, Some("2026-13-01"), Some("2026-12-21"), Some("ayer")] {
            assert_eq!(
                relisted_since(2, today, Some(&prev(4, bad))).as_deref(),
                Some(today),
                "{bad:?}"
            );
        }
    }

    /// The shared format of the three rule-7 lines of `build.out` (`scripts/testdata/
    /// retirada_counts.tsv`), also read by `publish_lists.py` (which writes them into
    /// `source-counts.json`) and `fp_triage.py`'s reader (`scripts/test_retirada_counts.py`).
    #[test]
    fn retirada_counts_tsv_agrees() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../../scripts/testdata/retirada_counts.tsv"
        );
        let text = std::fs::read_to_string(path).unwrap();
        let mut seen = 0;
        for line in text
            .lines()
            .filter(|l| !l.starts_with('#') && !l.is_empty())
        {
            let [verdict, lines, relisted, since, report] =
                line.split('\t').collect::<Vec<_>>()[..]
            else {
                panic!("bad line {line:?}");
            };
            if verdict != "ok" {
                continue;
            }
            let counts = RetiradaCounts {
                lines: lines.parse().unwrap(),
                relisted: relisted.parse().unwrap(),
                relisted_since: (since != "null").then(|| since.to_owned()),
            };
            assert_eq!(counts.report_lines().join(" | "), report, "{line}");
            seen += 1;
        }
        assert!(seen >= 3, "only {seen} ok cases");
    }

    /// Plan 5c Task FP-2 Step 6 (review m-3): NOTICE carries the attribution of the popularity list literally, the
    /// same text the build report prints (`fuentes-de-datos.md` §10.2, condition 6), as one line of its own.
    #[test]
    fn notice_carries_the_crux_attribution_literally() {
        let notice =
            std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../../NOTICE"))
                .unwrap();
        let line = format!("- {CRUX_ATTRIBUTION}");
        assert_eq!(
            notice.lines().filter(|l| *l == line).count(),
            1,
            "NOTICE must carry fp::CRUX_ATTRIBUTION once, literally, as \"- <attribution>\""
        );
    }
}
