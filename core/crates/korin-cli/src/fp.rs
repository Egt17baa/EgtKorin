// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
//! False-positive control of `korin lists build` (plan 5c, Task FP-1; decisions-7 §64.6, §66.2,
//! §100.8): the rules that take out of the danger lists (`phishing`, `malware`) and of group (c)
//! (`ads`, `trackers`, `shorteners`) the entries of upstream sources that would touch legitimate
//! sites. Precision comes before coverage: a removed entry gives nothing (no alarm and no
//! «Caution»). The rules and their order are specified in `docs/formats.md`, «Control de falsos
//! positivos».
//!
//! Every reader here fails closed: a file of the control that cannot be read whole is an error,
//! so the build publishes nothing rather than skip a rule.

use korin_core::check::{HostKind, PublicSuffixes, parse_brands, parse_host};
use korin_core::domain::normalize;
use korin_core::filter::MatchKind;
use std::collections::HashSet;

/// One entry of a source, already normalised (ASCII, lowercase, no final dot).
pub type Entry = (String, MatchKind);

/// The rule of the danger lists that removes an entry. The first rule that matches is the one
/// reported ([`FpRule::label`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum FpRule {
    /// «1»: a public suffix, or the apex of a `hosting` platform or of the tenancy file.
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
    /// «5»: popularity (Task FP-2).
    #[allow(dead_code)]
    Popular,
    /// «6»: nature of the source (Task FP-2).
    #[allow(dead_code)]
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
}

impl GroupCRule {
    /// The rule's label, as the report writes it.
    pub fn label(self) -> &'static str {
        match self {
            GroupCRule::SuffixOrPlatform => "c1",
            GroupCRule::BrandOfficial => "c3",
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
    /// `data/falsos-positivos.txt`.
    pub false_positives: HashSet<String>,
}

/// The control's context: the real PSL and [`FpData`], with the parents of the protected names.
pub struct FpContext {
    psl: PublicSuffixes,
    data: FpData,
    /// Proper parents of never-block names and official brand domains (rule 3, suffix entries).
    protected_parents: HashSet<String>,
    /// Proper parents of official brand domains (group (c)).
    brand_parents: HashSet<String>,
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
        let brand_parents = parents_of(data.brand_official.iter());
        FpContext {
            psl,
            data,
            protected_parents,
            brand_parents,
        }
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
pub fn danger_rule(ctx: &FpContext, entry: &Entry) -> Option<FpRule> {
    let (name, kind) = entry;
    let name = name.as_str();
    // An IP literal never has a registrable domain (its last label is a number, or it has a `:`), so rules 1
    // and 1b are told apart here.
    let Some(r) = registrable(ctx, name) else {
        return Some(if is_ip_literal(name) {
            FpRule::IpLiteral
        } else {
            FpRule::SuffixOrPlatform
        });
    };
    if ctx.data.exact_user_content.contains(name) {
        return Some(FpRule::ExactUserContent);
    }
    if chain(name, &r).iter().any(|n| ctx.protected(n))
        || (*kind == MatchKind::Suffix && ctx.protected_parents.contains(name))
    {
        return Some(FpRule::Protected);
    }
    if ctx.data.restricted.covers(&r) {
        return Some(FpRule::Restricted);
    }
    if std::iter::once(name)
        .chain(proper_parents(name))
        .any(|n| ctx.data.false_positives.contains(n))
    {
        return Some(FpRule::FalsePositive);
    }
    None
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

/// `data/falsos-positivos.txt` (§65.3.5, enmienda 73): the header, then
/// `<name>\t<YYYY-MM-DD>\tretirada:<YYYY-MM-DD>-<n>\t<source ids, comma-separated>`. A line that
/// is a public suffix, or lacks a field, invalidates the whole file. The file may have no line.
pub fn read_false_positives(text: &str, psl: &PublicSuffixes) -> Result<HashSet<String>, String> {
    let header = FALSE_POSITIVES_HEADER.join("\n") + "\n";
    if !text.replace("\r\n", "\n").contains(&header) {
        return Err("the three header lines of rule 7 are missing or changed".into());
    }
    let mut out = HashSet::new();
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
        if !out.insert(name.clone()) {
            return Err(format!("line {n}: {name:?} given twice"));
        }
    }
    Ok(out)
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
            danger_rule(&c, &exact("safe.test")),
            Some(FpRule::Protected)
        );
        let empty = ctx(|_| {});
        assert_eq!(danger_rule(&empty, &exact("safe.test")), None);
    }

    #[test]
    fn subdomain_of_single_owner_name_is_removed() {
        let c = ctx(|d| d.brand_official = set(&["marca.example"]));
        assert_eq!(
            danger_rule(&c, &exact("login.marca.example")),
            Some(FpRule::Protected)
        );
        assert_eq!(
            danger_rule(&ctx(|_| {}), &exact("login.marca.example")),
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
            assert_eq!(danger_rule(&c, &e), Some(FpRule::Protected), "{e:?}");
        }
        assert_eq!(danger_rule(&c, &exact("marca-login.example")), None);
    }

    #[test]
    fn entry_under_platform_suffix_is_kept() {
        let c = ctx(|d| {
            d.hosting = set(&["pages.dev"]);
            d.never_block = set(&["google.com"]);
        });
        assert_eq!(danger_rule(&c, &exact("evil.pages.dev")), None);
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
                danger_rule(&c, &suffix(name)),
                Some(FpRule::SuffixOrPlatform),
                "{name}"
            );
        }
        // Without the hosting and tenancy lines the two platform apexes are ordinary names.
        let plain = ctx(|_| {});
        assert_eq!(danger_rule(&plain, &exact("pages.dev")), None);
        assert_eq!(danger_rule(&plain, &exact("web.app")), None);
    }

    #[test]
    fn suffix_entry_parent_of_protected_name_is_removed() {
        let c = ctx(|d| d.never_block = set(&["www.empresa.test"]));
        assert_eq!(
            danger_rule(&c, &suffix("empresa.test")),
            Some(FpRule::Protected)
        );
        // An exact entry of the parent blocks only the parent itself: it stays.
        assert_eq!(danger_rule(&c, &exact("empresa.test")), None);
    }

    #[test]
    fn restricted_suffix_entry_is_removed() {
        let c = ctx(|d| d.restricted = restricted());
        for name in ["x.gov", "ayto.gob.es", "uni.ac.uk", "a.b.uni.ac.uk"] {
            assert_eq!(
                danger_rule(&c, &exact(name)),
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
            assert_eq!(danger_rule(&c, &exact(name)), None, "{name}");
        }
        assert_eq!(danger_rule(&ctx(|_| {}), &exact("ayto.gob.es")), None);
    }

    #[test]
    fn exact_user_content_host_is_removed_from_danger_lists() {
        let c = ctx(|d| d.exact_user_content = set(&["sites.google.com"]));
        assert_eq!(
            danger_rule(&c, &exact("sites.google.com")),
            Some(FpRule::ExactUserContent)
        );
        // Only the host itself: a page under it is a path, an entry under it is another name.
        assert_eq!(danger_rule(&c, &exact("x.sites.google.com")), None);
    }

    #[test]
    fn false_positive_name_and_subdomains_are_removed() {
        let text = header() + "empresa.test\t2026-12-20\tretirada:2026-12-20-1\tcert-polska\n";
        let fps = read_false_positives(&text, &psl()).unwrap();
        let c = ctx(|d| d.false_positives = fps);
        for name in ["empresa.test", "a.b.empresa.test"] {
            assert_eq!(
                danger_rule(&c, &exact(name)),
                Some(FpRule::FalsePositive),
                "{name}"
            );
        }
        assert_eq!(danger_rule(&c, &exact("otraempresa.test")), None);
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
        assert_eq!(fps, set(&["empresa.com", "xn--bcher-kva.test"]));
        let c = ctx(|d| d.false_positives = fps);
        // Source entries arrive normalised by the list parser: case and final dot folded.
        let parsed = korin_core::lists::parse_list(
            "EMPRESA.com.\nxn--bcher-kva.test\nwww.xn--bcher-kva.test\n",
            korin_core::lists::ListFormat::Domains,
        );
        assert_eq!(parsed.domains.len(), 3);
        for e in &parsed.domains {
            assert_eq!(danger_rule(&c, e), Some(FpRule::FalsePositive), "{e:?}");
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
        assert_eq!(danger_rule(&c, &e), Some(FpRule::ExactUserContent));
        c.data.exact_user_content.clear();
        assert_eq!(danger_rule(&c, &e), Some(FpRule::Protected));
        c = ctx(|d| {
            d.restricted = restricted();
            d.false_positives = fps.clone();
        });
        assert_eq!(danger_rule(&c, &e), Some(FpRule::Restricted));
        c = ctx(|d| d.false_positives = fps);
        assert_eq!(danger_rule(&c, &e), Some(FpRule::FalsePositive));
        // An IP literal is 1b before any later rule; a suffix is 1 before all.
        let all = ctx(|d| {
            d.never_block = set(&["gob.es"]);
            d.restricted = restricted();
        });
        assert_eq!(
            danger_rule(&all, &suffix("gob.es")),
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
                danger_rule(&c, &exact(name)),
                Some(FpRule::IpLiteral),
                "{name}"
            );
        }
        assert_eq!(danger_rule(&c, &exact("1.example")), None);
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
        let c = FpContext::new(psl, data);
        assert!(vectors.len() >= 40, "only {} vectors", vectors.len());
        let mut wrong = Vec::new();
        for (entry, kind, want) in vectors {
            let e = match entry.strip_prefix("||").and_then(|r| r.strip_suffix('^')) {
                Some(name) => suffix(name),
                None => exact(entry),
            };
            let got = match kind {
                "phishing" | "malware" => danger_rule(&c, &e).map(FpRule::label),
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
}
