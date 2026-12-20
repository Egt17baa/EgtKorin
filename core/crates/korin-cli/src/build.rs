// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
//! `korin lists build`: turns downloaded blocklist sources into the published
//! artefacts (one `KFL2`/`KHS1`/`KPS1` file per list kind plus `manifest.json`).
//!
//! Everything is computed in memory and checked before anything is written:
//! a failed safety check (empty list, shrinkage, rollback, missing kind)
//! leaves the output directory untouched. The rules are specified in
//! `docs/formats.md`, section «Compilación de listas».

use korin_core::check::kps1_from_psl_dat;
use korin_core::filter::{DomainSet, MatchKind};
use korin_core::hashset::{
    EMPTY_SHA256, HashSet256, Sha256, parse_hash_csv_column, parse_hash_lines, sha256_reader,
};
use korin_core::lists::{ListFormat, parse_list};
use korin_core::manifest::{ListEntry, ListKind, Manifest, SourceInfo, validate_manifest_json};
use serde_json::{Map, Value};
use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::path::{Path, PathBuf};

// The false-positive control (plan 5c Task FP-1). A child module by path, so the `build_sources`
// fuzz target, which includes this file as it is, gets it too.
#[path = "fp.rs"]
pub mod fp;

/// Name, licence and URL prefix of `EgtKorin`'s own lists (`<own>/<kind>.txt`).
const OWN_NAME: &str = "EgtKorin";
const OWN_LICENSE: &str = "Apache-2.0";
const OWN_URL_PREFIX: &str = "https://github.com/Egt17baa/EgtKorin/blob/main/data/lists/";
/// URL prefix of every file of `data/`: the own lists of `--own <dir>` and of the caution kinds
/// (`--own <kind>=<file>`, `--own-exact <kind>=<file>`). No upstream source has it.
const OWN_DATA_URL_PREFIX: &str = "https://github.com/Egt17baa/EgtKorin/blob/main/data/";
/// Name of the project's own caution lists in the manifest (plan 5c Task 11).
const OWN_CAUTION_NAME: &str = "EgtKorin (lista propia)";
const LEGAL_PREFIX: &str = "docs/legal/fuentes-de-datos.md#";
/// The one url of a `psl` source (the same constant as `PSL_URL` in `scripts/fetch_sources.py`).
const PSL_URL: &str = "https://publicsuffix.org/list/public_suffix_list.dat";
const DEFAULT_MIN_RATIO: f64 = 0.5;
/// Default of `--source-min-ratio`: a source may not drop below half of its
/// valid entries in the previous build (`--previous-sources`).
const DEFAULT_SOURCE_MIN_RATIO: f64 = 0.5;
/// Default of `--source-min-entries`: the floor of every published source.
const DEFAULT_SOURCE_MIN_ENTRIES: usize = 1;
/// Default of `--max-excluded-ratio`: an exclusion removes at most a fifth
/// of a source.
const DEFAULT_MAX_EXCLUDED_RATIO: f64 = 0.2;
/// Default of `--max-skipped-ratio`: at most half of a source's lines may be
/// rejected (more is a format change upstream).
const DEFAULT_MAX_SKIPPED_RATIO: f64 = 0.5;
/// Highest `max_skipped_ratio` a source may set in `sources.json`
/// (decisions-7 §14): never 1, so some share of a source is always
/// required to be valid.
const SOURCE_MAX_SKIPPED_RATIO_CAP: f64 = 0.95;

/// Why a build failed. Maps to the process exit code.
#[derive(Debug)]
pub enum BuildError {
    /// Bad command-line arguments (exit 1, usage is printed).
    Usage(String),
    /// Invalid configuration or input, or an I/O error (exit 1).
    Input(String),
    /// A safety check refused the result (exit 2).
    Safety(String),
}

impl BuildError {
    /// Process exit code for this error.
    pub fn exit_code(&self) -> u8 {
        match self {
            BuildError::Usage(_) | BuildError::Input(_) => 1,
            BuildError::Safety(_) => 2,
        }
    }

    /// Human-readable message.
    pub fn message(&self) -> &str {
        match self {
            BuildError::Usage(m) | BuildError::Input(m) | BuildError::Safety(m) => m,
        }
    }
}

fn usage(msg: String) -> BuildError {
    BuildError::Usage(msg)
}

fn input(msg: impl Into<String>) -> BuildError {
    BuildError::Input(msg.into())
}

/// One line of the build report.
#[derive(Debug)]
pub struct ListReport {
    /// List id (= kind).
    pub id: &'static str,
    /// Unique entries in the published file.
    pub entries: usize,
    /// Input lines or hashes that were rejected.
    pub skipped: usize,
    /// Unique entries dropped by the never-block list.
    pub removed_never_block: usize,
    /// Source entries dropped by per-source `exclude` (before the union).
    pub removed_excluded: usize,
    /// Unique hashes dropped by the hash allow-list (`hashes` only).
    pub removed_allowed: usize,
    /// Size of the published file.
    pub bytes: usize,
}

impl std::fmt::Display for ListReport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} entries={} skipped={} removed_never_block={} removed_excluded={} removed_allowed={} bytes={}",
            self.id,
            self.entries,
            self.skipped,
            self.removed_never_block,
            self.removed_excluded,
            self.removed_allowed,
            self.bytes
        )
    }
}

/// One line of the build report per published source of `sources.json`
/// (after the list lines): `source <id> entries=<n> skipped=<m>`.
#[derive(Debug)]
pub struct SourceReport {
    /// Source id.
    pub id: String,
    /// Valid entries read from this source, before deduplication, `exclude`,
    /// never-block and the hash allow-list.
    pub entries: usize,
    /// Lines (or CSV rows) of this source that were rejected.
    pub skipped: usize,
}

impl std::fmt::Display for SourceReport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "source {} entries={} skipped={}",
            self.id, self.entries, self.skipped
        )
    }
}

/// What a successful build reports: one line per list, then one per source.
#[derive(Debug)]
pub struct BuildOutput {
    pub lists: Vec<ListReport>,
    pub sources: Vec<SourceReport>,
    /// Entries removed by the false-positive control, per source and rule (after the sources).
    pub fp: Vec<FpReport>,
    /// How rule 5 ran: the popularity list's month, SHA-256, size and canaries and its
    /// attribution, or that it is pending (plan 5c Task FP-2).
    pub popularity: Vec<String>,
    /// `false` for a build without rule 5 (`--popularity-pending`): `publish_lists.py` never
    /// publishes it (the report's last line, `publishable false`).
    pub publishable: bool,
}

/// One line of the build report per source and false-positive rule that removed something:
/// `fp <id> rule=<label> removed=<n>` (plan 5c Task FP-1; FP-3 writes the full report). The rule
/// is the first that matched (`docs/formats.md`, «Control de falsos positivos»).
#[derive(Debug)]
pub struct FpReport {
    /// Source id.
    pub id: String,
    /// The rule's label (`1`, `1b`, `2`, `3`, `4`, `5`, `6`, `7`; `c1`, `c3` for group (c)).
    pub rule: &'static str,
    /// Entries of this source the rule removed (before deduplication).
    pub removed: usize,
}

impl std::fmt::Display for FpReport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "fp {} rule={} removed={}",
            self.id, self.rule, self.removed
        )
    }
}

/// Parsed command line.
struct BuildArgs {
    sources: PathBuf,
    downloads: PathBuf,
    own: PathBuf,
    /// `--own <kind>=<file>` and `--own-exact <kind>=<file>`: the caution kinds' own lists.
    own_caution: Vec<OwnFile>,
    /// `--caution-exclude`: names dropped from the sources of a caution kind.
    caution_exclude: Option<PathBuf>,
    never_block: PathBuf,
    out: PathBuf,
    generated_at: String,
    previous: Option<PathBuf>,
    min_ratio: f64,
    hashes_allow: Option<PathBuf>,
    previous_dir: Option<PathBuf>,
    previous_sources: Option<PathBuf>,
    bounds: SourceBounds,
    /// The files of the false-positive control (plan 5c Task FP-1).
    fp_files: FpFiles,
    /// Rule 5's input, or `--popularity-pending` (plan 5c Task FP-2).
    popularity: PopularityArg,
}

/// `--popularity <file>` with its six companions, or `--popularity-pending`: one of the two is
/// required, so a build never runs rule 5 by omission.
enum PopularityArg {
    /// No popularity list yet (decision (a) of the plan's notes): the build runs without rule 5,
    /// says so and is never published.
    Pending,
    File(PopularityFile),
}

struct PopularityFile {
    path: PathBuf,
    /// Rows with a bucket up to this rank are popular (`--popularity-top`).
    top: u32,
    /// The rows a whole file has (`--popularity-expected`); under 90 % the build fails.
    expected: u32,
    /// `YYYY-MM`, the data month, from the downloaded file's name (`--popularity-month`).
    month: String,
    /// Days after the last day of the data month the file may still be used.
    max_age_days: u32,
    canaries: PathBuf,
}

/// The files of the false-positive control, all required: a build never runs without a rule.
struct FpFiles {
    restricted: PathBuf,
    false_positives: PathBuf,
    exact_user_content: PathBuf,
    brands: PathBuf,
    tenancy: PathBuf,
}

/// One own list of a caution domain kind (`shorteners`, `hosting`).
struct OwnFile {
    kind: ListKind,
    path: PathBuf,
    /// `--own-exact`: every line is an [`MatchKind::Exact`] entry (the exact user-content sites
    /// of `hosting`, §63.5.1); `--own`: every line is a [`MatchKind::Suffix`] entry.
    exact: bool,
}

/// The caution domain kinds that take own lists and `--caution-exclude` lines.
fn caution_domain_kind(s: &str) -> Option<ListKind> {
    match s {
        "shorteners" => Some(ListKind::Shorteners),
        "hosting" => Some(ListKind::Hosting),
        _ => None,
    }
}

/// `<kind>=<file>` of `--own` and `--own-exact`, if `v` has that form: a non-empty run of
/// lowercase ASCII letters, `=`, and a non-empty path. The kind must be a caution domain kind.
fn parse_own_file(arg: &str, v: &str, exact: bool) -> Result<Option<OwnFile>, BuildError> {
    let Some((kind, path)) = v
        .split_once('=')
        .filter(|(k, _)| !k.is_empty() && k.bytes().all(|b| b.is_ascii_lowercase()))
    else {
        return Ok(None);
    };
    let kind = caution_domain_kind(kind).ok_or_else(|| {
        usage(format!(
            "{arg} {v:?}: own lists by kind are for \"shorteners\" and \"hosting\" only"
        ))
    })?;
    if path.is_empty() {
        return Err(usage(format!("{arg} {v:?}: missing file")));
    }
    Ok(Some(OwnFile {
        kind,
        path: path.into(),
        exact,
    }))
}

/// Per-source safety bounds (CI audit I1, I2, M7): a source that breaks one
/// fails the build closed, so a list missing most of a source is never
/// published as current.
#[derive(Clone, Copy)]
struct SourceBounds {
    /// Lowest share of its previous valid entries a source may keep.
    min_ratio: f64,
    /// Fewest valid entries a published source may have.
    min_entries: usize,
    /// Largest share of a source's entries its exclusions may remove.
    max_excluded_ratio: f64,
    /// Largest share of a source's lines that may be rejected.
    max_skipped_ratio: f64,
}

fn parse_args(args: &[String]) -> Result<BuildArgs, BuildError> {
    const NAMES: [&str; 28] = [
        "--sources",
        "--downloads",
        "--own",
        "--never-block",
        "--out",
        "--generated-at",
        "--previous",
        "--min-ratio",
        "--hashes-allow",
        "--previous-dir",
        "--previous-sources",
        "--source-min-ratio",
        "--source-min-entries",
        "--max-excluded-ratio",
        "--max-skipped-ratio",
        "--caution-exclude",
        "--restricted",
        "--false-positives",
        "--exact-user-content",
        "--brands",
        "--tenancy",
        "--popularity",
        "--popularity-format",
        "--popularity-top",
        "--popularity-expected",
        "--popularity-month",
        "--popularity-max-age-days",
        "--popularity-canaries",
    ];
    let mut vals: [Option<&str>; 28] = [None; 28];
    let mut own_caution: Vec<OwnFile> = Vec::new();
    let mut pending = false;
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        // The one flag without a value.
        if arg == "--popularity-pending" {
            if std::mem::replace(&mut pending, true) {
                return Err(usage("--popularity-pending given twice".into()));
            }
            continue;
        }
        let own_exact = arg == "--own-exact";
        let i = NAMES.iter().position(|n| n == arg);
        if i.is_none() && !own_exact {
            return Err(usage(format!("unexpected argument: {arg}")));
        }
        // A value that looks like an option means the real value is missing.
        let v = it
            .next()
            .filter(|v| !v.starts_with("--"))
            .ok_or_else(|| usage(format!("{arg} needs a value")))?;
        // `--own <kind>=<file>` and `--own-exact <kind>=<file>` repeat, once per kind each;
        // `--own <dir>` is the directory of the blocking kinds' own lists.
        if own_exact || arg == "--own" {
            match parse_own_file(arg, v, own_exact)? {
                Some(f) => {
                    if own_caution
                        .iter()
                        .any(|o| o.kind == f.kind && o.exact == f.exact)
                    {
                        return Err(usage(format!(
                            "{arg} {}=... given twice",
                            kind_name(f.kind)
                        )));
                    }
                    own_caution.push(f);
                    continue;
                }
                None if own_exact => {
                    return Err(usage(format!("--own-exact {v:?}: expected <kind>=<file>")));
                }
                None => {}
            }
        }
        let Some(i) = i else {
            continue;
        };
        if let Some(slot) = vals.get_mut(i)
            && slot.replace(v).is_some()
        {
            return Err(usage(format!("{arg} given twice")));
        }
    }
    let req = |i: usize| -> Result<&str, BuildError> {
        vals.get(i)
            .copied()
            .flatten()
            .ok_or_else(|| usage(format!("missing {}", NAMES.get(i).unwrap_or(&""))))
    };
    let generated_at = req(5)?.to_owned();
    if manifest_at(&generated_at).generated_at_unix().is_none() {
        return Err(usage(format!(
            "invalid --generated-at {generated_at:?}: expected YYYY-MM-DDTHH:MM:SSZ"
        )));
    }
    let ratio = |i: usize, default: f64| -> Result<f64, BuildError> {
        match vals[i] {
            None => Ok(default),
            Some(v) => match v.parse::<f64>() {
                Ok(r) if (0.0..=1.0).contains(&r) => Ok(r),
                _ => Err(usage(format!(
                    "invalid {} {v:?}: expected 0..=1",
                    NAMES.get(i).unwrap_or(&"")
                ))),
            },
        }
    };
    let min_ratio = ratio(7, DEFAULT_MIN_RATIO)?;
    let bounds = SourceBounds {
        min_ratio: ratio(11, DEFAULT_SOURCE_MIN_RATIO)?,
        min_entries: match vals[12] {
            None => DEFAULT_SOURCE_MIN_ENTRIES,
            Some(v) => v.parse::<usize>().map_err(|_| {
                usage(format!(
                    "invalid --source-min-entries {v:?}: expected a whole number"
                ))
            })?,
        },
        max_excluded_ratio: ratio(13, DEFAULT_MAX_EXCLUDED_RATIO)?,
        max_skipped_ratio: ratio(14, DEFAULT_MAX_SKIPPED_RATIO)?,
    };
    if vals[9].is_some() && vals[6].is_none() {
        return Err(usage("--previous-dir needs --previous".into()));
    }
    // Review I4: a build against a published state compares every source
    // with its previous count; without them the check would be off.
    if vals[6].is_some() && vals[10].is_none() {
        return Err(usage(
            "--previous needs --previous-sources (the previous build's stdout)".into(),
        ));
    }
    // Review N2: the counts are only a baseline for the manifest they were
    // built with.
    if vals[10].is_some() && vals[6].is_none() {
        return Err(usage("--previous-sources needs --previous".into()));
    }
    let popularity = parse_popularity(&vals[21..], pending)?;
    Ok(BuildArgs {
        sources: req(0)?.into(),
        downloads: req(1)?.into(),
        own: req(2)?.into(),
        own_caution,
        caution_exclude: vals[15].map(PathBuf::from),
        never_block: req(3)?.into(),
        out: req(4)?.into(),
        generated_at,
        previous: vals[6].map(PathBuf::from),
        min_ratio,
        hashes_allow: vals[8].map(PathBuf::from),
        previous_dir: vals[9].map(PathBuf::from),
        previous_sources: vals[10].map(PathBuf::from),
        bounds,
        fp_files: FpFiles {
            restricted: req(16)?.into(),
            false_positives: req(17)?.into(),
            exact_user_content: req(18)?.into(),
            brands: req(19)?.into(),
            tenancy: req(20)?.into(),
        },
        popularity,
    })
}

/// The seven popularity flags (in `NAMES` order from `--popularity`) or `--popularity-pending`.
fn parse_popularity(vals: &[Option<&str>], pending: bool) -> Result<PopularityArg, BuildError> {
    const FLAGS: [&str; 7] = [
        "--popularity",
        "--popularity-format",
        "--popularity-top",
        "--popularity-expected",
        "--popularity-month",
        "--popularity-max-age-days",
        "--popularity-canaries",
    ];
    let given: Vec<&str> = FLAGS
        .iter()
        .zip(vals)
        .filter(|(_, v)| v.is_some())
        .map(|(f, _)| *f)
        .collect();
    if pending {
        return match given.first() {
            Some(f) => Err(usage(format!("--popularity-pending excludes {f}"))),
            None => Ok(PopularityArg::Pending),
        };
    }
    let get = |i: usize| -> Result<&str, BuildError> {
        vals.get(i).copied().flatten().ok_or_else(|| {
            usage(format!(
                "missing {} (or --popularity-pending: the build never runs without saying how rule 5 ran)",
                FLAGS.get(i).unwrap_or(&"")
            ))
        })
    };
    let number = |i: usize| -> Result<u32, BuildError> {
        let v = get(i)?;
        v.parse::<u32>().ok().filter(|n| *n > 0).ok_or_else(|| {
            usage(format!(
                "invalid {} {v:?}: expected a positive whole number",
                FLAGS.get(i).unwrap_or(&"")
            ))
        })
    };
    let path = get(0)?;
    let format = get(1)?;
    if format != "crux-csv" {
        return Err(usage(format!(
            "invalid --popularity-format {format:?}: expected crux-csv"
        )));
    }
    Ok(PopularityArg::File(PopularityFile {
        path: path.into(),
        top: number(2)?,
        expected: number(3)?,
        month: get(4)?.to_owned(),
        max_age_days: number(5)?,
        canaries: get(6)?.into(),
    }))
}

fn manifest_at(generated_at: &str) -> Manifest {
    Manifest {
        format: 1,
        generated_at: generated_at.to_owned(),
        lists: Vec::new(),
        ignored: 0,
    }
}

// ---------------------------------------------------------------------------
// sources.json
// ---------------------------------------------------------------------------

/// Kinds in their fixed manifest order: the blocking kinds, then the caution kinds of the link
/// checker.
const KINDS: [ListKind; 8] = [
    ListKind::Ads,
    ListKind::Trackers,
    ListKind::Phishing,
    ListKind::Malware,
    ListKind::Hashes,
    ListKind::Shorteners,
    ListKind::Hosting,
    ListKind::Psl,
];

/// The `kind` string of `sources.json` and the manifest (`id` = kind).
pub(crate) fn kind_name(kind: ListKind) -> &'static str {
    match kind {
        ListKind::Ads => "ads",
        ListKind::Trackers => "trackers",
        ListKind::Phishing => "phishing",
        ListKind::Malware => "malware",
        ListKind::Hashes => "hashes",
        ListKind::Shorteners => "shorteners",
        ListKind::Hosting => "hosting",
        ListKind::Psl => "psl",
    }
}

fn parse_kind(s: &str) -> Option<ListKind> {
    KINDS.into_iter().find(|k| kind_name(*k) == s)
}

/// What a source is used for: a published list kind, or `kind: "exclude"`
/// (downloaded only to be subtracted from other sources, never published).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Role {
    Publish(ListKind),
    Exclude,
}

/// Format of a source file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SourceFormat {
    Domains(ListFormat),
    Hashes,
    /// One named CSV column of SHA-256 hashes (`column` in `sources.json`).
    HashesCsv,
    /// `public_suffix_list.dat`, built into KPS1 (kind `psl` only).
    Psl,
}

impl SourceFormat {
    /// True for the formats of the `hashes` kind.
    fn is_hashes(self) -> bool {
        matches!(self, SourceFormat::Hashes | SourceFormat::HashesCsv)
    }

    /// True for the formats of a domain list (`hosts`, `domains`, `adblock`).
    fn is_domains(self) -> bool {
        matches!(self, SourceFormat::Domains(_))
    }
}

/// `sources.json`: `{"version": 1, "sources": [...]}`.
#[derive(Debug)]
struct SourcesFile {
    sources: Vec<SourceSpec>,
}

/// One entry of `sources.json` (only the fields the build uses are kept;
/// all are validated).
#[derive(Debug)]
struct SourceSpec {
    id: String,
    role: Role,
    format: SourceFormat,
    url: String,
    max_bytes: u64,
    name: String,
    license: String,
    /// Ids of the sources whose domains are subtracted from this one.
    exclude: Vec<String>,
    /// CSV column of a `hashes-csv` source (`None` for every other format).
    column: Option<String>,
    /// The source's own skipped-lines bound, overriding
    /// `--max-skipped-ratio` (decisions-7 §14).
    max_skipped_ratio: Option<f64>,
    /// The source's own floor of valid entries, on top of
    /// `--source-min-entries`.
    min_entries: Option<usize>,
    /// Rule 6 of the false-positive control: `confidence` and `copies` (danger kinds only, where they
    /// are required with `c02b_basis`; plan 5c Task FP-2).
    trust: Option<Trust>,
}

/// What rule 6 reads of a danger source (`docs/formats.md`, «Naturaleza de la fuente»).
#[derive(Debug)]
struct Trust {
    /// `confidence: "community"`: an entry needs an independent second danger source.
    community: bool,
    /// `copies`: the sources this one copies or is copied by (symmetric for corroboration).
    copies: Vec<String>,
}

/// Longest `column` name, in bytes.
const COLUMN_MAX_BYTES: usize = 64;

const SOURCE_FIELDS: [&str; 20] = [
    "id",
    "kind",
    "format",
    "url",
    "archive",
    "members",
    "exclude",
    "auth",
    "max_bytes",
    "name",
    "license",
    "legal",
    "column",
    "max_skipped_ratio",
    "min_entries",
    "attribution_url",
    "confidence",
    "copies",
    "c02b_basis",
    "max_entry_age_days",
];

/// The fields of `c02b_basis` (amendment 70: no `count` or `marks`).
const C02B_FIELDS: [&str; 5] = ["via", "date", "ref", "definition_sha256", "measured"];

/// Rejects unknown fields and missing required ones (everything except
/// `optional`); the equivalent of `serde(deny_unknown_fields)` without a
/// derive dependency in this crate.
fn check_fields(
    obj: &Map<String, Value>,
    allowed: &[&str],
    optional: &[&str],
    what: &str,
) -> Result<(), String> {
    if let Some(k) = obj.keys().find(|k| !allowed.contains(&k.as_str())) {
        return Err(format!("{what}: unknown field {k:?}"));
    }
    if let Some(k) = allowed
        .iter()
        .find(|k| !optional.contains(k) && !obj.contains_key(**k))
    {
        return Err(format!("{what}: missing field {k:?}"));
    }
    Ok(())
}

fn non_empty_str<'a>(
    obj: &'a Map<String, Value>,
    key: &str,
    what: &str,
) -> Result<&'a str, String> {
    match obj.get(key) {
        Some(Value::String(s)) if !s.is_empty() => Ok(s),
        _ => Err(format!("{what}: {key:?} must be a non-empty string")),
    }
}

/// `https://` (lower case), a non-empty authority without userinfo, and no
/// whitespace or control character anywhere. The fetcher does the real
/// request; this only rejects obviously malformed configuration.
fn valid_https_url(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("https://") else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let host = authority.split(':').next().unwrap_or_default();
    !host.is_empty()
        && !authority.contains('@')
        && !url.chars().any(|c| c.is_whitespace() || c.is_control())
}

fn parse_sources(bytes: &[u8]) -> Result<SourcesFile, String> {
    // No repeated key: serde_json would keep the last one silently (decisions-7 §18.4).
    let doc: Value =
        korin_core::strict_json::value(bytes).map_err(|e| format!("invalid JSON: {e}"))?;
    let obj = doc.as_object().ok_or("top level must be an object")?;
    check_fields(obj, &["version", "sources"], &[], "sources.json")?;
    if obj.get("version").and_then(Value::as_u64) != Some(1) {
        return Err("\"version\" must be 1".into());
    }
    let list = obj
        .get("sources")
        .and_then(Value::as_array)
        .ok_or("\"sources\" must be an array")?;
    let mut ids = HashSet::new();
    let mut sources = Vec::with_capacity(list.len());
    for (i, v) in list.iter().enumerate() {
        let spec = parse_source(v, i)?;
        if !ids.insert(spec.id.clone()) {
            return Err(format!("duplicate source id {:?}", spec.id));
        }
        sources.push(spec);
    }
    check_exclusions(&sources)?;
    Ok(SourcesFile { sources })
}

fn parse_source(v: &Value, index: usize) -> Result<SourceSpec, String> {
    let what = format!("source #{index}");
    let obj = v.as_object().ok_or(format!("{what}: must be an object"))?;
    check_fields(
        obj,
        &SOURCE_FIELDS,
        &[
            "members",
            "exclude",
            "column",
            "max_skipped_ratio",
            "min_entries",
            "attribution_url",
            "confidence",
            "copies",
            "c02b_basis",
            "max_entry_age_days",
        ],
        &what,
    )?;

    let id = non_empty_str(obj, "id", &what)?;
    if id.len() > 32
        || !id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return Err(format!("{what}: id {id:?} must match [a-z0-9-]{{1,32}}"));
    }
    let what = format!("source {id:?}");

    let kind_s = non_empty_str(obj, "kind", &what)?;
    let role = match kind_s {
        "exclude" => Role::Exclude,
        k => Role::Publish(parse_kind(k).ok_or(format!("{what}: unknown kind {kind_s:?}"))?),
    };
    let format = match non_empty_str(obj, "format", &what)? {
        "hosts" => SourceFormat::Domains(ListFormat::Hosts),
        "domains" => SourceFormat::Domains(ListFormat::Domains),
        "adblock" => SourceFormat::Domains(ListFormat::Adblock),
        "hashes" => SourceFormat::Hashes,
        "hashes-csv" => SourceFormat::HashesCsv,
        "psl" => SourceFormat::Psl,
        other => return Err(format!("{what}: unknown format {other:?}")),
    };
    if (role == Role::Publish(ListKind::Hashes)) != format.is_hashes() {
        return Err(format!(
            "{what}: kind \"hashes\" requires format \"hashes\" or \"hashes-csv\" and vice versa"
        ));
    }
    if (role == Role::Publish(ListKind::Psl)) != (format == SourceFormat::Psl) {
        return Err(format!(
            "{what}: kind \"psl\" requires format \"psl\" and vice versa"
        ));
    }
    if role == Role::Exclude && !format.is_domains() {
        return Err(format!(
            "{what}: kind \"exclude\" needs a domain format (hosts, domains or adblock)"
        ));
    }
    let exclude = parse_exclude(obj.get("exclude"), id, &what)?;
    let column = parse_column(obj.get("column"), format, &what)?;
    if !exclude.is_empty() && !format.is_domains() {
        return Err(format!("{what}: exclude only applies to domain sources"));
    }
    if !exclude.is_empty() && role == Role::Exclude {
        return Err(format!(
            "{what}: a kind \"exclude\" source cannot exclude other sources"
        ));
    }

    let url = non_empty_str(obj, "url", &what)?;
    if !valid_https_url(url) {
        return Err(format!(
            "{what}: url must be https://<host>[...] without userinfo, spaces or control characters"
        ));
    }
    // Plan 5c Task 11 review, M4: the PSL decides the registrable domain of the checker and of the
    // false-positive control, so its one origin is checked here too, as `scripts/fetch_sources.py` does.
    if role == Role::Publish(ListKind::Psl) && url != PSL_URL {
        return Err(format!(
            "{what}: a psl source is downloaded only from {PSL_URL}"
        ));
    }

    // Plan 5c Task 13: the https page NOTICE cites for the source (scripts/check_notice_covers.py). Only its
    // shape is checked here; nothing of the build reads it.
    if obj
        .get("attribution_url")
        .is_some_and(|v| !v.as_str().is_some_and(valid_https_url))
    {
        return Err(format!(
            "{what}: attribution_url must be https://<host>[...] without userinfo, spaces or control characters"
        ));
    }

    let zip = match obj.get("archive") {
        Some(Value::Null) => false,
        Some(Value::String(s)) if s == "zip" => true,
        _ => return Err(format!("{what}: archive must be null or \"zip\"")),
    };
    match obj.get("members") {
        None => {}
        Some(Value::String(s)) if zip && !s.is_empty() => {}
        Some(_) => {
            return Err(format!(
                "{what}: members must be a non-empty string and needs archive \"zip\""
            ));
        }
    }
    if obj.get("auth") != Some(&Value::Null) {
        return Err(format!("{what}: auth must be null"));
    }
    let max_bytes = obj
        .get("max_bytes")
        .and_then(Value::as_u64)
        .filter(|&n| n > 0)
        .ok_or(format!("{what}: max_bytes must be a positive integer"))?;
    let name = non_empty_str(obj, "name", &what)?;
    let license = non_empty_str(obj, "license", &what)?;
    let legal = non_empty_str(obj, "legal", &what)?;
    if legal.len() <= LEGAL_PREFIX.len() || !legal.starts_with(LEGAL_PREFIX) {
        return Err(format!("{what}: legal must be {LEGAL_PREFIX}<anchor>"));
    }

    // Decisions-7 §14: a source may raise its own skipped-lines bound, up
    // to the cap, and only with its own floor of valid entries, so a
    // mixed source is judged by its yield.
    let max_skipped_ratio = match obj.get("max_skipped_ratio") {
        None => None,
        Some(v) => Some(
            v.as_f64()
                .filter(|r| (0.0..=SOURCE_MAX_SKIPPED_RATIO_CAP).contains(r))
                .ok_or(format!(
                    "{what}: max_skipped_ratio must be a number from 0 to {SOURCE_MAX_SKIPPED_RATIO_CAP}"
                ))?,
        ),
    };
    let min_entries = match obj.get("min_entries") {
        None => None,
        Some(v) => Some(
            v.as_u64()
                .filter(|&n| n > 0)
                .and_then(|n| usize::try_from(n).ok())
                .ok_or(format!("{what}: min_entries must be a positive integer"))?,
        ),
    };
    if max_skipped_ratio.is_some_and(|r| r > DEFAULT_MAX_SKIPPED_RATIO) && min_entries.is_none() {
        return Err(format!(
            "{what}: a max_skipped_ratio above {DEFAULT_MAX_SKIPPED_RATIO} needs min_entries"
        ));
    }

    let trust = parse_trust(obj, role, id, &what)?;

    Ok(SourceSpec {
        id: id.to_owned(),
        role,
        format,
        url: url.to_owned(),
        max_bytes,
        name: name.to_owned(),
        license: license.to_owned(),
        exclude,
        column,
        max_skipped_ratio,
        min_entries,
        trust,
    })
}

/// `confidence`, `copies`, `c02b_basis` and `max_entry_age_days` (plan 5c Task FP-2; decisions-7
/// §64.3, §64.6, §66.3.4; amendment 70). The first three are required for a danger kind
/// (`phishing`, `malware`) and refused for any other kind; `heuristic` never enters a DNS kind;
/// a `one-by-one` basis is a configuration error (amendment 70). `max_entry_age_days` needs a
/// format with a date per entry, and none of today's formats has one.
fn parse_trust(
    obj: &Map<String, Value>,
    role: Role,
    id: &str,
    what: &str,
) -> Result<Option<Trust>, String> {
    if obj.contains_key("max_entry_age_days") {
        return Err(format!(
            "{what}: max_entry_age_days needs a format with a date per entry (hosts, domains, adblock, hashes, \
             hashes-csv and psl have none)"
        ));
    }
    let danger = matches!(role, Role::Publish(k) if is_danger(k));
    if !danger {
        if let Some(k) = ["confidence", "copies", "c02b_basis"]
            .into_iter()
            .find(|k| obj.contains_key(*k))
        {
            return Err(format!(
                "{what}: {k:?} is for the danger kinds (phishing, malware) only"
            ));
        }
        return Ok(None);
    }
    let community = match obj.get("confidence").and_then(Value::as_str) {
        Some("confirmed") => false,
        Some("community") => true,
        Some("heuristic") => {
            return Err(format!(
                "{what}: confidence \"heuristic\" never enters a DNS list (phishing, malware)"
            ));
        }
        _ => {
            return Err(format!(
                "{what}: a danger source needs confidence \"confirmed\" or \"community\""
            ));
        }
    };
    let err = || format!("{what}: copies must be an array of distinct ids of other sources");
    let list = obj
        .get("copies")
        .and_then(Value::as_array)
        .ok_or_else(err)?;
    let mut copies: Vec<String> = Vec::with_capacity(list.len());
    for item in list {
        let c = item.as_str().filter(|c| !c.is_empty()).ok_or_else(err)?;
        if c == id || copies.iter().any(|o| o == c) {
            return Err(err());
        }
        copies.push(c.to_owned());
    }
    let basis = obj
        .get("c02b_basis")
        .and_then(Value::as_object)
        .ok_or_else(|| format!("{what}: a danger source needs its c02b_basis object"))?;
    let what_b = format!("{what}: c02b_basis");
    check_fields(basis, &C02B_FIELDS, &[], &what_b)?;
    match basis.get("via").and_then(Value::as_str) {
        Some("source-filter" | "channel") => {}
        Some("one-by-one") => {
            return Err(format!(
                "{what_b}: via \"one-by-one\" is not a basis (amendment 70: no reviewed set in V1)"
            ));
        }
        _ => {
            return Err(format!(
                "{what_b}: via must be \"source-filter\" or \"channel\""
            ));
        }
    }
    if !basis
        .get("date")
        .and_then(Value::as_str)
        .is_some_and(fp::valid_date)
    {
        return Err(format!("{what_b}: date must be YYYY-MM-DD"));
    }
    for k in ["ref", "measured"] {
        non_empty_str(basis, k, &what_b)?;
    }
    if !basis
        .get("definition_sha256")
        .and_then(Value::as_str)
        .is_some_and(|h| h.len() == 64 && h.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
    {
        return Err(format!(
            "{what_b}: definition_sha256 must be 64 lowercase hex digits"
        ));
    }
    Ok(Some(Trust { community, copies }))
}

/// `column`: required with format `hashes-csv` and forbidden with any other;
/// a non-empty string of at most 64 bytes without control characters.
fn parse_column(
    v: Option<&Value>,
    format: SourceFormat,
    what: &str,
) -> Result<Option<String>, String> {
    match (v, format == SourceFormat::HashesCsv) {
        (None, false) => Ok(None),
        (None, true) => Err(format!("{what}: format \"hashes-csv\" needs a \"column\"")),
        (Some(_), false) => Err(format!(
            "{what}: \"column\" only applies to format \"hashes-csv\""
        )),
        (Some(Value::String(c)), true)
            if !c.is_empty() && c.len() <= COLUMN_MAX_BYTES && !c.chars().any(char::is_control) =>
        {
            Ok(Some(c.clone()))
        }
        (Some(_), true) => Err(format!(
            "{what}: column must be a non-empty string of at most {COLUMN_MAX_BYTES} bytes without control characters"
        )),
    }
}

/// `exclude`: absent, or a non-empty array of distinct source ids other than
/// the source's own. Whether the ids exist is checked by [`check_exclusions`].
fn parse_exclude(v: Option<&Value>, own_id: &str, what: &str) -> Result<Vec<String>, String> {
    let Some(v) = v else {
        return Ok(Vec::new());
    };
    let err = || format!("{what}: exclude must be a non-empty array of distinct source ids");
    let list = v.as_array().filter(|a| !a.is_empty()).ok_or_else(err)?;
    let mut out: Vec<String> = Vec::with_capacity(list.len());
    for item in list {
        let id = item.as_str().filter(|s| !s.is_empty()).ok_or_else(err)?;
        if out.iter().any(|o| o == id) {
            return Err(err());
        }
        if id == own_id {
            return Err(format!("{what}: a source cannot exclude itself"));
        }
        out.push(id.to_owned());
    }
    Ok(out)
}

/// Cross-source rules of `exclude`: every id names a domain source of the
/// file, and every `kind: "exclude"` source is used by some `exclude` (it is
/// downloaded only for that).
fn check_exclusions(sources: &[SourceSpec]) -> Result<(), String> {
    for s in sources {
        for ex in &s.exclude {
            match sources.iter().find(|o| &o.id == ex) {
                None => {
                    return Err(format!(
                        "source {:?}: exclude names unknown source {ex:?}",
                        s.id
                    ));
                }
                Some(o) if !o.format.is_domains() => {
                    let what = if o.format.is_hashes() { "hash" } else { "psl" };
                    return Err(format!(
                        "source {:?}: exclude names {what} source {ex:?}",
                        s.id
                    ));
                }
                Some(_) => {}
            }
        }
    }
    if let Some(s) = sources
        .iter()
        .find(|s| s.role == Role::Exclude && !sources.iter().any(|o| o.exclude.contains(&s.id)))
    {
        return Err(format!(
            "source {:?}: kind \"exclude\" but no source excludes it",
            s.id
        ));
    }
    // Rule 6: a `copies` id that names no source would hide nothing and is a typo.
    for s in sources {
        if let Some(c) = s
            .trust
            .iter()
            .flat_map(|t| &t.copies)
            .find(|c| !sources.iter().any(|o| &o.id == *c))
        {
            return Err(format!(
                "source {:?}: copies names unknown source {c:?}",
                s.id
            ));
        }
    }
    // A public suffix list is one file: two cannot be merged.
    if sources
        .iter()
        .filter(|s| s.role == Role::Publish(ListKind::Psl))
        .count()
        > 1
    {
        return Err("only one source may have kind \"psl\"".into());
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Inputs
// ---------------------------------------------------------------------------

/// Reads `path`, failing if it holds more than `max_bytes` bytes (at most
/// `max_bytes + 1` are read).
fn read_capped(path: &Path, max_bytes: u64) -> Result<Vec<u8>, BuildError> {
    let file = std::fs::File::open(path)
        .map_err(|e| input(format!("cannot read {}: {e}", path.display())))?;
    let mut buf = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| input(format!("cannot read {}: {e}", path.display())))?;
    if buf.len() as u64 > max_bytes {
        return Err(input(format!(
            "{} is larger than max_bytes ({max_bytes})",
            path.display()
        )));
    }
    Ok(buf)
}

/// Like [`read_capped`], as text. Invalid UTF-8 is replaced (`U+FFFD`), so
/// the affected line is rejected by the parser and counted as skipped instead
/// of failing the whole build.
fn read_text(path: &Path, max_bytes: u64) -> Result<String, BuildError> {
    let buf = read_capped(path, max_bytes)?;
    Ok(match String::from_utf8(buf) {
        Ok(s) => s,
        Err(e) => String::from_utf8_lossy(e.as_bytes()).into_owned(),
    })
}

/// Cap for local files (own lists, never-block, sources.json, previous manifest).
const LOCAL_MAX_BYTES: u64 = 64 * 1024 * 1024;

/// Parses the never-block list into a set of normalised names. Any invalid
/// line is an error: a typo must not silently drop a protection.
fn read_never_block(path: &Path) -> Result<HashSet<String>, BuildError> {
    let text = read_text(path, LOCAL_MAX_BYTES)?;
    let report = parse_list(&text, ListFormat::Domains);
    if report.skipped > 0 {
        return Err(input(format!(
            "{}: {} invalid line(s)",
            path.display(),
            report.skipped
        )));
    }
    // An empty file would turn every protection off without a word, rule 3 of the false-positive
    // control included (review FP-1, I-1).
    if report.domains.is_empty() {
        return Err(input(format!(
            "{}: no protected name: refusing to build without never-block",
            path.display()
        )));
    }
    Ok(report.domains.into_iter().map(|(d, _)| d).collect())
}

/// Parses the hash allow-list: one SHA-256 per line in lowercase hex, `#`
/// starts a comment. Any other line is an error, like never-block: a typo
/// must not silently keep a legitimate binary flagged as malware.
fn read_hashes_allow(path: &Path) -> Result<HashSet<Sha256>, BuildError> {
    let text = read_text(path, LOCAL_MAX_BYTES)?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(&text);
    let mut out = HashSet::new();
    let mut invalid = 0usize;
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or_default().trim();
        if line.is_empty() {
            continue;
        }
        let mut h = [0u8; 32];
        let lower_hex = line.len() == 64
            && line
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        if lower_hex && hex::decode_to_slice(line, &mut h).is_ok() {
            out.insert(h);
        } else {
            invalid += 1;
        }
    }
    if invalid > 0 {
        return Err(input(format!(
            "--hashes-allow {}: {invalid} invalid line(s): expected one lowercase SHA-256 per line",
            path.display()
        )));
    }
    Ok(out)
}

/// Accumulated input of one list kind.
#[derive(Default)]
struct KindInput {
    domains: Vec<(String, MatchKind)>,
    /// The entries of each upstream source of a domain kind, by source id, kept apart until the
    /// false-positive control has run ([`apply_fp`]); then they join `domains`.
    foreign: Vec<(String, Vec<(String, MatchKind)>)>,
    /// The own entries of a caution domain kind (`--own`, `--own-exact`): kept as they are and
    /// preferred to a source's entry of the same name.
    own: Vec<(String, MatchKind)>,
    hashes: Vec<Sha256>,
    /// The KPS1 bytes of kind `psl`.
    psl: Option<Vec<u8>>,
    skipped: usize,
    removed_excluded: usize,
    sources: Vec<SourceInfo>,
}

/// Domains of the excluded sources, for subtraction.
#[derive(Default)]
struct Exclusion {
    /// Names removed exactly (any entry with this name).
    names: HashSet<String>,
    /// Names whose subdomains are removed too (adblock `||name^`).
    suffixes: HashSet<String>,
}

impl Exclusion {
    fn add(&mut self, entries: &[(String, MatchKind)]) {
        for (name, kind) in entries {
            if *kind == MatchKind::Suffix {
                self.suffixes.insert(name.clone());
            }
            self.names.insert(name.clone());
        }
    }

    /// True if `name` is an excluded name or a subdomain of an excluded suffix.
    fn covers(&self, name: &str) -> bool {
        self.names.contains(name) || proper_parents(name).any(|p| self.suffixes.contains(p))
    }
}

/// Parses an excluded source for subtraction. Unlike a published list,
/// adblock rule options (`$doc`, `$domain=…`) are ignored: `||name^$doc`
/// still names `name`, and subtracting it can only remove entries, never add
/// one. A source with no usable entry is a safety error, so the subtraction
/// is never skipped silently.
fn parse_exclusion(
    id: &str,
    text: &str,
    format: ListFormat,
) -> Result<Vec<(String, MatchKind)>, BuildError> {
    let entries = if format == ListFormat::Adblock {
        let stripped: String = text
            .lines()
            .map(|l| l.split_once('$').map_or(l, |(rule, _)| rule))
            .flat_map(|l| [l, "\n"])
            .collect();
        parse_list(&stripped, format).domains
    } else {
        parse_list(text, format).domains
    };
    if entries.is_empty() {
        return Err(BuildError::Safety(format!(
            "excluded source {id} has no valid entries: refusing to publish without the subtraction"
        )));
    }
    // CI audit I2: a one-label suffix (`||com^`) would erase a whole TLD
    // from the sources that exclude it.
    if let Some((name, _)) = entries
        .iter()
        .find(|(name, kind)| *kind == MatchKind::Suffix && !name.contains('.'))
    {
        return Err(BuildError::Safety(format!(
            "excluded source {id} names the one-label suffix {name:?}: refusing to subtract a whole TLD"
        )));
    }
    Ok(entries)
}

/// Whether `part` is more than `ratio` of `whole` (counts far below 2^53:
/// the casts are exact).
#[allow(clippy::cast_precision_loss)]
fn over_share(part: usize, whole: usize, ratio: f64) -> bool {
    part as f64 > ratio * whole as f64
}

fn collect_inputs(
    sources: &SourcesFile,
    downloads: &Path,
    own: &Path,
    own_caution: &[OwnFile],
    bounds: SourceBounds,
) -> Result<(HashMap<ListKind, KindInput>, Vec<SourceReport>), BuildError> {
    // Domains of every source named in some `exclude`, read once.
    let mut excluded: HashMap<&str, Vec<(String, MatchKind)>> = HashMap::new();
    for s in &sources.sources {
        let referenced = sources.sources.iter().any(|o| o.exclude.contains(&s.id));
        if let (true, SourceFormat::Domains(f)) = (referenced, s.format) {
            let text = read_text(&downloads.join(&s.id), s.max_bytes)?;
            excluded.insert(s.id.as_str(), parse_exclusion(&s.id, &text, f)?);
        }
    }

    let mut by_kind: HashMap<ListKind, KindInput> = HashMap::new();
    let mut reports = Vec::new();
    for s in &sources.sources {
        // kind "exclude": downloaded only for the subtraction above.
        let Role::Publish(kind) = s.role else {
            continue;
        };
        let text = read_text(&downloads.join(&s.id), s.max_bytes)?;
        let acc = by_kind.entry(kind).or_default();
        // A downloaded source with no valid entry is broken upstream (format
        // change, error page, truncation): never publish without it silently.
        let (valid, skipped) = match s.format {
            SourceFormat::Domains(f) => {
                let r = parse_list(&text, f);
                acc.skipped += r.skipped;
                let n = r.domains.len();
                let mut domains = r.domains;
                if !s.exclude.is_empty() {
                    let mut ex = Exclusion::default();
                    for id in &s.exclude {
                        ex.add(excluded.get(id.as_str()).map_or(&[], Vec::as_slice));
                    }
                    domains.retain(|(name, _)| !ex.covers(name));
                    let removed = n - domains.len();
                    // CI audit I2: an exclusion trims a source, it never
                    // erases most of it.
                    if over_share(removed, n, bounds.max_excluded_ratio) {
                        return Err(BuildError::Safety(format!(
                            "source {}: its exclusions removed {removed} of {n} entries (above --max-excluded-ratio {})",
                            s.id, bounds.max_excluded_ratio
                        )));
                    }
                    acc.removed_excluded += removed;
                }
                acc.foreign.push((s.id.clone(), domains));
                (n, r.skipped)
            }
            SourceFormat::Hashes | SourceFormat::HashesCsv => {
                let (h, skipped) = match &s.column {
                    Some(column) => parse_hash_csv_column(&text, column).map_err(|e| {
                        BuildError::Safety(format!("source {}: {e} (column {column:?})", s.id))
                    })?,
                    None => parse_hash_lines(&text),
                };
                // The empty-file SHA-256 is never an entry (7c review m5): a source whose only
                // valid row is that hash has no valid entries. Counted as skipped, here and for the kind.
                let total = h.len();
                let h: Vec<Sha256> = h.into_iter().filter(|x| *x != EMPTY_SHA256).collect();
                let skipped = skipped + (total - h.len());
                acc.skipped += skipped;
                let n = h.len();
                acc.hashes.extend(h);
                (n, skipped)
            }
            SourceFormat::Psl => {
                // Any bad line fails the whole file: a public suffix list is never published in
                // part. `parse_sources` allows one PSL source only.
                let kps1 = kps1_from_psl_dat(&text).map_err(|e| {
                    BuildError::Safety(format!(
                        "source {}: not a usable public_suffix_list.dat: {e}",
                        s.id
                    ))
                })?;
                let rules = kps1
                    .iter()
                    .filter(|&&b| b == b'\n')
                    .count()
                    .saturating_sub(1);
                acc.psl = Some(kps1);
                (rules, 0)
            }
        };
        if valid == 0 {
            return Err(BuildError::Safety(format!(
                "source {} has no valid entries: refusing to publish without it",
                s.id
            )));
        }
        // CI audit I1: a floor for every source.
        if valid < bounds.min_entries {
            return Err(BuildError::Safety(format!(
                "source {} has {valid} valid entries, below --source-min-entries {}",
                s.id, bounds.min_entries
            )));
        }
        // Decisions-7 §14: the source's own floor.
        if let Some(floor) = s.min_entries
            && valid < floor
        {
            return Err(BuildError::Safety(format!(
                "source {} has {valid} valid entries, below its min_entries {floor}",
                s.id
            )));
        }
        // CI audit M7: most lines rejected is a format change upstream, not
        // a smaller source (a mixed source sets its own bound).
        let (max_skipped, bound_name) = match s.max_skipped_ratio {
            Some(r) => (r, "its max_skipped_ratio"),
            None => (bounds.max_skipped_ratio, "--max-skipped-ratio"),
        };
        if over_share(skipped, valid + skipped, max_skipped) {
            return Err(BuildError::Safety(format!(
                "source {}: {skipped} of {} lines skipped (above {bound_name} {max_skipped}): format change upstream?",
                s.id,
                valid + skipped,
            )));
        }
        acc.sources.push(SourceInfo {
            name: s.name.clone(),
            url: s.url.clone(),
            license: s.license.clone(),
        });
        reports.push(SourceReport {
            id: s.id.clone(),
            entries: valid,
            skipped,
        });
    }
    if !own.is_dir() {
        return Err(input(format!("--own {} is not a directory", own.display())));
    }
    // `<own>/<kind>.txt` is for the blocking domain kinds only; the caution kinds name their own
    // files (`--own <kind>=<file>`).
    for kind in KINDS
        .into_iter()
        .filter(|k| *k != ListKind::Hashes && !k.is_caution())
    {
        let file = format!("{}.txt", kind_name(kind));
        let path = own.join(&file);
        // Decisions-7 §104.8: the own lists are outside the false-positive control, so there is no own list of
        // a danger kind; the day one appears it must not skip rules 3, 4 and 7.
        if is_danger(kind) {
            if path.exists() {
                return Err(input(format!(
                    "--own {}: an own list of the danger kind {} is refused: it would skip the false-positive control",
                    path.display(),
                    kind_name(kind)
                )));
            }
            continue;
        }
        if !path.is_file() {
            continue;
        }
        let r = parse_list(&read_text(&path, LOCAL_MAX_BYTES)?, ListFormat::Domains);
        let acc = by_kind.entry(kind).or_default();
        acc.skipped += r.skipped;
        acc.domains.extend(r.domains);
        acc.sources.push(SourceInfo {
            name: OWN_NAME.into(),
            url: format!("{OWN_URL_PREFIX}{file}"),
            license: OWN_LICENSE.into(),
        });
    }
    // The caution kinds' own lists: `--own` (suffix entries) before `--own-exact` (exact ones).
    let mut ordered: Vec<&OwnFile> = own_caution.iter().collect();
    ordered.sort_by_key(|f| (f.kind == ListKind::Hosting, f.exact));
    for f in ordered {
        let (name, entries) = read_own_caution(f)?;
        let acc = by_kind.entry(f.kind).or_default();
        if let Some((dup, _)) = entries
            .iter()
            .find(|(n, _)| acc.own.iter().any(|(o, _)| o == n))
        {
            return Err(input(format!(
                "{}: {dup:?} is already an own entry of {} (in --own and --own-exact)",
                f.path.display(),
                kind_name(f.kind)
            )));
        }
        acc.own.extend(entries);
        acc.sources.push(SourceInfo {
            name: OWN_CAUTION_NAME.into(),
            url: format!("{OWN_DATA_URL_PREFIX}{name}"),
            license: OWN_LICENSE.into(),
        });
    }
    Ok((by_kind, reports))
}

/// Reads an own list of a caution kind: its file name (for the manifest's URL) and its entries,
/// all [`MatchKind::Exact`] for `--own-exact` and [`MatchKind::Suffix`] for `--own`. Any invalid
/// line is an error, like never-block: the project's own data is never read in part.
fn read_own_caution(f: &OwnFile) -> Result<(String, Vec<(String, MatchKind)>), BuildError> {
    let arg = if f.exact { "--own-exact" } else { "--own" };
    let name = f
        .path
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| {
            n.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        })
        .ok_or_else(|| {
            input(format!(
                "{arg} {}: the file name must be ASCII letters, digits, '.', '_' or '-'",
                f.path.display()
            ))
        })?
        .to_owned();
    let report = parse_list(&read_text(&f.path, LOCAL_MAX_BYTES)?, ListFormat::Domains);
    if report.skipped > 0 {
        return Err(input(format!(
            "{arg} {}: {} invalid line(s)",
            f.path.display(),
            report.skipped
        )));
    }
    let match_kind = if f.exact {
        MatchKind::Exact
    } else {
        MatchKind::Suffix
    };
    let mut seen = HashSet::new();
    let entries = report
        .domains
        .into_iter()
        .filter(|(d, _)| seen.insert(d.clone()))
        .map(|(d, _)| (d, match_kind))
        .collect();
    Ok((name, entries))
}

/// Parses `--caution-exclude`: one `<kind> <domain>` per line, `kind` being `shorteners` or
/// `hosting`; `#` starts a comment. Any other line is an error: a typo must not keep a name a
/// source has by mistake.
fn read_caution_exclude(path: &Path) -> Result<HashMap<ListKind, HashSet<String>>, BuildError> {
    let text = read_text(path, LOCAL_MAX_BYTES)?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(&text);
    let mut out: HashMap<ListKind, HashSet<String>> = HashMap::new();
    let mut invalid = 0usize;
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or_default().trim();
        if line.is_empty() {
            continue;
        }
        let mut parts = line.split_whitespace();
        let parsed = match (parts.next(), parts.next(), parts.next()) {
            (Some(kind), Some(domain), None) => {
                caution_domain_kind(kind).zip(single_domain(domain))
            }
            _ => None,
        };
        match parsed {
            Some((kind, domain)) => {
                out.entry(kind).or_default().insert(domain);
            }
            None => invalid += 1,
        }
    }
    if invalid > 0 {
        return Err(input(format!(
            "--caution-exclude {}: {invalid} invalid line(s): expected \"<shorteners|hosting> <domain>\"",
            path.display()
        )));
    }
    Ok(out)
}

/// `domain` normalised, if it is one valid domain.
fn single_domain(domain: &str) -> Option<String> {
    let mut r = parse_list(domain, ListFormat::Domains);
    match (r.skipped, r.domains.len()) {
        (0, 1) => r.domains.pop().map(|(d, _)| d),
        _ => None,
    }
}

/// The entries of a caution domain kind (plan 5c Task 11): never through never-block (they block
/// nothing). A source's entry whose name is an own entry is dropped (the own list has
/// preference); then a source's entry named in `--caution-exclude` for this kind is dropped and
/// counted. Every `hosting` entry but the own exact ones is a suffix: the checker reads the free
/// hosting list for subdomains only, and an `Exact` entry there means an exact user-content
/// site (§63.5.1). Returns the unique entries and the number excluded.
fn caution_entries(
    kind: ListKind,
    foreign: Vec<(String, MatchKind)>,
    own: Vec<(String, MatchKind)>,
    exclude: Option<&HashSet<String>>,
) -> (Vec<(String, MatchKind)>, usize) {
    let own_names: HashSet<&str> = own.iter().map(|(n, _)| n.as_str()).collect();
    let foreign: HashSet<(String, MatchKind)> = foreign
        .into_iter()
        .filter(|(n, _)| !own_names.contains(n.as_str()))
        .map(|(n, k)| {
            let k = if kind == ListKind::Hosting {
                MatchKind::Suffix
            } else {
                k
            };
            (n, k)
        })
        .collect();
    let before = foreign.len();
    let mut kept: Vec<(String, MatchKind)> = foreign
        .into_iter()
        .filter(|(n, _)| !exclude.is_some_and(|ex| ex.contains(n)))
        .collect();
    let removed = before - kept.len();
    kept.extend(own);
    (kept, removed)
}

// ---------------------------------------------------------------------------
// False-positive control (plan 5c Task FP-1)
// ---------------------------------------------------------------------------

/// The danger kinds: every rule of the control.
fn is_danger(kind: ListKind) -> bool {
    matches!(kind, ListKind::Phishing | ListKind::Malware)
}

/// Group (c): the static rules of the control (public suffix or platform apex, official brand
/// domains, decisions-7 §100.8).
fn is_group_c(kind: ListKind) -> bool {
    matches!(
        kind,
        ListKind::Ads | ListKind::Trackers | ListKind::Shorteners
    )
}

/// Reads one file of the control, failing closed with its flag and path in the message.
fn read_fp_file<T>(
    flag: &str,
    path: &Path,
    parse: impl FnOnce(&str) -> Result<T, String>,
) -> Result<T, BuildError> {
    let text = read_text(path, LOCAL_MAX_BYTES)?;
    parse(&text).map_err(|e| input(format!("{flag} {}: {e}", path.display())))
}

/// The `hosting` set of this build, as the control reads it: every source entry (all suffixes,
/// `caution_entries`) not named in `--caution-exclude`, and the own suffix entries.
fn hosting_set(input: Option<&KindInput>, exclude: Option<&HashSet<String>>) -> HashSet<String> {
    let Some(input) = input else {
        return HashSet::new();
    };
    let foreign = input
        .foreign
        .iter()
        .flat_map(|(_, entries)| entries)
        .map(|(n, _)| n)
        .filter(|n| !exclude.is_some_and(|ex| ex.contains(*n)));
    let own = input
        .own
        .iter()
        .filter(|(_, k)| *k == MatchKind::Suffix)
        .map(|(n, _)| n);
    foreign.chain(own).cloned().collect()
}

/// What [`apply_fp`] reports besides the removed entries: the popularity lines.
struct FpRun {
    reports: Vec<FpReport>,
    popularity: Vec<String>,
}

/// Runs the false-positive control on the upstream sources of the danger kinds and group (c),
/// after reading the sources and before the union; every other kind's sources join their kind
/// unchanged. Returns the entries removed, per source and rule. Without a readable PSL of this
/// same build (the `psl` source) and with a source to control, the build fails
/// (`fp_psl_missing`); with a popularity list that cannot be used, it fails too
/// (`popularity_unusable <reason>`).
#[allow(clippy::too_many_arguments)]
fn apply_fp(
    inputs: &mut HashMap<ListKind, KindInput>,
    files: &FpFiles,
    never_block: &HashSet<String>,
    caution_exclude: &HashMap<ListKind, HashSet<String>>,
    sources: &[SourceSpec],
    popularity: &PopularityArg,
    today: &str,
) -> Result<FpRun, BuildError> {
    // A popularity file given is always checked, with or without lists to filter (review of
    // FP-2, m-4: the control is never skipped).
    let controlled = matches!(popularity, PopularityArg::File(_))
        || KINDS
            .into_iter()
            .filter(|k| is_danger(*k) || is_group_c(*k))
            .any(|k| inputs.get(&k).is_some_and(|i| !i.foreign.is_empty()));
    let mut reports = Vec::new();
    let mut popularity_lines = Vec::new();
    let ctx = if controlled {
        let kps1 = inputs
            .get(&ListKind::Psl)
            .and_then(|i| i.psl.as_deref())
            .ok_or_else(|| {
                BuildError::Safety(
                    "fp_psl_missing: no public suffix list in this build (source of kind \"psl\"): \
                     refusing to run the false-positive control (danger or group (c) lists, or a \
                     --popularity file to check) without it"
                        .into(),
                )
            })?;
        let psl = korin_core::check::PublicSuffixes::from_kps1(kps1).map_err(|e| {
            BuildError::Safety(format!(
                "fp_psl_missing: the public suffix list of this build is not usable: {e}"
            ))
        })?;
        let data = fp::FpData {
            hosting: hosting_set(
                inputs.get(&ListKind::Hosting),
                caution_exclude.get(&ListKind::Hosting),
            ),
            tenancy: read_fp_file("--tenancy", &files.tenancy, fp::read_tenancy)?,
            never_block: never_block.clone(),
            brand_official: read_fp_file("--brands", &files.brands, fp::read_brand_official)?,
            exact_user_content: read_fp_file(
                "--exact-user-content",
                &files.exact_user_content,
                |t| {
                    let r = parse_list(t, ListFormat::Domains);
                    if r.skipped > 0 {
                        return Err(format!("{} invalid line(s)", r.skipped));
                    }
                    // An empty file would turn rule 2 off without a word (review FP-1, I-1).
                    if r.domains.is_empty() {
                        return Err("no host: refusing to build without rule 2".into());
                    }
                    Ok(r.domains.into_iter().map(|(d, _)| d).collect())
                },
            )?,
            restricted: read_fp_file("--restricted", &files.restricted, fp::read_restricted)?,
            false_positives: read_fp_file("--false-positives", &files.false_positives, |t| {
                fp::read_false_positives(t, &psl)
            })?,
        };
        let mut ctx = fp::FpContext::new(psl, data);
        popularity_lines = load_popularity(&mut ctx, popularity, today)?;
        Some(ctx)
    } else {
        None
    };
    // Rule 6: what each danger source lists, before any rule removes anything. FP-3's `--hold`
    // fills `held`; a held source corroborates nothing (decisions-7 §65.4).
    let held: HashSet<&str> = HashSet::new();
    let trust: HashMap<&str, &Trust> = sources
        .iter()
        .filter_map(|s| s.trust.as_ref().map(|t| (s.id.as_str(), t)))
        .collect();
    let mut danger_sources: Vec<fp::DangerSource<'_>> = Vec::new();
    for kind in KINDS.into_iter().filter(|k| is_danger(*k)) {
        for (id, entries) in inputs.get(&kind).iter().flat_map(|i| &i.foreign) {
            let t = trust
                .get(id.as_str())
                .ok_or_else(|| input(format!("source {id}: a danger source without confidence")))?;
            let id = sources
                .iter()
                .find(|s| &s.id == id)
                .map_or("", |s| s.id.as_str());
            danger_sources.push(fp::DangerSource {
                id,
                copies: &t.copies,
                held: held.contains(id),
                index: fp::SourceIndex::new(entries.iter()),
            });
        }
    }
    for kind in KINDS {
        let Some(input) = inputs.get_mut(&kind) else {
            continue;
        };
        for (id, mut entries) in std::mem::take(&mut input.foreign) {
            if let Some(ctx) = ctx.as_ref().filter(|_| is_danger(kind) || is_group_c(kind)) {
                let mut counts: std::collections::BTreeMap<&'static str, usize> =
                    std::collections::BTreeMap::new();
                let this = danger_sources.iter().find(|d| d.id == id);
                let community = trust.get(id.as_str()).is_some_and(|t| t.community);
                let check = |entry: &fp::Entry| {
                    this.is_some_and(|t| fp::corroborated(&danger_sources, t, entry))
                };
                let corroborated: Option<&dyn Fn(&fp::Entry) -> bool> =
                    if community { Some(&check) } else { None };
                entries.retain(|e| {
                    let rule = if is_danger(kind) {
                        fp::danger_rule(ctx, e, corroborated).map(fp::FpRule::label)
                    } else {
                        fp::group_c_rule(ctx, e).map(fp::GroupCRule::label)
                    };
                    match rule {
                        Some(label) => {
                            *counts.entry(label).or_default() += 1;
                            false
                        }
                        None => true,
                    }
                });
                reports.extend(counts.into_iter().map(|(rule, removed)| FpReport {
                    id: id.clone(),
                    rule,
                    removed,
                }));
            }
            input.domains.extend(entries);
        }
    }
    Ok(FpRun {
        reports,
        popularity: popularity_lines,
    })
}

/// Largest popularity file read (a CrUX top-1M CSV is about 35 MB).
const POPULARITY_MAX_BYTES: u64 = 128 * 1024 * 1024;

fn popularity_unusable(reason: &str, detail: impl std::fmt::Display) -> BuildError {
    BuildError::Safety(format!(
        "popularity_unusable {reason}: {detail}: the false-positive control is never skipped"
    ))
}

/// Reads rule 5's popularity list into `ctx` and returns the report's popularity lines. Fails
/// closed (`popularity_unusable <reason>`) when the file is missing (`missing`), its month is
/// unreadable or not the only month its file name carries (`month`), later than this month (`future`) or more than `max_age_days` past
/// (`old`), the file is not `crux-csv` (`format`), it has under 90 % of the expected rows
/// (`short`), or under 90 % of the canaries are popular (`canaries`).
fn load_popularity(
    ctx: &mut fp::FpContext,
    popularity: &PopularityArg,
    today: &str,
) -> Result<Vec<String>, BuildError> {
    let p = match popularity {
        PopularityArg::Pending => {
            return Ok(vec![
                "popularity pending: rule 5 did not run; this build is never published".to_owned(),
            ]);
        }
        PopularityArg::File(p) => p,
    };
    if !p.path.is_file() {
        return Err(popularity_unusable(
            "missing",
            format!("{} is not a file", p.path.display()),
        ));
    }
    let name = p
        .path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    // Exactly one month in the file name, the one of --popularity-month: the month comes from
    // the downloaded file's name, never from the download date (review of FP-2, m-2 and r1-m1).
    let months = fp::file_name_months(&name);
    if months != [p.month.as_str()] {
        return Err(popularity_unusable(
            "month",
            format!(
                "the file name {name:?} must carry exactly the month {:?} (AAAAMM), it carries {months:?}",
                p.month
            ),
        ));
    }
    if let Some(reason) = fp::popularity_month_problem(&p.month, today, p.max_age_days) {
        return Err(popularity_unusable(
            reason,
            format!(
                "data month {:?} on {today} (at most {} days after the month's end)",
                p.month, p.max_age_days
            ),
        ));
    }
    let bytes = read_capped(&p.path, POPULARITY_MAX_BYTES)?;
    let sha = hex::encode(
        sha256_reader(&bytes[..])
            .map_err(|e| input(format!("cannot hash the popularity list: {e}")))?,
    );
    let text =
        std::str::from_utf8(&bytes).map_err(|_| popularity_unusable("format", "not UTF-8"))?;
    let rows = fp::read_crux_csv(text, p.top).map_err(|e| popularity_unusable("format", e))?;
    let n = rows.rows.len();
    if (n as u64) * 10 < u64::from(p.expected) * 9 {
        return Err(popularity_unusable(
            "short",
            format!(
                "{n} origins within the first {}, under 90 % of {}",
                p.top, p.expected
            ),
        ));
    }
    for (host, rank) in &rows.rows {
        ctx.add_popular(host, *rank);
    }
    let canaries = read_fp_file("--popularity-canaries", &p.canaries, fp::read_canaries)?;
    let present = canaries
        .iter()
        .filter(|c| ctx.popular().rank(c).is_some())
        .count();
    if present * 10 < canaries.len() * 9 {
        return Err(popularity_unusable(
            "canaries",
            format!(
                "{present} of {} canaries in the list, under 90 %",
                canaries.len()
            ),
        ));
    }
    Ok(vec![
        format!(
            "popularity format=crux-csv month={} sha256={sha} origins={n} skipped={} top={} canaries={present}/{}",
            p.month,
            rows.skipped,
            p.top,
            canaries.len()
        ),
        format!("popularity-attribution {}", fp::CRUX_ATTRIBUTION),
    ])
}

// ---------------------------------------------------------------------------
// Never-block
// ---------------------------------------------------------------------------

/// Every proper parent of `name` (`a.b.c` → `b.c`, `c`).
fn proper_parents(name: &str) -> impl Iterator<Item = &str> {
    name.match_indices('.')
        .filter_map(|(i, _)| name.get(i + 1..))
}

/// Removes every entry whose name is protected and every suffix entry that
/// is a parent of a protected name. Returns the unique remaining entries and
/// the number of unique entries removed.
fn apply_never_block(
    entries: Vec<(String, MatchKind)>,
    protected: &HashSet<String>,
) -> (Vec<(String, MatchKind)>, usize) {
    let covering: HashSet<&str> = protected.iter().flat_map(|p| proper_parents(p)).collect();
    let unique: HashSet<(String, MatchKind)> = entries.into_iter().collect();
    let total = unique.len();
    let kept: Vec<(String, MatchKind)> = unique
        .into_iter()
        .filter(|(name, kind)| {
            !(protected.contains(name)
                || (*kind == MatchKind::Suffix && covering.contains(name.as_str())))
        })
        .collect();
    let removed = total - kept.len();
    (kept, removed)
}

// ---------------------------------------------------------------------------
// Build
// ---------------------------------------------------------------------------

/// A list ready to be written.
struct Built {
    file: String,
    bytes: Vec<u8>,
    report: ListReport,
    entry: ListEntry,
}

fn finish(
    kind: ListKind,
    input: KindInput,
    protected: &HashSet<String>,
    allowed: &HashSet<Sha256>,
    previous: Option<&[u8]>,
    caution_exclude: Option<&HashSet<String>>,
) -> Result<Built, BuildError> {
    let mut removed_excluded = input.removed_excluded;
    let mut removed_allowed = 0;
    let (bytes, entries, skipped, removed, ext) = if kind == ListKind::Psl {
        let bytes = input.psl.unwrap_or_default();
        let rules = bytes
            .iter()
            .filter(|&&b| b == b'\n')
            .count()
            .saturating_sub(1);
        (bytes, rules, input.skipped, 0, "kps")
    } else if kind.is_caution() {
        let (kept, excluded) = caution_entries(kind, input.domains, input.own, caution_exclude);
        removed_excluded += excluded;
        // Never-block is not for these kinds: nothing protected to check a reused key against.
        let reused = previous.and_then(|p| reuse_previous(kind, p, &kept, &HashSet::new()));
        let set = match reused {
            Some(set) => set,
            None => DomainSet::build(kept).map_err(|e| input_err(kind, &e.to_string()))?,
        };
        let bytes = set
            .to_bytes()
            .map_err(|e| input_err(kind, &e.to_string()))?;
        (bytes, set.len(), input.skipped, 0, "kfl")
    } else if kind == ListKind::Hashes {
        let mut unique: HashSet<Sha256> = input.hashes.into_iter().collect();
        let before = unique.len();
        unique.retain(|h| !allowed.contains(h));
        removed_allowed = before - unique.len();
        let set = HashSet256::build(unique.iter().copied());
        // The set drops the empty-file SHA-256; report it as skipped.
        let dropped = unique.len() - set.len();
        let bytes = set
            .to_bytes()
            .map_err(|e| input_err(kind, &e.to_string()))?;
        (bytes, set.len(), input.skipped + dropped, 0, "khs")
    } else {
        let (kept, removed) = apply_never_block(input.domains, protected);
        let reused = previous.and_then(|p| reuse_previous(kind, p, &kept, protected));
        let set = match reused {
            Some(set) => set,
            None => DomainSet::build(kept).map_err(|e| input_err(kind, &e.to_string()))?,
        };
        let bytes = set
            .to_bytes()
            .map_err(|e| input_err(kind, &e.to_string()))?;
        (bytes, set.len(), input.skipped, removed, "kfl")
    };
    if entries == 0 {
        return Err(BuildError::Safety(format!(
            "list {} is empty: refusing to publish it",
            kind_name(kind)
        )));
    }
    let sha256 =
        hex::encode(sha256_reader(bytes.as_slice()).map_err(|e| input_err(kind, &e.to_string()))?);
    let file = format!(
        "{}-{}.{ext}",
        kind_name(kind),
        sha256.get(..16).unwrap_or_default()
    );
    let report = ListReport {
        id: kind_name(kind),
        entries,
        skipped,
        removed_never_block: removed,
        removed_excluded,
        removed_allowed,
        bytes: bytes.len(),
    };
    let entry = ListEntry {
        id: kind_name(kind).to_owned(),
        kind,
        file: file.clone(),
        sha256,
        size: bytes.len() as u64,
        sources: input.sources,
    };
    Ok(Built {
        file,
        bytes,
        report,
        entry,
    })
}

/// Stable names: returns the previously published set, rebuilt under its own
/// key, if the normalised entries have not changed (`docs/formats.md`,
/// «Nombres estables»). `previous` holds the bytes already checked against the
/// previous manifest. Any doubt means `None` and a fresh random key.
fn reuse_previous(
    kind: ListKind,
    previous: &[u8],
    kept: &[(String, MatchKind)],
    protected: &HashSet<String>,
) -> Option<DomainSet> {
    let id = kind_name(kind);
    let prev = match DomainSet::from_bytes(previous) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("warning: {id}: previous file is not a valid KFL2 set ({e}); new key");
            return None;
        }
    };
    let Some(set) = DomainSet::rebuild_unchanged(&prev, kept.iter().cloned()) else {
        eprintln!("{id}: changed: new file under a fresh key");
        return None;
    };
    // Defence in depth: with the same entries never-block holds already; a
    // protected name matching here could only be a crafted collision.
    if protected
        .iter()
        .any(|p| set.matches_normalized(p).is_some())
    {
        eprintln!("warning: {id}: previous key matches a never-block name; new key");
        return None;
    }
    if set.to_bytes().ok().as_deref() != Some(previous) {
        eprintln!("warning: {id}: rebuilt bytes differ from the previous file; new key");
        return None;
    }
    eprintln!("{id}: unchanged: keeping the previous file");
    Some(set)
}

/// Reads the previous list files that `--previous-dir` holds, keeping only
/// those that match the previous manifest exactly: name
/// `<kind>-<16 hex of sha256>.kfl`, `size` and `sha256`. Anything else is a
/// warning and that list is rebuilt under a fresh key; reuse never fails the
/// build. `.khs` and `.kps` files are not read: KHS1 and KPS1 are
/// deterministic, so an unchanged list gets the same bytes and name anyway.
fn load_previous_files(prev: &Manifest, dir: &Path) -> HashMap<ListKind, Vec<u8>> {
    let mut out = HashMap::new();
    for l in prev
        .lists
        .iter()
        .filter(|l| !matches!(l.kind, ListKind::Hashes | ListKind::Psl))
    {
        let id = kind_name(l.kind);
        let want = format!("{id}-{}.kfl", l.sha256.get(..16).unwrap_or_default());
        let why = if l.id != id || l.file != want || l.sha256.len() != 64 {
            format!("previous manifest names {:?}, not {want:?}", l.file)
        } else if l.size > LOCAL_MAX_BYTES {
            format!("previous size {} is too large", l.size)
        } else {
            match read_capped(&dir.join(&l.file), l.size) {
                Err(e) => e.message().to_owned(),
                Ok(b) if b.len() as u64 != l.size => {
                    format!("{} has the wrong size", l.file)
                }
                Ok(b) => match sha256_reader(b.as_slice()) {
                    Ok(h) if hex::encode(h) == l.sha256 => {
                        out.insert(l.kind, b);
                        continue;
                    }
                    _ => format!("{} does not match the previous sha256", l.file),
                },
            }
        };
        eprintln!("warning: {id}: not reusing the previous file: {why}");
    }
    out
}

fn input_err(kind: ListKind, e: &str) -> BuildError {
    input(format!("cannot build list {}: {e}", kind_name(kind)))
}

/// Anti-rollback, missing-kind and shrinkage checks against the previously
/// published manifest.
/// The previous manifest and the SHA-256 of its bytes, in lowercase hex.
fn read_previous(path: &Path) -> Result<(Manifest, String), BuildError> {
    let bytes = read_capped(path, LOCAL_MAX_BYTES)?;
    let sha =
        sha256_reader(bytes.as_slice()).map_err(|e| input(format!("{}: {e}", path.display())))?;
    let m =
        validate_manifest_json(&bytes).map_err(|e| input(format!("{}: {e}", path.display())))?;
    Ok((m, hex::encode(sha)))
}

/// First line of a `build.out` (the lists workflow's
/// `scripts/plan_publish.py stamp`): `manifest-sha256 <hex>` of the
/// manifest that build wrote (review N2).
const BUILD_OUT_HEADER: &str = "manifest-sha256 ";

/// The valid entries of each source in a previous build's `build.out`: its
/// first line binds it to the manifest whose SHA-256 is `manifest_sha`
/// (review N2: a stale or foreign file is never a baseline), then the
/// build's stdout (its `source <id> entries=<n> skipped=<m>` lines; other
/// lines are ignored).
fn read_previous_sources(
    path: &Path,
    manifest_sha: &str,
) -> Result<HashMap<String, usize>, BuildError> {
    let text = String::from_utf8(read_capped(path, LOCAL_MAX_BYTES)?)
        .map_err(|_| input(format!("{}: not UTF-8", path.display())))?;
    let first = text.split('\n').next().unwrap_or_default();
    let Some(sha) = first.strip_prefix(BUILD_OUT_HEADER) else {
        return Err(BuildError::Safety(format!(
            "{}: the first line is not \"{BUILD_OUT_HEADER}<hex>\": not bound to --previous",
            path.display()
        )));
    };
    if sha != manifest_sha {
        return Err(BuildError::Safety(format!(
            "{}: built with manifest {sha:?}, not --previous ({manifest_sha}): refusing a stale or foreign baseline",
            path.display()
        )));
    }
    parse_previous_sources(&text).map_err(|e| input(format!("{}: {e}", path.display())))
}

/// The source lines of a build's stdout (see [`read_previous_sources`]).
fn parse_previous_sources(text: &str) -> Result<HashMap<String, usize>, String> {
    let mut out = HashMap::new();
    for line in text.lines().filter(|l| l.starts_with("source ")) {
        let bad = || format!("invalid source line {line:?}");
        let mut parts = line.split(' ');
        let (Some(_), Some(id), Some(entries), Some(skipped), None) = (
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
        ) else {
            return Err(bad());
        };
        let entries = entries
            .strip_prefix("entries=")
            .and_then(|n| n.parse::<usize>().ok())
            .ok_or_else(bad)?;
        skipped
            .strip_prefix("skipped=")
            .and_then(|n| n.parse::<usize>().ok())
            .ok_or_else(bad)?;
        if out.insert(id.to_owned(), entries).is_some() {
            return Err(format!("source {id} given twice"));
        }
    }
    Ok(out)
}

/// The parsers of `korin lists build` over untrusted bytes, with their
/// invariants checked (the `build_sources` fuzz target, which includes this
/// file): `sources.json`, an excluded source in each domain format, and the
/// previous build's source lines. Panics when an invariant breaks.
#[cfg_attr(not(test), allow(dead_code))]
pub fn fuzz_parsers(data: &[u8]) {
    if let Ok(file) = parse_sources(data) {
        let mut ids = HashSet::new();
        for s in &file.sources {
            assert!(ids.insert(s.id.as_str()), "repeated id {}", s.id);
            assert!(valid_https_url(&s.url), "{}", s.url);
            assert!(!s.exclude.contains(&s.id), "{} excludes itself", s.id);
            // Kind `psl` and format `psl` go together (plan 5c Task 11).
            assert_eq!(
                s.role == Role::Publish(ListKind::Psl),
                s.format == SourceFormat::Psl,
                "{}",
                s.id
            );
            assert!(s.exclude.is_empty() || s.format.is_domains(), "{}", s.id);
        }
        assert!(
            file.sources
                .iter()
                .filter(|s| s.role == Role::Publish(ListKind::Psl))
                .count()
                <= 1
        );
    }
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    for format in [ListFormat::Hosts, ListFormat::Domains, ListFormat::Adblock] {
        if let Ok(entries) = parse_exclusion("fuzz", text, format) {
            assert!(!entries.is_empty());
            // CI audit I2: never a one-label suffix.
            assert!(
                entries
                    .iter()
                    .all(|(n, k)| *k != MatchKind::Suffix || n.contains('.'))
            );
        }
    }
    if let Ok(prev) = parse_previous_sources(text) {
        let lines = text.lines().filter(|l| l.starts_with("source ")).count();
        assert_eq!(prev.len(), lines);
    }
}

/// Review I4: the previous build's source lines have a line for every
/// upstream source of the previous manifest that `sources.json` still has
/// (matched by URL, every source sharing it; one removed since is a
/// reviewed change, and `EgtKorin`'s own lists have no line). A wrong,
/// truncated or empty file would otherwise turn the shrink check off.
fn check_previous_sources_cover(
    previous: &HashMap<String, usize>,
    manifest: &Manifest,
    specs: &[SourceSpec],
) -> Result<(), BuildError> {
    for info in manifest.lists.iter().flat_map(|l| &l.sources) {
        if info.url.starts_with(OWN_DATA_URL_PREFIX) {
            continue;
        }
        // Review N6: every source with that URL, not the first: one left
        // without a line would pass as new and never be compared.
        if let Some(spec) = specs
            .iter()
            .filter(|s| s.url == info.url)
            .find(|s| !previous.contains_key(&s.id))
        {
            return Err(BuildError::Safety(format!(
                "source {} ({}) is in the previous manifest but has no line in --previous-sources \
                 (renamed since, or its line is missing)",
                spec.id, spec.url
            )));
        }
    }
    Ok(())
}

/// CI audit I1: every source of the previous build keeps at least
/// `min_ratio` of its valid entries. A source new since then is not
/// compared; one removed from `sources.json` is a reviewed change.
fn check_previous_sources(
    previous: &HashMap<String, usize>,
    reports: &[SourceReport],
    min_ratio: f64,
) -> Result<(), BuildError> {
    for r in reports {
        let Some(&old) = previous.get(&r.id) else {
            continue;
        };
        // Counts far below 2^53: the casts are exact.
        #[allow(clippy::cast_precision_loss)]
        let shrunk = (r.entries as f64) < min_ratio * old as f64;
        if shrunk {
            return Err(BuildError::Safety(format!(
                "source {} shrank from {old} to {} valid entries (below --source-min-ratio {min_ratio})",
                r.id, r.entries
            )));
        }
    }
    Ok(())
}

fn check_previous(
    prev: &Manifest,
    generated_at: &str,
    built: &[Built],
    min_ratio: f64,
) -> Result<(), BuildError> {
    let (Some(prev_at), Some(now)) = (
        prev.generated_at_unix(),
        manifest_at(generated_at).generated_at_unix(),
    ) else {
        return Err(input("invalid generated_at"));
    };
    if now <= prev_at {
        return Err(BuildError::Safety(format!(
            "--generated-at {generated_at} is not newer than the previous manifest ({})",
            prev.generated_at
        )));
    }
    for old in &prev.lists {
        let Some(new) = built.iter().find(|b| b.entry.id == old.id) else {
            return Err(BuildError::Safety(format!(
                "list {} was published before but has no input now",
                old.id
            )));
        };
        // Sizes are far below 2^53: the casts are exact.
        let shrunk = (new.entry.size as f64) < min_ratio * old.size as f64;
        if shrunk {
            return Err(BuildError::Safety(format!(
                "list {} shrank from {} to {} bytes (below --min-ratio {min_ratio})",
                old.id, old.size, new.entry.size
            )));
        }
    }
    Ok(())
}

/// `--out` must not exist or be an empty directory: nothing is ever
/// overwritten or deleted, and no stale list is left next to the new ones.
fn check_out_dir(out: &Path) -> Result<(), BuildError> {
    match std::fs::read_dir(out) {
        Ok(mut entries) => match entries.next() {
            None => Ok(()),
            Some(_) => Err(input(format!(
                "--out {} is not empty: use a new or empty directory",
                out.display()
            ))),
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(input(format!(
            "--out {} is not a usable directory: {e}",
            out.display()
        ))),
    }
}

/// Runs `korin lists build` with the arguments after `lists build`.
pub fn run(args: &[String]) -> Result<BuildOutput, BuildError> {
    let a = parse_args(args)?;
    check_out_dir(&a.out)?;
    let sources = parse_sources(&read_capped(&a.sources, LOCAL_MAX_BYTES)?)
        .map_err(|e| input(format!("{}: {e}", a.sources.display())))?;
    let protected = read_never_block(&a.never_block)?;
    let caution_exclude = match &a.caution_exclude {
        Some(p) => read_caution_exclude(p)?,
        None => HashMap::new(),
    };
    let allowed = match &a.hashes_allow {
        Some(p) => read_hashes_allow(p)?,
        None => HashSet::new(),
    };
    let (previous, previous_sha) = match a.previous.as_deref().map(read_previous).transpose()? {
        Some((m, sha)) => (Some(m), Some(sha)),
        None => (None, None),
    };
    // `parse_args` gives both or neither.
    let previous_sources = match (a.previous_sources.as_deref(), previous_sha.as_deref()) {
        (Some(path), Some(sha)) => Some(read_previous_sources(path, sha)?),
        _ => None,
    };
    let (mut inputs, source_reports) =
        collect_inputs(&sources, &a.downloads, &a.own, &a.own_caution, a.bounds)?;
    if let Some(prev) = &previous_sources {
        if prev.is_empty() {
            return Err(BuildError::Safety(
                "--previous-sources has no source lines: refusing to build without the per-source check"
                    .into(),
            ));
        }
        if let Some(manifest) = &previous {
            check_previous_sources_cover(prev, manifest, &sources.sources)?;
        }
        check_previous_sources(prev, &source_reports, a.bounds.min_ratio)?;
    }
    let fp_run = apply_fp(
        &mut inputs,
        &a.fp_files,
        &protected,
        &caution_exclude,
        &sources.sources,
        &a.popularity,
        a.generated_at.get(..10).unwrap_or_default(),
    )?;
    let previous_files = match (&previous, &a.previous_dir) {
        (Some(prev), Some(dir)) => load_previous_files(prev, dir),
        _ => HashMap::new(),
    };

    let mut built = Vec::new();
    for kind in KINDS {
        if let Some(i) = inputs.remove(&kind) {
            let prev = previous_files.get(&kind).map(Vec::as_slice);
            built.push(finish(
                kind,
                i,
                &protected,
                &allowed,
                prev,
                caution_exclude.get(&kind),
            )?);
        }
    }
    if built.is_empty() {
        return Err(BuildError::Safety(
            "no list has any input: refusing to publish an empty manifest".into(),
        ));
    }
    if let Some(prev) = &previous {
        check_previous(prev, &a.generated_at, &built, a.min_ratio)?;
    }

    let mut manifest = manifest_at(&a.generated_at);
    let mut reports = Vec::with_capacity(built.len());
    let mut files = Vec::with_capacity(built.len());
    for b in built {
        manifest.lists.push(b.entry);
        reports.push(b.report);
        files.push((b.file, b.bytes));
    }
    let mut json = serde_json::to_vec_pretty(&manifest)
        .map_err(|e| input(format!("cannot serialise manifest: {e}")))?;
    json.push(b'\n');
    validate_manifest_json(&json).map_err(|e| input(format!("generated manifest: {e}")))?;

    std::fs::create_dir_all(&a.out)
        .map_err(|e| input(format!("cannot create {}: {e}", a.out.display())))?;
    // Lists first, manifest last: a manifest never names a missing file.
    files.push(("manifest.json".to_owned(), json));
    for (name, bytes) in &files {
        let dest = a.out.join(name);
        crate::write_atomic(&dest.to_string_lossy(), bytes).map_err(input)?;
    }
    Ok(BuildOutput {
        lists: reports,
        sources: source_reports,
        fp: fp_run.reports,
        popularity: fp_run.popularity,
        publishable: !matches!(a.popularity, PopularityArg::Pending),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The fuzz entry accepts the repository's own `sources.json` and the
    /// build's own source lines.
    #[test]
    fn fuzz_parsers_on_real_inputs() {
        let data = concat!(env!("CARGO_MANIFEST_DIR"), "/../../../data/sources.json");
        let bytes = std::fs::read(data).unwrap();
        assert!(parse_sources(&bytes).is_ok());
        fuzz_parsers(&bytes);
        fuzz_parsers(b"source a entries=3 skipped=0\nads entries=3\n||ok.example^\n");
        assert!(
            parse_previous_sources("source a entries=1 skipped=0\nsource a entries=2 skipped=0\n")
                .is_err()
        );
    }

    /// The committed seeds of the `build_sources` fuzz target parse, the caution kinds and the
    /// `psl` format among them (plan 5c Task 11).
    #[test]
    fn fuzz_seeds_parse() {
        let dir = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../fuzz/seeds/build_sources"
        );
        let mut kinds = HashSet::new();
        for entry in std::fs::read_dir(dir).unwrap_or_else(|e| panic!("{dir}: {e}")) {
            let path = entry.expect("entry").path();
            let bytes = std::fs::read(&path).expect("read");
            let file = parse_sources(&bytes).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
            fuzz_parsers(&bytes);
            kinds.extend(file.sources.iter().map(|s| s.role));
        }
        for kind in [ListKind::Shorteners, ListKind::Hosting, ListKind::Psl] {
            assert!(
                kinds.contains(&Role::Publish(kind)),
                "no seed with {kind:?}"
            );
        }
    }

    /// The shared fixtures of sources.json (`fixtures/json/sources/`, decisions-7 §18.4): the build
    /// accepts every `accept-*.json` and rejects every `reject-*.json`, like the fetcher
    /// (`scripts/test_fetch_sources.py`).
    #[test]
    fn shared_fixtures_agree() {
        let dir = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../../fixtures/json/sources"
        );
        let mut wrong = Vec::new();
        let mut seen = 0;
        for entry in std::fs::read_dir(dir).unwrap_or_else(|e| panic!("{dir}: {e}")) {
            let path = entry.expect("entry").path();
            let name = path
                .file_name()
                .expect("name")
                .to_string_lossy()
                .into_owned();
            let accept = if name.starts_with("accept-") {
                true
            } else if name.starts_with("reject-") {
                false
            } else {
                panic!("{name}: neither accept-* nor reject-*");
            };
            let parsed = parse_sources(&std::fs::read(&path).expect("read"));
            if parsed.is_ok() != accept {
                wrong.push(format!("{name}: {:?}", parsed.map(|_| ())));
            }
            seen += 1;
        }
        assert!(seen >= 60, "only {seen} fixtures in {dir}");
        assert!(wrong.is_empty(), "disagree with the file name: {wrong:#?}");
    }
}
