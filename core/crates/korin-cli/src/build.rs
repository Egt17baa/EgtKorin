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
use korin_core::filter::{DomainSet, MatchKind, www_pair};
use korin_core::hashset::{
    EMPTY_SHA256, ExcludedApps, HashSet256, Sha256, StalkerwareColumns, StalkerwareRules,
    parse_hash_csv_column, parse_hash_csv_excluding, parse_hash_lines, parse_stalkerware_csv,
    sha256_reader, stalkerware_excluded_values,
};
use korin_core::lists::{ListFormat, parse_list};
use korin_core::manifest::{ListEntry, ListKind, Manifest, SourceInfo, validate_manifest_json};
use serde_json::{Map, Value};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io::Read;
use std::path::{Path, PathBuf};

// The false-positive control (plan 5c Task FP-1). A child module by path, so the `build_sources`
// fuzz target, which includes this file as it is, gets it too.
#[path = "fp.rs"]
pub mod fp;
// The readers of the formats `korin-core` has no parser for (plan 5c Task 12), by path for the
// same reason.
#[path = "formats.rs"]
pub mod formats;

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
/// Highest `max_skipped_ratio` a source may set in `sources.json`:
/// never 1, so some share of a source is always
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
/// (after the list lines): `source <id> entries=<n> skipped=<m>`, and ` filtered=<k>` for a
/// format whose reader filters well-formed items by policy (`adblock` and `suricata-et`) or
/// ` not_reviewed=<k>` for kind `stalkerware`.
#[derive(Debug)]
pub struct SourceReport {
    /// Source id.
    pub id: String,
    /// Valid entries read from this source, before deduplication, `exclude`,
    /// never-block and the hash allow-list.
    pub entries: usize,
    /// Lines (or CSV rows) of this source that were rejected.
    pub skipped: usize,
    /// Well-formed items the reader's policy left out (never in the skipped ratio); `None` for the
    /// formats without such a policy.
    pub filtered: Option<usize>,
    /// Kind `stalkerware` only: the rows, and the names, left out because nobody has looked at the
    /// name yet (never in the skipped ratio).
    pub not_reviewed: Option<(usize, usize)>,
}

impl std::fmt::Display for SourceReport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "source {} entries={} skipped={}",
            self.id, self.entries, self.skipped
        )?;
        if let Some(n) = self.filtered {
            write!(f, " filtered={n}")?;
        }
        if let Some((rows, _)) = self.not_reviewed {
            write!(f, " not_reviewed={rows}")?;
        }
        Ok(())
    }
}

/// What a successful build reports: one line per list, then one per source.
#[derive(Debug)]
pub struct BuildOutput {
    pub lists: Vec<ListReport>,
    pub sources: Vec<SourceReport>,
    /// Entries removed by the false-positive control, per source and rule (after the sources).
    pub fp: Vec<FpReport>,
    /// Plan 5c Task FP-3: `held <id>` per held source (never its reason: counsel, T-HOLD-RAW), `kind_withheld <kind> held=<ids>
    /// entries=<n> floor=<m>` per withheld kind, `growth-baseline previous|none` when a
    /// source has a growth alarm, and `whole <kind> entries=<n>[ only=<id>:<n>,...| from=<id>,...]` per kind with a source and a known
    /// last whole day ([`WholeKind`]). Totals and ids only, never a domain.
    pub holds: Vec<String>,
    /// When the `stalkerware` list is built: `stalkerware files=<n> pairs=<m>
    /// excluded_certificates=<k>` and `stalkerware_in_hashes <n>` ([`stalkerware_lines`]).
    pub stalkerware: Vec<String>,
    /// How rule 5 ran: the popularity list's month, SHA-256, size and canaries and its
    /// attribution, or that it is pending (plan 5c Task FP-2).
    pub popularity: Vec<String>,
    /// Plan 5c Task FP-5c: `retirada_lines <n>`, `retirada_relisted <n>` and
    /// `retirada_relisted_since <YYYY-MM-DD>|none` ([`fp::RetiradaCounts`]); totals and one date,
    /// never a name. Empty when the control did not run.
    pub retirada: Vec<String>,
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
    /// `--hold <id>:<reason>` (plan 5c Task FP-3): sources not built today.
    holds: BTreeMap<String, &'static str>,
    /// `--fp-report <file>`: the removed-entry report, never inside `--out`.
    fp_report: Option<PathBuf>,
    /// `--previous-counts <source-counts.json>`: the growth alarm's baseline.
    previous_counts: Option<PathBuf>,
    /// `--dump-entries <dir>` (plan 5c Task FP-4): the final entries of the danger kinds, of
    /// `shorteners` and of `hosting`, for the exit gate; never inside `--out`.
    dump_entries: Option<PathBuf>,
    /// `--public-test-certificates <file>`: required with a source of kind `stalkerware`.
    test_certificates: Option<PathBuf>,
}

/// The reasons `--hold` takes (plan 5c Task FP-3). The build adds `alarm`,
/// `growth`, `suffix_rules`, `returned_short` and `returned_unfit` itself, and `unusable` and
/// `shrunk` in a kind that stands apart.
const CLI_HOLD_REASONS: [&str; 7] = [
    "licence",
    "gone",
    "unverified",
    "stale",
    "stale_unknown",
    "exclude_unreadable",
    "unreachable",
];

/// The class of a hold reason (amendment 67).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HoldClass {
    /// Permission or decay (`licence`, `gone`, `unverified`, `stale`, `stale_unknown`, and
    /// `unreachable`: its download fails and the last publication is days old), or a source
    /// that was out of the previous publication and is not fit to come back (`returned_short`,
    /// `returned_unfit`): a kind it takes under its floor is withheld.
    Permission,
    /// Suspicion about today's data (`alarm`, `growth`, `suffix_rules`, `exclude_unreadable`):
    /// a kind it would take under its floor fails the build closed. Any other reason too.
    Suspicion,
}

pub fn hold_class(reason: &str) -> HoldClass {
    match reason {
        "licence" | "gone" | "unverified" | "stale" | "stale_unknown" | "unreachable"
        | "returned_short" | "returned_unfit" => HoldClass::Permission,
        _ => HoldClass::Suspicion,
    }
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
    /// `--ads-trackers-exceptions`: exact names that leave `ads` and `trackers`.
    ads_trackers_exceptions: PathBuf,
}

/// One own list of a caution domain kind (`shorteners`, `hosting`).
struct OwnFile {
    kind: ListKind,
    path: PathBuf,
    /// `--own-exact`: every line is an [`MatchKind::Exact`] entry (the exact user-content sites
    /// of `hosting`); `--own`: every line is a [`MatchKind::Suffix`] entry.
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
    const NAMES: [&str; 33] = [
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
        "--fp-report",
        "--previous-counts",
        "--dump-entries",
        "--ads-trackers-exceptions",
        "--public-test-certificates",
    ];
    let mut vals: [Option<&str>; 33] = [None; 33];
    let mut holds: BTreeMap<String, &'static str> = BTreeMap::new();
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
        if arg == "--hold" {
            let v = it
                .next()
                .filter(|v| !v.starts_with("--"))
                .ok_or_else(|| usage("--hold needs a value".into()))?;
            let bad = || {
                usage(format!(
                    "--hold {v:?}: expected <id>:<reason>, reason one of {}",
                    CLI_HOLD_REASONS.join("|")
                ))
            };
            let (id, reason) = v.split_once(':').ok_or_else(bad)?;
            let reason = CLI_HOLD_REASONS
                .into_iter()
                .find(|r| *r == reason)
                .ok_or_else(bad)?;
            if id.is_empty() || holds.insert(id.to_owned(), reason).is_some() {
                return Err(usage(format!("--hold {id:?}: given twice or empty")));
            }
            continue;
        }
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
    let popularity = parse_popularity(&vals[21..28], pending)?;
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
            ads_trackers_exceptions: req(31)?.into(),
        },
        popularity,
        holds,
        fp_report: vals[28].map(PathBuf::from),
        previous_counts: vals[29].map(PathBuf::from),
        dump_entries: vals[30].map(PathBuf::from),
        test_certificates: vals[32].map(PathBuf::from),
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
        withheld: Vec::new(),
        incomplete: Vec::new(),
        carried: Vec::new(),
        ignored: 0,
        incomplete_ignored: 0,
        carried_ignored: 0,
    }
}

// ---------------------------------------------------------------------------
// sources.json
// ---------------------------------------------------------------------------

/// Kinds in their fixed manifest order: the blocking kinds, then the caution kinds of the link
/// checker.
const KINDS: [ListKind; 9] = [
    ListKind::Ads,
    ListKind::Trackers,
    ListKind::Phishing,
    ListKind::Malware,
    ListKind::Hashes,
    ListKind::Stalkerware,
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
        ListKind::Stalkerware => "stalkerware",
    }
}

fn parse_kind(s: &str) -> Option<ListKind> {
    KINDS.into_iter().find(|k| kind_name(*k) == s)
}

/// What a source is used for: a published list kind, `kind: "exclude"` (downloaded only to be
/// subtracted from other sources, never published) or `kind: "popularity"` (rule 5's list, plan 5c
/// Task FP-2 Step 6: never read as a source nor published; its file reaches the build only through
/// `--popularity`, and a hold on it fails the build, `popularity_unusable held`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Role {
    Publish(ListKind),
    Exclude,
    Popularity,
}

/// Format of a source file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SourceFormat {
    Domains(ListFormat),
    /// The `websites` items of Echap's `ioc.yaml` ([`formats::parse_echap_websites`]).
    EchapWebsites,
    /// The ET-authored, recent, exact-name rules of a Suricata ruleset
    /// ([`formats::parse_suricata_et`]).
    SuricataEt,
    Hashes,
    /// One named CSV column of SHA-256 hashes (`column` in `sources.json`).
    HashesCsv,
    /// Lines that are one SHA-256 token each ([`formats::parse_hashes_text`]).
    HashesText,
    /// `public_suffix_list.dat`, built into KPS1 (kind `psl` only).
    Psl,
    /// A CrUX top list, `origin,rank` (kind `popularity` only; read by `--popularity`, never as a
    /// source of a list).
    CruxCsv,
}

impl SourceFormat {
    /// True for the formats of the `hashes` kind.
    fn is_hashes(self) -> bool {
        matches!(
            self,
            SourceFormat::Hashes | SourceFormat::HashesCsv | SourceFormat::HashesText
        )
    }

    /// True for the formats of a domain list (`hosts`, `domains`, `adblock`, `echap-websites`,
    /// `suricata-et`).
    fn is_domains(self) -> bool {
        matches!(
            self,
            SourceFormat::Domains(_) | SourceFormat::EchapWebsites | SourceFormat::SuricataEt
        )
    }

    /// The list format of a source that can be subtracted from another (`hosts`, `domains`,
    /// `adblock`): the only ones a kind `exclude` source, or a name in `exclude`, may have.
    fn list_format(self) -> Option<ListFormat> {
        match self {
            SourceFormat::Domains(f) => Some(f),
            _ => None,
        }
    }

    /// The source's domain entries, read by its format (`None` for a hash or psl format), and
    /// the well-formed items its policy filtered (`Some` only for `adblock` and `suricata-et`).
    /// `today` is the build date, `YYYY-MM-DD`, and `max_age_days` the source's
    /// `max_entry_age_days` (the window of `suricata-et`).
    fn read_domains(
        self,
        text: &str,
        today: &str,
        max_age_days: Option<u64>,
    ) -> Option<(korin_core::lists::ParseReport, Option<usize>)> {
        match self {
            // An adblock source counts its well-formed rules left out
            // apart, as suricata-et; the entries are those of `parse_list`.
            SourceFormat::Domains(ListFormat::Adblock) => {
                let r = formats::parse_adblock(text);
                Some((r.report, Some(r.filtered)))
            }
            SourceFormat::Domains(f) => Some((parse_list(text, f), None)),
            SourceFormat::EchapWebsites => Some((formats::parse_echap_websites(text), None)),
            SourceFormat::SuricataEt => {
                let r = formats::parse_suricata_et(text, today, max_age_days);
                Some((r.report, Some(r.filtered)))
            }
            SourceFormat::Hashes
            | SourceFormat::HashesCsv
            | SourceFormat::HashesText
            | SourceFormat::Psl
            | SourceFormat::CruxCsv => None,
        }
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
    /// `--max-skipped-ratio`.
    max_skipped_ratio: Option<f64>,
    /// The source's own floor of valid entries, on top of
    /// `--source-min-entries`.
    min_entries: Option<usize>,
    /// Rule 6 of the false-positive control: `confidence` and `copies` (danger kinds only, where they
    /// are required with `c02b_basis`; plan 5c Task FP-2).
    trust: Option<Trust>,
    /// `growth_alarm` (plan 5c Task FP-3): group (c), `hosting` and the danger kinds.
    growth: Option<GrowthAlarm>,
    /// `fp_alarm` (plan 5c Task FP-3): the danger kinds.
    fp_alarm: Option<FpAlarm>,
    /// `exclude_apps` (plan 5c Task FP-3): a `hashes-csv` source.
    exclude_apps: Option<ExcludeApps>,
    /// `pair_columns`: a source of kind `stalkerware`, and only it.
    pair_columns: Option<PairColumns>,
    /// `reviewed_names`: the app names that may enter; empty but in kind `stalkerware`.
    reviewed_names: HashSet<Sha256>,
    /// `max_entry_age_days`: a `suricata-et` source only, at most
    /// [`formats::ET_MAX_ENTRY_AGE_DAYS`]; it can only shorten the 18-month window.
    max_entry_age_days: Option<u64>,
}

/// `growth_alarm`: the sources of one `group` together may have at most `max_entries` valid
/// entries, and at most `1 + max_growth` times what they had in the previous release
/// (`--previous-counts`); past either, every source of the group is held (`growth`).
#[derive(Debug, Clone, PartialEq)]
struct GrowthAlarm {
    group: String,
    max_entries: usize,
    max_growth: f64,
}

/// `fp_alarm`: a danger source whose entries the control removed among the first 10 000 names of
/// the popularity list, or whose removed share, passes its limit is held (`alarm`).
#[derive(Debug, Clone, PartialEq)]
struct FpAlarm {
    max_removed_top10k: usize,
    max_removed_share: f64,
}

/// `exclude_apps`: the rows of a `hashes-csv` source whose `column` (an app name, any case) is one
/// of the names of `names_from` (downloaded by `scripts/fetch_sources.py` into
/// `<downloads>/<id>.apps`, one per line), or whose exact name is one of `names_also`, are dropped.
#[derive(Debug, Clone, PartialEq)]
struct ExcludeApps {
    column: String,
    /// As [`app_name_hash`](korin_core::hashset::app_name_hash) gives them.
    names_also: HashSet<Sha256>,
    /// The fewest names and packages of `names_from` that its source may be built with.
    min_names: usize,
    min_packages: usize,
}

/// `pair_columns`: the columns whose values make, together and from the same row, the value of a
/// package and one of its certificates ([`korin_core::hashset::package_certificate_value`]).
#[derive(Debug, Clone, PartialEq)]
struct PairColumns {
    package: String,
    certificate: String,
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

const SOURCE_FIELDS: [&str; 25] = [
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
    "growth_alarm",
    "fp_alarm",
    "exclude_apps",
    "pair_columns",
    "reviewed_names",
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

/// `[a-z0-9-]{1,32}`: the id of a source, or the name of a `growth_alarm` group.
fn valid_source_id(id: &str) -> bool {
    (1..=32).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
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
    // No repeated key: serde_json would keep the last one silently.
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
            "growth_alarm",
            "fp_alarm",
            "exclude_apps",
            "pair_columns",
            "reviewed_names",
        ],
        &what,
    )?;

    let id = non_empty_str(obj, "id", &what)?;
    if !valid_source_id(id) {
        return Err(format!("{what}: id {id:?} must match [a-z0-9-]{{1,32}}"));
    }
    let what = format!("source {id:?}");

    let kind_s = non_empty_str(obj, "kind", &what)?;
    let role = match kind_s {
        "exclude" => Role::Exclude,
        "popularity" => Role::Popularity,
        k => Role::Publish(parse_kind(k).ok_or(format!("{what}: unknown kind {kind_s:?}"))?),
    };
    let format = match non_empty_str(obj, "format", &what)? {
        "hosts" => SourceFormat::Domains(ListFormat::Hosts),
        "domains" => SourceFormat::Domains(ListFormat::Domains),
        "adblock" => SourceFormat::Domains(ListFormat::Adblock),
        "echap-websites" => SourceFormat::EchapWebsites,
        "suricata-et" => SourceFormat::SuricataEt,
        "hashes" => SourceFormat::Hashes,
        "hashes-csv" => SourceFormat::HashesCsv,
        "hashes-text" => SourceFormat::HashesText,
        "psl" => SourceFormat::Psl,
        "crux-csv" => SourceFormat::CruxCsv,
        other => return Err(format!("{what}: unknown format {other:?}")),
    };
    let is_stalkerware = role == Role::Publish(ListKind::Stalkerware);
    if is_stalkerware && format != SourceFormat::HashesCsv {
        return Err(format!(
            "{what}: kind \"stalkerware\" requires format \"hashes-csv\""
        ));
    }
    if !is_stalkerware && (role == Role::Publish(ListKind::Hashes)) != format.is_hashes() {
        return Err(format!(
            "{what}: kind \"hashes\" requires format \"hashes\", \"hashes-csv\" or \"hashes-text\" and vice versa"
        ));
    }
    if (role == Role::Publish(ListKind::Psl)) != (format == SourceFormat::Psl) {
        return Err(format!(
            "{what}: kind \"psl\" requires format \"psl\" and vice versa"
        ));
    }
    if (role == Role::Popularity) != (format == SourceFormat::CruxCsv) {
        return Err(format!(
            "{what}: kind \"popularity\" requires format \"crux-csv\" and vice versa"
        ));
    }
    if role == Role::Exclude && format.list_format().is_none() {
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

    // A source may raise its own skipped-lines bound, up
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
    let (growth, fp_alarm) = parse_alarms(obj, role, &what)?;
    let exclude_apps = parse_exclude_apps(obj, format, column.as_deref(), &what)?;
    let pair_columns = parse_pair_columns(
        obj,
        is_stalkerware,
        column.as_deref(),
        exclude_apps.as_ref(),
        &what,
    )?;
    let reviewed_names = parse_reviewed_names(obj, is_stalkerware, exclude_apps.as_ref(), &what)?;
    let max_entry_age_days = parse_max_entry_age(obj, format, &what)?;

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
        growth,
        fp_alarm,
        exclude_apps,
        pair_columns,
        reviewed_names,
        max_entry_age_days,
    })
}

/// `max_entry_age_days`: only with
/// `format: "suricata-et"`, the one format with a date per entry, and only to shorten its window
/// of 18 months: a whole number from 1 to [`formats::ET_MAX_ENTRY_AGE_DAYS`] (the shortest 18
/// months). In any other format, or longer, it is a configuration error.
fn parse_max_entry_age(
    obj: &Map<String, Value>,
    format: SourceFormat,
    what: &str,
) -> Result<Option<u64>, String> {
    let Some(v) = obj.get("max_entry_age_days") else {
        return Ok(None);
    };
    if format != SourceFormat::SuricataEt {
        return Err(format!(
            "{what}: max_entry_age_days needs a format with a date per entry (only suricata-et has one)"
        ));
    }
    match v.as_u64() {
        Some(n) if (1..=formats::ET_MAX_ENTRY_AGE_DAYS).contains(&n) => Ok(Some(n)),
        _ => Err(format!(
            "{what}: max_entry_age_days must be a whole number from 1 to {} (it only shortens the \
             18-month window of suricata-et)",
            formats::ET_MAX_ENTRY_AGE_DAYS
        )),
    }
}

/// `growth_alarm` and `fp_alarm` (plan 5c Task FP-3).
/// `growth_alarm` is for group (c) (`ads`, `trackers`, `shorteners`), `hosting`, `stalkerware` and the
/// danger kinds; `fp_alarm` for the danger kinds only.
fn parse_alarms(
    obj: &Map<String, Value>,
    role: Role,
    what: &str,
) -> Result<(Option<GrowthAlarm>, Option<FpAlarm>), String> {
    let kind = match role {
        Role::Publish(k) => Some(k),
        Role::Exclude | Role::Popularity => None,
    };
    let growth = match obj.get("growth_alarm") {
        None => None,
        Some(v) => {
            if !kind.is_some_and(|k| {
                is_danger(k)
                    || is_group_c(k)
                    || matches!(k, ListKind::Hosting | ListKind::Stalkerware)
            }) {
                return Err(format!(
                    "{what}: growth_alarm is for group (c) (ads, trackers, shorteners), hosting, stalkerware and \
                     the danger kinds"
                ));
            }
            let w = format!("{what}: growth_alarm");
            let g = v.as_object().ok_or(format!("{w} must be an object"))?;
            check_fields(g, &["group", "max_entries", "max_growth"], &[], &w)?;
            let group = non_empty_str(g, "group", &w)?;
            if !valid_source_id(group) {
                return Err(format!("{w}: group must match [a-z0-9-]{{1,32}}"));
            }
            let max_entries = g
                .get("max_entries")
                .and_then(Value::as_u64)
                .filter(|&n| n > 0)
                .and_then(|n| usize::try_from(n).ok())
                .ok_or(format!("{w}: max_entries must be a positive integer"))?;
            let max_growth = g
                .get("max_growth")
                .and_then(Value::as_f64)
                .filter(|x| *x > 0.0 && *x <= 10.0)
                .ok_or(format!(
                    "{w}: max_growth must be a number above 0, at most 10"
                ))?;
            Some(GrowthAlarm {
                group: group.to_owned(),
                max_entries,
                max_growth,
            })
        }
    };
    let fp_alarm = match obj.get("fp_alarm") {
        None => None,
        Some(v) => {
            if !kind.is_some_and(is_danger) {
                return Err(format!(
                    "{what}: fp_alarm is for the danger kinds (phishing, malware) only"
                ));
            }
            let w = format!("{what}: fp_alarm");
            let a = v.as_object().ok_or(format!("{w} must be an object"))?;
            check_fields(a, &["max_removed_top10k", "max_removed_share"], &[], &w)?;
            let max_removed_top10k = a
                .get("max_removed_top10k")
                .and_then(Value::as_u64)
                .and_then(|n| usize::try_from(n).ok())
                .ok_or(format!("{w}: max_removed_top10k must be a whole number"))?;
            let max_removed_share = a
                .get("max_removed_share")
                .and_then(Value::as_f64)
                .filter(|x| (0.0..=1.0).contains(x))
                .ok_or(format!(
                    "{w}: max_removed_share must be a number from 0 to 1"
                ))?;
            Some(FpAlarm {
                max_removed_top10k,
                max_removed_share,
            })
        }
    };
    Ok((growth, fp_alarm))
}

/// What a list of app names is, in the words of its errors.
const NAME_HASHES: &str =
    "must be an array of the SHA-256 of names, in lowercase hex, sorted and without repeats";

/// A list of app names, each as the SHA-256 of its exact text ([`NAME_HASHES`]).
fn parse_name_hashes(v: Option<&Value>) -> Option<HashSet<Sha256>> {
    let texts: Vec<&str> = v?
        .as_array()?
        .iter()
        .map(Value::as_str)
        .collect::<Option<_>>()?;
    if !texts.is_sorted_by(|a, b| a < b) {
        return None;
    }
    let is_lower = |t: &&str| !t.bytes().any(|b| b.is_ascii_uppercase());
    let hashes = texts.iter().filter(|t| is_lower(t));
    let hashes: HashSet<Sha256> = hashes.filter_map(|t| formats::hex64(t)).collect();
    (hashes.len() == texts.len()).then_some(hashes)
}

/// `reviewed_names`: the names of the `App` column that somebody has looked at, the only ones whose
/// rows are used; at least one. Required for kind `stalkerware` and refused in any other.
fn parse_reviewed_names(
    obj: &Map<String, Value>,
    is_stalkerware: bool,
    exclude_apps: Option<&ExcludeApps>,
    what: &str,
) -> Result<HashSet<Sha256>, String> {
    let w = format!("{what}: reviewed_names");
    match (obj.get("reviewed_names"), is_stalkerware) {
        (None, false) => return Ok(HashSet::new()),
        (Some(_), false) => return Err(format!("{w} is for kind \"stalkerware\" only")),
        (None, true) => return Err(format!("{what}: kind \"stalkerware\" needs reviewed_names")),
        (Some(_), true) => {}
    }
    let names = parse_name_hashes(obj.get("reviewed_names"))
        .filter(|n| !n.is_empty())
        .ok_or_else(|| format!("{w} {NAME_HASHES}, with at least one"))?;
    if exclude_apps.is_some_and(|e| !e.names_also.is_disjoint(&names)) {
        return Err(format!("{w}: a name that is in names_also too"));
    }
    Ok(names)
}

/// `exclude_apps` (plan 5c Task FP-3): a `hashes-csv` source only;
/// `column` (the app name's column, not the hash column), `names_from` (an https URL the
/// fetcher reads), `names_also` ([`parse_name_hashes`], possibly none), and `min_names` and
/// `min_packages` (at least 1): with fewer of them read, the source is not used.
fn parse_exclude_apps(
    obj: &Map<String, Value>,
    format: SourceFormat,
    hash_column: Option<&str>,
    what: &str,
) -> Result<Option<ExcludeApps>, String> {
    let Some(v) = obj.get("exclude_apps") else {
        return Ok(None);
    };
    let w = format!("{what}: exclude_apps");
    if format != SourceFormat::HashesCsv {
        return Err(format!("{w} only applies to format \"hashes-csv\""));
    }
    let e = v.as_object().ok_or(format!("{w} must be an object"))?;
    let fields = [
        "column",
        "names_from",
        "names_also",
        "min_names",
        "min_packages",
    ];
    check_fields(e, &fields, &[], &w)?;
    let column = match e.get("column") {
        Some(Value::String(c))
            if !c.is_empty() && c.len() <= COLUMN_MAX_BYTES && !c.chars().any(char::is_control) =>
        {
            c.clone()
        }
        _ => {
            return Err(format!(
                "{w}: column must be a non-empty string of at most {COLUMN_MAX_BYTES} bytes without control characters"
            ));
        }
    };
    if Some(column.as_str()) == hash_column {
        return Err(format!("{w}: column must not be the hash column"));
    }
    if !e
        .get("names_from")
        .and_then(Value::as_str)
        .is_some_and(valid_https_url)
    {
        return Err(format!(
            "{w}: names_from must be https://<host>[...] without userinfo, spaces or control characters"
        ));
    }
    let names_also = parse_name_hashes(e.get("names_also"))
        .ok_or_else(|| format!("{w}: names_also {NAME_HASHES}"))?;
    let least = |key: &str| {
        e.get(key)
            .and_then(Value::as_u64)
            .filter(|n| *n > 0)
            .and_then(|n| usize::try_from(n).ok())
            .ok_or(format!("{w}: {key} must be a positive integer"))
    };
    Ok(Some(ExcludeApps {
        min_names: least("min_names")?,
        min_packages: least("min_packages")?,
        column,
        names_also,
    }))
}

/// `pair_columns`: an object with exactly `package` and `certificate`, two columns that are neither
/// each other, nor the hash one, nor the app one. Required for kind `stalkerware`, with
/// `exclude_apps`, and refused in any other: a pair is no file of malware.
fn parse_pair_columns(
    obj: &Map<String, Value>,
    is_stalkerware: bool,
    hash_column: Option<&str>,
    exclude_apps: Option<&ExcludeApps>,
    what: &str,
) -> Result<Option<PairColumns>, String> {
    let w = format!("{what}: pair_columns");
    let v = match (obj.get("pair_columns"), is_stalkerware) {
        (None, false) => return Ok(None),
        (Some(_), false) => return Err(format!("{w} is for kind \"stalkerware\" only")),
        (None, true) => return Err(format!("{what}: kind \"stalkerware\" needs pair_columns")),
        (Some(v), true) => v,
    };
    let Some(apps) = exclude_apps else {
        return Err(format!("{what}: kind \"stalkerware\" needs exclude_apps"));
    };
    let p = v.as_object().ok_or(format!("{w} must be an object"))?;
    check_fields(p, &["package", "certificate"], &[], &w)?;
    let column = |key: &str| match p.get(key) {
        Some(Value::String(c))
            if !c.is_empty() && c.len() <= COLUMN_MAX_BYTES && !c.chars().any(char::is_control) =>
        {
            Ok(c.clone())
        }
        _ => Err(format!(
            "{w}: {key} must be a non-empty string of at most {COLUMN_MAX_BYTES} bytes without control characters"
        )),
    };
    let (package, certificate) = (column("package")?, column("certificate")?);
    let names: HashSet<&str> = [&package, &certificate, &apps.column]
        .into_iter()
        .map(String::as_str)
        .chain(hash_column)
        .collect();
    if names.len() != 4 {
        return Err(format!(
            "{w}: the package, the certificate, the hash and the app are four different columns"
        ));
    }
    Ok(Some(PairColumns {
        package,
        certificate,
    }))
}

/// `confidence`, `copies` and `c02b_basis` (plan 5c Task FP-2;
/// amendment 70). The first three are required for a danger kind
/// (`phishing`, `malware`) and refused for any other kind; `heuristic` never enters a DNS kind;
/// a `one-by-one` basis is a configuration error (amendment 70). `max_entry_age_days` is read by
/// [`parse_max_entry_age`].
fn parse_trust(
    obj: &Map<String, Value>,
    role: Role,
    id: &str,
    what: &str,
) -> Result<Option<Trust>, String> {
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
                Some(o) if o.format.list_format().is_none() => {
                    let what = if o.format.is_hashes() {
                        "hash"
                    } else if o.format.is_domains() {
                        // Only hosts, domains and adblock are subtracted (`parse_exclusion`).
                        "echap-websites or suricata-et"
                    } else if o.format == SourceFormat::CruxCsv {
                        "popularity"
                    } else {
                        "psl"
                    };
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
    // One growth group, one limit: two sources of a group with different values would make the
    // group's limit depend on the order of the file.
    for s in sources {
        let Some(g) = &s.growth else { continue };
        if let Some(o) = sources.iter().find(|o| {
            o.growth
                .as_ref()
                .is_some_and(|og| og.group == g.group && og != g)
        }) {
            return Err(format!(
                "sources {:?} and {:?}: growth_alarm group {:?} with different limits",
                s.id, o.id, g.group
            ));
        }
    }
    // Nor a group of a kind that stands apart and another: one would hold the other.
    for s in sources.iter().filter(|s| is_apart(s)) {
        let Some(g) = &s.growth else { continue };
        if let Some(o) = sources
            .iter()
            .find(|o| o.role != s.role && o.growth.as_ref().is_some_and(|og| og.group == g.group))
        {
            return Err(format!(
                "sources {:?} and {:?}: growth_alarm group {:?} in a kind that stands apart and in another",
                s.id, o.id, g.group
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
    // Rule 5 reads one popularity list (`--popularity`).
    if sources
        .iter()
        .filter(|s| s.role == Role::Popularity)
        .count()
        > 1
    {
        return Err("only one source may have kind \"popularity\"".into());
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

/// Parses `--public-test-certificates`: the SHA-1 of a certificate per line, in 40 lowercase hex
/// digits, `#` starts a comment. It is the project's own file: a line that is anything else, or no
/// line at all, is an error.
fn read_test_certificates(path: &Path) -> Result<HashSet<String>, BuildError> {
    let text = read_text(path, LOCAL_MAX_BYTES)?;
    let mut out = HashSet::new();
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or_default().trim();
        let is_sha1 = line.len() == 40
            && line
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        if is_sha1 {
            out.insert(line.to_owned());
        } else if !line.is_empty() {
            return Err(input(format!(
                "--public-test-certificates {}: expected one lowercase SHA-1 per line",
                path.display()
            )));
        }
    }
    if out.is_empty() {
        return Err(input(format!(
            "--public-test-certificates {}: no certificate",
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
    /// The package and certificate pairs of kind `stalkerware`, whose `hashes` are only of files.
    pairs: Vec<Sha256>,
    /// The part of `hashes`, or of `domains`, that each upstream source gave, by source id.
    spans: Vec<(String, std::ops::Range<usize>)>,
    /// The KPS1 bytes of kind `psl`.
    psl: Option<Vec<u8>>,
    skipped: usize,
    removed_excluded: usize,
    sources: Vec<SourceInfo>,
    /// The `sources.json` id of each element of `sources` (`None` for an own list): a source the
    /// build holds leaves the manifest (plan 5c Task FP-3).
    source_ids: Vec<Option<String>>,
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

/// What [`collect_inputs`] read.
struct Collected {
    by_kind: HashMap<ListKind, KindInput>,
    reports: Vec<SourceReport>,
    /// Rows of an `exclude_apps` source dropped, per source and app (as the rows write it).
    excluded_apps: BTreeMap<String, BTreeMap<String, usize>>,
    /// The values of the rows a `stalkerware` source has of excluded apps: none may be published.
    taken_out: HashSet<Sha256>,
    /// Rows of `stalkerware` that gave no pair because of their certificate.
    excluded_certificates: usize,
}

/// The names of `exclude_apps` (plan 5c Task FP-3): `<downloads>/<id>.apps` (one name per line,
/// written by `scripts/fetch_sources.py` from `names_from`), lowercase, and `names_also`. A missing
/// or unreadable file, or one with fewer than `min_names`, is a safety error: the source must then be held
/// (`--hold <id>:exclude_unreadable`), never published with the samples it must not have.
fn read_exclude_apps(
    id: &str,
    apps: &ExcludeApps,
    downloads: &Path,
) -> Result<ExcludedApps, BuildError> {
    let names = read_excluded_names(id, "apps", apps.min_names, downloads)?;
    Ok(ExcludedApps {
        names: names.iter().map(|n| n.to_lowercase()).collect(),
        hashes: apps.names_also.clone(),
    })
}

/// The lines of `<downloads>/<id>.<what>`, trimmed: the `apps` or the `packages` that the fetch read
/// from `names_from`, at least `min` of them.
fn read_excluded_names(
    id: &str,
    what: &str,
    min: usize,
    downloads: &Path,
) -> Result<HashSet<String>, BuildError> {
    let path = downloads.join(format!("{id}.{what}"));
    let unreadable = |why: String| {
        BuildError::Safety(format!(
            "source {id}: exclude_apps names {}: {why}: nothing is built with this source unless \
             the fetch holds it (fetch_sources.py --holds-out)",
            path.display()
        ))
    };
    let bytes =
        read_capped(&path, LOCAL_MAX_BYTES).map_err(|e| unreadable(e.message().to_owned()))?;
    let text = String::from_utf8(bytes).map_err(|_| unreadable("not UTF-8".into()))?;
    let names: HashSet<String> = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(str::to_owned)
        .collect();
    if names.len() < min {
        return Err(unreadable(format!("{} names, under {min}", names.len())));
    }
    Ok(names)
}

/// What [`read_stalkerware`] read of one source.
struct StalkerwareSource {
    rows: korin_core::hashset::StalkerwareRows,
    /// Rows that gave a file hash.
    files: usize,
    taken_out: HashSet<Sha256>,
}

/// Reads a source of kind `stalkerware` without the apps, packages and certificates it must not
/// have. As with rows that are not valid, too many certificates that make no pair are a change of
/// format.
fn read_stalkerware(
    s: &SourceSpec,
    text: &str,
    downloads: &Path,
    certificates: &HashSet<String>,
    max_skipped: f64,
) -> Result<StalkerwareSource, BuildError> {
    let (Some(hash), Some(pair), Some(apps)) = (&s.column, &s.pair_columns, &s.exclude_apps) else {
        return Err(input(format!(
            "source {}: a stalkerware source without its columns",
            s.id
        )));
    };
    let names = read_exclude_apps(&s.id, apps, downloads)?;
    let packages = read_excluded_names(&s.id, "packages", apps.min_packages, downloads)?;
    let columns = StalkerwareColumns {
        hash,
        package: &pair.package,
        certificate: &pair.certificate,
        app: &apps.column,
    };
    let rules = StalkerwareRules {
        reviewed: &s.reviewed_names,
        apps: &names,
        packages: &packages,
        certificates,
    };
    let bad = |e| {
        BuildError::Safety(format!(
            "source {}: {e} (column {hash:?}, {:?}, {:?} or {:?})",
            s.id, pair.package, pair.certificate, apps.column
        ))
    };
    let mut rows = parse_stalkerware_csv(text, &columns, &rules).map_err(bad)?;
    let taken_out = stalkerware_excluded_values(text, &columns, &rules).map_err(bad)?;
    let signed = rows.pairs.len() + rows.bad_pairs;
    if over_share(rows.bad_pairs, signed, max_skipped) {
        return Err(BuildError::Safety(format!(
            "source {}: {} of {signed} certificates make no pair: format change upstream?",
            s.id, rows.bad_pairs
        )));
    }
    let read = rows.hashes.len();
    rows.hashes.retain(|h| *h != EMPTY_SHA256);
    rows.skipped += read - rows.hashes.len();
    Ok(StalkerwareSource {
        files: rows.hashes.len(),
        rows,
        taken_out,
    })
}

/// Reads every source not `held` and the project's own lists. `reading` is left with the id of the
/// source it could not use, or empty when the error is of no source in particular.
#[allow(clippy::too_many_arguments)]
fn collect_inputs(
    sources: &SourcesFile,
    downloads: &Path,
    own: &Path,
    own_caution: &[OwnFile],
    bounds: SourceBounds,
    held: &BTreeMap<String, &'static str>,
    today: &str,
    test_certificates: &HashSet<String>,
    reading: &mut String,
) -> Result<Collected, BuildError> {
    let mut excluded_apps = BTreeMap::new();
    let mut taken_out = HashSet::new();
    let mut excluded_certificates = 0;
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
        // kind "exclude": downloaded only for the subtraction above. A source held by `--hold`
        // is not read at all (its download may be gone): plan 5c Task FP-3.
        let Role::Publish(kind) = s.role else {
            continue;
        };
        if held.contains_key(&s.id) {
            continue;
        }
        reading.clone_from(&s.id);
        let text = read_text(&downloads.join(&s.id), s.max_bytes)?;
        let acc = by_kind.entry(kind).or_default();
        // A downloaded source with no valid entry is broken upstream (format
        // change, error page, truncation): never publish without it silently.
        // Well-formed items a reader's policy left out: reported, never in the skipped ratio
        // (`suricata-et`).
        let mut filtered = None;
        // CI audit M7: most lines rejected is a format change upstream, not
        // a smaller source (a mixed source sets its own bound).
        let (max_skipped, bound_name) = match s.max_skipped_ratio {
            Some(r) => (r, "its max_skipped_ratio"),
            None => (bounds.max_skipped_ratio, "--max-skipped-ratio"),
        };
        // The lines that gave an entry, when they are not as many as the entries.
        let mut good_lines = None;
        // Rows and names that nobody has looked at yet: not used, and no fault of the source.
        let mut not_reviewed = None;
        // Certificates that made no pair: counted with the lines skipped, of which they are none.
        let mut bad_pairs = 0;
        let (valid, skipped) = match s.format {
            SourceFormat::HashesCsv if kind == ListKind::Stalkerware => {
                let r = read_stalkerware(s, &text, downloads, test_certificates, max_skipped)?;
                good_lines = Some(r.files + r.rows.not_reviewed);
                not_reviewed = Some((r.rows.not_reviewed, r.rows.names_not_reviewed));
                bad_pairs = r.rows.bad_pairs;
                excluded_apps.insert(s.id.clone(), r.rows.excluded);
                excluded_certificates += r.rows.excluded_certificates;
                taken_out.extend(r.taken_out);
                let entries = r.rows.hashes.len() + r.rows.pairs.len();
                acc.skipped += r.rows.skipped + bad_pairs;
                acc.hashes.extend(r.rows.hashes);
                acc.pairs.extend(r.rows.pairs);
                (entries, r.rows.skipped)
            }
            SourceFormat::Domains(_) | SourceFormat::EchapWebsites | SourceFormat::SuricataEt => {
                let (r, f) = s
                    .format
                    .read_domains(&text, today, s.max_entry_age_days)
                    .unwrap_or_default();
                filtered = f;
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
            SourceFormat::Hashes | SourceFormat::HashesCsv | SourceFormat::HashesText => {
                let (h, skipped) = match (&s.column, &s.exclude_apps) {
                    (Some(column), Some(apps)) => {
                        let names = read_exclude_apps(&s.id, apps, downloads)?;
                        let r = parse_hash_csv_excluding(&text, column, &apps.column, &names)
                            .map_err(|e| {
                                BuildError::Safety(format!(
                                    "source {}: {e} (column {column:?} or {:?})",
                                    s.id, apps.column
                                ))
                            })?;
                        excluded_apps.insert(s.id.clone(), r.excluded);
                        (r.hashes, r.skipped)
                    }
                    (Some(column), None) => parse_hash_csv_column(&text, column).map_err(|e| {
                        BuildError::Safety(format!("source {}: {e} (column {column:?})", s.id))
                    })?,
                    (None, _) if s.format == SourceFormat::HashesText => {
                        formats::parse_hashes_text(&text)
                    }
                    (None, _) => parse_hash_lines(&text),
                };
                // The empty-file SHA-256 is never an entry (7c review m5): a source whose only
                // valid row is that hash has no valid entries. Counted as skipped, here and for the kind.
                let total = h.len();
                let h: Vec<Sha256> = h.into_iter().filter(|x| *x != EMPTY_SHA256).collect();
                let skipped = skipped + (total - h.len());
                acc.skipped += skipped;
                let n = h.len();
                let start = acc.hashes.len();
                acc.hashes.extend(h);
                acc.spans.push((s.id.clone(), start..acc.hashes.len()));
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
            // Only kind `popularity` has this format (`parse_source`), and it is skipped above.
            SourceFormat::CruxCsv => continue,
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
        // The source's own floor.
        if let Some(floor) = s.min_entries
            && valid < floor
        {
            return Err(BuildError::Safety(format!(
                "source {} has {valid} valid entries, below its min_entries {floor}",
                s.id
            )));
        }
        let lines = good_lines.unwrap_or(valid) + skipped;
        if over_share(skipped, lines, max_skipped) {
            return Err(BuildError::Safety(format!(
                "source {}: {skipped} of {lines} lines skipped (above {bound_name} {max_skipped}): format change upstream?",
                s.id,
            )));
        }
        acc.sources.push(SourceInfo {
            name: s.name.clone(),
            url: s.url.clone(),
            license: s.license.clone(),
        });
        acc.source_ids.push(Some(s.id.clone()));
        reports.push(SourceReport {
            id: s.id.clone(),
            entries: valid,
            skipped: skipped + bad_pairs,
            filtered,
            not_reviewed,
        });
    }
    reading.clear();
    if !own.is_dir() {
        return Err(input(format!("--own {} is not a directory", own.display())));
    }
    // `<own>/<kind>.txt` is for the blocking domain kinds only; the caution kinds name their own
    // files (`--own <kind>=<file>`).
    for kind in KINDS
        .into_iter()
        .filter(|k| !matches!(k, ListKind::Hashes | ListKind::Stalkerware) && !k.is_caution())
    {
        let file = format!("{}.txt", kind_name(kind));
        let path = own.join(&file);
        // The own lists are outside the false-positive control, so there is no own list of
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
        acc.source_ids.push(None);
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
        acc.source_ids.push(None);
    }
    // What one source takes out, no other brings back.
    if let Some(acc) = by_kind.get_mut(&ListKind::Stalkerware) {
        acc.hashes.retain(|h| !taken_out.contains(h));
        acc.pairs.retain(|p| !taken_out.contains(p));
    }
    Ok(Collected {
        by_kind,
        reports,
        excluded_apps,
        taken_out,
        excluded_certificates,
    })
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
/// site. Returns the unique entries and the number excluded.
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
/// domains).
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

/// `--exact-user-content`: one host per line, every line valid, at least one.
fn read_exact_user_content(text: &str) -> Result<HashSet<String>, String> {
    let r = parse_list(text, ListFormat::Domains);
    if r.skipped > 0 {
        return Err(format!("{} invalid line(s)", r.skipped));
    }
    // An empty file would turn rule 2 off without a word (review FP-1, I-1).
    if r.domains.is_empty() {
        return Err("no host: refusing to build without rule 2".into());
    }
    Ok(r.domains.into_iter().map(|(d, _)| d).collect())
}

/// The `hosting` set of this build, as the control reads it: every source entry (all suffixes,
/// `caution_entries`) not named in `--caution-exclude`, and the own suffix entries.
fn hosting_set(
    input: Option<&KindInput>,
    exclude: Option<&HashSet<String>>,
    held: &BTreeMap<String, &'static str>,
) -> HashSet<String> {
    let Some(input) = input else {
        return HashSet::new();
    };
    // Review of FP-3, I-2: a held source decides nothing, so its entries are no platforms.
    let foreign = input
        .foreign
        .iter()
        .filter(|(id, _)| !held.contains_key(id))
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

/// One entry the control removed (plan 5c Task FP-3): a row of `fp-report.tsv`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct RemovedRow {
    source: String,
    name: String,
    rule: &'static str,
    /// Rule 5's bucket.
    rank: Option<u32>,
    matched: String,
}

/// What the control did with one source, in the pass that last evaluated it.
#[derive(Debug, Default)]
struct SourceRun {
    /// Entries that entered the control.
    entries: usize,
    rows: Vec<RemovedRow>,
    /// Removed entries whose chain is among the first [`TOP_10K`] names of the popularity list.
    removed_top10k: usize,
    /// Suffix entries removed by rule 1 or 5.
    suffix_rules: usize,
    /// Entries removed by rule 6 while a source that could corroborate them is held.
    uncorroborated: usize,
}

/// The largest share of a kind's entries (`ads`, `trackers`), with those of its held sources, the
/// exceptions file may remove.
const MAX_EXCEPTIONS_SHARE: f64 = 0.005;
/// The source alarm's popularity cut («its count removed by the first 10 000»).
const TOP_10K: u32 = 10_000;
/// More suffix rules than this removed by rule 1 or 5 in one build raise the source's alarm.
const MAX_SUFFIX_RULES: usize = 3;

/// What [`apply_fp`] gives back: the report lines, the removed rows per source, and the sources
/// the control itself held (`alarm`, `suffix_rules`).
struct FpRun {
    reports: Vec<FpReport>,
    /// `fp-guard <id> rule=h3 not_a_platform=<n>` (review of FP-1, m-4).
    guard: Vec<String>,
    popularity: Vec<String>,
    runs: BTreeMap<String, SourceRun>,
    holds: BTreeMap<String, &'static str>,
    /// Plan 5c Task FP-5c: the lines of rule 7 and the names of them that a danger source outside
    /// the line's fourth field lists today (with those sources); `None` when the control did not run.
    rule7: Option<(usize, BTreeMap<String, BTreeSet<String>>)>,
}

/// The danger sources held today and missed, of any kind, that could corroborate the entries of the community source
/// `of` (the relation of [`fp::corroborated`]): without them its list lacks entries that are not
/// missing from its own data.
fn held_corroborators<'a>(
    of: &SourceSpec,
    sources: &'a [SourceSpec],
    is_missed: impl Fn(&str) -> bool,
) -> Vec<&'a str> {
    let Some(trust) = of.trust.as_ref().filter(|t| t.community) else {
        return Vec::new();
    };
    sources
        .iter()
        .filter(|s| matches!(s.role, Role::Publish(k) if is_danger(k)))
        .filter(|s| s.id != of.id && is_missed(&s.id) && !trust.copies.contains(&s.id))
        .filter(|s| s.trust.as_ref().is_none_or(|t| !t.copies.contains(&of.id)))
        .map(|s| s.id.as_str())
        .collect()
}

/// Runs the false-positive control on the upstream sources of the danger kinds and group (c),
/// after reading the sources and before the union; every other kind's sources join their kind
/// unchanged (a `hosting` source loses the entries that would hide a protected name, `h3`).
/// Without a readable PSL of this same build (the `psl` source) and with a source to control, the
/// build fails (`fp_psl_missing`); with a popularity list that cannot be used, it fails too
/// (`popularity_unusable <reason>`).
///
/// Plan 5c Task FP-3: a source in `held` is left out (it corroborates nothing); a danger source
/// that passes its `fp_alarm`, or that loses more than [`MAX_SUFFIX_RULES`] suffix entries to
/// rule 1 or 5, is held too (`alarm`, `suffix_rules`) and the control runs again without it, so a
/// held source never corroborates another. Held sources do not join their kind.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn apply_fp(
    inputs: &mut HashMap<ListKind, KindInput>,
    files: &FpFiles,
    never_block: &HashSet<String>,
    caution_exclude: &HashMap<ListKind, HashSet<String>>,
    sources: &[SourceSpec],
    popularity: &PopularityArg,
    today: &str,
    held: &BTreeMap<String, &'static str>,
    baselines: &HashMap<String, usize>,
    unmissed: &HashSet<String>,
) -> Result<FpRun, BuildError> {
    // A popularity file given is always checked, with or without lists to filter (review of
    // FP-2, m-4: the control is never skipped).
    let controlled = matches!(popularity, PopularityArg::File(_))
        || KINDS
            .into_iter()
            .filter(|k| is_danger(*k) || is_group_c(*k))
            .any(|k| {
                inputs.get(&k).is_some_and(|i| {
                    i.foreign
                        .iter()
                        .any(|(id, _)| !held.contains_key(id.as_str()))
                })
            });
    let mut popularity_lines = Vec::new();
    let mut runs: BTreeMap<String, SourceRun> = BTreeMap::new();
    let mut guard: BTreeMap<String, Vec<RemovedRow>> = BTreeMap::new();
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
        let brand_official = read_fp_file("--brands", &files.brands, fp::read_brand_official)?;
        // Review of FP-1, m-4: a hosting entry that is a protected name, or under one, would cut
        // rule 3's chain below it: it is not taken as a platform for R(E), and
        // a foreign one leaves the published `hosting` list too, or the checker would
        // call the protected name's subdomains free hosting.
        let mut hosting = hosting_set(
            inputs.get(&ListKind::Hosting),
            caution_exclude.get(&ListKind::Hosting),
            held,
        );
        let hidden: Vec<(String, String)> = hosting
            .iter()
            .filter(|h| !psl.is_known_suffix(h))
            .filter_map(|h| {
                fp::hosting_entry_hides_protected(never_block, &brand_official, h)
                    .map(|p| (h.clone(), p))
            })
            .collect();
        for (h, matched) in hidden {
            hosting.remove(&h);
            // Review of FP-3 round 1, m-r1: every foreign source that lists the name loses it,
            // not only the first one, or the next one would publish it again.
            let mut sources: Vec<String> = inputs
                .get(&ListKind::Hosting)
                .map(|i| {
                    i.foreign
                        .iter()
                        .filter(|(id, _)| !held.contains_key(id))
                        .filter(|(_, e)| e.iter().any(|(n, _)| *n == h))
                        .map(|(id, _)| id.clone())
                        .collect()
                })
                .unwrap_or_default();
            if sources.is_empty() {
                sources.push("own".to_owned());
            }
            for source in sources {
                guard.entry(source.clone()).or_default().push(RemovedRow {
                    source,
                    name: h.clone(),
                    rule: "h3",
                    rank: None,
                    matched: matched.clone(),
                });
            }
        }
        let data = fp::FpData {
            hosting,
            tenancy: read_fp_file("--tenancy", &files.tenancy, fp::read_tenancy)?,
            never_block: never_block.clone(),
            brand_official,
            exact_user_content: read_fp_file(
                "--exact-user-content",
                &files.exact_user_content,
                read_exact_user_content,
            )?,
            restricted: read_fp_file("--restricted", &files.restricted, fp::read_restricted)?,
            false_positives: read_fp_file("--false-positives", &files.false_positives, |t| {
                fp::read_false_positives(t, &psl)
            })?,
            ads_trackers_exceptions: read_fp_file(
                "--ads-trackers-exceptions",
                &files.ads_trackers_exceptions,
                fp::read_ads_trackers_exceptions,
            )?,
        };
        // Plan 5c Task FP-5c: a line of rule 7 on a platform or a protected name invalidates the file.
        fp::check_rule7_names(&data).map_err(|e| {
            input(format!(
                "--false-positives {}: {e}",
                files.false_positives.display()
            ))
        })?;
        let mut ctx = fp::FpContext::new(psl, data);
        popularity_lines = load_popularity(&mut ctx, popularity, today)?;
        Some(ctx)
    } else {
        None
    };
    let trust: HashMap<&str, &Trust> = sources
        .iter()
        .filter_map(|s| s.trust.as_ref().map(|t| (s.id.as_str(), t)))
        .collect();
    let spec = |id: &str| sources.iter().find(|s| s.id == id);
    let mut holds: BTreeMap<String, &'static str> = BTreeMap::new();
    // Each pass evaluates every source not held; a pass that holds a new source runs again
    // without it (the held set only grows, so this ends).
    let mut kept: HashMap<String, Vec<(String, MatchKind)>>;
    // Per kind (`ads`, `trackers`), the entries the exceptions file removed and the
    // entries that entered the control, in the last pass.
    let mut exceptions: BTreeMap<&'static str, (usize, usize)>;
    loop {
        exceptions = BTreeMap::new();
        let is_held = |id: &str| held.contains_key(id) || holds.contains_key(id);
        // Rule 6: what each danger source lists, before any rule removes anything. A held source
        // corroborates nothing.
        let mut danger_sources: Vec<fp::DangerSource<'_>> = Vec::new();
        for kind in KINDS.into_iter().filter(|k| is_danger(*k)) {
            for (id, entries) in inputs.get(&kind).iter().flat_map(|i| &i.foreign) {
                let t = trust.get(id.as_str()).ok_or_else(|| {
                    input(format!("source {id}: a danger source without confidence"))
                })?;
                let id = spec(id).map_or("", |s| s.id.as_str());
                danger_sources.push(fp::DangerSource {
                    id,
                    copies: &t.copies,
                    held: is_held(id),
                    index: fp::SourceIndex::new(entries.iter()),
                });
            }
        }
        kept = HashMap::new();
        let mut new_holds: Vec<(String, &'static str)> = Vec::new();
        for kind in KINDS {
            let Some(input) = inputs.get(&kind) else {
                continue;
            };
            for (id, entries) in &input.foreign {
                if is_held(id) {
                    continue;
                }
                let Some(ctx) = ctx.as_ref().filter(|_| is_danger(kind) || is_group_c(kind)) else {
                    let mut keep = entries.clone();
                    if let Some(rows) = guard.get(id) {
                        keep.retain(|(n, _)| !rows.iter().any(|r| r.name == *n));
                    }
                    kept.insert(id.clone(), keep);
                    continue;
                };
                let this = danger_sources.iter().find(|d| d.id == id);
                let community = trust.get(id.as_str()).is_some_and(|t| t.community);
                let check = |entry: &fp::Entry| {
                    this.is_some_and(|t| fp::corroborated(&danger_sources, t, entry))
                };
                let corroborated: Option<&dyn Fn(&fp::Entry) -> bool> =
                    if community { Some(&check) } else { None };
                let mut run = SourceRun {
                    entries: entries.len(),
                    ..SourceRun::default()
                };
                // What it loses because a source that corroborated it is held says nothing of its
                // own data: it is not a reason for its alarm.
                let is_missed = |id: &str| is_held(id) && !unmissed.contains(id);
                let waived =
                    spec(id).is_some_and(|s| !held_corroborators(s, sources, is_missed).is_empty());
                let mut keep = Vec::with_capacity(entries.len());
                for e in entries {
                    let removed = if is_danger(kind) {
                        fp::danger_removal(ctx, e, corroborated).map(|r| {
                            if waived && matches!(r.rule, fp::FpRule::Confidence) {
                                run.uncorroborated += 1;
                            }
                            if r.chain_rank.is_some_and(|rank| rank <= TOP_10K) {
                                run.removed_top10k += 1;
                            }
                            if e.1 == MatchKind::Suffix
                                && matches!(
                                    r.rule,
                                    fp::FpRule::SuffixOrPlatform | fp::FpRule::Popular
                                )
                            {
                                run.suffix_rules += 1;
                            }
                            (r.rule.label(), r.rank, r.matched)
                        })
                    } else {
                        fp::group_c_rule(ctx, e)
                            .or_else(|| {
                                (matches!(kind, ListKind::Ads | ListKind::Trackers)
                                    && fp::ads_trackers_exception(ctx, e))
                                .then_some(fp::GroupCRule::Exception)
                            })
                            .map(|r| (r.label(), None, e.0.clone()))
                    };
                    match removed {
                        Some((rule, rank, matched)) => run.rows.push(RemovedRow {
                            source: id.clone(),
                            name: e.0.clone(),
                            rule,
                            rank,
                            matched,
                        }),
                        None => keep.push(e.clone()),
                    }
                }
                if matches!(kind, ListKind::Ads | ListKind::Trackers) {
                    let label = fp::GroupCRule::Exception.label();
                    let slot = exceptions.entry(kind_name(kind)).or_default();
                    slot.0 += run.rows.iter().filter(|r| r.rule == label).count();
                    slot.1 += run.entries;
                }
                if is_danger(kind) {
                    if let Some(a) = spec(id).and_then(|s| s.fp_alarm.as_ref())
                        && (run.removed_top10k > a.max_removed_top10k
                            || over_share(
                                run.rows.len() - run.uncorroborated,
                                run.entries,
                                a.max_removed_share,
                            ))
                    {
                        new_holds.push((id.clone(), "alarm"));
                    } else if run.suffix_rules > MAX_SUFFIX_RULES {
                        new_holds.push((id.clone(), "suffix_rules"));
                    }
                }
                runs.insert(id.clone(), run);
                kept.insert(id.clone(), keep);
            }
        }
        if new_holds.is_empty() {
            break;
        }
        holds.extend(new_holds);
    }
    // The exceptions file never removes more than 0.5 % of a kind (fail closed;
    // totals only, never a name). The share is of every source of the kind, so that one source held
    // today does not stop every list: it counts with its entries of the last release, or else with
    // its `min_entries`. With neither it counts for nothing: it makes no room for the exceptions.
    let held_entries = |kind: &str| {
        sources
            .iter()
            .filter(|s| matches!(s.role, Role::Publish(k) if kind_name(k) == kind))
            .filter(|s| held.contains_key(&s.id) || holds.contains_key(&s.id))
            .filter_map(|s| baselines.get(&s.id).copied().or(s.min_entries))
            .fold(0usize, usize::saturating_add)
    };
    for (kind, (removed, read)) in &exceptions {
        let entries = read.saturating_add(held_entries(kind));
        if over_share(*removed, entries, MAX_EXCEPTIONS_SHARE) {
            return Err(BuildError::Safety(format!(
                "ads_trackers_exceptions: the exceptions file removes {removed} of {entries} entries \
                 of {kind} (above {} %): refusing to publish",
                MAX_EXCEPTIONS_SHARE * 100.0
            )));
        }
    }
    // Plan 5c Task FP-5c (amendment 73): the lines hold against every source; the danger sources
    // the control ran on today (not held) that list a line's name outside its fourth field are
    // counted. A held source is not read today, or is not trusted today: it re-lists nothing.
    let rule7 = ctx.as_ref().map(|c| {
        let all_holds = |id: &str| held.contains_key(id) || holds.contains_key(id);
        let today: Vec<(&str, &[fp::Entry])> = KINDS
            .into_iter()
            .filter(|k| is_danger(*k))
            .flat_map(|k| inputs.get(&k).into_iter().flat_map(|i| &i.foreign))
            .filter(|(id, _)| !all_holds(id))
            .map(|(id, entries)| (id.as_str(), entries.as_slice()))
            .collect();
        let lines = c.false_positives();
        (lines.len(), fp::rule7_relisted(lines, &today))
    });
    let mut reports = Vec::new();
    for (id, run) in &runs {
        let mut counts: BTreeMap<&'static str, usize> = BTreeMap::new();
        for row in &run.rows {
            *counts.entry(row.rule).or_default() += 1;
        }
        reports.extend(counts.into_iter().map(|(rule, removed)| FpReport {
            id: id.clone(),
            rule,
            removed,
        }));
    }
    let guard_lines = guard
        .iter()
        .map(|(id, rows)| format!("fp-guard {id} rule=h3 not_a_platform={}", rows.len()))
        .collect();
    for (id, rows) in guard {
        runs.entry(id).or_default().rows.extend(rows);
    }
    for input in inputs.values_mut() {
        for (id, _) in std::mem::take(&mut input.foreign) {
            if let Some(entries) = kept.remove(&id) {
                let start = input.domains.len();
                input.domains.extend(entries);
                input.spans.push((id, start..input.domains.len()));
            }
        }
    }
    Ok(FpRun {
        reports,
        guard: guard_lines,
        popularity: popularity_lines,
        runs,
        holds,
        rule7,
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
/// is a parent of a protected name; in a danger kind, also every entry whose
/// pair with `www.` is protected, which the engine would block by it. Returns the unique remaining entries and
/// the number of unique entries removed.
fn apply_never_block(
    kind: ListKind,
    entries: Vec<(String, MatchKind)>,
    protected: &HashSet<String>,
) -> (Vec<(String, MatchKind)>, usize) {
    let unique: HashSet<(String, MatchKind)> = entries.into_iter().collect();
    let total = unique.len();
    let is_removed = never_block_rule(kind, protected);
    let kept: Vec<(String, MatchKind)> = unique.into_iter().filter(|e| !is_removed(e)).collect();
    let removed = total - kept.len();
    (kept, removed)
}

/// Whether [`apply_never_block`] removes an entry.
fn never_block_rule(
    kind: ListKind,
    protected: &HashSet<String>,
) -> impl Fn(&(String, MatchKind)) -> bool {
    let covering: HashSet<&str> = protected.iter().flat_map(|p| proper_parents(p)).collect();
    let is_pair_protected = move |name: &str| {
        is_danger(kind) && www_pair(name).is_some_and(|pair| protected.contains(&*pair))
    };
    move |(name, matched)| {
        protected.contains(name)
            || is_pair_protected(name)
            || (*matched == MatchKind::Suffix && covering.contains(name.as_str()))
    }
}

// ---------------------------------------------------------------------------
// Check of the compiled danger lists
// ---------------------------------------------------------------------------

/// The names a danger source lists, and their pairs with `www.`, that are public suffixes by a rule
/// of this build's list, taken before any rule of the control removes anything. A wildcard rule
/// (`*.name`) has no finite list of names, and a compiled list holds only keyed hashes: these are
/// the names to ask for under it.
/// Empty without a usable public suffix list ([`apply_fp`] fails that build).
fn suffixes_in_danger_sources(inputs: &HashMap<ListKind, KindInput>) -> HashSet<String> {
    let Some(psl) = inputs
        .get(&ListKind::Psl)
        .and_then(|i| i.psl.as_deref())
        .and_then(|b| korin_core::check::PublicSuffixes::from_kps1(b).ok())
    else {
        return HashSet::new();
    };
    inputs
        .iter()
        .filter(|(kind, _)| is_danger(**kind))
        .flat_map(|(_, i)| &i.foreign)
        .flat_map(|(_, entries)| entries)
        .flat_map(|(name, _)| [Some(Cow::from(name)), www_pair(name)])
        .flatten()
        .filter(|name| psl.is_known_suffix(name))
        .map(Cow::into_owned)
        .collect()
}

/// The names of a KPS1 file that are public suffixes themselves: every plain rule. An exception
/// (`!name`) says that `name` is not one, and a wildcard (`*.name`) speaks of the names under
/// `name`, not of `name`, except a top-level domain, which is always a public suffix.
fn kps1_suffix_names(kps1: &str) -> impl Iterator<Item = &str> {
    kps1.lines().skip(1).filter_map(|rule| {
        if rule.starts_with('!') {
            return None;
        }
        match rule.strip_prefix("*.") {
            Some(base) => (!base.contains('.')).then_some(base),
            None => Some(rule),
        }
    })
}

/// Asks each compiled danger list, read back from the bytes to be written, for every public suffix
/// of the list built with it, for `suffixes_read` ([`suffixes_in_danger_sources`]) and for every
/// name of `platforms`. A name that is itself an entry, exact or suffix, would reach the sites of
/// everyone under it, so the build fails; and so does one whose pair with `www.` is an entry, since
/// the engine would block it too. It does not rely on the control or on the order of its
/// rules. The error is a public log line: it has counts, never a name.
fn check_danger_lists(
    built: &[Built],
    suffixes_read: &HashSet<String>,
    platforms: &HashSet<String>,
) -> Result<(), BuildError> {
    let danger: Vec<&Built> = built.iter().filter(|b| is_danger(b.entry.kind)).collect();
    if danger.is_empty() {
        return Ok(());
    }
    let kps1 = built
        .iter()
        .find(|b| b.entry.kind == ListKind::Psl)
        .and_then(|b| std::str::from_utf8(&b.bytes).ok())
        .ok_or_else(|| {
            BuildError::Safety(
                "danger_list_shared_name: no public suffix list to check the danger lists with"
                    .into(),
            )
        })?;
    let names: HashSet<&str> = kps1_suffix_names(kps1)
        .chain(suffixes_read.iter().map(String::as_str))
        .chain(platforms.iter().map(String::as_str))
        .collect();
    let mut found = Vec::new();
    for b in danger {
        let kind = b.entry.kind;
        let set = DomainSet::from_bytes(&b.bytes).map_err(|e| input_err(kind, &e.to_string()))?;
        let hits = names
            .iter()
            .filter(|n| {
                // The most specific match comes first: with all the labels, it is the name itself.
                let labels = n.split('.').count();
                set.matches_normalized(n).map(usize::from) == Some(labels)
                    || set.matches_www_pair(n).is_some()
            })
            .count();
        if hits > 0 {
            found.push(format!("{} {hits}", kind_name(kind)));
        }
    }
    if found.is_empty() {
        return Ok(());
    }
    Err(BuildError::Safety(format!(
        "danger_list_shared_name: public suffixes or shared platforms that are entries of a \
         compiled danger list: {}; nothing is published",
        found.join(", ")
    )))
}

/// Asks the compiled `stalkerware` list, read back from the bytes to be written, for every value of
/// the rows of excluded apps. One of them there is a mistake of this program, not of the day's data,
/// so the build fails. The error has a count, never a name.
fn check_stalkerware_list(built: &[Built], taken_out: &HashSet<Sha256>) -> Result<(), BuildError> {
    let Some(b) = built.iter().find(|b| b.entry.kind == ListKind::Stalkerware) else {
        return Ok(());
    };
    let set = read_hash_set(b)?;
    let hits = taken_out.iter().filter(|v| set.contains(v)).count();
    if hits == 0 {
        return Ok(());
    }
    Err(BuildError::Safety(format!(
        "stalkerware_excluded_app: {hits} values of excluded apps are entries of the compiled list; \
         nothing is published"
    )))
}

fn read_hash_set(b: &Built) -> Result<HashSet256, BuildError> {
    HashSet256::from_bytes(&b.bytes).map_err(|e| input_err(b.entry.kind, &e.to_string()))
}

/// Checks the `stalkerware` list ([`check_stalkerware_list`]) and gives its lines of the report: its
/// file hashes, its pairs and the rows that gave no pair because of their certificate, and how many
/// of those files are in `hashes` too. In one function, so no build has the lines without the check.
fn stalkerware_lines(
    built: &[Built],
    taken_out: &HashSet<Sha256>,
    files: &HashSet<Sha256>,
    excluded_certificates: usize,
) -> Result<Vec<String>, BuildError> {
    check_stalkerware_list(built, taken_out)?;
    let list = |kind| built.iter().find(|b| b.entry.kind == kind);
    let Some(b) = list(ListKind::Stalkerware) else {
        return Ok(Vec::new());
    };
    let set = read_hash_set(b)?;
    let files: Vec<&Sha256> = files.iter().filter(|h| set.contains(h)).collect();
    let in_hashes = match list(ListKind::Hashes) {
        Some(hashes) => {
            let hashes = read_hash_set(hashes)?;
            files.iter().filter(|h| hashes.contains(h)).count()
        }
        None => 0,
    };
    Ok(vec![
        format!(
            "stalkerware files={} pairs={} excluded_certificates={excluded_certificates}",
            files.len(),
            set.len() - files.len()
        ),
        format!("stalkerware_in_hashes {in_hashes}"),
    ])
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
    /// The final entries as `--dump-entries` writes them (plan 5c Task FP-4), when asked.
    dump: Option<String>,
}

/// Finishes into `apart`, still without their sources, the lists of the kinds that stand apart ([`stands_apart`]) with no held
/// source, and gives the sources to hold, with the reason and the local report's text, of any that
/// comes out empty, cannot be made, or is too small beside the previous publication's.
fn finish_apart(
    inputs: &mut HashMap<ListKind, KindInput>,
    apart: &mut HashMap<ListKind, Built>,
    holds: &BTreeMap<String, &'static str>,
    allowed: &HashSet<Sha256>,
    previous: Option<&Manifest>,
    min_ratio: f64,
) -> Vec<(String, &'static str, String)> {
    apart.clear();
    let mut unfit = Vec::new();
    for kind in KINDS.into_iter().filter(|k| stands_apart(*k)) {
        let Some(input) = inputs.get(&kind) else {
            continue;
        };
        let ids: Vec<String> = input.source_ids.iter().flatten().cloned().collect();
        if holds.keys().any(|id| ids.contains(id)) {
            continue;
        }
        let values = KindInput {
            hashes: input.hashes.clone(),
            pairs: input.pairs.clone(),
            skipped: input.skipped,
            ..KindInput::default()
        };
        let (reason, why) = match finish(kind, values, &HashSet::new(), allowed, None, None, false)
        {
            Ok(Some(b)) => {
                let old = previous.and_then(|p| p.lists.iter().find(|l| l.kind == kind));
                match old.and_then(|old| shrunk_list(old, &b, min_ratio)) {
                    Some(why) => ("shrunk", why),
                    None => {
                        apart.insert(kind, b);
                        continue;
                    }
                }
            }
            Ok(None) => ("unusable", format!("list {} is empty", kind_name(kind))),
            Err(e) => ("unusable", e.message().to_owned()),
        };
        unfit.extend(ids.into_iter().map(|id| (id, reason, why.clone())));
    }
    unfit
}

/// The kinds `--dump-entries` writes: the danger kinds (the gate's rules), the two caution
/// kinds the gate reads (`shorteners`: the must-have shorteners; `hosting`: the platform apexes),
/// and `ads` and `trackers` (the gate checks that no entry is a
/// protected name or a suffix over one).
fn dumped(kind: ListKind) -> bool {
    is_danger(kind)
        || matches!(
            kind,
            ListKind::Shorteners | ListKind::Hosting | ListKind::Ads | ListKind::Trackers
        )
}

/// Sorted text, one entry per line: `||name^` for a suffix entry, the name for an exact one.
fn dump_text(entries: &[(String, MatchKind)]) -> String {
    let mut lines: Vec<String> = entries
        .iter()
        .map(|(n, k)| {
            if *k == MatchKind::Suffix {
                format!("||{n}^")
            } else {
                n.clone()
            }
        })
        .collect();
    lines.sort_unstable();
    lines.dedup();
    lines.iter().map(|l| format!("{l}\n")).collect()
}

fn finish(
    kind: ListKind,
    input: KindInput,
    protected: &HashSet<String>,
    allowed: &HashSet<Sha256>,
    previous: Option<&[u8]>,
    caution_exclude: Option<&HashSet<String>>,
    dump: bool,
) -> Result<Option<Built>, BuildError> {
    let dump = dump && dumped(kind);
    let mut dumped_text = None;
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
        if dump {
            dumped_text = Some(dump_text(&kept));
        }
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
    } else if matches!(kind, ListKind::Hashes | ListKind::Stalkerware) {
        let mut unique: HashSet<Sha256> = input.hashes.into_iter().chain(input.pairs).collect();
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
        let (kept, removed) = apply_never_block(kind, input.domains, protected);
        if dump {
            dumped_text = Some(dump_text(&kept));
        }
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
        return Ok(None);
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
    Ok(Some(Built {
        file,
        bytes,
        report,
        entry,
        dump: dumped_text,
    }))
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
    let is_hit = |p: &String| {
        set.matches_normalized(p).is_some()
            || (is_danger(kind) && set.matches_www_pair(p).is_some())
    };
    if protected.iter().any(is_hit) {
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
    for l in prev.lists.iter().filter(|l| {
        !matches!(
            l.kind,
            ListKind::Hashes | ListKind::Psl | ListKind::Stalkerware
        )
    }) {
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

/// What the previous build said of its sources and lists: read from its `build.out`, which is bound
/// to the previous manifest, and from no other file. A lost or old `source-counts.json` never makes
/// a source that comes back short look whole.
#[derive(Debug, Default)]
struct PreviousBuild {
    /// The valid entries of each source it read (`source` lines).
    entries: HashMap<String, usize>,
    /// The sources it held (`held` lines).
    held: HashSet<String>,
    /// The count each held source had before its hold (`held-baseline` lines).
    held_baselines: HashMap<String, usize>,
    /// Each kind on the last day it was built with none of its sources held (`whole` lines).
    whole: HashMap<ListKind, WholeKind>,
}

impl PreviousBuild {
    /// The count source `id` is compared with today, and keeps while it is held. A held source has
    /// the one from before its hold, never one read while it was held; without it, it is new.
    fn baseline(&self, id: &str) -> Option<usize> {
        if self.held.contains(id) {
            self.held_baselines.get(id).copied()
        } else {
            self.entries.get(id).copied()
        }
    }
}

/// A previous build's `build.out`: its
/// first line binds it to the manifest whose SHA-256 is `manifest_sha`
/// (review N2: a stale or foreign file is never a baseline), then the
/// build's stdout ([`parse_previous_build`]).
fn read_previous_sources(path: &Path, manifest_sha: &str) -> Result<PreviousBuild, BuildError> {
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
    parse_previous_build(&text).map_err(|e| input(format!("{}: {e}", path.display())))
}

/// The lines of a build's stdout about its sources and its whole lists; any other is ignored. A
/// malformed or repeated one is an error: `plan_publish.py stamp` refuses it before it is published.
fn parse_previous_build(text: &str) -> Result<PreviousBuild, String> {
    let mut out = PreviousBuild {
        entries: parse_previous_sources(text)?,
        ..PreviousBuild::default()
    };
    for line in text.lines() {
        let bad = || format!("invalid or repeated line {line:?}");
        let new = if let Some(id) = line.strip_prefix("held ") {
            valid_source_id(id) && out.held.insert(id.to_owned())
        } else if let Some(rest) = line.strip_prefix("held-baseline ") {
            let (id, n) = rest.split_once(" entries=").ok_or_else(bad)?;
            let n = n.parse().map_err(|_| bad())?;
            valid_source_id(id) && out.held_baselines.insert(id.to_owned(), n).is_none()
        } else if let Some(rest) = line.strip_prefix("whole ") {
            let (kind, rest) = rest.split_once(" entries=").ok_or_else(bad)?;
            let whole = WholeKind::parse(rest).ok_or_else(bad)?;
            // A kind this version does not know has no list here.
            parse_kind(kind).is_none_or(|k| out.whole.insert(k, whole).is_none())
        } else {
            true
        };
        if !new {
            return Err(bad());
        }
    }
    Ok(out)
}

/// The source lines of a build's stdout.
fn parse_previous_sources(text: &str) -> Result<HashMap<String, usize>, String> {
    let mut out = HashMap::new();
    for line in text.lines().filter(|l| l.starts_with("source ")) {
        let bad = || format!("invalid source line {line:?}");
        let mut parts = line.split(' ');
        let (Some(_), Some(id), Some(entries), Some(skipped), filtered, None) = (
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
        ) else {
            return Err(bad());
        };
        // ` filtered=<k>` (an `adblock` or `suricata-et` source, plan 5c Task 12) or
        // ` not_reviewed=<k>` (kind `stalkerware`): checked, not used.
        if let Some(f) = filtered {
            f.strip_prefix("filtered=")
                .or_else(|| f.strip_prefix("not_reviewed="))
                .and_then(|n| n.parse::<usize>().ok())
                .ok_or_else(bad)?;
        }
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

/// The readers of what the previous publication left: its report, some of whose values go back into
/// today's, and its `source-counts.json`.
#[cfg_attr(not(test), allow(dead_code))]
fn fuzz_previous(data: &[u8]) {
    let _ = parse_previous_retirada(data);
    let _ = parse_previous_counts(data);
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(build) = parse_previous_build(text) else {
        return;
    };
    for id in build.held.iter().chain(build.held_baselines.keys()) {
        assert!(valid_source_id(id), "{id:?}");
    }
    for (kind, whole) in &build.whole {
        assert!(whole.entries > 0);
        // A line read back is the same line: it never adds another to the report.
        let line = whole.line(*kind);
        assert_eq!(line.lines().count(), 1, "{line:?}");
        let again = parse_previous_build(&line).unwrap_or_default();
        assert_eq!(again.whole.get(kind), Some(whole), "{line:?}");
        for only in whole.only.iter().flat_map(BTreeMap::values) {
            assert!(*only <= whole.entries);
        }
    }
}

/// The parsers of `korin lists build` over untrusted bytes, with their
/// invariants checked (the `build_sources` fuzz target, which includes this
/// file): `sources.json`, an excluded source in each domain format, and the
/// previous build's report and `source-counts.json`. Panics when an invariant breaks.
#[cfg_attr(not(test), allow(dead_code))]
pub fn fuzz_parsers(data: &[u8]) {
    fuzz_previous(data);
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
            // Pairs only with kind `stalkerware`, which never goes without what takes apps out.
            let is_stalkerware = s.role == Role::Publish(ListKind::Stalkerware);
            assert_eq!(is_stalkerware, s.pair_columns.is_some(), "{}", s.id);
            assert!(
                !is_stalkerware
                    || (s.format == SourceFormat::HashesCsv
                        && s.column.is_some()
                        && s.exclude_apps.is_some())
            );
            assert_eq!(is_stalkerware, !s.reviewed_names.is_empty(), "{}", s.id);
            let also = s.exclude_apps.iter().flat_map(|e| &e.names_also);
            assert!(!also.into_iter().any(|n| s.reviewed_names.contains(n)));
            // Only hosts, domains and adblock are subtracted (plan 5c Task 12).
            assert!(s.role != Role::Exclude || s.format.list_format().is_some());
            for ex in &s.exclude {
                assert!(
                    file.sources
                        .iter()
                        .any(|o| &o.id == ex && o.format.list_format().is_some())
                );
            }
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
    // The readers of plan 5c Task 12: never a one-label suffix, never more entries than lines.
    let lines = text.lines().count();
    let et = formats::parse_suricata_et(text, "2026-12-20", None);
    assert!(et.report.domains.len() + et.report.skipped + et.filtered <= lines);
    // A shorter max_entry_age_days never adds an entry, and every line is still counted once.
    let short = formats::parse_suricata_et(text, "2026-12-20", Some(30));
    assert!(short.report.domains.len() <= et.report.domains.len());
    assert_eq!(short.report.skipped, et.report.skipped);
    assert_eq!(
        short.report.domains.len() + short.filtered,
        et.report.domains.len() + et.filtered
    );
    for r in [formats::parse_echap_websites(text), et.report] {
        assert!(r.domains.len() + r.skipped <= lines);
        assert!(
            r.domains
                .iter()
                .all(|(n, k)| *k != MatchKind::Suffix || n.contains('.'))
        );
    }
    // The adblock reader of the build takes exactly korin-core's entries and counts every
    // line at most once.
    let ab = formats::parse_adblock(text);
    assert_eq!(
        ab.report.domains,
        parse_list(text, ListFormat::Adblock).domains
    );
    assert!(ab.report.domains.len() + ab.report.skipped + ab.filtered <= lines);
    let (hashes, skipped) = formats::parse_hashes_text(text);
    assert!(hashes.len() + skipped <= lines);
    if let Ok(prev) = parse_previous_sources(text) {
        let lines = text.lines().filter(|l| l.starts_with("source ")).count();
        assert_eq!(prev.len(), lines);
    }
}

/// Review I4: the previous build's source lines have a line for every
/// upstream source of the previous manifest that `sources.json` still has
/// (matched by URL, every source sharing it; one removed since is a
/// reviewed change, and `EgtKorin`'s own lists have no line; one the previous
/// build held may share the URL and have none). A wrong, truncated or empty file would otherwise turn the shrink check off.
fn check_previous_sources_cover(
    previous: &PreviousBuild,
    manifest: &Manifest,
    specs: &[SourceSpec],
) -> Result<(), BuildError> {
    for (kind, info) in manifest
        .lists
        .iter()
        .flat_map(|l| l.sources.iter().map(|info| (l.kind, info)))
    {
        if info.url.starts_with(OWN_DATA_URL_PREFIX) {
            continue;
        }
        // Review N6: every source with that URL, not the first: one left
        // without a line would pass as new and never be compared.
        if let Some(spec) = specs
            .iter()
            .filter(|s| s.url == info.url)
            // Moved to a kind that stands apart, it is new there.
            .filter(|s| !is_apart(s) || s.role == Role::Publish(kind))
            .find(|s| !previous.entries.contains_key(&s.id) && !previous.held.contains(&s.id))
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

/// CI audit I1: every source keeps at least `min_ratio` of its valid entries of before
/// ([`PreviousBuild::baseline`]). A new source is not compared; one removed from `sources.json` is a
/// reviewed change. Gives each one that shrank, by id, with the message.
fn shrunk_sources(
    previous: &HashMap<String, usize>,
    reports: &[SourceReport],
    min_ratio: f64,
) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for r in reports {
        let Some(&old) = previous.get(&r.id) else {
            continue;
        };
        // Counts far below 2^53: the casts are exact.
        #[allow(clippy::cast_precision_loss)]
        let shrunk = (r.entries as f64) < min_ratio * old as f64;
        if shrunk {
            let why = format!(
                "source {} shrank from {old} to {} valid entries (below --source-min-ratio {min_ratio})",
                r.id, r.entries
            );
            out.push((r.id.clone(), why));
        }
    }
    out
}

/// The sources that were out of the previous publication: held in it, or of a kind it did not
/// publish (one that it did not even read is told apart by [`never_published`]). By id: with another URL it is the same source, and its entries were in
/// that list.
fn out_of_previous(
    specs: &[SourceSpec],
    manifest: &Manifest,
    build: &PreviousBuild,
) -> HashSet<String> {
    specs
        .iter()
        .filter(|s| {
            let published = |l: &ListEntry| s.role == Role::Publish(l.kind);
            build.held.contains(&s.id) || !manifest.lists.iter().any(published)
        })
        .map(|s| s.id.clone())
        .collect()
}

/// The sources that no publication has had: with no line in the previous build, or held in it with no
/// count from before. This last only while its kind has a last whole day, which is printed without
/// it since its first day: a report without that day cannot tell it from one whose count was lost.
/// One of that day that was taken out and is back is none of them. Held, such a source is not missed: it takes nothing from its list nor from what it corroborates
/// (but for [`Before::has_gone`]).
fn never_published(specs: &[SourceSpec], build: &PreviousBuild) -> HashSet<String> {
    specs
        .iter()
        .filter(|s| {
            let Role::Publish(kind) = s.role else {
                return false;
            };
            let whole = build.whole.get(&kind);
            let was_in = whole
                .and_then(WholeKind::sources)
                .is_some_and(|ids| ids.contains(s.id.as_str()));
            build.baseline(&s.id).is_none()
                && !was_in
                && (!build.held.contains(&s.id) || whole.is_some())
        })
        .map(|s| s.id.clone())
        .collect()
}

/// The previous publication, asked for the sources each kind had.
#[derive(Clone, Copy)]
struct Before<'a> {
    manifest: &'a Manifest,
    build: &'a PreviousBuild,
}

impl<'a> Before<'a> {
    /// The sources of `kind` on its last whole day; `None` when they are not known. A kind that was
    /// not published, or only with the project's own list, had none.
    fn sources(self, kind: ListKind) -> Option<BTreeSet<&'a str>> {
        if let Some(whole) = self.build.whole.get(&kind) {
            return whole.sources();
        }
        let foreign = self.in_list(kind, |s| !s.url.starts_with(OWN_DATA_URL_PREFIX));
        (!foreign && !self.manifest.withheld.contains(&kind)).then(BTreeSet::new)
    }

    /// Whether its list of `kind` names a source that `is` this one.
    fn in_list(self, kind: ListKind, is: impl Fn(&SourceInfo) -> bool) -> bool {
        let mut lists = self.manifest.lists.iter().filter(|l| l.kind == kind);
        lists.any(|l| l.sources.iter().any(&is))
    }

    /// The sources of the last whole day of `kind` that are no longer of it in `sources.json`.
    fn gone(self, kind: ListKind, specs: &[SourceSpec]) -> Option<Vec<&'a str>> {
        let is_there = |id: &str| {
            let mut specs = specs.iter();
            specs.any(|s| s.id == id && s.role == Role::Publish(kind))
        };
        let ids = self.sources(kind)?;
        Some(ids.into_iter().filter(|id| !is_there(id)).collect())
    }

    /// Whether some source of the last whole day of `kind` is gone, or it cannot be told. A new
    /// source may stand in its place: while that one is held, the day is not a whole one.
    fn has_gone(self, kind: ListKind, specs: &[SourceSpec]) -> bool {
        self.gone(kind, specs).is_none_or(|ids| !ids.is_empty())
    }

    /// Whether `s` was not in yesterday's list of its kind, though it was published or held before:
    /// it was of another kind, or it had been taken out. Held, it takes nothing from that list.
    fn joins(self, s: &SourceSpec, kind: ListKind) -> bool {
        if !self.build.entries.contains_key(&s.id) {
            return true;
        }
        let was_in = |k: ListKind| {
            self.in_list(k, |i| i.url == s.url)
                || self
                    .sources(k)
                    .is_some_and(|ids| ids.contains(s.id.as_str()))
        };
        !was_in(kind) && KINDS.into_iter().any(was_in)
    }
}

/// The message for a list too small beside the one of the previous manifest, or `None`.
fn shrunk_list(old: &ListEntry, new: &Built, min_ratio: f64) -> Option<String> {
    // Sizes are far below 2^53: the casts are exact.
    #[allow(clippy::cast_precision_loss)]
    let shrunk = (new.entry.size as f64) < min_ratio * old.size as f64;
    shrunk.then(|| {
        format!(
            "list {} shrank from {} to {} bytes (below --min-ratio {min_ratio})",
            old.id, old.size, new.entry.size
        )
    })
}

fn check_previous(
    prev: &Manifest,
    generated_at: &str,
    built: &[Built],
    withheld: &[ListKind],
    permission_held: &[ListKind],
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
        // A kind withheld today (plan 5c Task FP-3) is named in the manifest, not missing.
        if withheld.contains(&old.kind) {
            continue;
        }
        let Some(new) = built.iter().find(|b| b.entry.id == old.id) else {
            return Err(BuildError::Safety(format!(
                "list {} was published before but has no input now",
                old.id
            )));
        };
        // It is smaller because a source is held for permission: a known absence, not a fault of
        // today's data, and it must not stop every other list. Each source present is still
        // compared with itself (`shrunk_sources`).
        if permission_held.contains(&old.kind) {
            continue;
        }
        if let Some(why) = shrunk_list(old, new, min_ratio) {
            return Err(BuildError::Safety(why));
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

/// A kind on its last whole day (none of its sources held): kept as it is while one is held, so a
/// list is never compared with one that already lacked a source.
#[derive(Debug, Clone, PartialEq)]
struct WholeKind {
    /// The entries of the published list.
    entries: usize,
    /// For the kinds of [`marks_incomplete`], the entries of that list that each source gave and
    /// no other one did (but for the ones that [`WholeKind::join`] wrote down). `None`: not known.
    only: Option<BTreeMap<String, usize>>,
    /// For the other kinds, its sources of that day. `None`: not known.
    from: Option<BTreeSet<String>>,
    /// Those of the above that [`WholeKind::join`] wrote down: they are not of that day.
    joined: BTreeSet<String>,
}

impl WholeKind {
    /// The report's line, which the next build reads back ([`parse_previous_build`]).
    fn line(&self, kind: ListKind) -> String {
        let sources = if let Some(only) = &self.only {
            let rows: Vec<String> = only.iter().map(|(id, n)| format!("{id}:{n}")).collect();
            format!(" only={}", rows.join(","))
        } else if let Some(from) = &self.from {
            let ids: Vec<&str> = from.iter().map(String::as_str).collect();
            format!(" from={}", ids.join(","))
        } else {
            String::new()
        };
        let joined = if self.joined.is_empty() {
            String::new()
        } else {
            let ids: Vec<&str> = self.joined.iter().map(String::as_str).collect();
            format!(" joined={}", ids.join(","))
        };
        format!(
            "whole {} entries={}{sources}{joined}",
            kind_name(kind),
            self.entries
        )
    }

    /// Its sources of that day, when they are known, and those written down since.
    fn sources(&self) -> Option<BTreeSet<&str>> {
        match (&self.only, &self.from) {
            (Some(only), _) => Some(only.keys().map(String::as_str).collect()),
            (None, Some(from)) => Some(from.iter().map(String::as_str).collect()),
            (None, None) => None,
        }
    }

    /// Writes down the sources of `ids` that are not of that day. What each gives alone is not known
    /// (another one is held), so its number is no count but the most there can be: without it, the list is
    /// marked.
    fn join<'a>(&mut self, ids: impl Iterator<Item = &'a String>) {
        for id in ids {
            if self.sources().is_none_or(|s| s.contains(id.as_str())) {
                continue;
            }
            if let Some(only) = &mut self.only {
                only.insert(id.clone(), self.entries);
            }
            if let Some(from) = &mut self.from {
                from.insert(id.clone());
            }
            self.joined.insert(id.clone());
        }
    }

    /// What follows `whole <kind> entries=` in [`WholeKind::line`].
    fn parse(rest: &str) -> Option<WholeKind> {
        let (entries, sources) = match rest.split_once(' ') {
            Some((entries, sources)) => (entries, Some(sources)),
            None => (rest, None),
        };
        let entries: usize = entries.parse().ok().filter(|n| *n > 0)?;
        let Some(sources) = sources else {
            return Some(WholeKind {
                entries,
                only: None,
                from: None,
                joined: BTreeSet::new(),
            });
        };
        let (sources, joined) = match sources.split_once(" joined=") {
            Some((sources, ids)) => (sources, Self::parse_ids(ids)?),
            None => (sources, BTreeSet::new()),
        };
        if let Some(ids) = sources.strip_prefix("from=") {
            let from = Self::parse_ids(ids)?;
            return joined.is_subset(&from).then_some(WholeKind {
                entries,
                only: None,
                from: Some(from),
                joined,
            });
        }
        let only = sources.strip_prefix("only=")?;
        let mut rows = BTreeMap::new();
        for row in only.split(',') {
            let (id, n) = row.split_once(':')?;
            let n = n.parse().ok().filter(|n| *n <= entries)?;
            if !valid_source_id(id) || rows.insert(id.to_owned(), n).is_some() {
                return None;
            }
        }
        let known = joined.iter().all(|id| rows.contains_key(id));
        known.then_some(WholeKind {
            entries,
            only: Some(rows),
            from: None,
            joined,
        })
    }

    /// Distinct source ids, separated by commas.
    fn parse_ids(text: &str) -> Option<BTreeSet<String>> {
        let mut ids = BTreeSet::new();
        for id in text.split(',') {
            if !valid_source_id(id) || !ids.insert(id.to_owned()) {
                return None;
            }
        }
        Some(ids)
    }

    /// The entries only `id` gave, while every source of that day is still in `sources.json`:
    /// without one of them the list is another, and so is the part of the others.
    fn weight(&self, id: &str, kind: ListKind, specs: &[SourceSpec]) -> Option<usize> {
        let only = self.only.as_ref()?;
        only.keys()
            .all(|k| {
                specs
                    .iter()
                    .any(|s| s.id == *k && s.role == Role::Publish(kind))
            })
            .then(|| only.get(id).copied())
            .flatten()
    }
}

/// The most a held source may have given alone of its list's last whole day, and the most that day's
/// list may be missing, for the list to be published without being marked: one entry in this many. A constant, never an option.
const INCOMPLETE_ONE_IN: usize = 10;

/// Whether a list of this kind published without a source is marked `incomplete`: the kinds whose
/// silence the app shows as a good sign. A new kind has to say which it is.
fn marks_incomplete(kind: ListKind) -> bool {
    match kind {
        ListKind::Phishing | ListKind::Malware | ListKind::Hashes => true,
        ListKind::Ads
        | ListKind::Trackers
        | ListKind::Shorteners
        | ListKind::Hosting
        | ListKind::Psl
        | ListKind::Stalkerware => false,
    }
}

/// Whether a kind stands apart: what its sources give on a day never stops another list. Any
/// failure of one of them holds it, and any of them held, for whatever reason, withholds the kind.
/// `scripts/fetch_sources.py` has the same ones in `KINDS_APART`.
fn stands_apart(kind: ListKind) -> bool {
    match kind {
        ListKind::Stalkerware => true,
        ListKind::Ads
        | ListKind::Trackers
        | ListKind::Phishing
        | ListKind::Malware
        | ListKind::Hashes
        | ListKind::Shorteners
        | ListKind::Hosting
        | ListKind::Psl => false,
    }
}

/// [`stands_apart`] for the kind a source is published in.
fn is_apart(s: &SourceSpec) -> bool {
    matches!(s.role, Role::Publish(kind) if stands_apart(kind))
}

/// Whether a list published with `entries` and without the sources `held` is incomplete: two or
/// more are held, or one that alone gave over one entry in [`INCOMPLETE_ONE_IN`] of the last whole
/// day, or whose part is not known; or more than one in as many of that day is missing, whatever the
/// reason, or as many are `lost`, with the held one's own part: what its sources lost to rule 6
/// because of the held one, and what one that is gone gave alone (another source that grows does not
/// make up for them). With none `held`, what is held is a source of another kind, or a new one in the
/// place of one that is gone, and only these last two count.
fn is_incomplete(
    kind: ListKind,
    entries: usize,
    lost: usize,
    held: &[&str],
    whole: Option<&WholeKind>,
    specs: &[SourceSpec],
) -> bool {
    if !marks_incomplete(kind) {
        return false;
    }
    let Some(whole) = whole else {
        return true;
    };
    let own = match held {
        [] => Some(0),
        [id] => whole.weight(id, kind, specs),
        _ => None,
    };
    let Some(own) = own else {
        return true;
    };
    let missing = whole
        .entries
        .saturating_sub(entries)
        .max(lost.saturating_add(own));
    missing.saturating_mul(INCOMPLETE_ONE_IN) > whole.entries
}

/// The entries of a danger kind's final list that each source gives and no other one does.
fn sole_entries(
    kind: ListKind,
    input: &KindInput,
    protected: &HashSet<String>,
    allowed: &HashSet<Sha256>,
) -> BTreeMap<String, usize> {
    if kind == ListKind::Hashes {
        sole_by_source(&input.hashes, &input.spans, |h| !allowed.contains(h))
    } else {
        let removed = never_block_rule(kind, protected);
        sole_by_source(&input.domains, &input.spans, |e| !removed(e))
    }
}

/// Of the `kept` items, how many each span gives and no other one does.
fn sole_by_source<T: Eq + std::hash::Hash>(
    items: &[T],
    spans: &[(String, std::ops::Range<usize>)],
    kept: impl Fn(&T) -> bool,
) -> BTreeMap<String, usize> {
    // The span of each item, or `None` once a second one gives it.
    let mut owner: HashMap<&T, Option<usize>> = HashMap::new();
    for (i, (_, span)) in spans.iter().enumerate() {
        for item in items.get(span.clone()).unwrap_or_default() {
            owner
                .entry(item)
                .and_modify(|o| *o = o.filter(|o| *o == i))
                .or_insert(Some(i));
        }
    }
    let mut counts = vec![0_usize; spans.len()];
    for (item, i) in owner {
        if let Some(n) = i.and_then(|i| counts.get_mut(i))
            && kept(item)
        {
            *n += 1;
        }
    }
    spans.iter().map(|(id, _)| id.clone()).zip(counts).collect()
}

/// Reads [`parse_previous_counts`]'s file. Absent or unreadable: `None`, and only the absolute
/// cap of the growth alarm applies.
fn read_previous_counts(path: &Path) -> Option<HashMap<String, usize>> {
    parse_previous_counts(&read_capped(path, LOCAL_MAX_BYTES).ok()?)
}

/// The valid entries of each source in the previous release's `source-counts.json`, the growth
/// alarm's baseline (plan 5c Task FP-3, decision (f)): `{"version":1,"sources":{"<id>":
/// {"entries":<n>,...}}}`. A held source keeps those it had before the hold.
fn parse_previous_counts(bytes: &[u8]) -> Option<HashMap<String, usize>> {
    let doc = korin_core::strict_json::value(bytes).ok()?;
    if doc.get("version").and_then(Value::as_u64) != Some(1) {
        return None;
    }
    let rows = doc.get("sources")?.as_object()?;
    Some(
        rows.iter()
            .filter_map(|(id, row)| {
                let n = row.get("entries")?.as_u64()?;
                Some((id.clone(), usize::try_from(n).ok()?))
            })
            .collect(),
    )
}

/// What the previous release's `source-counts.json` says of rule 7 (plan 5c Task FP-5c): its
/// `retirada_relisted` and `retirada_relisted_since` (a date or `null`). Absent, unreadable or
/// malformed: `None`, and a run of re-listings starts on this build's day.
fn read_previous_retirada(path: &Path) -> Option<fp::PreviousRetirada> {
    parse_previous_retirada(&read_capped(path, LOCAL_MAX_BYTES).ok()?)
}

fn parse_previous_retirada(bytes: &[u8]) -> Option<fp::PreviousRetirada> {
    let doc = korin_core::strict_json::value(bytes).ok()?;
    if doc.get("version").and_then(Value::as_u64) != Some(1) {
        return None;
    }
    let relisted = doc.get("retirada_relisted")?.as_u64()?;
    let relisted_since = match doc.get("retirada_relisted_since")? {
        Value::Null => None,
        Value::String(d) => Some(d.clone()),
        _ => return None,
    };
    Some(fp::PreviousRetirada {
        relisted,
        relisted_since,
    })
}

/// The alarm of one `growth_alarm` group and its members' `(id, entries)`.
type GrowthGroup<'a> = (&'a GrowthAlarm, Vec<(&'a str, usize)>);

/// The growth alarm (plan 5c Task FP-3): the sources of each
/// `growth_alarm` group, together, past `max_entries` or past `1 + max_growth` times their
/// previous count (when every one of them has a previous count), are all held (`growth`). Also
/// gives the groups where some source has no previous count (review of FP-3, m-4: only the cap).
fn growth_holds<'a>(
    sources: &'a [SourceSpec],
    reports: &[SourceReport],
    previous: Option<&HashMap<String, usize>>,
) -> (BTreeMap<String, &'static str>, Vec<&'a str>) {
    let mut out = BTreeMap::new();
    let mut partial = Vec::new();
    let mut groups: BTreeMap<&str, GrowthGroup<'_>> = BTreeMap::new();
    for s in sources {
        let (Some(g), Some(r)) = (&s.growth, reports.iter().find(|r| r.id == s.id)) else {
            continue;
        };
        groups
            .entry(g.group.as_str())
            .or_insert((g, Vec::new()))
            .1
            .push((s.id.as_str(), r.entries));
    }
    for (group, (alarm, members)) in &groups {
        let now: usize = members.iter().map(|(_, n)| n).sum();
        let before: Option<usize> = previous.and_then(|p| {
            members
                .iter()
                .map(|(id, _)| p.get(*id).copied())
                .sum::<Option<usize>>()
        });
        if previous.is_some() && before.is_none() {
            partial.push(*group);
        }
        // Counts far below 2^53: the casts are exact.
        #[allow(clippy::cast_precision_loss)]
        let grew =
            before.is_some_and(|b| b > 0 && now as f64 > b as f64 * (1.0 + alarm.max_growth));
        if now > alarm.max_entries || grew {
            for (id, _) in members {
                out.insert((*id).to_owned(), "growth");
            }
        }
    }
    (out, partial)
}

/// Writes `fp-report.tsv` (plan 5c Task FP-3; never inside `--out`, never uploaded): one
/// row per removed entry (`source name rule rank matched`, sorted), then one summary row per
/// source, then the rows an `exclude_apps` source dropped per app, and how many names of a
/// `stalkerware` one nobody has looked at (their number, not which).
fn write_fp_report(
    path: &Path,
    runs: &BTreeMap<String, SourceRun>,
    excluded_apps: &BTreeMap<String, BTreeMap<String, usize>>,
    not_reviewed: &BTreeMap<String, usize>,
    holds: &BTreeMap<String, &'static str>,
    stay_out: &BTreeMap<String, String>,
    relisted: Option<&BTreeMap<String, BTreeSet<String>>>,
) -> Result<(), BuildError> {
    let mut rows: Vec<&RemovedRow> = runs.values().flat_map(|r| &r.rows).collect();
    rows.sort();
    let mut out = String::from("source\tname\trule\trank\tmatched\n");
    for r in rows {
        let rank = r.rank.map(|n| n.to_string()).unwrap_or_default();
        out.push_str(&format!(
            "{}\t{}\t{}\t{rank}\t{}\n",
            r.source, r.name, r.rule, r.matched
        ));
    }
    out.push_str("\nsource\tentries\tremoved\tremoved_by_rule\tremoved_top10k\tremoved_share\n");
    for (id, run) in runs {
        let mut by_rule: BTreeMap<&str, usize> = BTreeMap::new();
        for r in &run.rows {
            *by_rule.entry(r.rule).or_default() += 1;
        }
        let by_rule: Vec<String> = by_rule.iter().map(|(k, v)| format!("{k}:{v}")).collect();
        // Counts far below 2^53: the casts are exact.
        #[allow(clippy::cast_precision_loss)]
        let share = if run.entries == 0 {
            0.0
        } else {
            run.rows.len() as f64 / run.entries as f64
        };
        out.push_str(&format!(
            "{id}\t{}\t{}\t{}\t{}\t{share:.4}\n",
            run.entries,
            run.rows.len(),
            by_rule.join(","),
            run.removed_top10k
        ));
    }
    if !excluded_apps.is_empty() {
        out.push_str("\nsource\tapp\tremoved\n");
        for (id, apps) in excluded_apps {
            for (app, n) in apps {
                out.push_str(&format!("{id}\t{app}\t{n}\n"));
            }
        }
    }
    if !not_reviewed.is_empty() {
        out.push_str("\nsource\tnames_not_reviewed\n");
        for (id, names) in not_reviewed {
            out.push_str(&format!("{id}\t{names}\n"));
        }
    }
    // Counsel's texts for FP-3 (T-HOLD, condition (a)): the reason of each hold is written only
    // here, never in the build's output.
    if !holds.is_empty() {
        out.push_str("\nsource\theld\n");
        for (id, reason) in holds {
            out.push_str(&format!("{id}\t{reason}\n"));
        }
    }
    // What was wrong with each source that was not fit to come back.
    if !stay_out.is_empty() {
        out.push_str("\nsource\tstays_out\n");
        for (id, why) in stay_out {
            out.push_str(&format!("{id}\t{why}\n"));
        }
    }
    // Plan 5c Task FP-5c: the names of rule 7 that a source outside the line's fourth field lists
    // today, with those sources; only here, never in the build's output.
    if let Some(relisted) = relisted.filter(|r| !r.is_empty()) {
        out.push_str("\nname\tretirada_relisted_by\n");
        for (name, ids) in relisted {
            let ids: Vec<&str> = ids.iter().map(String::as_str).collect();
            out.push_str(&format!("{name}\t{}\n", ids.join(",")));
        }
    }
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        std::fs::create_dir_all(dir)
            .map_err(|e| input(format!("cannot create {}: {e}", dir.display())))?;
    }
    crate::write_atomic(&path.to_string_lossy(), out.as_bytes()).map_err(input)
}

/// `--fp-report` must not be inside `--out` (the per-name report is never published).
fn check_fp_report_path(flag: &str, report: &Path, out: &Path) -> Result<(), BuildError> {
    // Review of FP-3, m-6: the deepest existing ancestor is resolved (symbolic links followed),
    // so a link cannot put the report inside `--out`.
    let resolved = |p: &Path| {
        let abs = std::path::absolute(p).unwrap_or_else(|_| p.to_path_buf());
        let mut rest = Vec::new();
        let mut head = abs.as_path();
        loop {
            if let Ok(real) = head.canonicalize() {
                return rest.iter().rev().fold(real, |acc, c| acc.join(c));
            }
            match (head.parent(), head.file_name()) {
                (Some(parent), Some(name)) => {
                    rest.push(name.to_owned());
                    head = parent;
                }
                _ => return abs,
            }
        }
    };
    if resolved(report).starts_with(resolved(out)) {
        return Err(usage(format!(
            "{flag} {} is inside --out: what it writes names entries and is never published",
            report.display()
        )));
    }
    Ok(())
}

/// A kind's own floor (plan 5c Task FP-3): the sum, over every source of the kind in
/// `sources.json` (held ones too, but for those `left_out`: held, and never published or not of this
/// kind on its last whole day, even if it came in later), of the larger of its `min_entries` and `--source-min-entries`.
fn own_floor(
    kind: ListKind,
    sources: &[SourceSpec],
    source_min_entries: usize,
    left_out: impl Fn(&str) -> bool,
) -> usize {
    sources
        .iter()
        .filter(|s| s.role == Role::Publish(kind) && !left_out(&s.id))
        .map(|s| s.min_entries.unwrap_or(0).max(source_min_entries))
        .fold(0, usize::saturating_add)
}

/// `--min-ratio` times the kind's entries on its last whole day: with [`own_floor`], the floor of
/// a kind with a source held on suspicion.
// Counts far below 2^53: the casts are exact; `ceil` of a non-negative finite value.
#[allow(
    clippy::cast_precision_loss,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss
)]
fn floor_by_ratio(whole: Option<&WholeKind>, min_ratio: f64) -> usize {
    whole.map_or(0, |w| (min_ratio * w.entries as f64).ceil() as usize)
}

/// The report's line of a kind left out because of its `held` sources, `(id, reason)`: the reason is
/// never said.
fn withheld_line(kind: ListKind, held: &[(&str, &str)], entries: usize, floor: usize) -> String {
    let ids: Vec<&str> = held.iter().map(|(id, _)| *id).collect();
    format!(
        "kind_withheld {} held={} entries={entries} floor={floor}",
        kind_name(kind),
        ids.join(",")
    )
}

/// Whether a kind's input has nothing to build.
fn input_is_empty(i: &KindInput) -> bool {
    i.domains.is_empty()
        && i.own.is_empty()
        && i.hashes.is_empty()
        && i.pairs.is_empty()
        && i.psl.is_none()
}

/// Runs `korin lists build` with the arguments after `lists build`.
#[allow(clippy::too_many_lines)]
pub fn run(args: &[String]) -> Result<BuildOutput, BuildError> {
    let a = parse_args(args)?;
    check_out_dir(&a.out)?;
    if let Some(report) = &a.fp_report {
        check_fp_report_path("--fp-report", report, &a.out)?;
    }
    if let Some(dir) = &a.dump_entries {
        check_fp_report_path("--dump-entries", dir, &a.out)?;
    }
    let sources = parse_sources(&read_capped(&a.sources, LOCAL_MAX_BYTES)?)
        .map_err(|e| input(format!("{}: {e}", a.sources.display())))?;
    // A hold on the popularity list's source fails the build (plan 5c Task FP-2 Step 6; second
    // opinion §2.4.7, `fuentes-de-datos.md` §10.2 condition 7): rule 5 is never switched off, so
    // a licence that cannot be checked, a changed one or a gone document stops every publication
    // rather than leaving the list out. The message names neither the source nor the reason
    // (counsel's T-HOLD, condition (a)).
    if a.holds.keys().any(|id| {
        sources
            .sources
            .iter()
            .any(|s| &s.id == id && s.role == Role::Popularity)
    }) {
        return Err(popularity_unusable(
            "held",
            "the popularity list's source is held today and rule 5 is never left out",
        ));
    }
    let has_stalkerware = sources
        .sources
        .iter()
        .any(|s| s.role == Role::Publish(ListKind::Stalkerware));
    let test_certificates = match &a.test_certificates {
        Some(p) => read_test_certificates(p)?,
        None if has_stalkerware => {
            return Err(usage(
                "a source of kind \"stalkerware\" needs --public-test-certificates".into(),
            ));
        }
        None => HashSet::new(),
    };
    // A hold names a published source of this file.
    for id in a.holds.keys() {
        if !sources
            .sources
            .iter()
            .any(|s| &s.id == id && matches!(s.role, Role::Publish(_)))
        {
            return Err(usage(format!(
                "--hold {id}: no source of kind other than \"exclude\" has that id"
            )));
        }
    }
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
    let previous_build = match (a.previous_sources.as_deref(), previous_sha.as_deref()) {
        (Some(path), Some(sha)) => Some(read_previous_sources(path, sha)?),
        _ => None,
    };
    let previous_counts = a.previous_counts.as_deref().and_then(read_previous_counts);
    // The count each source is compared with and keeps while it is held: the previous build's. Only
    // a build without one (a first or a bootstrap run) takes them from `--previous-counts`.
    let baselines: HashMap<String, usize> = match &previous_build {
        Some(p) => sources
            .sources
            .iter()
            .filter_map(|s| Some((s.id.clone(), p.baseline(&s.id)?)))
            .collect(),
        None => previous_counts.clone().unwrap_or_default(),
    };
    if let (Some(prev), Some(manifest)) = (&previous_build, &previous) {
        if prev.entries.is_empty() {
            return Err(BuildError::Safety(
                "--previous-sources has no source lines: refusing to build without the per-source check"
                    .into(),
            ));
        }
        check_previous_sources_cover(prev, manifest, &sources.sources)?;
    }
    let out_before = match (&previous_build, &previous) {
        (Some(build), Some(manifest)) => out_of_previous(&sources.sources, manifest, build),
        _ => HashSet::new(),
    };
    // Holds: `--hold`, then the sources that are not fit to come back, then the growth alarm, then
    // the control's own alarms.
    let mut holds = a.holds.clone();
    let mut stay_out = BTreeMap::new();
    let never = previous_build
        .as_ref()
        .map(|p| never_published(&sources.sources, p))
        .unwrap_or_default();
    let before = match (&previous_build, &previous) {
        (Some(build), Some(manifest)) => Some(Before { manifest, build }),
        _ => None,
    };
    // Of the never published, those with none gone from their kind: held, nobody misses them.
    let unmissed: HashSet<String> = sources
        .sources
        .iter()
        .filter(|s| never.contains(&s.id))
        .filter(|s| match (s.role, before) {
            (Role::Publish(kind), Some(b)) => !b.has_gone(kind, &sources.sources),
            _ => true,
        })
        .map(|s| s.id.clone())
        .collect();
    // One with no line in the previous build is new today: what is wrong with its data is a mistake
    // of this repository, and it is seen.
    let is_known = |id: &str| {
        previous_build
            .as_ref()
            .is_some_and(|p| p.held.contains(id) || p.entries.contains_key(id))
    };
    let in_apart = |id: &str| sources.sources.iter().any(|s| s.id == id && is_apart(s));
    let mut apart = HashMap::new();
    // Each pass leaves out one more source, so this ends.
    let Collected {
        by_kind: mut inputs,
        reports: source_reports,
        excluded_apps,
        taken_out,
        excluded_certificates,
    } = loop {
        let mut reading = String::new();
        let read = collect_inputs(
            &sources,
            &a.downloads,
            &a.own,
            &a.own_caution,
            a.bounds,
            &holds,
            a.generated_at.get(..10).unwrap_or_default(),
            &test_certificates,
            &mut reading,
        );
        let (id, reason, why) = match read {
            Ok(mut c) => {
                let shrunk = match previous_build {
                    Some(_) => shrunk_sources(&baselines, &c.reports, a.bounds.min_ratio),
                    None => Vec::new(),
                };
                let Some((id, why)) = shrunk.into_iter().next() else {
                    // A list of a kind apart is finished here, while its sources can still be held.
                    let unfit = finish_apart(
                        &mut c.by_kind,
                        &mut apart,
                        &holds,
                        &allowed,
                        previous.as_ref(),
                        a.min_ratio,
                    );
                    if unfit.is_empty() {
                        break c;
                    }
                    for (id, reason, why) in unfit {
                        holds.insert(id.clone(), reason);
                        stay_out.insert(id, why);
                    }
                    continue;
                };
                let reason = if in_apart(&id) {
                    "shrunk"
                } else {
                    "returned_short"
                };
                (id, reason, why)
            }
            // Whatever is wrong with it, a missing file included, is of that source alone.
            Err(e) if in_apart(&reading) => (reading, "unusable", e.message().to_owned()),
            Err(BuildError::Safety(why)) => (reading, "returned_unfit", why),
            Err(e) => return Err(e),
        };
        if !in_apart(&id) && !(is_known(&id) && out_before.contains(&id)) {
            return Err(BuildError::Safety(why));
        }
        holds.insert(id.clone(), reason);
        stay_out.insert(id, why);
    };
    let has_growth = sources.sources.iter().any(|s| s.growth.is_some());
    let (growth, partial_groups) =
        growth_holds(&sources.sources, &source_reports, previous_counts.as_ref());
    for (id, reason) in growth {
        holds.entry(id).or_insert(reason);
    }
    let suffixes_read = suffixes_in_danger_sources(&inputs);
    // The names of the project's own `hosting` files, before anything is taken out of them.
    let mut platforms: HashSet<String> = inputs
        .get(&ListKind::Hosting)
        .map(|i| i.own.iter().map(|(n, _)| n.clone()).collect())
        .unwrap_or_default();
    let fp_run = apply_fp(
        &mut inputs,
        &a.fp_files,
        &protected,
        &caution_exclude,
        &sources.sources,
        &a.popularity,
        a.generated_at.get(..10).unwrap_or_default(),
        &holds,
        &baselines,
        &unmissed,
    )?;
    holds.extend(fp_run.holds.iter().map(|(k, v)| (k.clone(), *v)));
    let mut hold_lines_head = fp_run.guard.clone();
    // Plan 5c Task FP-5c: the rule-7 counts, with the first day of the current run
    // of builds that re-list a name carried from the previous `source-counts.json`.
    let today = a.generated_at.get(..10).unwrap_or_default();
    let retirada = fp_run
        .rule7
        .as_ref()
        .map(|(lines, relisted)| {
            let previous = a
                .previous_counts
                .as_deref()
                .and_then(read_previous_retirada);
            fp::RetiradaCounts {
                lines: *lines,
                relisted: relisted.len(),
                relisted_since: fp::relisted_since(relisted.len(), today, previous.as_ref()),
            }
            .report_lines()
            .to_vec()
        })
        .unwrap_or_default();
    if let Some(report) = &a.fp_report {
        let relisted = fp_run.rule7.as_ref().map(|(_, r)| r);
        let not_reviewed = source_reports
            .iter()
            .filter_map(|r| Some((r.id.clone(), r.not_reviewed?.1)))
            .collect();
        write_fp_report(
            report,
            &fp_run.runs,
            &excluded_apps,
            &not_reviewed,
            &holds,
            &stay_out,
            relisted,
        )?;
    }
    // A held source leaves its kind's manifest entry.
    for input in inputs.values_mut() {
        let pairs: Vec<(SourceInfo, Option<String>)> = std::mem::take(&mut input.sources)
            .into_iter()
            .zip(std::mem::take(&mut input.source_ids))
            .filter(|(_, id)| !id.as_ref().is_some_and(|id| holds.contains_key(id)))
            .collect();
        for (info, id) in pairs {
            input.sources.push(info);
            input.source_ids.push(id);
        }
    }
    let previous_files = match (&previous, &a.previous_dir) {
        (Some(prev), Some(dir)) => load_previous_files(prev, dir),
        _ => HashMap::new(),
    };

    let stalkerware_files: HashSet<Sha256> = inputs
        .get(&ListKind::Stalkerware)
        .map(|i| i.hashes.iter().copied().collect())
        .unwrap_or_default();
    let mut built = Vec::new();
    hold_lines_head.extend(holds.keys().map(|id| format!("held {id}")));
    // Review of FP-3, I-1: a held source's baseline for the next run is its previous count, never
    // today's (the next build reads it back, and `publish_lists.py` writes it into `source-counts.json`), or the growth alarm would
    // hold it for one day only. Without a previous count it has none, and its group gets only the cap.
    hold_lines_head.extend(holds.keys().filter_map(|id| {
        let n = baselines.get(id)?;
        Some(format!("held-baseline {id} entries={n}"))
    }));
    let mut hold_lines = hold_lines_head;
    let mut wholes: Vec<(ListKind, WholeKind)> = Vec::new();
    let mut withheld = Vec::new();
    let mut incomplete = Vec::new();
    let mut gutted: Option<String> = None;
    let mut permission_waits = false;
    // Kinds published without a source held for permission, or without what one of another kind
    // corroborated: not compared by size.
    let mut permission_held = Vec::new();
    for kind in KINDS {
        // Its held sources, and apart those that were never published: the list is whole without them
        // while every source of its last whole day is still there.
        let (held_new, held_here): (Vec<_>, Vec<_>) = sources
            .sources
            .iter()
            .filter(|s| s.role == Role::Publish(kind))
            .filter_map(|s| holds.get(&s.id).map(|r| (s.id.as_str(), *r)))
            .partition(|(id, _)| never.contains(*id));
        // The held sources of another danger kind that corroborated one of this kind: the list is
        // not whole without them either.
        let mut held_elsewhere: Vec<&str> = Vec::new();
        if held_here.is_empty() {
            for s in &sources.sources {
                if s.role == Role::Publish(kind) {
                    let held = |id: &str| holds.contains_key(id) && !unmissed.contains(id);
                    held_elsewhere.extend(held_corroborators(s, &sources.sources, held));
                }
            }
            held_elsewhere.sort_unstable();
            held_elsewhere.dedup();
        }
        let is_whole = held_here.is_empty()
            && held_elsewhere.is_empty()
            && held_new.iter().all(|(id, _)| unmissed.contains(*id));
        let held_all: Vec<_> = held_here.iter().chain(&held_new).copied().collect();
        if stands_apart(kind) && !held_all.is_empty() {
            // The last whole day waits for the sources to come back.
            let whole = previous_build.as_ref().and_then(|p| p.whole.get(&kind));
            wholes.extend(whole.map(|w| (kind, w.clone())));
            hold_lines.push(withheld_line(kind, &held_all, 0, 1));
            withheld.push(kind);
            continue;
        }
        let finished = apart.remove(&kind);
        let input = inputs.remove(&kind);
        let given = input.is_some();
        // What only each source gives: for the days one is held, and on them for what a new one makes up for.
        let only = input
            .as_ref()
            .filter(|_| marks_incomplete(kind))
            .map(|i| sole_entries(kind, i, &protected, &allowed));
        let from: BTreeSet<String> = sources
            .sources
            .iter()
            .filter(|s| s.role == Role::Publish(kind) && !holds.contains_key(&s.id))
            .map(|s| s.id.clone())
            .collect();
        let from = (!marks_incomplete(kind) && !from.is_empty()).then_some(from);
        // A held source may leave nothing to build.
        let nothing_read = input.as_ref().is_some_and(input_is_empty);
        let some_held = !(held_here.is_empty() && held_new.is_empty());
        let b = match input.filter(|_| !(some_held && nothing_read)) {
            Some(i) if finished.is_some() => finished.map(|mut b| {
                b.entry.sources = i.sources;
                b
            }),
            Some(i) => finish(
                kind,
                i,
                &protected,
                &allowed,
                previous_files.get(&kind).map(Vec::as_slice),
                caution_exclude.get(&kind),
                a.dump_entries.is_some(),
            )?,
            None => None,
        };
        if is_whole {
            match b {
                Some(b) => {
                    if sources
                        .sources
                        .iter()
                        .any(|s| s.role == Role::Publish(kind))
                    {
                        let whole = WholeKind {
                            entries: b.report.entries,
                            only,
                            from,
                            joined: BTreeSet::new(),
                        };
                        wholes.push((kind, whole));
                    }
                    built.push(b);
                }
                None if some_held && (nothing_read || !given) => {
                    hold_lines.push(withheld_line(kind, &held_new, 0, 1));
                    withheld.push(kind);
                }
                None if given => {
                    return Err(BuildError::Safety(format!(
                        "list {} is empty: refusing to publish it",
                        kind_name(kind)
                    )));
                }
                None => {}
            }
            continue;
        }
        // While a source of the kind, or one that corroborated it, or a new one in the place of
        // either, is held, its last whole day is kept: today's list says nothing of a whole one.
        let whole = previous_build.as_ref().and_then(|p| p.whole.get(&kind));
        wholes.extend(whole.map(|w| (kind, w.clone())));
        // What its sources lost to rule 6 today because of a held one.
        let lost: usize = sources
            .sources
            .iter()
            .filter(|s| s.role == Role::Publish(kind) && !holds.contains_key(&s.id))
            .filter_map(|s| fp_run.runs.get(&s.id))
            .map(|r| r.uncorroborated)
            .sum();
        // And what those that are gone gave alone, but for what new ones may give in their place.
        let gone: usize = before
            .and_then(|b| b.gone(kind, &sources.sources))
            .unwrap_or_default()
            .iter()
            .filter_map(|id| whole?.only.as_ref()?.get(*id))
            .sum();
        let was_in = |id: &str| {
            let ids = before.and_then(|b| b.sources(kind));
            ids.is_none_or(|ids| ids.contains(id))
        };
        let joined: usize = only
            .iter()
            .flatten()
            .filter(|(id, _)| !was_in(id))
            .map(|(_, n)| n)
            .sum();
        let lost = lost.saturating_add(gone.saturating_sub(joined));
        if held_here.is_empty() {
            match b {
                Some(b) => {
                    if is_incomplete(kind, b.report.entries, lost, &[], whole, &sources.sources) {
                        incomplete.push(kind);
                    }
                    built.push(b);
                    // Taking a source out is a change of ours: the size is still compared.
                    if held_elsewhere.iter().any(|id| !never.contains(*id)) {
                        permission_held.push(kind);
                    }
                }
                None => {
                    let ids: BTreeSet<_> = held_elsewhere
                        .iter()
                        .copied()
                        .chain(held_new.iter().map(|(id, _)| *id))
                        .collect();
                    let ids: Vec<_> = ids.into_iter().map(|id| (id, "")).collect();
                    hold_lines.push(withheld_line(kind, &ids, 0, 1));
                    withheld.push(kind);
                }
            }
            continue;
        }
        // Plan 5c Task FP-3: a kind with held sources is published without them while it keeps
        // its floor. Held only for permission or decay, the floor is its own (over or under half
        // of what it was: what is left is good data, and one licence must not stop the other
        // lists), and under it the kind is withheld (named in the manifest). Held on suspicion,
        // half of its last whole day counts too, and under it the build fails.
        // A source that was already out of the previous publication takes nothing from the list
        // people have: suspected today, it is as one held for permission. Nor does one of another
        // kind until today.
        let joins = |id: &str| {
            let spec = sources.sources.iter().find(|s| s.id == id);
            before.zip(spec).is_some_and(|(b, s)| b.joins(s, kind))
        };
        let class = |id: &str, reason: &str| {
            if out_before.contains(id) || joins(id) {
                HoldClass::Permission
            } else {
                hold_class(reason)
            }
        };
        let suspicion = held_here
            .iter()
            .any(|(id, r)| class(id, r) == HoldClass::Suspicion);
        let entries = b.as_ref().map_or(0, |b| b.report.entries);
        // One that came in while another was held is not of the day the list is compared with.
        let came_later = |id: &str| whole.is_some_and(|w| w.joined.contains(id));
        let mut floor = own_floor(kind, &sources.sources, a.bounds.min_entries, |id| {
            holds.contains_key(id) && (never.contains(id) || !was_in(id) || came_later(id))
        })
        .max(1);
        if suspicion {
            floor = floor.max(floor_by_ratio(whole, a.min_ratio));
        }
        if entries >= floor
            && let Some(b) = b
        {
            let ids: Vec<&str> = held_here.iter().map(|(id, _)| *id).collect();
            if is_incomplete(kind, entries, lost, &ids, whole, &sources.sources) {
                incomplete.push(kind);
            }
            built.push(b);
            if !suspicion {
                permission_held.push(kind);
            }
            continue;
        }
        // Counsel's texts for FP-3 (condition (a)): the error is a public log line, so it names
        // the kind only, never a source with its reason (they are in the local `--fp-report`).
        if suspicion {
            // The first such kind fails the build once every kind is seen,
            // so that a permission hold waiting beside it is said too.
            gutted.get_or_insert(format!(
                "suspicious_hold_guts_kind {}: without its held sources the kind has {entries} \
                 entries, under its floor {floor}; nothing is published",
                kind_name(kind)
            ));
            permission_waits |= held_here
                .iter()
                .any(|(id, r)| class(id, r) == HoldClass::Permission);
            continue;
        }
        hold_lines.push(withheld_line(kind, &held_here, entries, floor));
        withheld.push(kind);
    }
    if let Some(msg) = gutted {
        // Both at once: nothing is published, and a permission hold that
        // withholds a kind waits; that day it is handled by hand, not by a third code path.
        let waits = if permission_waits || !withheld.is_empty() {
            "; permission_hold_waiting: a kind would also be left out under the project's \
             publication rules; it is handled by hand"
        } else {
            ""
        };
        return Err(BuildError::Safety(format!("{msg}{waits}")));
    }
    if has_growth {
        hold_lines.extend(
            partial_groups
                .iter()
                .map(|g| format!("growth-baseline partial {g}")),
        );
        hold_lines.push(format!(
            "growth-baseline {}",
            if previous_counts.is_some() {
                "previous"
            } else {
                "none"
            }
        ));
    }
    // Those published today without being of that day came in during the hold: from now on people have
    // what they give, and it is missed as what the others gave.
    for (kind, whole) in &mut wholes {
        if !withheld.contains(kind) {
            let published =
                |s: &&SourceSpec| s.role == Role::Publish(*kind) && !holds.contains_key(&s.id);
            whole.join(sources.sources.iter().filter(published).map(|s| &s.id));
        }
    }
    hold_lines.extend(wholes.iter().map(|(kind, whole)| whole.line(*kind)));
    if built.is_empty() {
        return Err(BuildError::Safety(
            "no list has any input: refusing to publish an empty manifest".into(),
        ));
    }
    // Before anything is written, `--dump-entries` included.
    if built.iter().any(|b| is_danger(b.entry.kind)) {
        let files = &a.fp_files;
        platforms.extend(read_fp_file("--tenancy", &files.tenancy, fp::read_tenancy)?);
        platforms.extend(read_fp_file(
            "--exact-user-content",
            &files.exact_user_content,
            read_exact_user_content,
        )?);
    }
    check_danger_lists(&built, &suffixes_read, &platforms)?;
    let stalkerware = stalkerware_lines(
        &built,
        &taken_out,
        &stalkerware_files,
        excluded_certificates,
    )?;
    if let Some(prev) = &previous {
        check_previous(
            prev,
            &a.generated_at,
            &built,
            &withheld,
            &permission_held,
            a.min_ratio,
        )?;
    }

    let mut manifest = manifest_at(&a.generated_at);
    manifest.withheld = withheld;
    manifest.incomplete = incomplete;
    let mut reports = Vec::with_capacity(built.len());
    let mut files = Vec::with_capacity(built.len());
    if let Some(dir) = &a.dump_entries {
        std::fs::create_dir_all(dir)
            .map_err(|e| input(format!("cannot create {}: {e}", dir.display())))?;
        for b in &built {
            if let Some(text) = &b.dump {
                let dest = dir.join(format!("{}.txt", kind_name(b.entry.kind)));
                crate::write_atomic(&dest.to_string_lossy(), text.as_bytes()).map_err(input)?;
            }
        }
    }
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
        holds: hold_lines,
        stalkerware,
        popularity: fp_run.popularity,
        retirada,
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
        // ` filtered=<k>` (a suricata-et source, plan 5c Task 12) is read and checked.
        let prev = parse_previous_sources(
            "source a entries=1 skipped=0\nsource et entries=2 skipped=1 filtered=30\nsource spy entries=2 skipped=1 not_reviewed=5\n",
        )
        .unwrap();
        assert_eq!(prev.get("et"), Some(&2));
        for bad in [
            "source et entries=2 skipped=1 filtered=x\n",
            "source et entries=2 skipped=1 kept=3\n",
            "source et entries=2 skipped=1 not_reviewed=x\n",
            "source et entries=2 skipped=1 filtered=3 not_reviewed=1\n",
            "source et entries=2 skipped=1 filtered=3 extra\n",
        ] {
            assert!(parse_previous_sources(bad).is_err(), "{bad}");
        }
        assert!(
            parse_previous_sources("source a entries=1 skipped=0\nsource a entries=2 skipped=0\n")
                .is_err()
        );
    }

    /// The lines the next build reads back: any that is malformed or repeated is an error, never a
    /// source without a count or a list without its last whole day.
    #[test]
    fn previous_build_lines_are_read_strictly() {
        let good = "source a entries=3 skipped=0\nheld b\nheld-baseline b entries=60\nheld c\n\
                    kind_withheld ads held=b entries=0 floor=1\nwhole ads entries=9\n\
                    whole hashes entries=9 only=a:3,b:0\nwhole futuro entries=1\n\
                    whole hosting entries=4 from=a,b\n\
                    whole trackers entries=4 from=a,b joined=b\n\
                    whole malware entries=9 only=a:3,b:9 joined=b\n";
        fuzz_parsers(good.as_bytes());
        let p = parse_previous_build(good).unwrap();
        assert_eq!(
            ["a", "b", "c", "d"].map(|id| p.baseline(id)),
            [Some(3), Some(60), None, None]
        );
        assert_eq!(p.whole.len(), 5);
        assert_eq!(
            p.whole[&ListKind::Hosting].line(ListKind::Hosting),
            "whole hosting entries=4 from=a,b"
        );
        assert_eq!(
            p.whole[&ListKind::Hashes].line(ListKind::Hashes),
            "whole hashes entries=9 only=a:3,b:0"
        );
        // A count read while it was held is not the one it is compared with.
        let grown = parse_previous_build(
            "source a entries=400 skipped=0\nheld a\nheld-baseline a entries=40\n",
        );
        assert_eq!(grown.unwrap().baseline("a"), Some(40));
        for bad in [
            "held A",
            "held b\nheld b",
            "held-baseline b",
            "held-baseline b entries=-1",
            "held-baseline b entries=1 x",
            "held-baseline b entries=1\nheld-baseline b entries=1",
            "whole hashes",
            "whole hashes entries=0",
            "whole hashes entries=9 only=",
            "whole hashes entries=9 only=a",
            "whole hashes entries=9 only=a:10",
            "whole hashes entries=9 only=a:1,a:1",
            "whole hashes entries=9 only=A:1",
            "whole hashes entries=9 x",
            "whole hashes entries=9 from=",
            "whole hashes entries=9 from=a:1",
            "whole hashes entries=9 from=a,a",
            "whole hashes entries=9 only=a:1 from=a",
            "whole hashes entries=9 joined=a",
            "whole hashes entries=9 only=a:1 joined=",
            "whole hashes entries=9 only=a:1 joined=b",
            "whole hashes entries=9 only=a:1 joined=a,a",
            "whole hosting entries=9 from=a joined=b",
            "whole hosting entries=9 joined=a from=a",
            "whole hashes entries=9\nwhole hashes entries=9",
        ] {
            assert!(parse_previous_build(bad).is_err(), "{bad}");
        }
    }

    fn compiled(kind: ListKind, entries: &[(&str, MatchKind)]) -> Built {
        let input = KindInput {
            domains: entries.iter().map(|(n, k)| ((*n).into(), *k)).collect(),
            ..KindInput::default()
        };
        finish(
            kind,
            input,
            &HashSet::new(),
            &HashSet::new(),
            None,
            None,
            false,
        )
        .unwrap()
        .unwrap()
    }

    /// The rules that keep a watched-over app out run before this one: here the list is made by hand.
    #[test]
    fn excluded_app_inside_the_finished_list_stops_everything() {
        let (kept, taken) = ([1; 32], [2; 32]);
        let input = KindInput {
            hashes: vec![kept],
            pairs: vec![taken],
            ..KindInput::default()
        };
        let none = HashSet::new();
        let check = |lists: &[Built], taken_out: &HashSet<Sha256>| {
            stalkerware_lines(lists, taken_out, &HashSet::from([kept]), 0)
        };
        let list = finish(
            ListKind::Stalkerware,
            input,
            &HashSet::new(),
            &HashSet::new(),
            None,
            None,
            false,
        )
        .unwrap()
        .unwrap();
        let lists = [list];
        assert!(check(&lists, &none).is_ok());
        assert!(check(&lists, &HashSet::from([[3; 32]])).is_ok());
        let err = check(&lists, &HashSet::from([taken, [3; 32]])).unwrap_err();
        assert!(matches!(err, BuildError::Safety(_)));
        assert!(
            err.message()
                .starts_with("stalkerware_excluded_app: 1 values"),
            "{}",
            err.message()
        );
    }

    fn compiled_psl() -> Built {
        let dat = "// ===BEGIN ICANN DOMAINS===\ntest\n*.comodin\n!propio.comodin\n// ===END ICANN DOMAINS===\n\
                   // ===BEGIN PRIVATE DOMAINS===\nsufijo.test\n*.zona.test\n!libre.zona.test\n\
                   // ===END PRIVATE DOMAINS===\n";
        let input = KindInput {
            psl: Some(kps1_from_psl_dat(dat).unwrap()),
            ..KindInput::default()
        };
        finish(
            ListKind::Psl,
            input,
            &HashSet::new(),
            &HashSet::new(),
            None,
            None,
            false,
        )
        .unwrap()
        .unwrap()
    }

    /// The compiled lists are asked directly: no rule of the control runs here.
    #[test]
    fn compiled_danger_list_with_a_shared_name_fails_with_counts_only() {
        let names = |n: &[&str]| -> HashSet<String> { n.iter().map(|s| (*s).to_owned()).collect() };
        let read = names(&["cliente.zona.test", "otro.comodin"]);
        let platforms = names(&["plataforma.test"]);
        for danger in [ListKind::Phishing, ListKind::Malware] {
            for shared in [
                "test",
                "sufijo.test",
                "comodin",
                "otro.comodin",
                "cliente.zona.test",
                "plataforma.test",
            ] {
                for how in [MatchKind::Exact, MatchKind::Suffix] {
                    let built = [
                        compiled(danger, &[("malo.test", MatchKind::Suffix), (shared, how)]),
                        compiled_psl(),
                    ];
                    let e = check_danger_lists(&built, &read, &platforms).unwrap_err();
                    assert_eq!(e.exit_code(), 2);
                    let want = format!("danger list: {} 1; nothing", kind_name(danger));
                    assert!(e.message().contains(&want), "{shared}: {}", e.message());
                    assert!(!e.message().contains(shared), "{}", e.message());
                }
            }
        }
        // Names under a suffix, an exception, and other kinds of list are no fault.
        let clean = [
            ("malo.test", MatchKind::Suffix),
            ("malo.sufijo.test", MatchKind::Exact),
            ("malo.plataforma.test", MatchKind::Suffix),
            ("propio.comodin", MatchKind::Exact),
            ("libre.zona.test", MatchKind::Suffix),
        ];
        let built = [
            compiled(ListKind::Phishing, &clean),
            compiled(ListKind::Hosting, &[("plataforma.test", MatchKind::Suffix)]),
            compiled_psl(),
        ];
        assert!(check_danger_lists(&built, &read, &platforms).is_ok());
        // No public suffix list to ask with: closed.
        let alone = [compiled(ListKind::Malware, &clean)];
        assert!(check_danger_lists(&alone, &read, &platforms).is_err());
    }

    /// The engine would block the shared name by its pair with `www.`.
    #[test]
    fn compiled_danger_list_with_the_www_pair_of_a_shared_name_fails() {
        let names = |n: &[&str]| -> HashSet<String> { n.iter().map(|s| (*s).to_owned()).collect() };
        let read = names(&["www.zona.test"]);
        let platforms = names(&["plataforma.test", "www.casa.test"]);
        let check = |name: &str, how| {
            let built = [compiled(ListKind::Phishing, &[(name, how)]), compiled_psl()];
            check_danger_lists(&built, &read, &platforms)
        };
        for how in [MatchKind::Exact, MatchKind::Suffix] {
            for pair in [
                "www.sufijo.test",
                "zona.test",
                "www.plataforma.test",
                "casa.test",
            ] {
                let e = check(pair, how).unwrap_err();
                assert!(e.message().contains("danger list: phishing 1; nothing"));
                assert!(!e.message().contains(pair), "{}", e.message());
            }
            for clean in ["mail.sufijo.test", "www.www.sufijo.test", "www.test"] {
                assert!(check(clean, how).is_ok(), "{clean}");
            }
        }
    }

    #[test]
    fn never_block_takes_out_the_www_pair_only_in_the_danger_kinds() {
        let entries = [
            "nunca.test",
            "www.nunca.test",
            "otra.test",
            "www.otra.test",
            "mail.otra.test",
        ];
        let entries = entries.map(|n| (n.to_owned(), MatchKind::Exact)).to_vec();
        let protected: HashSet<String> = ["nunca.test", "www.otra.test"].map(str::to_owned).into();
        let kept = |kind| {
            let (kept, removed) = apply_never_block(kind, entries.clone(), &protected);
            let mut kept: Vec<String> = kept.into_iter().map(|(n, _)| n).collect();
            kept.sort_unstable();
            (kept, removed)
        };
        for kind in [ListKind::Phishing, ListKind::Malware] {
            assert_eq!(kept(kind), (vec!["mail.otra.test".to_owned()], 4));
        }
        for kind in [ListKind::Ads, ListKind::Trackers] {
            let want = ["mail.otra.test", "otra.test", "www.nunca.test"];
            assert_eq!(kept(kind), (want.map(str::to_owned).to_vec(), 2));
        }
    }

    #[test]
    fn suffixes_of_a_wildcard_are_taken_from_the_danger_sources() {
        let entry = |n: &str| (n.to_owned(), MatchKind::Exact);
        let source = |names: &[&str]| KindInput {
            foreign: vec![("f".into(), names.iter().map(|n| entry(n)).collect())],
            ..KindInput::default()
        };
        let psl = KindInput {
            psl: Some(compiled_psl().bytes),
            ..KindInput::default()
        };
        let inputs = HashMap::from([
            (ListKind::Psl, psl),
            (
                ListKind::Malware,
                source(&[
                    "cliente.zona.test",
                    "libre.zona.test",
                    "propio.comodin",
                    "a.b.comodin",
                    // The rule `*.zona.test` makes its pair, `www.zona.test`, a suffix.
                    "zona.test",
                ]),
            ),
            (ListKind::Phishing, source(&["otro.comodin", "malo.test"])),
            (ListKind::Ads, source(&["tercero.comodin"])),
        ]);
        let want: HashSet<String> = ["cliente.zona.test", "www.zona.test", "otro.comodin"]
            .map(str::to_owned)
            .into();
        assert_eq!(suffixes_in_danger_sources(&inputs), want);
    }

    /// Plan 5c Task 12: the new formats are read and fit only their kinds; a source in
    /// `echap-websites` or `suricata-et` is never subtracted from another (only hosts, domains and
    /// adblock are), and `json-array` (ScamSniffer, out of the V1) has no reader.
    #[test]
    fn new_source_formats_fit_their_kinds() {
        let src = |id: &str, kind: &str, format: &str, extra: &str| {
            format!(
                r#"{{"id":"{id}","kind":"{kind}","format":"{format}","url":"https://lists.example/{id}","archive":null,"auth":null,"max_bytes":1024,"name":"N","license":"MIT","legal":"docs/legal/fuentes-de-datos.md#{id}"{extra}}}"#
            )
        };
        let file = |list: &[String]| format!(r#"{{"version":1,"sources":[{}]}}"#, list.join(","));
        let ok = file(&[
            src("w", "trackers", "echap-websites", r#","exclude":["d"]"#),
            src("e", "ads", "suricata-et", ""),
            src("h", "hashes", "hashes-text", ""),
            src("d", "exclude", "domains", ""),
        ]);
        let parsed = parse_sources(ok.as_bytes()).unwrap();
        let formats: Vec<SourceFormat> = parsed.sources.iter().map(|s| s.format).collect();
        assert_eq!(
            formats[..3],
            [
                SourceFormat::EchapWebsites,
                SourceFormat::SuricataEt,
                SourceFormat::HashesText
            ]
        );
        fuzz_parsers(ok.as_bytes());
        assert_eq!(parsed.sources[1].max_entry_age_days, None);
        for days in [1, 546] {
            let one = file(&[src(
                "e",
                "ads",
                "suricata-et",
                &format!(r#","max_entry_age_days":{days}"#),
            )]);
            let parsed = parse_sources(one.as_bytes()).unwrap();
            assert_eq!(parsed.sources[0].max_entry_age_days, Some(days));
        }
        for (bad, why) in [
            (file(&[src("h", "ads", "hashes-text", "")]), "hashes"),
            (file(&[src("w", "hashes", "echap-websites", "")]), "hashes"),
            (file(&[src("e", "psl", "suricata-et", "")]), "psl"),
            (file(&[src("e", "exclude", "suricata-et", "")]), "exclude"),
            (
                file(&[
                    src("a", "ads", "domains", r#","exclude":["e"]"#),
                    src("e", "ads", "suricata-et", ""),
                ]),
                "echap-websites or suricata-et",
            ),
            (
                file(&[
                    src("a", "ads", "domains", r#","exclude":["w"]"#),
                    src("w", "trackers", "echap-websites", ""),
                ]),
                "echap-websites or suricata-et",
            ),
            (
                file(&[src("j", "phishing", "json-array", "")]),
                "unknown format",
            ),
            // max_entry_age_days only in suricata-et, and only up to 546 days.
            (
                file(&[src("d", "ads", "domains", r#","max_entry_age_days":30"#)]),
                "only suricata-et",
            ),
            (
                file(&[src(
                    "h",
                    "hashes",
                    "hashes-text",
                    r#","max_entry_age_days":30"#,
                )]),
                "only suricata-et",
            ),
            (
                file(&[src(
                    "e",
                    "ads",
                    "suricata-et",
                    r#","max_entry_age_days":547"#,
                )]),
                "from 1 to 546",
            ),
            (
                file(&[src("e", "ads", "suricata-et", r#","max_entry_age_days":0"#)]),
                "from 1 to 546",
            ),
            (
                file(&[src(
                    "e",
                    "ads",
                    "suricata-et",
                    r#","max_entry_age_days":30.5"#,
                )]),
                "from 1 to 546",
            ),
        ] {
            let err = parse_sources(bad.as_bytes()).unwrap_err();
            assert!(err.contains(why), "{bad}: {err}");
        }
    }

    /// The committed seeds of the `build_sources` fuzz target parse, the caution kinds and the
    /// `psl` format among them (plan 5c Task 11), the formats of Task 12 and the popularity
    /// source (Task FP-2 Step 6).
    #[test]
    fn fuzz_seeds_parse() {
        let dir = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../fuzz/seeds/build_sources"
        );
        let mut kinds = HashSet::new();
        let mut formats = Vec::new();
        let mut texts = Vec::new();
        for entry in std::fs::read_dir(dir).unwrap_or_else(|e| panic!("{dir}: {e}")) {
            let path = entry.expect("entry").path();
            let bytes = std::fs::read(&path).expect("read");
            fuzz_parsers(&bytes);
            // The text seeds of the readers (review of Task 12, m-4) are not sources.json.
            if path.extension().and_then(|e| e.to_str()) != Some("json") {
                texts.push(String::from_utf8(bytes).expect("UTF-8 seed"));
                continue;
            }
            let file = parse_sources(&bytes).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
            kinds.extend(file.sources.iter().map(|s| s.role));
            formats.extend(file.sources.iter().map(|s| s.format));
        }
        // Each reader has a seed that reaches its entries.
        // The counts and the report of the previous publication, with a held source.
        assert!(texts.iter().any(|t| {
            parse_previous_counts(t.as_bytes()).is_some_and(|c| c.len() == 2)
                && parse_previous_retirada(t.as_bytes()).is_some_and(|r| r.relisted > 0)
        }));
        assert!(texts.iter().any(|t| {
            parse_previous_build(t).is_ok_and(|p| {
                p.held_baselines.len() == 1
                    && p.whole.values().any(|w| w.only.is_some())
                    && p.whole.values().any(|w| w.from.is_some())
                    && p.whole.values().any(|w| w.sources().is_none())
            })
        }));
        assert!(texts.iter().any(|t| {
            let r = formats::parse_suricata_et(t, "2026-12-20", None);
            r.report.domains.len() >= 2 && r.filtered > 0
        }));
        assert!(
            texts
                .iter()
                .any(|t| formats::parse_echap_websites(t).domains.len() >= 2)
        );
        assert!(
            texts
                .iter()
                .any(|t| formats::parse_hashes_text(t).0.len() >= 2)
        );
        // And the formats of plan 5c Task 12.
        for format in [
            SourceFormat::EchapWebsites,
            SourceFormat::SuricataEt,
            SourceFormat::HashesText,
        ] {
            assert!(formats.contains(&format), "no seed with {format:?}");
        }
        for kind in [
            ListKind::Shorteners,
            ListKind::Hosting,
            ListKind::Psl,
            ListKind::Stalkerware,
        ] {
            assert!(
                kinds.contains(&Role::Publish(kind)),
                "no seed with {kind:?}"
            );
        }
        // And the popularity list's source (plan 5c Task FP-2 Step 6).
        assert!(kinds.contains(&Role::Popularity), "no seed with popularity");
        assert!(
            formats.contains(&SourceFormat::CruxCsv),
            "no seed with crux-csv"
        );
    }

    /// The shared fixtures of sources.json (`fixtures/json/sources/`): the build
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
