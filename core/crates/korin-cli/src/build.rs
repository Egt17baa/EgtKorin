// SPDX-License-Identifier: Apache-2.0
//! `korin lists build`: turns downloaded blocklist sources into the published
//! artefacts (one `KFL2`/`KHS1` file per list kind plus `manifest.json`).
//!
//! Everything is computed in memory and checked before anything is written:
//! a failed safety check (empty list, shrinkage, rollback, missing kind)
//! leaves the output directory untouched. The rules are specified in
//! `docs/formats.md`, section «Compilación de listas».

use korin_core::filter::{DomainSet, MatchKind};
use korin_core::hashset::{HashSet256, Sha256, parse_hash_lines, sha256_reader};
use korin_core::lists::{ListFormat, parse_list};
use korin_core::manifest::{ListEntry, ListKind, Manifest, SourceInfo, validate_manifest_json};
use serde_json::{Map, Value};
use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::path::{Path, PathBuf};

/// Name, licence and URL prefix of `EgtKorin`'s own lists (`<own>/<kind>.txt`).
const OWN_NAME: &str = "EgtKorin";
const OWN_LICENSE: &str = "Apache-2.0";
const OWN_URL_PREFIX: &str = "https://github.com/Egt17baa/EgtKorin/blob/main/data/lists/";
const LEGAL_PREFIX: &str = "docs/legal/fuentes-de-datos.md#";
const DEFAULT_MIN_RATIO: f64 = 0.5;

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
    /// Size of the published file.
    pub bytes: usize,
}

impl std::fmt::Display for ListReport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} entries={} skipped={} removed_never_block={} bytes={}",
            self.id, self.entries, self.skipped, self.removed_never_block, self.bytes
        )
    }
}

/// Parsed command line.
struct BuildArgs {
    sources: PathBuf,
    downloads: PathBuf,
    own: PathBuf,
    never_block: PathBuf,
    out: PathBuf,
    generated_at: String,
    previous: Option<PathBuf>,
    min_ratio: f64,
}

fn parse_args(args: &[String]) -> Result<BuildArgs, BuildError> {
    const NAMES: [&str; 8] = [
        "--sources",
        "--downloads",
        "--own",
        "--never-block",
        "--out",
        "--generated-at",
        "--previous",
        "--min-ratio",
    ];
    let mut vals: [Option<&str>; 8] = [None; 8];
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        let i = NAMES
            .iter()
            .position(|n| n == arg)
            .ok_or_else(|| usage(format!("unexpected argument: {arg}")))?;
        // A value that looks like an option means the real value is missing.
        let v = it
            .next()
            .filter(|v| !v.starts_with("--"))
            .ok_or_else(|| usage(format!("{arg} needs a value")))?;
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
    let min_ratio = match vals[7] {
        None => DEFAULT_MIN_RATIO,
        Some(v) => match v.parse::<f64>() {
            Ok(r) if (0.0..=1.0).contains(&r) => r,
            _ => return Err(usage(format!("invalid --min-ratio {v:?}: expected 0..=1"))),
        },
    };
    Ok(BuildArgs {
        sources: req(0)?.into(),
        downloads: req(1)?.into(),
        own: req(2)?.into(),
        never_block: req(3)?.into(),
        out: req(4)?.into(),
        generated_at,
        previous: vals[6].map(PathBuf::from),
        min_ratio,
    })
}

fn manifest_at(generated_at: &str) -> Manifest {
    Manifest {
        format: 1,
        generated_at: generated_at.to_owned(),
        lists: Vec::new(),
    }
}

// ---------------------------------------------------------------------------
// sources.json
// ---------------------------------------------------------------------------

/// Kinds in their fixed manifest order.
const KINDS: [ListKind; 5] = [
    ListKind::Ads,
    ListKind::Trackers,
    ListKind::Phishing,
    ListKind::Malware,
    ListKind::Hashes,
];

/// The `kind` string of `sources.json` and the manifest (`id` = kind).
fn kind_name(kind: ListKind) -> &'static str {
    match kind {
        ListKind::Ads => "ads",
        ListKind::Trackers => "trackers",
        ListKind::Phishing => "phishing",
        ListKind::Malware => "malware",
        ListKind::Hashes => "hashes",
    }
}

fn parse_kind(s: &str) -> Option<ListKind> {
    KINDS.into_iter().find(|k| kind_name(*k) == s)
}

/// Format of a source file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SourceFormat {
    Domains(ListFormat),
    Hashes,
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
    kind: ListKind,
    format: SourceFormat,
    url: String,
    max_bytes: u64,
    name: String,
    license: String,
}

const SOURCE_FIELDS: [&str; 11] = [
    "id",
    "kind",
    "format",
    "url",
    "archive",
    "members",
    "auth",
    "max_bytes",
    "name",
    "license",
    "legal",
];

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
    let doc: Value = serde_json::from_slice(bytes).map_err(|e| format!("invalid JSON: {e}"))?;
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
    Ok(SourcesFile { sources })
}

fn parse_source(v: &Value, index: usize) -> Result<SourceSpec, String> {
    let what = format!("source #{index}");
    let obj = v.as_object().ok_or(format!("{what}: must be an object"))?;
    check_fields(obj, &SOURCE_FIELDS, &["members"], &what)?;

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
    let kind = parse_kind(kind_s).ok_or(format!("{what}: unknown kind {kind_s:?}"))?;
    let format = match non_empty_str(obj, "format", &what)? {
        "hosts" => SourceFormat::Domains(ListFormat::Hosts),
        "domains" => SourceFormat::Domains(ListFormat::Domains),
        "adblock" => SourceFormat::Domains(ListFormat::Adblock),
        "hashes" => SourceFormat::Hashes,
        other => return Err(format!("{what}: unknown format {other:?}")),
    };
    if (kind == ListKind::Hashes) != (format == SourceFormat::Hashes) {
        return Err(format!(
            "{what}: kind \"hashes\" requires format \"hashes\" and vice versa"
        ));
    }

    let url = non_empty_str(obj, "url", &what)?;
    if !valid_https_url(url) {
        return Err(format!(
            "{what}: url must be https://<host>[...] without userinfo, spaces or control characters"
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

    Ok(SourceSpec {
        id: id.to_owned(),
        kind,
        format,
        url: url.to_owned(),
        max_bytes,
        name: name.to_owned(),
        license: license.to_owned(),
    })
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
    Ok(report.domains.into_iter().map(|(d, _)| d).collect())
}

/// Accumulated input of one list kind.
#[derive(Default)]
struct KindInput {
    domains: Vec<(String, MatchKind)>,
    hashes: Vec<Sha256>,
    skipped: usize,
    sources: Vec<SourceInfo>,
}

fn collect_inputs(
    sources: &SourcesFile,
    downloads: &Path,
    own: &Path,
) -> Result<HashMap<ListKind, KindInput>, BuildError> {
    let mut by_kind: HashMap<ListKind, KindInput> = HashMap::new();
    for s in &sources.sources {
        let text = read_text(&downloads.join(&s.id), s.max_bytes)?;
        let acc = by_kind.entry(s.kind).or_default();
        // A downloaded source with no valid entry is broken upstream (format
        // change, error page, truncation): never publish without it silently.
        let valid = match s.format {
            SourceFormat::Domains(f) => {
                let r = parse_list(&text, f);
                acc.skipped += r.skipped;
                let n = r.domains.len();
                acc.domains.extend(r.domains);
                n
            }
            SourceFormat::Hashes => {
                let (h, skipped) = parse_hash_lines(&text);
                acc.skipped += skipped;
                let n = h.len();
                acc.hashes.extend(h);
                n
            }
        };
        if valid == 0 {
            return Err(BuildError::Safety(format!(
                "source {} has no valid entries: refusing to publish without it",
                s.id
            )));
        }
        acc.sources.push(SourceInfo {
            name: s.name.clone(),
            url: s.url.clone(),
            license: s.license.clone(),
        });
    }
    if !own.is_dir() {
        return Err(input(format!("--own {} is not a directory", own.display())));
    }
    for kind in KINDS.into_iter().filter(|k| *k != ListKind::Hashes) {
        let file = format!("{}.txt", kind_name(kind));
        let path = own.join(&file);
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
    Ok(by_kind)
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
) -> Result<Built, BuildError> {
    let (bytes, entries, skipped, removed, ext) = if kind == ListKind::Hashes {
        let unique: HashSet<Sha256> = input.hashes.into_iter().collect();
        let set = HashSet256::build(unique.iter().copied());
        // The set drops the empty-file SHA-256; report it as skipped.
        let dropped = unique.len() - set.len();
        let bytes = set
            .to_bytes()
            .map_err(|e| input_err(kind, &e.to_string()))?;
        (bytes, set.len(), input.skipped + dropped, 0, "khs")
    } else {
        let (kept, removed) = apply_never_block(input.domains, protected);
        let set = DomainSet::build(kept).map_err(|e| input_err(kind, &e.to_string()))?;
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

fn input_err(kind: ListKind, e: &str) -> BuildError {
    input(format!("cannot build list {}: {e}", kind_name(kind)))
}

/// Anti-rollback, missing-kind and shrinkage checks against the previously
/// published manifest.
fn check_previous(
    path: &Path,
    generated_at: &str,
    built: &[Built],
    min_ratio: f64,
) -> Result<(), BuildError> {
    let bytes = read_capped(path, LOCAL_MAX_BYTES)?;
    let prev =
        validate_manifest_json(&bytes).map_err(|e| input(format!("{}: {e}", path.display())))?;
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
pub fn run(args: &[String]) -> Result<Vec<ListReport>, BuildError> {
    let a = parse_args(args)?;
    check_out_dir(&a.out)?;
    let sources = parse_sources(&read_capped(&a.sources, LOCAL_MAX_BYTES)?)
        .map_err(|e| input(format!("{}: {e}", a.sources.display())))?;
    let protected = read_never_block(&a.never_block)?;
    let mut inputs = collect_inputs(&sources, &a.downloads, &a.own)?;

    let mut built = Vec::new();
    for kind in KINDS {
        if let Some(i) = inputs.remove(&kind) {
            built.push(finish(kind, i, &protected)?);
        }
    }
    if built.is_empty() {
        return Err(BuildError::Safety(
            "no list has any input: refusing to publish an empty manifest".into(),
        ));
    }
    if let Some(prev) = &a.previous {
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
    Ok(reports)
}
