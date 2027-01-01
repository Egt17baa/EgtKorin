// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
//! The analyzer's reply: what the isolated process (`:analyzer`) sends back
//! to the app, and its validation in the app's process (spec 5b §5.1, «El
//! resultado es no fiable»; `docs/formats.md`, «Respuesta del analizador»).
//!
//! The analyzer encodes its result with [`encode_app_reply`] or
//! [`encode_file_reply`] (at most 256 KiB: what does not fit is shortened
//! or dropped and `result_limit` says so). The app never
//! trusts those bytes: [`parse_reply`] checks them against a strict schema
//! (exact fields, the expected kind, both versions, bounded lists of known
//! values, no repeats) before anything reads them, and a reply that does not
//! validate counts as «No se pudo analizar». The size is checked first, from
//! the length alone ([`check_reply_len`]), so the JNI layer can refuse an
//! oversized array before copying it.

use std::borrow::Cow;
use std::collections::BTreeSet;
use std::fmt;

use serde::de::{self, Deserializer, SeqAccess, Visitor};
use serde::{Deserialize, Serialize};

use super::app::{AppTrackers, ScanIssue};
use super::file::{FileAnalysis, FileFormat, FileIssue};

/// Version of the reply's shape and of the AIDL contract of the isolated
/// process. A reply with another `v` is refused.
pub const PROTOCOL_VERSION: u32 = 1;
/// Version of the analyzer's rules and limits: raised with every change that
/// can alter a result, so the app re-analyses what an older analyzer saw. A
/// reply with another `analyzer` is refused. This is the only copy: the app
/// reads it through `nativeAnalyzerVersion`.
///
/// 2 (Plan 5b Task 29, Rust audit I2): a file reply over 256 KiB shortens
/// paths and keeps likely-executable entries before dropping any.
///
/// 3 (Plan 5b final wave, engine audit F1–F4 and minors): unreadable AXML
/// attributes, nested hash-only formats, overlong DEX descriptors, local
/// headers outside a parsed ZIP and unread name parts leave the result
/// partial; PDF header within 1024 bytes and `#xx` name escapes are read.
/// Engine review fix round 1, before 3 shipped: a component permission
/// that is not a plain string, and every container recognised but not
/// opened, leave the result partial too. Fix round 2: components take the
/// application's permission, short magics are checked with their headers
/// and more containers and images are recognised. Fix round 3: any
/// permission an application or component may carry counts for every
/// service and receiver (worst case), binary cpio with a long first name
/// is partial on both paths, and boot image and StuffIt 5 headers are
/// checked. Fix round 4: a manifest whose chunk layout is not the canonical
/// one is truncated, and the old Qualcomm boot image layout is recognised.
/// Fix round 5: so is one with a string not in aapt2's exact form or a
/// node naming a missing string, and then (or with an odd layout) its
/// launcher is unknown. A stray ZIP local header in
/// other data counts only when its name and the record after its data
/// confirm it, within a search budget that pays for every read.
///
/// 4: the engine's rules are unchanged.
/// The app no longer gives «Sin coincidencias» to a read of 0 bytes
/// (`read_empty`), and the complete size-0 rows stored under 3 must be
/// read again.
///
/// 5: disk images (MBR, GPT, FAT, exFAT, NTFS, LUKS, XFS, APFS, HFS+) are
/// only hashed (`hash_only_format`); under 4 they were complete.
///
/// 6: pictures, video, sound and fonts have a format of their own, and only
/// their hash is compared. A file over 256 MiB is analysed, in pages. A GZIP
/// of another method than deflate is no GZIP. An archive is opened only if
/// its directory fits in memory, with those of the ones around it.
pub const ANALYZER_VERSION: u32 = 6;
/// Largest reply accepted, in bytes.
pub const MAX_REPLY_BYTES: usize = 256 * 1024;
/// Most tracker ids in an app reply.
pub const MAX_TRACKERS: usize = 256;
/// Longest tracker id, in bytes (`[a-z0-9-]{1,64}`).
pub const MAX_TRACKER_ID_BYTES: usize = 64;
/// Most issue codes in an app reply.
pub const MAX_APP_ISSUES: usize = 16;
/// Most issue codes in a file reply.
pub const MAX_FILE_ISSUES: usize = 32;
/// Most findings in a file reply (`scan::file` keeps at most 1000).
pub const MAX_FILE_FINDINGS: usize = 1000;
/// Most entries in a file reply (`scan::file` reads at most 10 000).
pub const MAX_FILE_ENTRIES: usize = 10_000;
/// Longest internal path of a finding or an entry, in bytes (the walk's
/// own cap on a full path).
pub const MAX_REPLY_PATH_BYTES: usize = 4096;
/// Most permissions of an APK in a file reply (the AXML parser keeps at
/// most 1024).
pub const MAX_PERMISSIONS: usize = 1024;
/// Longest permission name in a file reply, in bytes.
pub const MAX_PERMISSION_BYTES: usize = 256;
/// Longest package name in a file reply, in bytes.
pub const MAX_PACKAGE_BYTES: usize = 256;
/// Largest `dex_bytes` of an app reply: the 512 MiB DEX budget of one app,
/// plus the one probe byte the tracker step may read past it.
pub const MAX_REPLY_DEX_BYTES: u64 = 512 * 1024 * 1024 + 1;
/// Longest detail of a JSON error kept in [`ReplyError::Json`] (it may
/// quote the reply).
const MAX_DETAIL_CHARS: usize = 200;

/// Every issue code an analyzer reply about a file may carry, in the order
/// of the table «Códigos de `issues`» in `docs/formats.md` (the rows whose
/// origin is the analyzer; a Rust test compares the two): the codes of
/// `scan::file` ([`FileIssue`](super::FileIssue)) and `result_limit`, which
/// the reply's encoder adds when it shortens or leaves out (Plan 5b Task 11). The
/// `probe_*` codes of the debug-only test hook are not here [S16].
pub const ISSUE_CODES: &[&str] = &[
    "structure_too_large",
    "hash_only_format",
    "depth",
    "entries",
    "total",
    "entry_size",
    "ratio",
    "directory",
    "zip64_locator",
    "unicode_path",
    "duplicate_names",
    "name_too_long",
    "dex_invalid",
    "dex_too_large",
    "manifest",
    "launcher_unknown",
    "unreadable",
    "time_limit",
    "findings_cap",
    "result_limit",
];

/// Every finding code of a file reply ([`FindingCode`](super::FindingCode)),
/// in the order of the table «Códigos de hallazgos» in `docs/formats.md`.
pub const FINDING_CODES: &[&str] = &[
    "office_macro",
    "embedded_apk",
    "embedded_executable",
    "pdf_javascript",
    "double_extension",
    "misleading_name",
];

/// What a reply answers: the tracker step of an app, or the analysis of one
/// file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(remote = "Self", rename_all = "lowercase")]
pub enum ReplyKind {
    App,
    File,
}

impl ReplyKind {
    /// The `kind` of the reply, as the app names it (`app`, `file`).
    pub fn code(self) -> &'static str {
        match self {
            ReplyKind::App => "app",
            ReplyKind::File => "file",
        }
    }

    /// The kind named `code`, if any.
    pub fn from_code(code: &str) -> Option<ReplyKind> {
        [ReplyKind::App, ReplyKind::File]
            .into_iter()
            .find(|k| k.code() == code)
    }
}

/// A validated reply to the tracker step of an app.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppReply {
    /// Tracker ids, each `[a-z0-9-]{1,64}`, without repeats.
    pub trackers: Vec<String>,
    /// `ScanIssue` codes, without repeats.
    pub issues: Vec<String>,
    /// Uncompressed DEX bytes read, probe bytes included.
    pub dex_bytes: u64,
}

/// A finding of a file reply: a code of [`FINDING_CODES`] and the internal
/// path (`""`: the file itself).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
pub struct ReplyFinding {
    pub code: String,
    pub path: String,
}

/// An entry of a file reply: its internal path and the SHA-256 of its
/// bytes (64 lowercase hex characters).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
pub struct ReplyEntry {
    pub path: String,
    pub sha256: String,
}

/// The facts of a top-level APK in a file reply ([`ApkFacts`](super::ApkFacts)).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ReplyApk {
    /// At most [`MAX_PACKAGE_BYTES`].
    pub package: Option<String>,
    /// Each 1 to [`MAX_PERMISSION_BYTES`] bytes, without repeats.
    pub permissions: Vec<String>,
    pub accessibility_service: bool,
    pub notification_listener: bool,
    pub device_admin: bool,
    /// `None` is unknown, never "not hidden".
    pub launcher: Option<bool>,
    /// Tracker ids, `[a-z0-9-]{1,64}`, without repeats.
    pub trackers: Vec<String>,
}

/// A validated reply to the analysis of one file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileReply {
    /// A [`FileFormat`] code.
    pub format: String,
    pub findings: Vec<ReplyFinding>,
    pub entries: Vec<ReplyEntry>,
    pub apk: Option<ReplyApk>,
    /// Codes of [`ISSUE_CODES`] (and, with `test-hooks`, the `probe_*`
    /// codes), without repeats: empty means the analysis is complete.
    pub issues: Vec<String>,
}

/// A validated reply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reply {
    App(AppReply),
    File(FileReply),
}

impl Reply {
    /// The reply as canonical JSON: the same fields, in the same order, as
    /// the analyzer writes them (`docs/formats.md`).
    pub fn to_json(&self) -> String {
        match self {
            Reply::App(r) => app_json(&r.trackers, &r.issues, r.dex_bytes),
            Reply::File(r) => file_json(r),
        }
    }
}

/// Why a reply was refused. The text is what `nativeParseAnalysis` throws.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ReplyError {
    #[error("reply too large")]
    TooLarge,
    #[error("invalid reply JSON: {0}")]
    Json(String),
    #[error("unsupported protocol version")]
    Protocol,
    #[error("analyzer version mismatch")]
    Analyzer,
    #[error("wrong reply kind")]
    WrongKind,
    #[error("invalid tracker id")]
    TrackerId,
    #[error("duplicate tracker")]
    DuplicateTracker,
    #[error("unknown issue code")]
    UnknownIssue,
    #[error("duplicate issue")]
    DuplicateIssue,
    #[error("dex_bytes out of range")]
    DexBytes,
    #[error("unknown file format")]
    UnknownFormat,
    #[error("unknown finding code")]
    UnknownFinding,
    #[error("path too long")]
    PathTooLong,
    #[error("invalid entry hash")]
    EntryHash,
    #[error("package too long")]
    PackageTooLong,
    #[error("invalid permission")]
    Permission,
    #[error("duplicate permission")]
    DuplicatePermission,
    /// Fields of a file reply that disagree: `apk` facts without the `apk`
    /// format or the reverse, an unknown `launcher` without the issue that
    /// says why (`launcher_unknown` or `manifest`), or a format told only by
    /// its first bytes without `hash_only_format`.
    #[error("inconsistent reply")]
    Inconsistent,
    /// What a page is asked to go on from, or says to go on from, is not
    /// what `scan::pages` writes.
    #[error("invalid cursor")]
    Cursor,
}

/// The size gate of a reply, usable before its bytes are copied.
///
/// # Errors
///
/// [`ReplyError::TooLarge`] over [`MAX_REPLY_BYTES`].
pub fn check_reply_len(len: usize) -> Result<(), ReplyError> {
    if len > MAX_REPLY_BYTES {
        return Err(ReplyError::TooLarge);
    }
    Ok(())
}

/// The reply of the tracker step (`nativeAnalyzeAppFds`): compact JSON
/// `{"v":1,"kind":"app","analyzer":6,"trackers":[…],"issues":[…],"dex_bytes":n}`.
pub fn encode_app_reply(t: &AppTrackers) -> Vec<u8> {
    let issues: Vec<&str> = t.issues.iter().map(|i| i.code()).collect();
    app_json(&t.trackers, &issues, t.dex_bytes_read).into_bytes()
}

fn app_json(trackers: &[impl AsRef<str>], issues: &[impl AsRef<str>], dex_bytes: u64) -> String {
    #[derive(Serialize)]
    struct Out<'a> {
        v: u32,
        kind: ReplyKind,
        analyzer: u32,
        trackers: Vec<&'a str>,
        issues: Vec<&'a str>,
        dex_bytes: u64,
    }
    let out = Out {
        v: PROTOCOL_VERSION,
        kind: ReplyKind::App,
        analyzer: ANALYZER_VERSION,
        trackers: trackers.iter().map(AsRef::as_ref).collect(),
        issues: issues.iter().map(AsRef::as_ref).collect(),
        dex_bytes,
    };
    // Strings, integers and a unit enum: serialising them cannot fail.
    serde_json::to_string(&out).unwrap_or_default()
}

/// A file reply as it is written, field by field.
#[derive(Serialize)]
struct FileOut<'a> {
    v: u32,
    kind: ReplyKind,
    analyzer: u32,
    format: &'a str,
    findings: &'a [ReplyFinding],
    entries: &'a [ReplyEntry],
    apk: Option<&'a ReplyApk>,
    issues: &'a [String],
}

impl<'a> FileOut<'a> {
    fn of(r: &'a FileReply) -> FileOut<'a> {
        FileOut {
            v: PROTOCOL_VERSION,
            kind: ReplyKind::File,
            analyzer: ANALYZER_VERSION,
            format: &r.format,
            findings: &r.findings,
            entries: &r.entries,
            apk: r.apk.as_ref(),
            issues: &r.issues,
        }
    }
}

fn file_json(r: &FileReply) -> String {
    // Strings, booleans, integers and a unit enum: serialising cannot fail.
    serde_json::to_string(&FileOut::of(r)).unwrap_or_default()
}

/// Bytes `value` takes as compact JSON, counted without building it.
pub(super) fn json_len(value: &impl Serialize) -> usize {
    struct Count(usize);
    impl std::io::Write for Count {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0 += buf.len();
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut c = Count(0);
    // Writing to a counter cannot fail; a failure would count as too large.
    match serde_json::to_writer(&mut c, value) {
        Ok(()) => c.0,
        Err(_) => usize::MAX,
    }
}

/// The issue the encoder adds when it leaves something out.
const RESULT_LIMIT: &str = "result_limit";

/// The reply of the analysis of one file (`nativeAnalyzeFileFd`): compact
/// JSON `{"v":1,"kind":"file","analyzer":6,"format":…,"findings":[…],
/// "entries":[…],"apk":…,"issues":[…]}`, never over [`MAX_REPLY_BYTES`],
/// always one that [`parse_reply`] accepts.
///
/// What the reply's limits refuse is shortened or left out and
/// `result_limit` is added to `issues` (the result is then partial, never
/// complete):
/// - a finding or entry path over [`MAX_REPLY_PATH_BYTES`] is shortened
///   (see below); findings past [`MAX_FILE_FINDINGS`] and entries past
///   [`MAX_FILE_ENTRIES`] are left out;
/// - a package over [`MAX_PACKAGE_BYTES`] (sent as `null`), a permission
///   that is empty or over [`MAX_PERMISSION_BYTES`] (repeats are dropped
///   silently), a tracker id that is not `[a-z0-9-]{1,64}`.
///
/// If the reply is over 256 KiB (Rust audit I2: the analyzer never sees
/// the hash list, so the entry the app would match must not be the one
/// left out):
/// 1. the entries are ordered: those with a finding first, then those
///    whose bytes are ELF, PE, DEX or ZIP ([`FileAnalysis::executable`]),
///    then the rest, each group in its order; an entry whose hash an
///    earlier one already has is left out (its hash is in the reply);
/// 2. paths of findings and entries are shortened, all to the same length,
///    the longest that fits: a shortened path is at most `…` and the path's
///    last bytes (the entry's own name); it may be only `…`, never empty;
/// 3. if even the shortest paths do not fit, these are left out, each from
///    the end, until it fits: APK permissions not named
///    `android.permission.*` (the risk score reads only those); entries
///    that are neither flagged nor executable; findings past the first (a
///    file with findings still has one); the other permissions; and last
///    the flagged and executable entries. Meanwhile finding paths are 32
///    bytes (`…` and the last 32) and entry paths stay at their shortest
///    (nothing reads them), so as many hashes as possible are kept; if
///    room is left for every path at 32 bytes or more, all get it.
///
/// A reply carries at most about 2 900 distinct hashes: past that some are
/// not sent, and `result_limit` says the result is partial.
pub fn encode_file_reply(a: &FileAnalysis) -> Vec<u8> {
    let (mut r, limited, executable) = FileReply::from_analysis(a);
    if limited {
        r.mark_limited();
    }
    if !r.fits() {
        r.mark_limited();
        r.fit(&executable);
    }
    file_json(&r).into_bytes()
}

/// What a shortened path starts with.
pub(super) const ELLIPSIS: &str = "…";
/// Bytes of each finding path kept (after [`ELLIPSIS`]) when a reply that
/// does not fit even with the shortest paths leaves something out: the
/// user sees finding paths, so they keep a readable name. Entry paths stay
/// at their shortest then (nothing reads them; review I-1): every byte goes
/// to hashes, about 2 900 of them.
const DROP_PATH_BYTES: usize = 32;

/// `path` in at most `max` bytes plus [`ELLIPSIS`]: unchanged if it is
/// that short, else `…` and its last bytes (at most `max`, cut on a
/// character boundary). Never longer than `path`, never empty if `path`
/// is not.
pub(super) fn shorten(path: &str, max: usize) -> Cow<'_, str> {
    if path.len() <= max.saturating_add(ELLIPSIS.len()) {
        return Cow::Borrowed(path);
    }
    let mut start = path.len() - max;
    while !path.is_char_boundary(start) {
        start += 1;
    }
    Cow::Owned(format!("{ELLIPSIS}{}", &path[start..]))
}

/// A list of a reply that [`FileReply::keep`] shortens.
type ListOf<T> = fn(&mut FileReply) -> Option<&mut Vec<T>>;

fn findings_of(r: &mut FileReply) -> Option<&mut Vec<ReplyFinding>> {
    Some(&mut r.findings)
}

fn entries_of(r: &mut FileReply) -> Option<&mut Vec<ReplyEntry>> {
    Some(&mut r.entries)
}

fn permissions_of(r: &mut FileReply) -> Option<&mut Vec<String>> {
    r.apk.as_mut().map(|a| &mut a.permissions)
}

impl FileReply {
    /// The reply of `a`, whether a reply limit left something out, and
    /// for each entry of the reply whether its bytes look executable.
    pub(super) fn from_analysis(a: &FileAnalysis) -> (FileReply, bool, Vec<bool>) {
        let mut limited = false;
        let fitted = |path: &str, limited: &mut bool| {
            let p = shorten(path, MAX_REPLY_PATH_BYTES - ELLIPSIS.len());
            *limited |= matches!(p, Cow::Owned(_));
            p.into_owned()
        };
        let mut findings = Vec::with_capacity(a.findings.len().min(MAX_FILE_FINDINGS));
        for f in &a.findings {
            if findings.len() == MAX_FILE_FINDINGS {
                limited = true;
                break;
            }
            findings.push(ReplyFinding {
                code: f.code.code().to_string(),
                path: fitted(&f.path, &mut limited),
            });
        }
        let mut entries = Vec::with_capacity(a.entries.len().min(MAX_FILE_ENTRIES));
        let mut executable = Vec::with_capacity(entries.capacity());
        for (i, (path, sha)) in a.entries.iter().enumerate() {
            if entries.len() == MAX_FILE_ENTRIES {
                limited = true;
                break;
            }
            entries.push(ReplyEntry {
                path: fitted(path, &mut limited),
                sha256: hex::encode(sha),
            });
            executable.push(a.executable.get(i).copied().unwrap_or(false));
        }
        let apk = a.apk.as_ref().map(|f| {
            let package = f.package.clone().filter(|p| p.len() <= MAX_PACKAGE_BYTES);
            limited |= package.is_none() && f.package.is_some();
            let mut seen = BTreeSet::new();
            let mut permissions = Vec::new();
            for p in &f.permissions {
                if p.is_empty()
                    || p.len() > MAX_PERMISSION_BYTES
                    || permissions.len() == MAX_PERMISSIONS
                {
                    limited = true;
                } else if seen.insert(p.as_str()) {
                    permissions.push(p.clone());
                }
            }
            let mut seen = BTreeSet::new();
            let mut trackers = Vec::new();
            for t in &f.trackers {
                if !is_tracker_id(t) || trackers.len() == MAX_TRACKERS {
                    limited = true;
                } else if seen.insert(t.as_str()) {
                    trackers.push(t.clone());
                }
            }
            ReplyApk {
                package,
                permissions,
                accessibility_service: f.accessibility_service,
                notification_listener: f.notification_listener,
                device_admin: f.device_admin,
                launcher: f.launcher,
                trackers,
            }
        });
        let mut issues: Vec<String> = Vec::new();
        for i in &a.issues {
            if issues.contains(i) {
                continue;
            }
            // One place is kept for `result_limit`.
            if issues.len() == MAX_FILE_ISSUES - 1 {
                limited = true;
            } else {
                issues.push(i.clone());
            }
        }
        let r = FileReply {
            format: a.format.code().to_string(),
            findings,
            entries,
            apk,
            issues,
        };
        (r, limited, executable)
    }

    /// Whether the reply fits in [`MAX_REPLY_BYTES`].
    fn fits(&self) -> bool {
        json_len(&FileOut::of(self)) <= MAX_REPLY_BYTES
    }

    /// Adds `result_limit` once (there is always room: the issues were cut
    /// one short of their cap).
    pub(super) fn mark_limited(&mut self) {
        if !self.issues.iter().any(|i| i == RESULT_LIMIT) {
            self.issues.push(RESULT_LIMIT.to_string());
        }
    }

    /// Shortens and leaves out what does not fit in [`MAX_REPLY_BYTES`], in
    /// the order of [`encode_file_reply`]. `executable` goes with the
    /// entries, index by index.
    fn fit(&mut self, executable: &[bool]) {
        let ranked = self.rank_entries(executable);
        if self.fits() {
            return;
        }
        let findings = std::mem::take(&mut self.findings);
        let entries = std::mem::take(&mut self.entries);
        if let Some(max) = self.longest_paths(&findings, &entries, 0) {
            self.set_paths(&findings, max, &entries, max);
            return;
        }
        // Even the shortest paths do not fit, so something is left out:
        // findings keep a readable name ([`DROP_PATH_BYTES`]), entries the
        // shortest path, so that as many hashes as possible are kept.
        self.set_paths(&findings, DROP_PATH_BYTES, &entries, 0);
        let platform = match self.apk.as_mut() {
            Some(apk) => {
                apk.permissions.sort_by_key(|p| !is_platform_permission(p));
                apk.permissions
                    .iter()
                    .filter(|p| is_platform_permission(p))
                    .count()
            }
            None => 0,
        };
        let fits = self.keep(permissions_of, platform)
            || self.keep(entries_of, ranked)
            || self.keep(findings_of, 1)
            || self.keep(permissions_of, 0)
            || self.keep(entries_of, 0);
        if fits {
            // What was kept is a prefix of each list: if there is room for
            // every path at the findings' length or longer, give it to all.
            let (nf, ne) = (self.findings.len(), self.entries.len());
            let (findings, entries) = (&findings[..nf], &entries[..ne]);
            match self.longest_paths(findings, entries, DROP_PATH_BYTES) {
                Some(max) => self.set_paths(findings, max, entries, max),
                None => self.set_paths(findings, DROP_PATH_BYTES, entries, 0),
            }
        }
        if !self.fits() {
            // Unreachable: a finding of at most 4 KiB, a package and 256
            // tracker ids are under 40 KiB. Never send more than the cap.
            self.findings.truncate(1);
            self.apk = None;
            self.keep(entries_of, 0);
        }
    }

    /// Orders the entries as step 1 of [`encode_file_reply`] says, sends a
    /// repeated hash once, and returns how many are flagged or executable
    /// (they come first).
    fn rank_entries(&mut self, executable: &[bool]) -> usize {
        let flagged: BTreeSet<&str> = self.findings.iter().map(|f| f.path.as_str()).collect();
        let mut ranked: Vec<(u8, ReplyEntry)> = std::mem::take(&mut self.entries)
            .into_iter()
            .enumerate()
            .map(|(i, e)| {
                let rank = if flagged.contains(e.path.as_str()) {
                    0
                } else if executable.get(i).copied().unwrap_or(false) {
                    1
                } else {
                    2
                };
                (rank, e)
            })
            .collect();
        ranked.sort_by_key(|(rank, _)| *rank);
        let mut seen = BTreeSet::new();
        let mut first = 0;
        for (rank, e) in ranked {
            if seen.insert(e.sha256.clone()) {
                first += usize::from(rank < 2);
                self.entries.push(e);
            }
        }
        first
    }

    /// The longest length, `min` or more, to which the paths of `findings`
    /// and `entries` can be shortened (see [`shorten`]) for the reply with
    /// them as its lists to fit; `None` if not even `min`. Leaves the
    /// reply's findings and entries empty.
    fn longest_paths(
        &mut self,
        findings: &[ReplyFinding],
        entries: &[ReplyEntry],
        min: usize,
    ) -> Option<usize> {
        self.findings.clear();
        self.entries.clear();
        let base = json_len(&FileOut::of(self));
        // Each item's length without its path, and its path.
        let items: Vec<(usize, &str)> = findings
            .iter()
            .map(|f| {
                (
                    json_len(f).saturating_sub(json_len(&f.path)),
                    f.path.as_str(),
                )
            })
            .chain(entries.iter().map(|e| {
                (
                    json_len(e).saturating_sub(json_len(&e.path)),
                    e.path.as_str(),
                )
            }))
            .collect();
        let commas = findings.len().saturating_sub(1) + entries.len().saturating_sub(1);
        let fits_at = |max: usize| {
            let mut total = base.saturating_add(commas);
            for (rest, path) in &items {
                total = total
                    .saturating_add(*rest)
                    .saturating_add(json_len(&shorten(path, max)));
                if total > MAX_REPLY_BYTES {
                    return false;
                }
            }
            true
        };
        if !fits_at(min) {
            return None;
        }
        // `best` fits; search the longest that does (the length grows with
        // `max`, give or take a cut character; every `best` kept was
        // measured to fit).
        let mut best = min;
        let mut hi = MAX_REPLY_PATH_BYTES;
        while best < hi {
            let mid = best + (hi - best).div_ceil(2);
            if fits_at(mid) {
                best = mid;
            } else {
                hi = mid - 1;
            }
        }
        Some(best)
    }

    /// Puts `findings` and `entries` back as the reply's lists, their paths
    /// shortened to `finding_max` and `entry_max` (see [`shorten`]).
    fn set_paths(
        &mut self,
        findings: &[ReplyFinding],
        finding_max: usize,
        entries: &[ReplyEntry],
        entry_max: usize,
    ) {
        self.findings = findings
            .iter()
            .map(|f| ReplyFinding {
                code: f.code.clone(),
                path: shorten(&f.path, finding_max).into_owned(),
            })
            .collect();
        self.entries = entries
            .iter()
            .map(|e| ReplyEntry {
                path: shorten(&e.path, entry_max).into_owned(),
                sha256: e.sha256.clone(),
            })
            .collect();
    }

    /// Keeps the first `min` items of a list and, after them, as many of
    /// the others as fit; `true` if the reply then fits (no list: whether
    /// it already fits).
    fn keep<T: Serialize>(&mut self, list: ListOf<T>, min: usize) -> bool {
        let Some(items) = list(self) else {
            return self.fits();
        };
        let mut head = std::mem::take(items);
        let tail = head.split_off(min.min(head.len()));
        let kept = head.len();
        if let Some(items) = list(self) {
            *items = head;
        }
        let Some(n) = fitting(
            json_len(&FileOut::of(self)),
            kept,
            tail.iter().map(json_len),
        ) else {
            return false;
        };
        if let Some(items) = list(self) {
            items.extend(tail.into_iter().take(n));
        }
        true
    }
}

/// How many of the items whose JSON lengths are `costs` fit, in order, at
/// the end of a list of `kept` items of a reply whose length with only
/// those is `base`; `None` if the reply does not fit even so.
fn fitting(base: usize, kept: usize, costs: impl Iterator<Item = usize>) -> Option<usize> {
    if base > MAX_REPLY_BYTES {
        return None;
    }
    let mut total = base;
    let mut n = 0;
    for c in costs {
        let add = c.saturating_add(usize::from(kept + n > 0));
        if total.saturating_add(add) > MAX_REPLY_BYTES {
            break;
        }
        total += add;
        n += 1;
    }
    Some(n)
}

/// A permission of the platform (`android.permission.*`, short), the only
/// kind the app's risk score reads.
pub(super) fn is_platform_permission(p: &str) -> bool {
    p.starts_with("android.permission.") && p.len() <= 64
}

/// Validates a reply of the `expected` kind.
///
/// # Errors
///
/// In this order: [`ReplyError::TooLarge`] (from the length alone);
/// [`ReplyError::Json`] for anything the schema refuses (not JSON, a missing,
/// repeated or unknown field of its kind, checked only when the reply says it
/// is of the `expected` kind, a wrong type, a list over its cap:
/// 256 trackers, 16 issues of an app and 32 of a file, 1000 findings,
/// 10 000 entries, 1024 permissions); [`ReplyError::Protocol`],
/// [`ReplyError::Analyzer`], [`ReplyError::WrongKind`]; then, for an app
/// reply, [`ReplyError::TrackerId`], [`ReplyError::DuplicateTracker`],
/// [`ReplyError::UnknownIssue`], [`ReplyError::DuplicateIssue`] and
/// [`ReplyError::DexBytes`]; for a file reply,
/// [`ReplyError::UnknownFormat`], [`ReplyError::UnknownFinding`] and
/// [`ReplyError::PathTooLong`] (findings), [`ReplyError::PathTooLong`] and
/// [`ReplyError::EntryHash`] (entries), [`ReplyError::PackageTooLong`],
/// [`ReplyError::Permission`], [`ReplyError::DuplicatePermission`],
/// [`ReplyError::TrackerId`], [`ReplyError::DuplicateTracker`] (APK),
/// [`ReplyError::UnknownIssue`], [`ReplyError::DuplicateIssue`], and last
/// [`ReplyError::Inconsistent`].
pub fn parse_reply(bytes: &[u8], expected: ReplyKind) -> Result<Reply, ReplyError> {
    check_reply_len(bytes.len())?;
    let mut raw: RawReply =
        serde_json::from_slice(bytes).map_err(|e| json_error(&e.to_string()))?;
    // The fields are judged by the kind the reply declares, and only for
    // the kind expected: a reply of the other kind is `wrong reply kind`.
    let shape = if raw.kind == expected {
        Some(raw.shape()?)
    } else {
        None
    };
    if raw.v != PROTOCOL_VERSION {
        return Err(ReplyError::Protocol);
    }
    if raw.analyzer != ANALYZER_VERSION {
        return Err(ReplyError::Analyzer);
    }
    let Some(shape) = shape else {
        return Err(ReplyError::WrongKind);
    };
    match shape {
        Shape::App {
            trackers,
            dex_bytes,
        } => {
            check_trackers(&trackers)?;
            let mut seen = BTreeSet::new();
            for code in &raw.issues.0 {
                let issue = ScanIssue::from_code(code).ok_or(ReplyError::UnknownIssue)?;
                if !seen.insert(issue.code()) {
                    return Err(ReplyError::DuplicateIssue);
                }
            }
            if dex_bytes > MAX_REPLY_DEX_BYTES {
                return Err(ReplyError::DexBytes);
            }
            Ok(Reply::App(AppReply {
                trackers,
                issues: raw.issues.0,
                dex_bytes,
            }))
        }
        Shape::File {
            format,
            findings,
            entries,
            apk,
        } => {
            if !FileFormat::ALL.iter().any(|f| f.code() == format) {
                return Err(ReplyError::UnknownFormat);
            }
            check_lists(&findings, &entries)?;
            let apk = apk.map(RawApk::check).transpose()?;
            let mut seen = BTreeSet::new();
            for code in &raw.issues.0 {
                if !is_file_issue(code) {
                    return Err(ReplyError::UnknownIssue);
                }
                if !seen.insert(code.as_str()) {
                    return Err(ReplyError::DuplicateIssue);
                }
            }
            check_consistent(&format, apk.as_ref(), &seen)?;
            Ok(Reply::File(FileReply {
                format,
                findings,
                entries,
                apk,
                issues: raw.issues.0,
            }))
        }
    }
}

/// The codes, paths and hashes of the lists of a file reply.
pub(super) fn check_lists(
    findings: &[ReplyFinding],
    entries: &[ReplyEntry],
) -> Result<(), ReplyError> {
    for f in findings {
        if !FINDING_CODES.contains(&f.code.as_str()) {
            return Err(ReplyError::UnknownFinding);
        }
        if f.path.len() > MAX_REPLY_PATH_BYTES {
            return Err(ReplyError::PathTooLong);
        }
    }
    for e in entries {
        if e.path.len() > MAX_REPLY_PATH_BYTES {
            return Err(ReplyError::PathTooLong);
        }
        if !is_lower_sha256(&e.sha256) {
            return Err(ReplyError::EntryHash);
        }
    }
    Ok(())
}

/// The fields of a file reply agree (Task 11 review I1 and m1): `apk` facts
/// come with the `apk` format and only with it, and an unknown `launcher`
/// comes with the issue that says why, so a reply that carries an unknown
/// fact is never a complete result, even from a lying analyzer. Nor is one
/// whose format was told only by its first bytes (`scan::media`): it says
/// `hash_only_format`.
pub(super) fn check_consistent(
    format: &str,
    apk: Option<&ReplyApk>,
    issues: &BTreeSet<&str>,
) -> Result<(), ReplyError> {
    if apk.is_some() != (format == FileFormat::Apk.code()) {
        return Err(ReplyError::Inconsistent);
    }
    let explained = issues.contains(FileIssue::LauncherUnknown.code())
        || issues.contains(FileIssue::Manifest.code());
    if apk.is_some_and(|a| a.launcher.is_none()) && !explained {
        return Err(ReplyError::Inconsistent);
    }
    let media = FileFormat::ALL
        .iter()
        .any(|f| f.is_media() && f.code() == format);
    if media && !issues.contains(FileIssue::HashOnlyFormat.code()) {
        return Err(ReplyError::Inconsistent);
    }
    Ok(())
}

pub(super) fn json_error(detail: &str) -> ReplyError {
    ReplyError::Json(detail.chars().take(MAX_DETAIL_CHARS).collect())
}

/// Each id `[a-z0-9-]{1,64}`, without repeats.
fn check_trackers(trackers: &[String]) -> Result<(), ReplyError> {
    let mut seen = BTreeSet::new();
    for id in trackers {
        if !is_tracker_id(id) {
            return Err(ReplyError::TrackerId);
        }
        if !seen.insert(id.as_str()) {
            return Err(ReplyError::DuplicateTracker);
        }
    }
    Ok(())
}

/// A code a file reply may carry: one of [`ISSUE_CODES`], or, only with the
/// `test-hooks` feature, a `probe_*` code of the test hook.
pub(super) fn is_file_issue(code: &str) -> bool {
    ISSUE_CODES.contains(&code) || is_probe_code(code)
}

#[cfg(feature = "test-hooks")]
fn is_probe_code(code: &str) -> bool {
    matches!(
        code,
        "probe_files_denied"
            | "probe_files_open"
            | "probe_quarantine_denied"
            | "probe_quarantine_open"
            | "probe_net_denied"
            | "probe_net_open"
    )
}

#[cfg(not(feature = "test-hooks"))]
fn is_probe_code(_code: &str) -> bool {
    false
}

/// 64 lowercase hex characters.
pub(super) fn is_lower_sha256(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// `[a-z0-9-]{1,64}`, the tracker ids of `trackers.json`.
fn is_tracker_id(id: &str) -> bool {
    (1..=MAX_TRACKER_ID_BYTES).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// The reply as the schema reads it: the fields of both kinds, each list
/// stopping at its cap while it is read. Unknown and repeated fields are
/// errors (`serde` refuses a repeated field of a struct); which fields a
/// kind must have, and may not have, is checked by [`RawReply::shape`].
#[derive(Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
struct RawReply {
    v: u32,
    kind: ReplyKind,
    analyzer: u32,
    issues: Bounded<String, MAX_FILE_ISSUES>,
    /// The fields of one kind: `None` only when absent; `null` is not a value of any of them, so
    /// a `null` field of the other kind is an error, not taken for absent.
    #[serde(default, deserialize_with = "present")]
    trackers: Option<Bounded<String, MAX_TRACKERS>>,
    #[serde(default, deserialize_with = "present")]
    dex_bytes: Option<u64>,
    #[serde(default, deserialize_with = "present")]
    format: Option<String>,
    #[serde(default, deserialize_with = "present")]
    findings: Option<Bounded<ReplyFinding, MAX_FILE_FINDINGS>>,
    #[serde(default, deserialize_with = "present")]
    entries: Option<Bounded<ReplyEntry, MAX_FILE_ENTRIES>>,
    /// `None`: absent; `Some(None)`: `null`.
    #[serde(default, deserialize_with = "present")]
    apk: Option<Option<RawApk>>,
}

/// The fields of one kind of reply.
enum Shape {
    App {
        trackers: Vec<String>,
        dex_bytes: u64,
    },
    File {
        format: String,
        findings: Vec<ReplyFinding>,
        entries: Vec<ReplyEntry>,
        apk: Option<RawApk>,
    },
}

impl RawReply {
    /// The fields of its own kind, all of them and no other: a field of the
    /// other kind is unknown, a missing one is missing (both
    /// [`ReplyError::Json`], as `serde` words them).
    fn shape(&mut self) -> Result<Shape, ReplyError> {
        fn missing(name: &str) -> ReplyError {
            json_error(&format!("missing field `{name}`"))
        }
        fn unknown(name: &str) -> ReplyError {
            json_error(&format!("unknown field `{name}`"))
        }
        match self.kind {
            ReplyKind::App => {
                for (name, there) in [
                    ("format", self.format.is_some()),
                    ("findings", self.findings.is_some()),
                    ("entries", self.entries.is_some()),
                    ("apk", self.apk.is_some()),
                ] {
                    if there {
                        return Err(unknown(name));
                    }
                }
                let trackers = self.trackers.take().ok_or_else(|| missing("trackers"))?;
                let dex_bytes = self.dex_bytes.ok_or_else(|| missing("dex_bytes"))?;
                if self.issues.0.len() > MAX_APP_ISSUES {
                    return Err(json_error(&format!("more than {MAX_APP_ISSUES} elements")));
                }
                Ok(Shape::App {
                    trackers: trackers.0,
                    dex_bytes,
                })
            }
            ReplyKind::File => {
                for (name, there) in [
                    ("trackers", self.trackers.is_some()),
                    ("dex_bytes", self.dex_bytes.is_some()),
                ] {
                    if there {
                        return Err(unknown(name));
                    }
                }
                let format = self.format.take().ok_or_else(|| missing("format"))?;
                let findings = self.findings.take().ok_or_else(|| missing("findings"))?;
                let entries = self.entries.take().ok_or_else(|| missing("entries"))?;
                let apk = self.apk.take().ok_or_else(|| missing("apk"))?;
                Ok(Shape::File {
                    format,
                    findings: findings.0,
                    entries: entries.0,
                    apk,
                })
            }
        }
    }
}

/// A field that is there, `null` or not.
pub(super) fn present<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    d: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(d).map(Some)
}

/// The `apk` object as the schema reads it.
#[derive(Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
pub(super) struct RawApk {
    /// Required, and may be `null`.
    #[serde(deserialize_with = "present")]
    package: Option<Option<String>>,
    permissions: Bounded<String, MAX_PERMISSIONS>,
    accessibility_service: bool,
    notification_listener: bool,
    device_admin: bool,
    /// Required, and may be `null`.
    #[serde(deserialize_with = "present")]
    launcher: Option<Option<bool>>,
    trackers: Bounded<String, MAX_TRACKERS>,
}

// Objects and plain strings only: not the array of field values, nor the `{"app":null}` variant,
// that a derive also accepts (strict_json).
crate::strict_json!(name ReplyKind);
crate::strict_json!(serialize ReplyKind);
crate::strict_json!(object ReplyFinding);
crate::strict_json!(serialize ReplyFinding);
crate::strict_json!(object ReplyEntry);
crate::strict_json!(serialize ReplyEntry);
crate::strict_json!(object RawReply);
crate::strict_json!(object RawApk);

impl RawApk {
    pub(super) fn check(self) -> Result<ReplyApk, ReplyError> {
        let package = self.package.flatten();
        if package
            .as_ref()
            .is_some_and(|p| p.len() > MAX_PACKAGE_BYTES)
        {
            return Err(ReplyError::PackageTooLong);
        }
        let mut seen = BTreeSet::new();
        for p in &self.permissions.0 {
            if p.is_empty() || p.len() > MAX_PERMISSION_BYTES {
                return Err(ReplyError::Permission);
            }
            if !seen.insert(p.as_str()) {
                return Err(ReplyError::DuplicatePermission);
            }
        }
        check_trackers(&self.trackers.0)?;
        Ok(ReplyApk {
            package,
            permissions: self.permissions.0,
            accessibility_service: self.accessibility_service,
            notification_listener: self.notification_listener,
            device_admin: self.device_admin,
            launcher: self.launcher.flatten(),
            trackers: self.trackers.0,
        })
    }
}

/// A list of at most `MAX` elements: the element past the cap is an error
/// as soon as it is read, so a hostile reply cannot grow the list.
pub(super) struct Bounded<T, const MAX: usize>(pub(super) Vec<T>);

impl<'de, T: Deserialize<'de>, const MAX: usize> Deserialize<'de> for Bounded<T, MAX> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V<T, const MAX: usize>(std::marker::PhantomData<T>);
        impl<'de, T: Deserialize<'de>, const MAX: usize> Visitor<'de> for V<T, MAX> {
            type Value = Bounded<T, MAX>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "a list of at most {MAX} elements")
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut out = Vec::new();
                while let Some(item) = seq.next_element::<T>()? {
                    if out.len() == MAX {
                        return Err(de::Error::custom(format!("more than {MAX} elements")));
                    }
                    out.push(item);
                }
                Ok(Bounded(out))
            }
        }
        d.deserialize_seq(V::<T, MAX>(std::marker::PhantomData))
    }
}
