// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
//! Bounded analysis of one file from a reader (spec 5b §5.3, §5.11): what
//! the isolated analyzer (`:analyzer`) runs on a descriptor the app opened.
//!
//! The file is never loaded whole: its first bytes tell its format; a PDF
//! is searched for JavaScript in blocks; a ZIP (also an APK or an Office
//! Open XML document, and a ZIP behind other data, found by its end record)
//! is walked with [`walk_zip_reader`] and the rules of `scan::rules` are
//! applied to every entry under **all** its names. The formats without a
//! reader of their own (RAR, 7z, gzip, tar, OLE2, and every other
//! container recognised but not opened, review I2, N4; the set of
//! recognised containers is not closed: see docs/formats.md) are only hashed, by the
//! app, at the top level and as entries (`hash_only_format` either way). A top-level APK also gives the facts of its manifest and the
//! trackers of its DEX files (the tracker step of `scan::app`).
//!
//! It never computes the hash of the whole file, never invents a hash (an
//! entry that was not read is not in [`FileAnalysis::entries`], and the
//! reason is in [`FileAnalysis::issues`]) and never panics. Every limit
//! hit, every read error and the deadline leave a stable issue code: an
//! analysis without issues is complete.

use std::collections::HashSet;
use std::io::{self, Read, Seek, SeekFrom};
use std::time::{Duration, Instant};

use super::app::{AppLimits, ScanIssue, file_trackers};
use super::archive::{
    Deadline, EntryNames, Limits, StreamLook, TopLevel, WalkIssue, reader_contains_local_header,
    reader_has_end_record, walk_zip_reader,
};
use super::axml::{ManifestInfo, parse_axml};
use super::names::has_direction_controls;
use super::rules::{
    ExecKind, MAX_FINDINGS, PdfSearch, ends_with_ci, exec_kind, has_double_extension,
    is_native_lib, is_pdf, is_pe, pdf_has_javascript,
};
use super::trackers::TrackerDb;
use crate::hashset::Sha256;

const MIB: u64 = 1024 * 1024;
/// Bytes read first to tell the format.
pub(crate) const HEAD_LEN: u64 = 4096;
/// Bytes of a PDF read between two deadline checks.
const PDF_BLOCK: u64 = 64 * 1024;
const ZIP_MAGIC: &[u8] = b"PK\x03\x04";
const EMPTY_ZIP_MAGIC: &[u8] = b"PK\x05\x06";

/// Limits of the analysis of one file (spec 5b §5.11).
#[derive(Debug, Clone)]
pub struct FileLimits {
    /// Largest file whose structure is analysed (256 MiB); a larger one is
    /// not read at all: `structure_too_large`.
    pub max_structure_bytes: u64,
    /// The ZIP walk: depth 3, 10 000 entries, 512 MiB uncompressed in
    /// total, 32 MiB per nested entry, ratio 100.
    pub walk: Limits,
    /// The top level of the ZIP walk: 64 MiB per entry, a 32 MiB directory
    /// found with at most 256 KiB of search.
    pub top: TopLevel,
    /// Largest DEX of a top-level APK (64 MiB).
    pub max_dex_bytes: u64,
    /// DEX bytes read per file (512 MiB).
    pub max_total_dex_bytes: u64,
    /// Longest analysis (60 s), on top of the caller's deadline.
    pub max_duration: Duration,
}

impl Default for FileLimits {
    fn default() -> Self {
        Self {
            max_structure_bytes: 256 * MIB,
            walk: Limits {
                max_depth: 3,
                max_entries: 10_000,
                max_total_uncompressed: 512 * MIB,
                max_entry_size: 32 * MIB,
                max_ratio: 100,
            },
            top: TopLevel {
                max_entry: 64 * MIB,
                max_directory_bytes: 32 * MIB,
                max_searched_directory_bytes: 256 * 1024,
            },
            max_dex_bytes: 64 * MIB,
            max_total_dex_bytes: 512 * MIB,
            max_duration: Duration::from_secs(60),
        }
    }
}

/// The format of a file, by its first bytes (a ZIP also by its end
/// record).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FileFormat {
    Zip,
    /// A ZIP with a top-level `AndroidManifest.xml`.
    Apk,
    /// A ZIP with a top-level `[Content_Types].xml`.
    OfficeOpenXml,
    Pdf,
    Elf,
    Pe,
    Rar,
    SevenZip,
    Gzip,
    Tar,
    /// OLE2 compound file (`.doc`, `.xls`, `.ppt`).
    Ole2,
    /// A picture, video, sound or font of the closed list of `scan::media`:
    /// told only of a file over the size that is read whole, whose insides
    /// are not looked at ([`FileIssue::HashOnlyFormat`]).
    Image,
    Video,
    Sound,
    Font,
    Other,
}

impl FileFormat {
    /// Every format, in declaration order.
    pub const ALL: [FileFormat; 16] = [
        FileFormat::Zip,
        FileFormat::Apk,
        FileFormat::OfficeOpenXml,
        FileFormat::Pdf,
        FileFormat::Elf,
        FileFormat::Pe,
        FileFormat::Rar,
        FileFormat::SevenZip,
        FileFormat::Gzip,
        FileFormat::Tar,
        FileFormat::Ole2,
        FileFormat::Image,
        FileFormat::Video,
        FileFormat::Sound,
        FileFormat::Font,
        FileFormat::Other,
    ];

    /// Stable code: the name in lowercase.
    pub fn code(self) -> &'static str {
        match self {
            FileFormat::Zip => "zip",
            FileFormat::Apk => "apk",
            FileFormat::OfficeOpenXml => "officeopenxml",
            FileFormat::Pdf => "pdf",
            FileFormat::Elf => "elf",
            FileFormat::Pe => "pe",
            FileFormat::Rar => "rar",
            FileFormat::SevenZip => "sevenzip",
            FileFormat::Gzip => "gzip",
            FileFormat::Tar => "tar",
            FileFormat::Ole2 => "ole2",
            FileFormat::Image => "image",
            FileFormat::Video => "video",
            FileFormat::Sound => "sound",
            FileFormat::Font => "font",
            FileFormat::Other => "other",
        }
    }
}

/// What a rule found.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FindingCode {
    /// `vbaProject.bin`: an Office document with macros.
    OfficeMacro,
    /// An APK (by name, or a nested ZIP with a manifest) inside a file
    /// that is not itself an APK.
    EmbeddedApk,
    /// An ELF, or a PE with a valid header, inside a container (in a
    /// top-level APK, not PE files nor `lib/<abi>/*.so`).
    EmbeddedExecutable,
    /// A PDF with `/JavaScript` or `/JS` in its bytes as they are.
    PdfJavaScript,
    /// An entry name with a misleading double extension.
    DoubleExtension,
    /// An entry name with a direction control (U+202A–U+202E,
    /// U+2066–U+2069).
    MisleadingName,
}

impl FindingCode {
    /// Every code, in declaration order.
    pub const ALL: [FindingCode; 6] = [
        FindingCode::OfficeMacro,
        FindingCode::EmbeddedApk,
        FindingCode::EmbeddedExecutable,
        FindingCode::PdfJavaScript,
        FindingCode::DoubleExtension,
        FindingCode::MisleadingName,
    ];

    /// Stable code (`docs/formats.md`, «Respuesta del analizador»).
    pub fn code(self) -> &'static str {
        match self {
            FindingCode::OfficeMacro => "office_macro",
            FindingCode::EmbeddedApk => "embedded_apk",
            FindingCode::EmbeddedExecutable => "embedded_executable",
            FindingCode::PdfJavaScript => "pdf_javascript",
            FindingCode::DoubleExtension => "double_extension",
            FindingCode::MisleadingName => "misleading_name",
        }
    }
}

/// Why an analysis is incomplete ([S15]: every cause has its code).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FileIssue {
    /// Larger than [`FileLimits::max_structure_bytes`]: nothing was read.
    StructureTooLarge,
    /// RAR, 7z, gzip, tar or OLE2, the file itself or an entry at any
    /// depth: only its hash counts, its contents were not read.
    HashOnlyFormat,
    Depth,
    Entries,
    Total,
    EntrySize,
    Ratio,
    Directory,
    Zip64Locator,
    UnicodePath,
    DuplicateNames,
    NameTooLong,
    DexInvalid,
    DexTooLarge,
    /// The manifest of a top-level APK is repeated, unreadable, truncated
    /// or names no package: its facts are unknown.
    Manifest,
    /// The manifest was read whole, but whether the app shows a launcher
    /// icon depends on what only the device resolves (a resource
    /// reference, a MIME group, a feature flag): `launcher` is unknown,
    /// not "not hidden" (review I9).
    LauncherUnknown,
    /// A read error, a file shorter than its size, a ZIP (or an entry)
    /// that cannot be read, or local headers that disagree with the
    /// directory.
    Unreadable,
    TimeLimit,
    /// More than 1000 findings: the rest were dropped.
    FindingsCap,
}

impl FileIssue {
    /// Every issue, in the order of `docs/formats.md`.
    pub const ALL: [FileIssue; 19] = [
        FileIssue::StructureTooLarge,
        FileIssue::HashOnlyFormat,
        FileIssue::Depth,
        FileIssue::Entries,
        FileIssue::Total,
        FileIssue::EntrySize,
        FileIssue::Ratio,
        FileIssue::Directory,
        FileIssue::Zip64Locator,
        FileIssue::UnicodePath,
        FileIssue::DuplicateNames,
        FileIssue::NameTooLong,
        FileIssue::DexInvalid,
        FileIssue::DexTooLarge,
        FileIssue::Manifest,
        FileIssue::LauncherUnknown,
        FileIssue::Unreadable,
        FileIssue::TimeLimit,
        FileIssue::FindingsCap,
    ];

    /// Stable code.
    pub fn code(self) -> &'static str {
        match self {
            FileIssue::StructureTooLarge => "structure_too_large",
            FileIssue::HashOnlyFormat => "hash_only_format",
            FileIssue::Depth => "depth",
            FileIssue::Entries => "entries",
            FileIssue::Total => "total",
            FileIssue::EntrySize => "entry_size",
            FileIssue::Ratio => "ratio",
            FileIssue::Directory => "directory",
            FileIssue::Zip64Locator => "zip64_locator",
            FileIssue::UnicodePath => "unicode_path",
            FileIssue::DuplicateNames => "duplicate_names",
            FileIssue::NameTooLong => "name_too_long",
            FileIssue::DexInvalid => "dex_invalid",
            FileIssue::DexTooLarge => "dex_too_large",
            FileIssue::Manifest => "manifest",
            FileIssue::LauncherUnknown => "launcher_unknown",
            FileIssue::Unreadable => "unreadable",
            FileIssue::TimeLimit => "time_limit",
            FileIssue::FindingsCap => "findings_cap",
        }
    }

    pub(super) fn of_walk(issue: WalkIssue) -> FileIssue {
        match issue {
            WalkIssue::Depth => FileIssue::Depth,
            WalkIssue::Entries => FileIssue::Entries,
            WalkIssue::Total => FileIssue::Total,
            WalkIssue::EntrySize => FileIssue::EntrySize,
            WalkIssue::Ratio => FileIssue::Ratio,
            WalkIssue::Directory => FileIssue::Directory,
            WalkIssue::Zip64Locator => FileIssue::Zip64Locator,
            WalkIssue::Unreadable => FileIssue::Unreadable,
            WalkIssue::TimeLimit => FileIssue::TimeLimit,
            WalkIssue::UnicodePath => FileIssue::UnicodePath,
            WalkIssue::Duplicates => FileIssue::DuplicateNames,
            WalkIssue::NameTooLong => FileIssue::NameTooLong,
        }
    }
}

/// A finding and where: the internal path (`a.zip!/b/c`), or `""` for the
/// file itself [N5].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct FileFinding {
    pub code: FindingCode,
    pub path: String,
}

/// The facts of a top-level APK.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ApkFacts {
    pub package: Option<String>,
    pub permissions: Vec<String>,
    pub accessibility_service: bool,
    pub notification_listener: bool,
    pub device_admin: bool,
    /// `None`: the manifest was not read whole.
    pub launcher: Option<bool>,
    /// Tracker ids found in its top-level DEX files, sorted.
    pub trackers: Vec<String>,
}

/// The result of [`analyze_file`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileAnalysis {
    pub format: FileFormat,
    /// In entry order; within an entry, in [`FindingCode`] order.
    pub findings: Vec<FileFinding>,
    /// Every entry read whole, with its internal path and the SHA-256 of
    /// its bytes. An entry that was not read is not here.
    pub entries: Vec<(String, Sha256)>,
    /// For each of [`entries`](Self::entries), in the same order: its bytes
    /// start like something that runs or installs (ELF, PE, DEX, or a ZIP,
    /// as an APK or a JAR is). The reply keeps these first when it does not
    /// fit (`encode_file_reply`). Missing or `false`: not known to be one.
    pub executable: Vec<bool>,
    /// The facts of a top-level APK.
    pub apk: Option<ApkFacts>,
    /// [`FileIssue`] codes, in first-seen order, without repeats: empty
    /// means the analysis is complete.
    pub issues: Vec<String>,
}

/// Analyses the first `size` bytes of `r` (what follows is never read; a
/// source shorter than `size` is `unreadable`) within `limits` and
/// `deadline` (and [`FileLimits::max_duration`]). See the module docs.
pub fn analyze_file<R: Read + Seek>(
    r: &mut R,
    size: u64,
    trackers: &TrackerDb,
    limits: &FileLimits,
    deadline: &dyn Deadline,
) -> FileAnalysis {
    let mut a = Analysis::new();
    if size > limits.max_structure_bytes {
        a.issue(FileIssue::StructureTooLarge);
        return a.finish();
    }
    let clock = Clocked {
        outer: deadline,
        until: Instant::now().checked_add(limits.max_duration),
    };
    let mut src = Window::new(r, size);
    a.run(&mut src, trackers, limits, &clock);
    a.finish()
}

/// The caller's deadline and [`FileLimits::max_duration`].
pub(super) struct Clocked<'a> {
    pub(super) outer: &'a dyn Deadline,
    pub(super) until: Option<Instant>,
}

impl Deadline for Clocked<'_> {
    fn expired(&self) -> bool {
        // The caller's deadline is always asked, so a counting one counts
        // every check.
        self.outer.expired() || self.until.is_some_and(|u| Instant::now() >= u)
    }
}

/// The first `len` bytes of `inner`: reads end there (a file that grows is
/// read as it was), `SeekFrom::End` is relative to it, and a source that
/// ends before it is an error (`UnexpectedEof`), never a short file.
pub(super) struct Window<'r, R: ?Sized> {
    inner: &'r mut R,
    pub(super) len: u64,
    pos: u64,
    /// `inner` is at `pos`.
    synced: bool,
}

impl<'r, R: ?Sized> Window<'r, R> {
    pub(super) fn new(inner: &'r mut R, len: u64) -> Self {
        Window {
            inner,
            len,
            pos: 0,
            synced: false,
        }
    }
}

impl<R: Read + Seek + ?Sized> Read for Window<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.pos >= self.len || buf.is_empty() {
            return Ok(0);
        }
        if !self.synced {
            self.inner.seek(SeekFrom::Start(self.pos))?;
            self.synced = true;
        }
        let want = usize::try_from(self.len - self.pos).map_or(buf.len(), |l| l.min(buf.len()));
        match self.inner.read(&mut buf[..want]) {
            Ok(0) => {
                self.synced = false;
                Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "source shorter than its size",
                ))
            }
            Ok(n) => {
                self.pos += n as u64;
                Ok(n)
            }
            Err(e) => {
                self.synced = false;
                Err(e)
            }
        }
    }
}

impl<R: Read + Seek + ?Sized> Seek for Window<'_, R> {
    fn seek(&mut self, to: SeekFrom) -> io::Result<u64> {
        let new = match to {
            SeekFrom::Start(n) => Some(n),
            SeekFrom::End(d) => self.len.checked_add_signed(d),
            SeekFrom::Current(d) => self.pos.checked_add_signed(d),
        }
        .ok_or(io::ErrorKind::InvalidInput)?;
        if new != self.pos {
            self.synced = false;
            self.pos = new;
        }
        Ok(new)
    }

    fn stream_position(&mut self) -> io::Result<u64> {
        Ok(self.pos)
    }
}

/// [`FileAnalysis`] being built, with its issues as values.
pub(super) struct Analysis {
    pub(super) format: FileFormat,
    findings: Vec<FileFinding>,
    entries: Vec<(String, Sha256)>,
    executable: Vec<bool>,
    apk: Option<ApkFacts>,
    issues: Vec<FileIssue>,
    /// The `probe_*` codes of the test hook (feature `test-hooks`).
    #[cfg(feature = "test-hooks")]
    pub(super) probe: Vec<String>,
}

/// What the walk's visitor records of one entry.
#[derive(Default)]
pub(super) struct Seen {
    double_extension: bool,
    misleading: bool,
    office_macro: bool,
    apk_named: bool,
    exec: Option<ExecKind>,
    /// ELF, PE, DEX or ZIP bytes (see [`FileAnalysis::executable`]).
    executable: bool,
    pdf_javascript: bool,
}

impl Seen {
    /// Of an entry's names and contents.
    pub(super) fn of(names: &EntryNames, content: &[u8]) -> Seen {
        Seen::with(
            names,
            content,
            exec_kind(content),
            pdf_has_javascript(content),
        )
    }

    /// Of one that was read as a stream.
    pub(super) fn of_stream(names: &EntryNames, look: &StreamLook) -> Seen {
        let exec = exec_kind(&look.head).or(look.pe.then_some(ExecKind::Pe));
        Seen::with(names, &look.head, exec, look.pdf_javascript)
    }

    fn with(names: &EntryNames, head: &[u8], exec: Option<ExecKind>, pdf_javascript: bool) -> Seen {
        // Rust M1: the name rules apply to every name of the entry.
        Seen {
            double_extension: names.any(has_double_extension),
            misleading: names.any(has_direction_controls),
            office_macro: names.any(|n| ends_with_ci(n, "vbaproject.bin")),
            apk_named: names.any(|n| ends_with_ci(n, ".apk")),
            exec,
            executable: exec.is_some() || head.starts_with(ZIP_MAGIC) || head.starts_with(b"dex\n"),
            pdf_javascript,
        }
    }

    /// What the rules find in the entry at `path` (a walk's), in
    /// [`FindingCode`] order. `holds_manifest`: it is an archive with one.
    pub(super) fn findings(
        &self,
        path: &str,
        is_apk: bool,
        holds_manifest: bool,
    ) -> impl Iterator<Item = FindingCode> + use<> {
        let embedded_apk = !is_apk && (self.apk_named || holds_manifest);
        // Inside an APK only an ELF outside `lib/<abi>/` matters: native
        // libraries are expected there, and PE files (.NET assemblies)
        // cannot run on Android.
        let embedded_exec = self
            .exec
            .is_some_and(|k| !(is_apk && (k == ExecKind::Pe || is_native_lib(path, ""))));
        [
            (self.office_macro, FindingCode::OfficeMacro),
            (embedded_apk, FindingCode::EmbeddedApk),
            (embedded_exec, FindingCode::EmbeddedExecutable),
            (self.pdf_javascript, FindingCode::PdfJavaScript),
            (self.double_extension, FindingCode::DoubleExtension),
            (self.misleading, FindingCode::MisleadingName),
        ]
        .into_iter()
        .filter_map(|(hit, code)| hit.then_some(code))
    }
}

/// The path of the archive that holds the entry at `path`, if the entry is a
/// manifest inside an archive of the walk.
pub(super) fn manifest_parent<'p>(path: &'p str, names: &EntryNames) -> Option<&'p str> {
    (!is_top(path, names) && is_manifest(names))
        .then(|| path.get(..path.len().checked_sub(names.shown.len() + 2)?))
        .flatten()
}

/// Whether the entry at `path` is of the file's own ZIP. Paths are
/// `prefix!/shown`; the top level's prefix is "".
pub(super) fn is_top(path: &str, names: &EntryNames) -> bool {
    path.strip_prefix("!/") == Some(names.shown.as_str())
}

pub(super) fn is_manifest(names: &EntryNames) -> bool {
    names.any(|n| n == "AndroidManifest.xml")
}

pub(super) fn is_office(names: &EntryNames) -> bool {
    names.any(|n| n == "[Content_Types].xml")
}

impl Analysis {
    pub(super) fn new() -> Analysis {
        Analysis {
            format: FileFormat::Other,
            findings: Vec::new(),
            entries: Vec::new(),
            executable: Vec::new(),
            apk: None,
            issues: Vec::new(),
            #[cfg(feature = "test-hooks")]
            probe: Vec::new(),
        }
    }

    pub(super) fn issue(&mut self, i: FileIssue) {
        if !self.issues.contains(&i) {
            self.issues.push(i);
        }
    }

    pub(super) fn finish(self) -> FileAnalysis {
        #[allow(unused_mut)]
        let mut issues: Vec<String> = self.issues.iter().map(|i| i.code().to_string()).collect();
        #[cfg(feature = "test-hooks")]
        issues.extend(self.probe);
        FileAnalysis {
            format: self.format,
            findings: self.findings,
            entries: self.entries,
            executable: self.executable,
            apk: self.apk,
            issues,
        }
    }

    fn finding(&mut self, code: FindingCode, path: &str) {
        if self.findings.len() >= MAX_FINDINGS {
            self.issue(FileIssue::FindingsCap);
            return;
        }
        self.findings.push(FileFinding {
            code,
            path: path.to_string(),
        });
    }

    fn run<R: Read + Seek + ?Sized>(
        &mut self,
        src: &mut Window<'_, R>,
        trackers: &TrackerDb,
        limits: &FileLimits,
        clock: &Clocked<'_>,
    ) {
        if clock.expired() {
            self.issue(FileIssue::TimeLimit);
            return;
        }
        let mut head = Vec::new();
        if (&mut *src).take(HEAD_LEN).read_to_end(&mut head).is_err() {
            self.issue(FileIssue::Unreadable);
            return;
        }
        #[cfg(feature = "test-hooks")]
        if let Some(codes) = test_hook(&head) {
            // Probe codes are not `FileIssue`s: they exist only here.
            self.probe = codes;
            return;
        }
        self.format = sniff(&head);
        // Review I2: a container this engine does not open is only hashed
        // too, though its format stays `other`.
        let hash_only =
            self.format.is_hash_only() || is_unopened_container(&head) || has_volume_marker(src);
        if hash_only {
            self.issue(FileIssue::HashOnlyFormat);
        }
        if self.format == FileFormat::Pdf {
            match pdf_stream_has_javascript(src, clock) {
                Ok(true) => self.finding(FindingCode::PdfJavaScript, ""),
                Ok(false) => {}
                Err(issue) => {
                    self.issue(issue);
                    if issue == FileIssue::TimeLimit {
                        return;
                    }
                }
            }
        }
        // Task 9 re-review o3: a ZIP is also found by its end record, behind
        // any other data, and walked.
        let zip = head.starts_with(ZIP_MAGIC)
            || head.starts_with(EMPTY_ZIP_MAGIC)
            || match reader_has_end_record(src, src.len) {
                Ok(found) => found,
                Err(_) => {
                    self.issue(FileIssue::Unreadable);
                    false
                }
            };
        if zip {
            self.walk(src, trackers, limits, clock);
        } else if !hash_only {
            // Audit M5: a ZIP the walk does not find (its end record is not
            // in the last 64 KiB) may still open by its local headers.
            match reader_contains_local_header(src, src.len, clock) {
                Ok(true) => self.issue(FileIssue::Unreadable),
                Ok(false) => {}
                Err(issue) => self.issue(FileIssue::of_walk(issue)),
            }
        }
    }

    fn walk<R: Read + Seek + ?Sized>(
        &mut self,
        src: &mut Window<'_, R>,
        trackers: &TrackerDb,
        limits: &FileLimits,
        clock: &Clocked<'_>,
    ) {
        let mut seen: Vec<Seen> = Vec::new();
        let mut manifest_seen = 0usize;
        let mut manifest: Option<ManifestInfo> = None;
        let mut office = false;
        // Paths of the nested archives that hold a manifest.
        let mut apk_parents: HashSet<String> = HashSet::new();
        // Audit F2: an entry in a format without a reader of its own was
        // only hashed, as it is at the top level.
        let mut hash_only = false;
        let mut walk = walk_zip_reader(
            src,
            "",
            &limits.walk,
            &limits.top,
            clock,
            &mut |e, content, names| {
                let top = is_top(&e.path, names);
                if top && is_manifest(names) {
                    manifest_seen += 1;
                    // Parsed at once: a duplicate is never parsed, and no
                    // copy of the content is kept.
                    if manifest_seen == 1 {
                        manifest = parse_axml(content);
                    }
                }
                if let Some(parent) = manifest_parent(&e.path, names) {
                    apk_parents.insert(parent.to_string());
                }
                office |= top && is_office(names);
                hash_only |= is_hash_only(content);
                seen.push(Seen::of(names, content));
            },
        );
        for &issue in &walk.issues {
            self.issue(FileIssue::of_walk(issue));
        }
        if hash_only {
            self.issue(FileIssue::HashOnlyFormat);
        }
        let is_apk = manifest_seen > 0;
        self.zip_format(is_apk, office);
        for (e, s) in walk.entries.iter().zip(&seen) {
            for code in s.findings(&e.path, is_apk, apk_parents.contains(&e.path)) {
                self.finding(code, internal(&e.path));
            }
        }
        // Entries with too long a name are hashed too (not visited). The
        // paths are moved, not copied (review m1: up to 10 000 of 4 KiB).
        let recorded = std::mem::take(&mut walk.entries);
        let unrecorded = std::mem::take(&mut walk.unrecorded);
        // Entries not visited (names too long) are not known to be one.
        self.executable = (0..recorded.len())
            .map(|i| seen.get(i).is_some_and(|s| s.executable))
            .chain(unrecorded.iter().map(|_| false))
            .collect();
        self.entries = recorded
            .into_iter()
            .chain(unrecorded)
            .map(|e| {
                let mut path = e.path;
                if path.starts_with("!/") {
                    path.drain(..2);
                }
                (path, e.sha256)
            })
            .collect();
        if is_apk {
            self.apk_facts(src, trackers, limits, clock, manifest_seen, manifest, &walk);
        }
    }

    /// The format of a file that is walked as a ZIP.
    pub(super) fn zip_format(&mut self, is_apk: bool, office: bool) {
        // A ZIP with a top-level manifest is an APK whatever comes before it
        // (the installer finds the ZIP by its end record): its facts come
        // with the `apk` format and only with it (Task 11 review m1).
        if is_apk {
            self.format = FileFormat::Apk;
        } else if matches!(self.format, FileFormat::Zip | FileFormat::Other) {
            self.format = if office {
                FileFormat::OfficeOpenXml
            } else {
                FileFormat::Zip
            };
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn apk_facts<R: Read + Seek + ?Sized>(
        &mut self,
        src: &mut Window<'_, R>,
        trackers: &TrackerDb,
        limits: &FileLimits,
        clock: &Clocked<'_>,
        manifest_seen: usize,
        manifest: Option<ManifestInfo>,
        walk: &super::archive::Walk,
    ) {
        // A repeated manifest name is ambiguous: Android may install
        // another copy than the one read. One that cannot be read whole,
        // or names no package, leaves the facts unknown.
        let ambiguous = manifest_seen > 1 || walk.top_level_duplicates;
        let info = if ambiguous { None } else { manifest };
        let unread = info
            .as_ref()
            .is_none_or(|i| i.truncated || i.package.as_deref().is_none_or(str::is_empty));
        if unread {
            self.issue(FileIssue::Manifest);
        }
        let mut facts = match info {
            Some(i) => ApkFacts {
                package: i.package,
                permissions: i.permissions,
                accessibility_service: i.accessibility_service,
                notification_listener: i.notification_listener,
                device_admin: i.device_admin,
                launcher: i.launcher,
                trackers: Vec::new(),
            },
            None => ApkFacts::default(),
        };
        if unread {
            facts.launcher = None;
        } else if facts.launcher.is_none() {
            self.issue(FileIssue::LauncherUnknown);
        }
        if !self.issues.contains(&FileIssue::TimeLimit) {
            // The tracker step of an installed app, on the same bytes: the
            // top-level `classes*.dex`, one at a time, within the DEX caps.
            let app_limits = AppLimits {
                max_file_bytes: u64::MAX,
                max_dex_bytes: limits.max_dex_bytes,
                max_total_dex_bytes: limits.max_total_dex_bytes,
                // The walk bounds the entries; the step reads every DEX.
                max_entries: u32::MAX,
                max_directory_bytes: limits.top.max_directory_bytes,
                max_searched_directory_bytes: limits.top.max_searched_directory_bytes,
                max_ratio: limits.walk.max_ratio,
                max_duration: limits.max_duration,
            };
            let t = file_trackers(src, trackers, &app_limits, clock);
            for issue in t.issues {
                let mapped = match issue {
                    ScanIssue::Unreadable | ScanIssue::NotZip => FileIssue::Unreadable,
                    ScanIssue::TooLarge => FileIssue::EntrySize,
                    ScanIssue::ZipLimit => FileIssue::Directory,
                    // The walk saw the same names: its own issue says which.
                    ScanIssue::Ambiguous
                        if walk.issues.contains(&WalkIssue::Duplicates)
                            || walk.issues.contains(&WalkIssue::UnicodePath) =>
                    {
                        continue;
                    }
                    ScanIssue::Ambiguous => FileIssue::UnicodePath,
                    ScanIssue::DexInvalid => FileIssue::DexInvalid,
                    ScanIssue::DexTooLarge => FileIssue::DexTooLarge,
                    ScanIssue::Ratio => FileIssue::Ratio,
                    ScanIssue::TimeLimit => FileIssue::TimeLimit,
                };
                self.issue(mapped);
            }
            facts.trackers = t.trackers;
        }
        self.apk = Some(facts);
    }
}

/// The internal path of a walk path (`!/a.zip!/b` is `a.zip!/b`).
pub(super) fn internal(path: &str) -> &str {
    path.strip_prefix("!/").unwrap_or(path)
}

impl FileFormat {
    /// The closed list of `scan::media`.
    pub fn is_media(self) -> bool {
        matches!(
            self,
            FileFormat::Image | FileFormat::Video | FileFormat::Sound | FileFormat::Font
        )
    }

    /// RAR, 7z, gzip, tar or OLE2: formats without a reader here, whose
    /// contents are never read (only their hash counts).
    pub fn is_hash_only(self) -> bool {
        matches!(
            self,
            FileFormat::Rar
                | FileFormat::SevenZip
                | FileFormat::Gzip
                | FileFormat::Tar
                | FileFormat::Ole2
        )
    }
}

/// Whether `bytes` (a whole file or entry) are in a format that is only
/// hashed: one of [`FileFormat::is_hash_only`], or another archive,
/// compressed stream or disk image this engine recognises but does not open
/// ([`is_unopened_container`], [`volume_marker_at`]; review I2).
pub(crate) fn is_hash_only(bytes: &[u8]) -> bool {
    // Review R2: the head checks see the same first bytes as at the top
    // level (`HEAD_LEN`), so the file analysis and `korin scan` decide alike.
    starts_as_hash_only(bytes)
        || bytes
            .len()
            .checked_sub(512)
            .is_some_and(|at| is_image_trailer(&bytes[at..]))
}

/// [`is_hash_only`] of an entry read as a stream.
pub(super) fn is_stream_hash_only(look: &StreamLook) -> bool {
    starts_as_hash_only(&look.head) || (look.last.len() == 512 && is_image_trailer(&look.last))
}

/// [`is_hash_only`] by the first bytes, without the trailer of an image.
fn starts_as_hash_only(bytes: &[u8]) -> bool {
    let head = &bytes[..bytes.len().min(HEAD_LEN as usize)];
    sniff(bytes).is_hash_only()
        || is_unopened_container(head)
        || VOLUME_MARKER_OFFSETS
            .iter()
            .any(|&at| volume_marker_at(bytes.get(at..).unwrap_or_default()))
}

/// Leading magics of archives, compressed streams and packages that this
/// engine does not open (review I2), long or binary enough that text does
/// not start with them. Shorter or ASCII magics are checked with their
/// headers in [`is_unopened_container`] (review N3).
const UNOPENED_MAGICS: [&[u8]; 19] = [
    b"\xfd7zXZ\x00",         // xz
    b"\x28\xb5\x2f\xfd",     // zstd frame
    b"\x04\x22\x4d\x18",     // lz4 frame
    b"\x02\x21\x4c\x18",     // lz4 legacy frame
    b"\x1f\xa0",             // SCO compress (LZH)
    b"\x1f\x1e",             // pack
    b"MSCF\x00\x00\x00\x00", // Microsoft CAB
    b"ISc(",                 // InstallShield CAB
    b"!<arch>\n",            // ar, deb
    b"!<thin>\n",            // thin ar
    b"\xed\xab\xee\xdb",     // RPM
    b"MSWIM\x00\x00\x00",    // WIM
    b"ANDROID BACKUP\n",     // adb backup (a compressed tar)
    b"RE~^",                 // RAR before 1.5
    // Review N4.
    b"\x89LZO\x00\r\n\x1a\n",  // lzop
    b"\xff\x06\x00\x00sNaPpY", // snappy framed
    b"vhdxfile",               // VHDX
    b"-rom1fs-",               // romfs
    b"VNDRBOOT",               // Android vendor boot image
];

/// Whether `head` starts like a container this engine does not open: one
/// of [`UNOPENED_MAGICS`], or one whose magic is short or plain ASCII and
/// is checked with its header (review N3), so that text starting with the
/// same letters stays complete.
pub(super) fn is_unopened_container(head: &[u8]) -> bool {
    UNOPENED_MAGICS.iter().any(|m| head.starts_with(m))
        || is_bzip2(head)
        || is_lzip(head)
        || is_xar(head)
        || is_compress(head)
        || is_lzma_alone(head)
        || is_cpio(head)
        || is_arj(head)
        || is_lha(head)
        || is_squashfs(head)
        || head.get(7..14) == Some(b"**ACE**")
        || is_v7_tar(head)
        || is_image_or_package(head)
        || is_disk_image(head)
}

/// Review N4: archives, disk and file-system images and Android images
/// whose signature needs a field next to it, or sits past the start
/// (within the 4 KiB head): ZPAQ, Zoo, ARC, StuffIt (1.5 to 4 and 5), qcow2, a dynamic VHD
/// (its footer copy at 0), VMDK sparse extents, ext2/3/4, EROFS and F2FS
/// superblocks, cramfs, Android sparse, boot and OTA payload images, zstd
/// skippable frames.
fn is_image_or_package(h: &[u8]) -> bool {
    let u32_be = |at: usize| {
        h.get(at..at + 4)
            .map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    };
    (h.starts_with(b"zPQ") && matches!(h.get(3), Some(1 | 2)) && h.get(4) == Some(&1))
        || (h.starts_with(b"ZOO ") && u32_le(h, 20) == Some(0xFDC4_A7DC))
        || is_arc(h)
        || (h.starts_with(b"SIT!") && h.get(10..14) == Some(b"rLau"))
        || (h.starts_with(b"QFI\xfb") && u32_be(4).is_some_and(|v| (1..=3).contains(&v)))
        || (h.starts_with(b"conectix") && u32_be(12) == Some(0x0001_0000))
        || (h.starts_with(b"KDMV") && u32_le(h, 4).is_some_and(|v| (1..=3).contains(&v)))
        || (u16_le(h, 0x438) == Some(0xEF53) && u32_le(h, 0x418).is_some_and(|v| v <= 6))
        || u32_le(h, 1024) == Some(0xE0F5_E1E2)
        || u32_le(h, 1024) == Some(0xF2F5_2010)
        || ((u32_le(h, 0) == Some(0x28CD_3D45) || u32_be(0) == Some(0x28CD_3D45))
            && h.get(16..32) == Some(b"Compressed ROMFS"))
        || (u32_le(h, 0) == Some(0xED26_FF3A) && u16_le(h, 4) == Some(1))
        || is_stuffit5(h)
        || is_boot_image(h)
        || (h.starts_with(b"CrAU") && h.get(4..12).is_some_and(|v| v[..7] == [0; 7] && v[7] <= 2))
        || u32_le(h, 0).is_some_and(|m| m & 0xFFFF_FFF0 == 0x184D_2A50)
}

/// Disk images by their first sectors: a GPT, an MBR ([`is_mbr`]), a FAT,
/// exFAT or NTFS boot sector, a LUKS volume, or an XFS, APFS, HFS+ or HFSX
/// superblock. A mark that a text could hold counts only with a field next
/// to it.
fn is_disk_image(h: &[u8]) -> bool {
    let u32_be = |at: usize| u32_le(h, at).map(u32::swap_bytes);
    let has = |at: usize, mark: &[u8]| h.get(at..at + mark.len()) == Some(mark);
    let is_block = |size: Option<u32>, min: u32| {
        size.is_some_and(|n| n.is_power_of_two() && (min..=65_536).contains(&n))
    };
    // A boot sector starts with a jump or ends with its mark.
    let is_boot = has(510, b"\x55\xaa")
        || (h.first() == Some(&0xeb) && h.get(2) == Some(&0x90))
        || h.first() == Some(&0xe9);
    let is_fat = [&b"FAT12   "[..], b"FAT16   ", b"FAT     "]
        .iter()
        .any(|mark| has(54, mark))
        || has(82, b"FAT32   ");
    has(512, b"EFI PART")
        || is_mbr(h)
        || (is_boot && (is_fat || has(3, b"EXFAT   ") || has(3, b"NTFS    ")))
        || (has(0, b"LUKS\xba\xbe") && matches!(u16_be(h, 6), Some(1 | 2)))
        || (has(0, b"XFSB") && is_block(u32_be(4), 512))
        || (has(32, b"NXSB") && is_block(u32_le(h, 36), 4096))
        || (has(1024, b"H+") && u16_be(h, 1026) == Some(4))
        || (has(1024, b"HX") && u16_be(h, 1026) == Some(5))
}

/// An MBR: its mark at 510 and a table of four entries that agrees with
/// itself. Each has the status 0 or 0x80, at most one of them 0x80; one
/// with a type has a start and a size, one without is all zeros, and there
/// is at least one with a type.
fn is_mbr(h: &[u8]) -> bool {
    let Some(table) = h
        .get(446..510)
        .filter(|_| h.get(510..512) == Some(b"\x55\xaa"))
    else {
        return false;
    };
    let entries = || table.as_chunks::<16>().0.iter();
    let is_used = |e: &[u8; 16]| e[4] != 0;
    let is_sound = |e: &[u8; 16]| {
        if is_used(e) {
            matches!(e[0], 0 | 0x80) && e[8..12] != [0; 4] && e[12..16] != [0; 4]
        } else {
            e.iter().all(|&b| b == 0)
        }
    };
    entries().all(is_sound)
        && entries().any(is_used)
        && entries().filter(|e| e[0] == 0x80).count() <= 1
}

/// StuffIt 5 (review R3): the whole signature line, its year as four
/// digits, then a binary header (a byte that text does not hold, as the
/// NULs of its sizes) within the next 16 bytes.
fn is_stuffit5(h: &[u8]) -> bool {
    const TAIL: &[u8] = b" Aladdin Systems, Inc., http://www.aladdinsys.com/StuffIt/\r\n";
    h.starts_with(b"StuffIt (c)1997-")
        && h.get(16..20)
            .is_some_and(|y| y.iter().all(u8::is_ascii_digit))
        && h.get(20..20 + TAIL.len()) == Some(TAIL)
        && h.get(82..98).is_some_and(|b| {
            b.iter()
                .any(|&c| c < 0x09 || ((0x0e..0x20).contains(&c) && c != 0x1b) || c == 0x7f)
        })
}

/// Android boot image (review R3, N2): `ANDROID!`, a kernel size, and
/// either the v0–2 layout, a page size that is a power of two from 2 to
/// 64 KiB at 36, whatever is at 40 (the header version from v1, `dt_size`
/// in older Qualcomm images), or the v3–4 layout, a header version 3 or 4
/// at 40 with a header size from 1580 to 4096 at 20 and the reserved
/// words before 40 zero (so bytes 36..40 are zero and the two do not
/// overlap).
fn is_boot_image(h: &[u8]) -> bool {
    if !h.starts_with(b"ANDROID!") || u32_le(h, 8).is_none_or(|k| k == 0) {
        return false;
    }
    let paged = u32_le(h, 36).is_some_and(|p| p.is_power_of_two() && (2048..=65_536).contains(&p));
    let v3 = matches!(u32_le(h, 40), Some(3 | 4))
        && u32_le(h, 20).is_some_and(|n| (1580..=4096).contains(&n))
        && h.get(24..40).is_some_and(|r| r.iter().all(|&b| b == 0));
    paged || v3
}

/// ARC: 0x1A, a method from 1 to 20, and a NUL-terminated 8.3 name in the
/// 13-byte name field.
fn is_arc(h: &[u8]) -> bool {
    h.first() == Some(&0x1a)
        && h.get(1).is_some_and(|m| (1..=20).contains(m))
        && h.get(2..15).is_some_and(|n| {
            n.iter()
                .position(|&b| b == 0)
                .is_some_and(|end| end > 0 && n[..end].iter().all(|b| b.is_ascii_graphic()))
        })
}

/// Whether the last 512 bytes of a file are a trailer of an image this
/// engine does not open (review N4): a fixed VHD footer (`conectix`, also
/// the older 511-byte footer) or a DMG `koly` block (version 4, 512 bytes).
fn is_image_trailer(t: &[u8]) -> bool {
    let be32 = |at: usize| {
        t.get(at..at + 4)
            .map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    };
    let vhd = |at: usize| {
        t.get(at..at + 8) == Some(b"conectix") && t.get(at + 12..at + 16) == Some(&[0, 1, 0, 0][..])
    };
    vhd(0) || vhd(1) || (t.starts_with(b"koly") && be32(4) == Some(4) && be32(8) == Some(512))
}

fn u16_le(b: &[u8], at: usize) -> Option<u16> {
    b.get(at..at.checked_add(2)?)
        .map(|b| u16::from_le_bytes([b[0], b[1]]))
}

fn u16_be(b: &[u8], at: usize) -> Option<u16> {
    b.get(at..at.checked_add(2)?)
        .map(|b| u16::from_be_bytes([b[0], b[1]]))
}

fn u32_le(b: &[u8], at: usize) -> Option<u32> {
    b.get(at..at.checked_add(4)?)
        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

/// bzip2: `BZh`, a block size digit, then the magic of a block or of the
/// end of stream.
fn is_bzip2(h: &[u8]) -> bool {
    h.starts_with(b"BZh")
        && h.get(3).is_some_and(|d| (b'1'..=b'9').contains(d))
        && matches!(h.get(4..10), Some(b"1AY&SY" | b"\x17rE8P\x90"))
}

/// lzip: `LZIP`, version 0 or 1, a dictionary size byte.
fn is_lzip(h: &[u8]) -> bool {
    h.starts_with(b"LZIP") && matches!(h.get(4), Some(0 | 1)) && h.len() >= 6
}

/// xar: `xar!`, a header size of 28 or more, version 1.
fn is_xar(h: &[u8]) -> bool {
    h.starts_with(b"xar!") && u16_be(h, 4).is_some_and(|n| n >= 28) && u16_be(h, 6) == Some(1)
}

/// Unix compress (`.Z`): a valid maximum code width.
fn is_compress(h: &[u8]) -> bool {
    h.starts_with(b"\x1f\x9d") && h.get(2).is_some_and(|b| (9..=16).contains(&(b & 0x1f)))
}

/// lzma alone: default properties and a power-of-two dictionary.
fn is_lzma_alone(h: &[u8]) -> bool {
    h.first() == Some(&0x5d)
        && h.len() >= 13
        && u32_le(h, 1).is_some_and(|d| d >= 1 << 12 && d.is_power_of_two())
}

/// cpio: the ASCII forms with every header field in hex (newc, crc) or
/// octal (odc); the binary form with a file mode and a NUL-terminated name.
fn is_cpio(h: &[u8]) -> bool {
    let all =
        |r: std::ops::Range<usize>, ok: fn(&u8) -> bool| h.get(r).is_some_and(|f| f.iter().all(ok));
    if h.starts_with(b"070701") || h.starts_with(b"070702") {
        return all(6..110, u8::is_ascii_hexdigit);
    }
    if h.starts_with(b"070707") {
        return all(6..76, |b| (b'0'..=b'7').contains(b));
    }
    let read: fn(&[u8], usize) -> Option<u16> = match h.get(..2) {
        Some(b"\xc7\x71") => u16_le,
        Some(b"\x71\xc7") => u16_be,
        _ => return false,
    };
    let (Some(mode), Some(namesize)) = (read(h, 6), read(h, 20)) else {
        return false;
    };
    let kind = u32::from(mode) & 0o170_000;
    let name = usize::from(namesize);
    [
        0o100_000, 0o040_000, 0o120_000, 0o020_000, 0o060_000, 0o010_000, 0o140_000,
    ]
    .contains(&kind)
        && name >= 2
        // A name that ends past a full head (review R2) counts when no NUL
        // ends it early within the head; a shorter file cannot hold it.
        && match h.get(26..).unwrap_or_default().get(..name) {
            Some(n) => n[name - 1] == 0 && !n[..name - 1].contains(&0),
            None => h.len() >= HEAD_LEN as usize && !h[26..].contains(&0),
        }
}

/// ARJ: its magic and a header size it allows.
fn is_arj(h: &[u8]) -> bool {
    h.starts_with(b"\x60\xea") && u16_le(h, 2).is_some_and(|n| (1..=2600).contains(&n))
}

/// LHA/LZH: a method `-lh?-`/`-lz?-` at 2 with a header it reads: level 0
/// or 1 with its byte checksum, or level 2 with a plausible header size.
fn is_lha(h: &[u8]) -> bool {
    let Some(m) = h.get(2..7) else {
        return false;
    };
    let method = m.starts_with(b"-l")
        && matches!(m[2], b'h' | b'z')
        && matches!(m[3], b'0'..=b'7' | b'd' | b's')
        && m[4] == b'-';
    if !method {
        return false;
    }
    match h.get(20) {
        Some(0 | 1) => {
            let size = usize::from(h[0]);
            size >= 22
                && h.get(2..2 + size)
                    .is_some_and(|body| body.iter().fold(0u8, |a, &b| a.wrapping_add(b)) == h[1])
        }
        Some(2) => u16_le(h, 0).is_some_and(|n| (26..=4096).contains(&n)),
        _ => false,
    }
}

/// SquashFS: `hsqs` (little-endian) or `sqsh` (big-endian) with a major
/// version from 1 to 4 and a minor of 0 or 1.
fn is_squashfs(h: &[u8]) -> bool {
    let read: fn(&[u8], usize) -> Option<u16> = match h.get(..4) {
        Some(b"hsqs") => u16_le,
        Some(b"sqsh") => u16_be,
        _ => return false,
    };
    read(h, 28).is_some_and(|v| (1..=4).contains(&v)) && read(h, 30).is_some_and(|v| v <= 1)
}

/// Whether the first 512 bytes are a tar header whose checksum (octal, at
/// 148, computed with that field as spaces) matches, as `tar` checks it;
/// the name must not be empty (an all-zero block is the end marker).
fn is_v7_tar(head: &[u8]) -> bool {
    let Some(h) = head.get(..512) else {
        return false;
    };
    if h[0] == 0 {
        return false;
    }
    // At most 8 octal digits: fits in u32 with room to spare.
    let mut digits = 0;
    let mut want: u32 = 0;
    for &b in h[148..156].iter().skip_while(|&&b| b == b' ') {
        if !(b'0'..=b'7').contains(&b) {
            break;
        }
        want = want * 8 + u32::from(b - b'0');
        digits += 1;
    }
    if digits == 0 {
        return false;
    }
    let unsigned: u32 = h
        .iter()
        .enumerate()
        .map(|(i, &b)| {
            if (148..156).contains(&i) {
                32
            } else {
                u32::from(b)
            }
        })
        .sum();
    let signed: i32 = h
        .iter()
        .enumerate()
        .map(|(i, &b)| {
            if (148..156).contains(&i) {
                32
            } else {
                i32::from(b.cast_signed())
            }
        })
        .sum();
    want == unsigned || i32::try_from(want).is_ok_and(|w| w == signed)
}

/// Offsets of the volume descriptors of an ISO 9660 or UDF image (sectors
/// 16, 17 and 18 of 2048 bytes, after the identifier's type byte).
const VOLUME_MARKER_OFFSETS: [usize; 3] = [0x8001, 0x8801, 0x9001];

/// Whether `at` (the bytes at one of [`VOLUME_MARKER_OFFSETS`]) starts with
/// an ISO 9660 or UDF volume identifier.
fn volume_marker_at(at: &[u8]) -> bool {
    [&b"CD001"[..], b"BEA01", b"NSR02", b"NSR03"]
        .iter()
        .any(|m| at.starts_with(m))
}

/// Whether the file has an ISO 9660 or UDF volume identifier past the head
/// ([`VOLUME_MARKER_OFFSETS`]), or an image trailer in its last 512 bytes
/// ([`is_image_trailer`]). Five bytes read at each offset; a read error is
/// taken as none (the rest of the analysis reads the file again).
pub(super) fn has_volume_marker<R: Read + Seek + ?Sized>(src: &mut Window<'_, R>) -> bool {
    let len = src.len;
    let mut read_at = |at: u64, n: u64| {
        let mut buf = Vec::new();
        (src.seek(SeekFrom::Start(at)).is_ok() && (&mut *src).take(n).read_to_end(&mut buf).is_ok())
            .then_some(buf)
    };
    VOLUME_MARKER_OFFSETS
        .iter()
        .any(|&at| read_at(at as u64, 5).is_some_and(|id| volume_marker_at(&id)))
        || len
            .checked_sub(512)
            .and_then(|at| read_at(at, 512))
            .is_some_and(|t| is_image_trailer(&t))
}

/// The format told by the first bytes of a file.
pub(super) fn sniff(head: &[u8]) -> FileFormat {
    if head.starts_with(ZIP_MAGIC) || head.starts_with(EMPTY_ZIP_MAGIC) {
        FileFormat::Zip
    } else if head.starts_with(b"%PDF-") {
        FileFormat::Pdf
    } else if head.starts_with(b"\x7fELF") {
        FileFormat::Elf
    } else if is_pe(head) {
        FileFormat::Pe
    } else if head.starts_with(b"Rar!\x1a\x07") {
        FileFormat::Rar
    } else if head.starts_with(b"7z\xbc\xaf\x27\x1c") {
        FileFormat::SevenZip
    } else if head.starts_with(b"\x1f\x8b") && head.get(2).is_none_or(|method| *method == 8) {
        // No reader opens another method. Its flags are not looked at:
        // common readers open it with the reserved ones set.
        FileFormat::Gzip
    } else if head.get(257..262) == Some(b"ustar") {
        FileFormat::Tar
    } else if head.starts_with(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1") {
        FileFormat::Ole2
    } else if is_pdf(head) {
        // Audit M1: readers take a `%PDF-` header within the first 1024
        // bytes.
        FileFormat::Pdf
    } else {
        FileFormat::Other
    }
}

/// The JavaScript rule of `scan::rules` (`/JavaScript`, or `/JS` followed
/// by a delimiter or the end), on a PDF read from its start in blocks of
/// [`PDF_BLOCK`], with the deadline checked before each. The last
/// bytes of each block are searched again with the next, so a
/// keyword split by a block boundary is found. A compressed stream is not
/// decompressed (spec 5b §2).
fn pdf_stream_has_javascript<R: Read + Seek + ?Sized>(
    src: &mut Window<'_, R>,
    deadline: &dyn Deadline,
) -> Result<bool, FileIssue> {
    let mut at = 0;
    pdf_search(src, &mut at, deadline, &mut || false).map(|found| found == Some(true))
}

/// The search of [`pdf_stream_has_javascript`] from `at`, until it ends or
/// `pause` says so, asked after each block: `None`, and `at` is where to go
/// on from.
pub(super) fn pdf_search<R: Read + Seek + ?Sized>(
    src: &mut Window<'_, R>,
    at: &mut u64,
    deadline: &dyn Deadline,
    pause: &mut dyn FnMut() -> bool,
) -> Result<Option<bool>, FileIssue> {
    src.seek(SeekFrom::Start(*at))
        .map_err(|_| FileIssue::Unreadable)?;
    let mut search = PdfSearch::default();
    let mut block = Vec::with_capacity(PDF_BLOCK as usize);
    loop {
        if deadline.expired() {
            return Err(FileIssue::TimeLimit);
        }
        block.clear();
        let n = (&mut *src)
            .take(PDF_BLOCK)
            .read_to_end(&mut block)
            .map_err(|_| FileIssue::Unreadable)?;
        let end = n < PDF_BLOCK as usize;
        if search.feed(&block, end) {
            return Ok(Some(true));
        }
        if end {
            return Ok(Some(false));
        }
        *at = src.pos.saturating_sub(search.pending());
        if pause() {
            return Ok(None);
        }
    }
}

/// Debug APK only (feature `test-hooks`, which only the debug build's
/// `libkorin_jni.so` enables; release and prueba are checked not to have
/// it): lets the emulator tests make the isolated analyzer die, hang, or
/// report what it can reach, on a fabricated file. A file that starts with
/// `egtkorin-test-hook:crash` aborts the process; `…:hang` sleeps forever
/// without looking at the deadline; `…:probe` returns the `probe_*` codes
/// (see [`probe`]) instead of an analysis. The marker is matched in any
/// ASCII case (the plan writes `EGTKORIN-TEST-HOOK:`) but kept in lower
/// case, as android.yml looks for `egtkorin-test-hook` to prove that the
/// debug library has the hooks and release and prueba do not (review m2);
/// it goes through `black_box` so that it stays as bytes in the optimised
/// library.
#[cfg(feature = "test-hooks")]
pub(super) fn test_hook(head: &[u8]) -> Option<Vec<String>> {
    use std::hint::black_box;
    let marker = black_box("egtkorin-test-hook:").as_bytes();
    let rest = head
        .get(..marker.len())
        .filter(|h| h.eq_ignore_ascii_case(marker))
        .map(|_| &head[marker.len()..])?;
    if rest.starts_with(black_box(b"crash")) {
        std::process::abort();
    }
    if rest.starts_with(black_box(b"hang")) {
        loop {
            std::thread::sleep(Duration::from_secs(3600));
        }
    }
    rest.starts_with(black_box(b"probe")).then(probe)
}

/// The app's private directory, its quarantine and the network, as the
/// isolated analyzer must never reach them: `probe_files_<denied|open>`,
/// `probe_quarantine_<denied|open>` and `probe_net_<denied|open>`. A
/// quarantine that does not exist yet is probed through its parent. The
/// network is `open` unless creating the socket is refused (a refused or
/// unanswered connection still reached the network stack).
#[cfg(feature = "test-hooks")]
fn probe() -> Vec<String> {
    use std::net::{SocketAddr, TcpStream};
    const FILES: &str = "/data/user/0/io.github.egt17baa.egtkorin/files";
    const NO_BACKUP: &str = "/data/user/0/io.github.egt17baa.egtkorin/no_backup";
    let word = |open: bool| if open { "open" } else { "denied" };
    let files = std::fs::read_dir(FILES).is_ok();
    let quarantine = match std::fs::read_dir(format!("{NO_BACKUP}/quarantine")) {
        Ok(_) => true,
        Err(e) if e.kind() == io::ErrorKind::NotFound => std::fs::read_dir(NO_BACKUP).is_ok(),
        Err(_) => false,
    };
    let addr = SocketAddr::from(([10, 0, 2, 2], 53));
    let net = match TcpStream::connect_timeout(&addr, Duration::from_secs(2)) {
        Ok(_) => true,
        Err(e) => e.kind() != io::ErrorKind::PermissionDenied,
    };
    vec![
        format!("probe_files_{}", word(files)),
        format!("probe_quarantine_{}", word(quarantine)),
        format!("probe_net_{}", word(net)),
    ]
}
