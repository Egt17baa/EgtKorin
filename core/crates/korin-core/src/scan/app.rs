// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
//! On-disk analysis of an installed app: the APK files of one package (base
//! and splits), never loaded whole.
//!
//! Two steps, which the app runs and stores one after the other, so that the
//! tracker step can never cost a file its hash (spec 5b §5.2):
//!
//! 1. [`hash_app_files`]: every path is opened once (non-blocking on Linux
//!    and Android, and only a regular file is kept), hashed (SHA-256,
//!    streaming, 64 KiB chunks, positional reads) and matched against the
//!    known-malware set. No file is read as a ZIP.
//! 2. [`app_trackers`]: over readers (in the app, descriptors read with
//!    [`PositionalFile`](super::PositionalFile)), each file is read as a
//!    ZIP and its top-level `classes*.dex` entries are decompressed one at a
//!    time, within [`AppLimits`], and matched against the tracker
//!    signatures. Anything that stops it short is reported in
//!    [`AppTrackers::issues`], never in a file's own result.
//!
//! The deadline and the DEX cap of step 2 are the app's ([`AppBudget`]), not
//! the call's: the caller passes what is left and subtracts what was read.
//! The app runs step 1 in its own process (`nativeHashApp`) and step 2 in the
//! isolated analyzer (`nativeAnalyzeAppFds`), over descriptors it opened.
//!
//! All input is hostile: header values only ever tighten limits, and no
//! input makes this module panic.

use std::collections::BTreeSet;
use std::io::{BufReader, ErrorKind, Read, Seek, SeekFrom};
use std::path::Path;
use std::time::{Duration, Instant};

use sha2::Digest;

use super::archive::{
    Deadline, Limits, declared_directory_bound, entry_names, unicode_path_records,
};
use super::dex::dex_types;
use super::positional::PositionalFile;
use super::rules::is_classes_dex_name;
use super::trackers::TrackerDb;
use crate::hashset::{HashSet256, Sha256};

const HASH_CHUNK: usize = 64 * 1024;
/// Minimum ratio-based cap of a DEX: tiny, highly compressible entries must
/// not trip `max_ratio` (same floor as the archive walker).
const RATIO_FLOOR: u64 = 1024 * 1024;

/// Limits of one app analysis. Its own constants, not [`Limits`]: only
/// `max_ratio` is shared with the file scanner (see `docs/formats.md`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppLimits {
    /// Largest file hashed (bytes actually read, not the metadata length).
    pub max_file_bytes: u64,
    /// Largest uncompressed DEX entry.
    pub max_dex_bytes: u64,
    /// Most uncompressed DEX bytes one tracker call reads, across all its
    /// files; [`AppBudget::dex_bytes`] (what is left of the app's) may
    /// lower it.
    pub max_total_dex_bytes: u64,
    /// Most central-directory records an APK may declare.
    pub max_entries: u32,
    /// Most bytes the ZIP reader may read to build an APK's central
    /// directory, which it holds in memory: from the directory's start to the
    /// end of the file (the directory, its end record and comment), four
    /// times over where it would have to search for the directory's start.
    pub max_directory_bytes: u64,
    /// Most bytes the ZIP reader may search for the start of a central
    /// directory, summed over every end record it may try. Its search costs
    /// time quadratic in these bytes, outside the deadline; a directory that
    /// abuts its end record (every v2+-signed APK) is not a search.
    pub max_searched_directory_bytes: u64,
    /// Largest uncompressed/compressed ratio of a DEX entry.
    pub max_ratio: u64,
    /// Longest deadline of one call: the budgets given to
    /// [`hash_app_files`] and [`app_trackers`] (what is left of the app's)
    /// are capped by it.
    pub max_duration: Duration,
}

impl Default for AppLimits {
    fn default() -> Self {
        Self {
            max_file_bytes: 4 * 1024 * 1024 * 1024,
            max_dex_bytes: 64 * 1024 * 1024,
            max_total_dex_bytes: 512 * 1024 * 1024,
            max_entries: 65_535,
            max_directory_bytes: 32 * 1024 * 1024,
            max_searched_directory_bytes: 256 * 1024,
            max_ratio: Limits::default().max_ratio,
            max_duration: Duration::from_secs(90),
        }
    }
}

/// Why a file, or the tracker phase, is incomplete.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ScanIssue {
    /// The file could not be opened or read (or is not a regular file).
    Unreadable,
    /// The file is larger than `max_file_bytes`.
    TooLarge,
    /// The file is not a ZIP archive the reader accepts.
    NotZip,
    /// The archive declares more entries than `max_entries`, or a central
    /// directory larger than `max_directory_bytes`, or one the ZIP reader
    /// would search more than `max_searched_directory_bytes` for.
    ZipLimit,
    /// The archive repeats an entry name, or an entry's Unicode Path extra
    /// field (0x7075) names it differently from its header (Rust M1).
    Ambiguous,
    /// A DEX entry could not be read or is not a well-formed DEX.
    DexInvalid,
    /// A DEX entry is larger than `max_dex_bytes`, or the DEX budget of the
    /// call (`max_total_dex_bytes`, or what is left of the app's) was
    /// exceeded, or its buffer could not be reserved.
    DexTooLarge,
    /// A DEX entry expands beyond `max_ratio` times its compressed size.
    Ratio,
    /// The call's deadline passed (`max_duration`, or what was left of the
    /// app's budget).
    TimeLimit,
}

impl ScanIssue {
    /// Every issue, in declaration order.
    pub const ALL: [ScanIssue; 9] = [
        ScanIssue::Unreadable,
        ScanIssue::TooLarge,
        ScanIssue::NotZip,
        ScanIssue::ZipLimit,
        ScanIssue::Ambiguous,
        ScanIssue::DexInvalid,
        ScanIssue::DexTooLarge,
        ScanIssue::Ratio,
        ScanIssue::TimeLimit,
    ];

    /// The issue whose [`code`](Self::code) is `code`, if any.
    pub fn from_code(code: &str) -> Option<ScanIssue> {
        Self::ALL.into_iter().find(|i| i.code() == code)
    }

    /// Stable code used by the JNI layer and stored by the app.
    pub fn code(self) -> &'static str {
        match self {
            ScanIssue::Unreadable => "unreadable",
            ScanIssue::TooLarge => "too_large",
            ScanIssue::NotZip => "not_zip",
            ScanIssue::ZipLimit => "zip_limit",
            ScanIssue::Ambiguous => "ambiguous",
            ScanIssue::DexInvalid => "dex_invalid",
            ScanIssue::DexTooLarge => "dex_too_large",
            ScanIssue::Ratio => "ratio",
            ScanIssue::TimeLimit => "time_limit",
        }
    }
}

/// Result for one file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileResult {
    /// `None` exactly when `issue` is set.
    pub sha256: Option<Sha256>,
    /// Bytes hashed (0 when the file was not hashed).
    pub size: u64,
    /// The hash is in the known-malware set.
    pub known: bool,
    pub issue: Option<ScanIssue>,
}

/// What is left of one app's budget for the tracker step, which the caller
/// carries across calls (a split may be analysed in another call than its
/// base): the deadline and the DEX cap are the app's, not each call's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AppBudget {
    /// Time left; the call's deadline is this from its start (capped by
    /// [`AppLimits::max_duration`]).
    pub duration: Duration,
    /// Uncompressed DEX bytes left (capped by
    /// [`AppLimits::max_total_dex_bytes`]).
    pub dex_bytes: u64,
}

/// Result of [`app_trackers`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AppTrackers {
    /// Tracker ids found in any DEX of any file, sorted and unique.
    pub trackers: Vec<String>,
    /// Why the step is incomplete, in first-seen order, without repeats.
    /// Empty means every DEX of every file was analysed.
    pub issues: Vec<ScanIssue>,
    /// Uncompressed DEX bytes read by this call, probe bytes included: the
    /// caller subtracts them from [`AppBudget::dex_bytes`].
    pub dex_bytes_read: u64,
}

/// One deadline for a call.
struct Clock {
    deadline: Option<Instant>,
    /// Tests only: expire after this many more checks.
    #[cfg(test)]
    checks_left: std::cell::Cell<Option<u32>>,
}

impl Clock {
    fn new(max: Duration) -> Clock {
        Clock {
            // An unrepresentable deadline is no deadline.
            deadline: Instant::now().checked_add(max),
            #[cfg(test)]
            checks_left: std::cell::Cell::new(None),
        }
    }

    /// Time left until the deadline (`Duration::MAX` without one).
    #[cfg_attr(not(any(target_os = "linux", target_os = "android")), allow(dead_code))]
    fn remaining(&self) -> Duration {
        self.deadline.map_or(Duration::MAX, |d| {
            d.saturating_duration_since(Instant::now())
        })
    }
}

impl Deadline for Clock {
    fn expired(&self) -> bool {
        #[cfg(test)]
        if let Some(n) = self.checks_left.get() {
            if n == 0 {
                return true;
            }
            self.checks_left.set(Some(n - 1));
        }
        self.deadline.is_some_and(|d| Instant::now() >= d)
    }
}

/// Step 1: the hash of every file of one app, in the order of `paths`.
/// `budget` is the time left for it (capped by `limits.max_duration`); a
/// file not hashed by then is [`ScanIssue::TimeLimit`]. No file is read as a
/// ZIP, so nothing about a file's structure costs it its hash.
pub fn hash_app_files(
    paths: &[&Path],
    hashes: Option<&HashSet256>,
    limits: &AppLimits,
    budget: Duration,
) -> Vec<FileResult> {
    let clock = Clock::new(budget.min(limits.max_duration));
    paths
        .iter()
        .map(|p| {
            let hashed =
                open_positional(p).and_then(|mut f| hash_positional(&mut f, limits, &clock));
            file_result(hashed, hashes)
        })
        .collect()
}

/// The hash step of one file the app opened (`nativeHashFd`, Plan 5b Task
/// 11), from a handle (a duplicate of the app's descriptor): the SHA-256 of
/// the whole file, matched against `hashes`, within `budget` (capped by
/// `limits.max_duration`) and `limits.max_file_bytes`.
///
/// - A regular file is read with positional reads from offset 0
///   ([`PositionalFile`]): the descriptor's own offset, shared with every
///   copy of it, is never used nor moved [S5]. It is checked as in
///   [`hash_app_files`]: a file over the cap is [`ScanIssue::TooLarge`]
///   from its length alone, without reading anything.
/// - A pipe or FIFO (a provider that streams the file) is read in order
///   with `read`, waiting for data at most until the deadline (`poll`), so
///   a writer that stalls ends in [`ScanIssue::TimeLimit`], never a hang;
///   more than `max_file_bytes` is [`ScanIssue::TooLarge`].
/// - Anything else (a directory, a socket, a device) is
///   [`ScanIssue::Unreadable`].
///
/// Never a hash of part of a file: a hash describes every byte, or there is
/// none and the issue says why.
pub fn hash_file(
    file: std::fs::File,
    hashes: Option<&HashSet256>,
    limits: &AppLimits,
    budget: Duration,
) -> FileResult {
    let clock = Clock::new(budget.min(limits.max_duration));
    let hashed = match file.metadata() {
        Ok(m) if m.is_file() => PositionalFile::new(file)
            .map_err(|_| ScanIssue::Unreadable)
            .and_then(|mut f| hash_positional(&mut f, limits, &clock)),
        Ok(m) if is_fifo(&m) => hash_stream(&file, limits, &clock),
        _ => Err(ScanIssue::Unreadable),
    };
    file_result(hashed, hashes)
}

#[cfg(unix)]
fn is_fifo(m: &std::fs::Metadata) -> bool {
    std::os::unix::fs::FileTypeExt::is_fifo(&m.file_type())
}

#[cfg(not(unix))]
fn is_fifo(_m: &std::fs::Metadata) -> bool {
    false
}

/// SHA-256 and length of a stream read in order to its end, in chunks of
/// [`HASH_CHUNK`], waiting for each chunk at most until the deadline.
fn hash_stream(
    file: &std::fs::File,
    limits: &AppLimits,
    clock: &Clock,
) -> Result<(Sha256, u64), ScanIssue> {
    let mut hasher = sha2::Sha256::new();
    let mut buf = vec![0u8; HASH_CHUNK];
    let mut total = 0u64;
    loop {
        if clock.expired() {
            return Err(ScanIssue::TimeLimit);
        }
        if !wait_readable(file, clock)? {
            continue;
        }
        let n = match (&*file).read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if matches!(e.kind(), ErrorKind::Interrupted | ErrorKind::WouldBlock) => {
                continue;
            }
            Err(_) => return Err(ScanIssue::Unreadable),
        };
        total = total.saturating_add(n as u64);
        if total > limits.max_file_bytes {
            return Err(ScanIssue::TooLarge);
        }
        hasher.update(&buf[..n]);
    }
    Ok((hasher.finalize().into(), total))
}

/// Waits until `file` can be read (data, or its end) for at most one second
/// and what is left of the deadline: `Ok(false)` if it cannot yet.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn wait_readable(file: &std::fs::File, clock: &Clock) -> Result<bool, ScanIssue> {
    use rustix::event::{PollFd, PollFlags, Timespec, poll};
    let wait = clock.remaining().min(Duration::from_secs(1));
    let timeout = Timespec::try_from(wait).ok();
    let mut fds = [PollFd::new(file, PollFlags::IN)];
    match poll(&mut fds, timeout.as_ref()) {
        Ok(0) => Ok(false),
        Ok(_) => Ok(true),
        Err(rustix::io::Errno::INTR) => Ok(false),
        Err(_) => Err(ScanIssue::Unreadable),
    }
}

/// Other hosts (the CLI off Linux): a blocking read.
#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn wait_readable(_file: &std::fs::File, _clock: &Clock) -> Result<bool, ScanIssue> {
    Ok(true)
}

/// Step 2: the trackers in the top-level DEX of `files` (the APKs of one
/// app, or some of them), within `limits` and what is left of the app's
/// `budget`: the deadline is `budget.duration` from now and the DEX cap is
/// `budget.dex_bytes`, each capped by its limit, for this call. Returns how
/// many DEX bytes were read, for the caller to subtract.
pub fn app_trackers<R: Read + Seek>(
    files: &mut [R],
    trackers: &TrackerDb,
    limits: &AppLimits,
    budget: &AppBudget,
) -> AppTrackers {
    let clock = Clock::new(budget.duration.min(limits.max_duration));
    let dex_bytes = budget.dex_bytes.min(limits.max_total_dex_bytes);
    trackers_with_clock(
        files.iter_mut().map(Ok),
        trackers,
        limits,
        dex_bytes,
        &clock,
    )
}

/// The tracker step on one archive (a top-level APK of `scan::file`), with
/// the caller's deadline and `limits.max_total_dex_bytes` of DEX.
pub(crate) fn file_trackers<R: Read + Seek>(
    file: &mut R,
    trackers: &TrackerDb,
    limits: &AppLimits,
    deadline: &dyn Deadline,
) -> AppTrackers {
    trackers_with_clock(
        [Ok(file)],
        trackers,
        limits,
        limits.max_total_dex_bytes,
        deadline,
    )
}

fn file_result(
    hashed: Result<(Sha256, u64), ScanIssue>,
    hashes: Option<&HashSet256>,
) -> FileResult {
    match hashed {
        Ok((sha, size)) => FileResult {
            sha256: Some(sha),
            size,
            known: hashes.is_some_and(|set| set.contains(&sha)),
            issue: None,
        },
        Err(issue) => FileResult {
            sha256: None,
            size: 0,
            known: false,
            issue: Some(issue),
        },
    }
}

/// Opens `path` as a [`PositionalFile`]: only a regular file, checked on
/// the handle (fstat), so the check and the reads concern the same file.
fn open_positional(path: &Path) -> Result<PositionalFile, ScanIssue> {
    PositionalFile::new(open_regular(path)?).map_err(|_| ScanIssue::Unreadable)
}

/// Opens `path` for reading without blocking (a FIFO would block a plain
/// open until a writer appears), then clears `O_NONBLOCK`. Whether it is a
/// regular file is checked on the handle by [`PositionalFile::new`].
#[cfg(any(target_os = "linux", target_os = "android"))]
fn open_regular(path: &Path) -> Result<std::fs::File, ScanIssue> {
    use rustix::fs::{Mode, OFlags, fcntl_getfl, fcntl_setfl, open};
    let flags = OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC | OFlags::NOCTTY;
    let file =
        std::fs::File::from(open(path, flags, Mode::empty()).map_err(|_| ScanIssue::Unreadable)?);
    // Reads of a regular file ignore O_NONBLOCK; clear it all the same.
    let fl = fcntl_getfl(&file).map_err(|_| ScanIssue::Unreadable)?;
    fcntl_setfl(&file, fl - OFlags::NONBLOCK).map_err(|_| ScanIssue::Unreadable)?;
    Ok(file)
}

/// Other hosts (the CLI and tests off Linux): a plain open, which a FIFO can
/// block.
#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn open_regular(path: &Path) -> Result<std::fs::File, ScanIssue> {
    std::fs::File::open(path).map_err(|_| ScanIssue::Unreadable)
}

/// SHA-256 and length of a file, read in chunks at its own cursor, up to
/// the length it had when opened and no further (T1-M2: a file that keeps
/// growing cannot keep the hash reading, and burn the time of the files
/// after it). A file over `max_file_bytes` is [`ScanIssue::TooLarge`] (by
/// that length, or by the bytes found past it, if it grew); one whose bytes
/// are not exactly that length (it shrank, or one probe read past it finds
/// more) is [`ScanIssue::Unreadable`]. So a hash always describes the bytes
/// `0..file.len()` that the tracker step reads through the same handle.
fn hash_positional(
    file: &mut PositionalFile,
    limits: &AppLimits,
    clock: &Clock,
) -> Result<(Sha256, u64), ScanIssue> {
    let len = file.len();
    if len > limits.max_file_bytes {
        return Err(ScanIssue::TooLarge);
    }
    let mut hasher = sha2::Sha256::new();
    let mut buf = vec![0u8; HASH_CHUNK];
    let mut total = 0u64;
    while total < len {
        if clock.expired() {
            return Err(ScanIssue::TimeLimit);
        }
        let want = usize::try_from(len - total).map_or(HASH_CHUNK, |l| l.min(HASH_CHUNK));
        let n = match file.read_at(&mut buf[..want], total) {
            // Shorter than when it was opened.
            Ok(0) => return Err(ScanIssue::Unreadable),
            Ok(n) => n,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(_) => return Err(ScanIssue::Unreadable),
        };
        total += n as u64;
        hasher.update(&buf[..n]);
    }
    // One probe read past the opening length: a file that grew is not the
    // file whose length the tracker step reads.
    loop {
        if clock.expired() {
            return Err(ScanIssue::TimeLimit);
        }
        match file.read_at(&mut buf, len) {
            Ok(0) => break,
            Ok(n) if len.saturating_add(n as u64) > limits.max_file_bytes => {
                return Err(ScanIssue::TooLarge);
            }
            Ok(_) => return Err(ScanIssue::Unreadable),
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(_) => return Err(ScanIssue::Unreadable),
        }
    }
    Ok((hasher.finalize().into(), total))
}

/// The tracker step over `files` in order; a file given as an issue (not
/// hashed) is not read, and its issue is reported.
fn trackers_with_clock<'r, R: Read + Seek + 'r>(
    files: impl IntoIterator<Item = Result<&'r mut R, ScanIssue>>,
    trackers: &TrackerDb,
    limits: &AppLimits,
    dex_bytes: u64,
    clock: &dyn Deadline,
) -> AppTrackers {
    let mut dex = DexPhase {
        trackers,
        limits,
        clock,
        dex_bytes,
        read: 0,
        found: BTreeSet::new(),
        issues: Vec::new(),
        stop: false,
    };
    for file in files {
        match file {
            // A file that was not hashed was not analysed either.
            Err(issue) => dex.report(issue),
            Ok(reader) if !dex.stop => dex.scan_file(reader),
            Ok(_) => {}
        }
    }
    AppTrackers {
        trackers: dex.found.into_iter().collect(),
        issues: dex.issues,
        dex_bytes_read: dex.read,
    }
}

/// State of the tracker step across the files of one call.
struct DexPhase<'a> {
    trackers: &'a TrackerDb,
    limits: &'a AppLimits,
    clock: &'a dyn Deadline,
    /// Uncompressed DEX bytes this call may read.
    dex_bytes: u64,
    /// Uncompressed DEX bytes read so far, probe bytes included.
    read: u64,
    found: BTreeSet<String>,
    issues: Vec<ScanIssue>,
    /// The deadline or the DEX budget ended the step.
    stop: bool,
}

impl DexPhase<'_> {
    fn report(&mut self, issue: ScanIssue) {
        if !self.issues.contains(&issue) {
            self.issues.push(issue);
        }
    }

    fn scan_file<R: Read + Seek + ?Sized>(&mut self, file: &mut R) {
        if let Err(issue) = self.try_scan_file(file) {
            if issue == ScanIssue::TimeLimit {
                self.stop = true;
            }
            self.report(issue);
        }
    }

    /// Returns the issue that ended this file early; per-DEX issues that do
    /// not end it are reported directly.
    fn try_scan_file<R: Read + Seek + ?Sized>(&mut self, file: &mut R) -> Result<(), ScanIssue> {
        if self.clock.expired() {
            return Err(ScanIssue::TimeLimit);
        }
        let mut reader = BufReader::new(file);
        // Bound the central directory (records and bytes) before the ZIP
        // reader parses it, which holds all of it in memory, and refuse the
        // archives its unbounded ZIP64 search would be needed for.
        let bound = declared_directory_bound(&mut reader)
            .map_err(|_| ScanIssue::Unreadable)?
            .ok_or(ScanIssue::NotZip)?;
        if bound.entries > u64::from(self.limits.max_entries)
            || bound.bytes > self.limits.max_directory_bytes
            || bound.searched > self.limits.max_searched_directory_bytes
        {
            return Err(ScanIssue::ZipLimit);
        }
        let file_len = reader
            .seek(SeekFrom::End(0))
            .map_err(|_| ScanIssue::Unreadable)?;
        // The parsed directory, without the archive's hold on the reader:
        // entries are read through `reader`, which the record pass below
        // needs too.
        let archive = zip::ZipArchive::new(&mut reader)
            .map_err(|_| ScanIssue::NotZip)?
            .metadata();
        if archive.len() as u64 > u64::from(self.limits.max_entries) {
            return Err(ScanIssue::ZipLimit);
        }
        if archive.has_duplicate_names() {
            // The reader keeps one of the copies; Android may use another.
            return Err(ScanIssue::Ambiguous);
        }
        // Rust M1: the header name of every record with a Unicode Path
        // field, which the ZIP reader replaces with the field's.
        let records = (0..archive.len())
            .filter_map(|i| archive.entry(i).ok().map(|e| e.central_header_start()))
            .collect();
        // T1-M4: the pass checks the deadline before each record.
        let headers = unicode_path_records(&mut reader, records, self.clock).map_err(|e| {
            if e.kind() == ErrorKind::TimedOut {
                ScanIssue::TimeLimit
            } else {
                ScanIssue::Unreadable
            }
        })?;
        // Sum of the compressed sizes claimed by the DEX entries read.
        let mut claimed_total = 0u64;
        for i in 0..archive.len() {
            if self.clock.expired() {
                return Err(ScanIssue::TimeLimit);
            }
            let Ok(entry) = archive.entry(i) else {
                self.report(ScanIssue::DexInvalid);
                continue;
            };
            let names = match entry.name() {
                Ok(shown) => entry_names(&shown, headers.get(&entry.central_header_start())),
                // An unreadable name might be a DEX.
                Err(_) => {
                    self.report(ScanIssue::DexInvalid);
                    continue;
                }
            };
            #[cfg(feature = "test-hooks")]
            test_hook(&names.shown);
            if names.differ {
                // Readers disagree on the name: Android reads the header's.
                self.report(ScanIssue::Ambiguous);
            }
            if !names.any(is_classes_dex_name) {
                continue;
            }
            let Ok(mut entry) = entry.with_reader(&mut reader, zip::read::ZipReadOptions::new())
            else {
                // Encrypted, unsupported method, bad local header...
                self.report(ScanIssue::DexInvalid);
                continue;
            };
            // The claimed compressed size widens the ratio cap, so it must
            // describe bytes that exist: inside the file, and not shared
            // with other DEX entries (their sum cannot exceed the file).
            let claimed = entry.compressed_size();
            let in_bounds = entry
                .data_start()
                .and_then(|s| s.checked_add(claimed))
                .is_some_and(|end| end <= file_len);
            claimed_total = claimed_total.saturating_add(claimed);
            if !in_bounds || claimed_total > file_len {
                self.report(ScanIssue::DexInvalid);
                continue;
            }
            let remaining = self.dex_bytes.saturating_sub(self.read);
            let ratio_cap = claimed
                .max(1)
                .saturating_mul(self.limits.max_ratio)
                .max(RATIO_FLOOR);
            let cap = self.limits.max_dex_bytes.min(ratio_cap).min(remaining);
            // The declared size is only a capacity hint, bounded by `cap`.
            let hint = usize::try_from(entry.size().min(cap)).unwrap_or(0);
            let mut data = Vec::new();
            // Fallible: a buffer that cannot be reserved (a 32-bit address
            // space without room for it) refuses this DEX, never aborts.
            if data.try_reserve_exact(hint.saturating_add(1)).is_err() {
                self.report(ScanIssue::DexTooLarge);
                continue;
            }
            // One byte past `cap` tells "over the cap" from "exactly the cap".
            let res = (&mut entry)
                .take(cap.saturating_add(1))
                .read_to_end(&mut data);
            self.read = self.read.saturating_add(data.len() as u64);
            if res.is_err() {
                self.report(ScanIssue::DexInvalid);
                continue;
            }
            if data.len() as u64 > cap {
                if cap == remaining {
                    // The DEX budget is spent: nothing more is read.
                    self.stop = true;
                    return Err(ScanIssue::DexTooLarge);
                }
                self.report(if ratio_cap < self.limits.max_dex_bytes {
                    ScanIssue::Ratio
                } else {
                    ScanIssue::DexTooLarge
                });
                continue;
            }
            drop(entry);
            // One DEX in memory at a time: detect, then drop its names.
            match dex_types(&data) {
                Some(t) => {
                    self.found.extend(self.trackers.detect(&t.names));
                    // Audit M2: names not read may be a tracker's.
                    if t.skipped {
                        self.report(ScanIssue::DexInvalid);
                    }
                }
                None => self.report(ScanIssue::DexInvalid),
            }
        }
        Ok(())
    }
}

/// Debug APK only (feature `test-hooks`, which only the debug build's
/// `libkorin_jni.so` enables; release and prueba are checked not to have it):
/// lets the emulator tests make the isolated analyzer die or hang on a
/// fabricated APK. A top-level entry named `egtkorin-test-hook-crash` aborts
/// the process; one named `egtkorin-test-hook-hang` sleeps forever without
/// looking at the deadline, as a stuck parser would.
///
/// The names go through `black_box` so that they stay as bytes in the
/// optimised library (a plain `match` compiles them into immediates):
/// android.yml looks for `egtkorin-test-hook` to prove that the debug
/// library has the hooks and that release and prueba do not.
#[cfg(feature = "test-hooks")]
fn test_hook(name: &str) {
    use std::hint::black_box;
    if name == black_box("egtkorin-test-hook-crash") {
        std::process::abort();
    }
    if name == black_box("egtkorin-test-hook-hang") {
        loop {
            std::thread::sleep(std::time::Duration::from_secs(3600));
        }
    }
}

/// The integration tests' DEX builder, shared with the unit tests.
#[cfg(test)]
#[path = "../../tests/support/dex.rs"]
mod test_dex;

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Cursor, Write};
    use test_dex as dex;

    const FAKE: &str = "Lio/github/egt17baa/fake/Sdk;";

    struct Tmp(std::path::PathBuf);

    impl Drop for Tmp {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn apk(names: &[&str]) -> Vec<u8> {
        let mut w = zip::ZipWriter::new(Cursor::new(Vec::new()));
        let opts = zip::write::SimpleFileOptions::default();
        for (i, n) in names.iter().enumerate() {
            let entry = if i == 0 {
                "classes.dex".to_string()
            } else {
                format!("classes{}.dex", i + 1)
            };
            w.start_file(entry, opts).unwrap();
            w.write_all(&dex::build_dex(&[n])).unwrap();
        }
        w.finish().unwrap().into_inner()
    }

    /// Fix round 1, on the tracker step alone since Plan 5b Task 2: a
    /// deadline that expires at every check the step makes (before a file,
    /// before an entry). The step ends with `time_limit`, keeping what it
    /// found before; the hashes are another call and cannot be lost here.
    #[test]
    fn deadline_in_tracker_step_keeps_what_it_found() {
        let dir = Tmp(std::env::temp_dir().join(format!("korin-app-unit-{}", std::process::id())));
        std::fs::create_dir_all(&dir.0).unwrap();
        let (a, b) = (dir.0.join("a.apk"), dir.0.join("b.apk"));
        std::fs::write(&a, apk(&[FAKE, "Lcom/x/A;"])).unwrap();
        std::fs::write(&b, apk(&["Lio/github/egt17baa/other/B;"])).unwrap();
        let db = TrackerDb::from_json(
            r#"{"format":1,"license":"Apache-2.0","trackers":[
              {"id":"fake","name":"F","category":"ads","prefixes":["Lio/github/egt17baa/fake/"]},
              {"id":"other","name":"O","category":"ads","prefixes":["Lio/github/egt17baa/other/"]}]}"#,
        )
        .unwrap();
        let limits = AppLimits::default();
        let run = |checks: Option<u32>| {
            let clock = Clock::new(limits.max_duration);
            clock.checks_left.set(checks);
            let mut files = [open_positional(&a).unwrap(), open_positional(&b).unwrap()];
            let r = trackers_with_clock(
                files.iter_mut().map(Ok),
                &db,
                &limits,
                limits.max_total_dex_bytes,
                &clock,
            );
            (r.trackers, r.issues)
        };
        let full = run(None);
        assert_eq!(
            full,
            (vec!["fake".to_string(), "other".to_string()], vec![])
        );
        let mut partial_seen = false;
        for n in 0..20 {
            let (trackers, issues) = run(Some(n));
            if issues.is_empty() {
                assert_eq!((trackers, issues), full, "checks {n}");
                continue;
            }
            assert_eq!(issues, vec![ScanIssue::TimeLimit], "checks {n}");
            partial_seen |= trackers == vec!["fake"];
        }
        assert!(
            partial_seen,
            "an expiry between the two files was exercised"
        );
        // The first check (before the first file) finds nothing.
        assert_eq!(run(Some(0)), (vec![], vec![ScanIssue::TimeLimit]));
    }

    /// Final review R4 M4, now over a positional handle: the tracker step
    /// reads exactly the bytes the hash step hashed through the same
    /// handle. Bytes appended after the hash are past its end; a file
    /// truncated after it is unreadable.
    #[test]
    fn file_changed_between_hash_and_dex() {
        let dir = Tmp(
            std::env::temp_dir().join(format!("korin-app-unit-changed-{}", std::process::id()))
        );
        std::fs::create_dir_all(&dir.0).unwrap();
        let path = dir.0.join("a.apk");
        std::fs::write(&path, apk(&[FAKE])).unwrap();
        let db = TrackerDb::from_json(
            r#"{"format":1,"license":"Apache-2.0","trackers":[
              {"id":"fake","name":"F","category":"ads","prefixes":["Lio/github/egt17baa/fake/"]}]}"#,
        )
        .unwrap();
        let limits = AppLimits::default();
        let clock = Clock::new(limits.max_duration);
        let step2 = |file: &mut PositionalFile| {
            let r = trackers_with_clock([Ok(file)], &db, &limits, u64::MAX, &clock);
            (r.trackers, r.issues)
        };
        let mut file = open_positional(&path).unwrap();
        let (_, size) = hash_positional(&mut file, &limits, &clock).unwrap();
        assert_eq!(size, file.len());
        assert_eq!(step2(&mut file), (vec!["fake".to_string()], vec![]));
        // Appended to after its hash: still the bytes hashed.
        std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap()
            .write_all(b"appended after the hash")
            .unwrap();
        file.seek(SeekFrom::Start(0)).unwrap();
        assert_eq!(step2(&mut file), (vec!["fake".to_string()], vec![]));
        // Truncated after its hash: refused, nothing found.
        std::fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .unwrap()
            .set_len(size / 2)
            .unwrap();
        assert_eq!(step2(&mut file), (vec![], vec![ScanIssue::Unreadable]));
    }

    /// T1-M2: a file that grows after it was opened is read up to its
    /// opening length (and one probe chunk), never to its moving end: it
    /// cannot burn the time budget of the files after it. With a deadline
    /// of a few checks, a file grown by 100 chunks is refused as changed
    /// (`unreadable`), not timed out reading what was appended.
    #[test]
    fn growing_file_is_read_to_its_opening_length() {
        let dir =
            Tmp(std::env::temp_dir().join(format!("korin-app-unit-grow-{}", std::process::id())));
        std::fs::create_dir_all(&dir.0).unwrap();
        let path = dir.0.join("a.apk");
        let limits = AppLimits::default();
        std::fs::write(&path, vec![1u8; 2 * HASH_CHUNK]).unwrap();
        let mut file = open_positional(&path).unwrap();
        std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap()
            .write_all(&vec![2u8; 100 * HASH_CHUNK])
            .unwrap();
        let clock = Clock::new(limits.max_duration);
        // Two chunks and the probe: three reads, each after one check.
        clock.checks_left.set(Some(4));
        assert_eq!(
            hash_positional(&mut file, &limits, &clock),
            Err(ScanIssue::Unreadable)
        );
        // It keeps growing while it is hashed: a writer appends until the
        // hash returns; the hash still ends after its opening length.
        std::fs::write(&path, vec![1u8; 2 * HASH_CHUNK]).unwrap();
        let mut file = open_positional(&path).unwrap();
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let writer = {
            let (path, stop) = (path.clone(), stop.clone());
            std::thread::spawn(move || {
                let mut f = std::fs::OpenOptions::new()
                    .append(true)
                    .open(&path)
                    .unwrap();
                let mut appended = 0;
                while !stop.load(std::sync::atomic::Ordering::Relaxed) && appended < 4096 {
                    f.write_all(&[3u8; HASH_CHUNK]).unwrap();
                    appended += 1;
                }
            })
        };
        // Let the writer start.
        while std::fs::metadata(&path).unwrap().len() == file.len() {
            std::thread::yield_now();
        }
        let clock = Clock::new(limits.max_duration);
        clock.checks_left.set(Some(4));
        let r = hash_positional(&mut file, &limits, &clock);
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        writer.join().unwrap();
        assert_eq!(r, Err(ScanIssue::Unreadable));
    }

    /// A file whose length changes between its open and the end of its
    /// hash is not hashed: shrunk midway (positional reads hit its end
    /// early) or grown (more bytes than the length the tracker step reads).
    #[test]
    fn file_changed_while_hashed_has_no_hash() {
        let dir =
            Tmp(std::env::temp_dir().join(format!("korin-app-unit-hashed-{}", std::process::id())));
        std::fs::create_dir_all(&dir.0).unwrap();
        let path = dir.0.join("a.apk");
        let limits = AppLimits::default();
        let clock = Clock::new(limits.max_duration);
        // Shorter than when it was opened, after one chunk.
        std::fs::write(&path, vec![1u8; 3 * HASH_CHUNK]).unwrap();
        let mut file = open_positional(&path).unwrap();
        std::fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .unwrap()
            .set_len(HASH_CHUNK as u64 + 10)
            .unwrap();
        assert_eq!(
            hash_positional(&mut file, &limits, &clock),
            Err(ScanIssue::Unreadable)
        );
        // Grows after it was opened.
        std::fs::write(&path, b"short").unwrap();
        let mut file = open_positional(&path).unwrap();
        std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap()
            .write_all(b" and longer")
            .unwrap();
        assert_eq!(
            hash_positional(&mut file, &limits, &clock),
            Err(ScanIssue::Unreadable)
        );
        // Unchanged: hashed, with its length.
        let mut file = open_positional(&path).unwrap();
        let (sha, size) = hash_positional(&mut file, &limits, &clock).unwrap();
        assert_eq!(size, 16);
        assert_eq!(
            sha,
            crate::hashset::sha256_reader(&b"short and longer"[..]).unwrap()
        );
    }
}
