// SPDX-License-Identifier: Apache-2.0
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
//! [`scan_app_files`] runs both steps over the same handles, with one
//! deadline (kept until the JNI layer moves to the two steps).
//!
//! All input is hostile: header values only ever tighten limits, and no
//! input makes this module panic.

use std::collections::BTreeSet;
use std::io::{BufReader, ErrorKind, Read, Seek, SeekFrom};
use std::path::Path;
use std::time::{Duration, Instant};

use sha2::Digest;

use super::archive::{
    Limits, Zip64Search, declared_directory_bound, entry_names, unicode_path_records,
};
use super::dex::dex_type_names;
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
    /// Longest deadline of one call: [`scan_app_files`] uses it, and the
    /// budgets given to [`hash_app_files`] and [`app_trackers`] (what is
    /// left of the app's) are capped by it.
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

/// Result of [`scan_app_files`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AppScan {
    /// One per path, in the order of `paths`.
    pub files: Vec<FileResult>,
    /// Tracker ids found in any DEX of any file, sorted and unique.
    pub trackers: Vec<String>,
    /// Why the tracker phase is incomplete, in first-seen order, without
    /// repeats. Empty means every DEX of every file was analysed.
    pub tracker_issues: Vec<ScanIssue>,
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

/// Analyses the APK files of one app: [`hash_app_files`] and, with
/// `detect_trackers`, [`app_trackers`] over the same handles, with one
/// deadline (`limits.max_duration`) and the DEX cap of `limits`. With
/// `detect_trackers == false` no file is opened as a ZIP and no DEX is read,
/// and `trackers` and `tracker_issues` are empty. A file without a hash is
/// not analysed for trackers either, and its issue is also a tracker issue.
pub fn scan_app_files(
    paths: &[&Path],
    hashes: Option<&HashSet256>,
    trackers: &TrackerDb,
    limits: &AppLimits,
    detect_trackers: bool,
) -> AppScan {
    let clock = Clock::new(limits.max_duration);
    scan_with_clock(paths, hashes, trackers, limits, detect_trackers, &clock)
}

fn scan_with_clock(
    paths: &[&Path],
    hashes: Option<&HashSet256>,
    trackers: &TrackerDb,
    limits: &AppLimits,
    detect_trackers: bool,
    clock: &Clock,
) -> AppScan {
    // Step 1. The handles stay open (one per path) for step 2.
    let mut hashed: Vec<Result<(PositionalFile, FileResult), ScanIssue>> = paths
        .iter()
        .map(|p| {
            let mut file = open_positional(p)?;
            let (sha, size) = hash_positional(&mut file, limits, clock)?;
            let result = file_result(Ok((sha, size)), hashes);
            Ok((file, result))
        })
        .collect();
    let files = hashed
        .iter()
        .map(|h| match h {
            Ok((_, result)) => result.clone(),
            Err(issue) => file_result(Err(*issue), hashes),
        })
        .collect();
    let mut scan = AppScan {
        files,
        ..AppScan::default()
    };
    if detect_trackers {
        let readers = hashed
            .iter_mut()
            .map(|h| h.as_mut().map(|(file, _)| file).map_err(|issue| *issue));
        let found =
            trackers_with_clock(readers, trackers, limits, limits.max_total_dex_bytes, clock);
        scan.trackers = found.trackers;
        scan.tracker_issues = found.issues;
    }
    scan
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

/// SHA-256 and length of a file, read in chunks at its own cursor. Reads
/// go to the real end of the file, not to the length it had when opened:
/// a file over `max_file_bytes` is [`ScanIssue::TooLarge`] (by that length
/// or by the bytes read, if it grows), and one whose bytes are not exactly
/// that length (it shrank or grew while read) is [`ScanIssue::Unreadable`].
/// So a hash always describes the bytes `0..file.len()` that the tracker
/// step reads through the same handle.
fn hash_positional(
    file: &mut PositionalFile,
    limits: &AppLimits,
    clock: &Clock,
) -> Result<(Sha256, u64), ScanIssue> {
    if file.len() > limits.max_file_bytes {
        return Err(ScanIssue::TooLarge);
    }
    let mut hasher = sha2::Sha256::new();
    let mut buf = vec![0u8; HASH_CHUNK];
    let mut total = 0u64;
    loop {
        if clock.expired() {
            return Err(ScanIssue::TimeLimit);
        }
        let n = match file.read_at(&mut buf, total) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(_) => return Err(ScanIssue::Unreadable),
        };
        total = total.saturating_add(n as u64);
        if total > limits.max_file_bytes {
            return Err(ScanIssue::TooLarge);
        }
        hasher.update(&buf[..n]);
    }
    if total != file.len() {
        // Changed while read: the hash would describe neither version.
        return Err(ScanIssue::Unreadable);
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
    clock: &Clock,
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
    clock: &'a Clock,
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
        let bound = declared_directory_bound(&mut reader, Zip64Search::Refuse)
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
        let headers =
            unicode_path_records(&mut reader, records).map_err(|_| ScanIssue::Unreadable)?;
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
            match dex_type_names(&data) {
                Some(names) => self.found.extend(self.trackers.detect(&names)),
                None => self.report(ScanIssue::DexInvalid),
            }
        }
        Ok(())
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

    /// Fix round 1: a deadline that expires during phase 2, at every check
    /// it makes (before a file, before an entry). Hashes always survive; the
    /// phase ends with `time_limit`, keeping what it found before.
    #[test]
    fn deadline_in_tracker_phase_keeps_hashes() {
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
        let paths: [&Path; 2] = [&a, &b];
        let run = |checks: Option<u32>| {
            let clock = Clock::new(limits.max_duration);
            clock.checks_left.set(checks);
            scan_with_clock(&paths, None, &db, &limits, true, &clock)
        };
        let full = run(None);
        assert_eq!(full.trackers, vec!["fake", "other"]);
        assert!(full.tracker_issues.is_empty());
        // Phase 1 makes two checks per small file (one per read).
        let phase1 = 4;
        let mut partial_seen = false;
        for n in phase1..phase1 + 20 {
            let r = run(Some(n));
            assert!(r.files.iter().all(|f| f.sha256.is_some()), "checks {n}");
            if r.tracker_issues.is_empty() {
                assert_eq!(r, full, "checks {n}");
                continue;
            }
            assert_eq!(r.tracker_issues, vec![ScanIssue::TimeLimit], "checks {n}");
            partial_seen |= r.trackers == vec!["fake"];
        }
        assert!(
            partial_seen,
            "an expiry between the two files was exercised"
        );
        // The first check of phase 2 (before the first file) finds nothing.
        let r = run(Some(phase1));
        assert!(r.trackers.is_empty());
        assert_eq!(r.tracker_issues, vec![ScanIssue::TimeLimit]);
        // One check fewer expires in phase 1 instead.
        let r = run(Some(phase1 - 1));
        assert_eq!(r.files[1].issue, Some(ScanIssue::TimeLimit));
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
