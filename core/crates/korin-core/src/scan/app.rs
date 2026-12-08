// SPDX-License-Identifier: Apache-2.0
//! On-disk analysis of an installed app: the APK files of one package (base
//! and splits), read from their paths, never loaded whole.
//!
//! Two phases, in this order, so that the tracker phase can never cost a file
//! its hash:
//!
//! 1. Every file is hashed (SHA-256, streaming, 64 KiB chunks) and matched
//!    against the known-malware set.
//! 2. With `detect_trackers`, every hashed file is opened as a ZIP from disk
//!    and its top-level `classes*.dex` entries are decompressed one at a time,
//!    within [`AppLimits`], and matched against the tracker signatures.
//!    Anything that stops this phase short is reported in
//!    [`AppScan::tracker_issues`], never in the file's own result.
//!
//! All input is hostile: header values only ever tighten limits, and no
//! input makes this module panic.

use std::collections::BTreeSet;
use std::fs::File;
use std::io::{BufReader, ErrorKind, Read, Seek};
use std::path::Path;
use std::time::{Duration, Instant};

use sha2::Digest;

use super::archive::{BoundError, Limits, declared_entry_bound};
use super::dex::dex_type_names;
use super::rules::is_classes_dex_name;
use super::trackers::TrackerDb;
use crate::hashset::{HashSet256, Sha256};

/// Chunk size of the streaming hash; the deadline is checked between chunks.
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
    /// Uncompressed DEX bytes read across all files of the app.
    pub max_total_dex_bytes: u64,
    /// Most central-directory records an APK may declare.
    pub max_entries: u32,
    /// Largest uncompressed/compressed ratio of a DEX entry.
    pub max_ratio: u64,
    /// Wall-clock budget of the whole analysis.
    pub max_duration: Duration,
}

impl Default for AppLimits {
    fn default() -> Self {
        Self {
            max_file_bytes: 4 * 1024 * 1024 * 1024,
            max_dex_bytes: 64 * 1024 * 1024,
            max_total_dex_bytes: 512 * 1024 * 1024,
            max_entries: 65_535,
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
    /// The archive declares more entries than `max_entries`.
    ZipLimit,
    /// The archive repeats an entry name.
    Ambiguous,
    /// A DEX entry could not be read or is not a well-formed DEX.
    DexInvalid,
    /// A DEX entry is larger than `max_dex_bytes`, or the app's DEX
    /// exceeded `max_total_dex_bytes`.
    DexTooLarge,
    /// A DEX entry expands beyond `max_ratio` times its compressed size.
    Ratio,
    /// `max_duration` elapsed.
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

/// One deadline for the whole analysis.
struct Clock(Option<Instant>);

impl Clock {
    fn expired(&self) -> bool {
        self.0.is_some_and(|d| Instant::now() >= d)
    }
}

/// Analyses the APK files of one app. With `detect_trackers == false` only
/// the hashes are computed: no file is opened as a ZIP and no DEX is read,
/// and `trackers` and `tracker_issues` are empty.
pub fn scan_app_files(
    paths: &[&Path],
    hashes: Option<&HashSet256>,
    trackers: &TrackerDb,
    limits: &AppLimits,
    detect_trackers: bool,
) -> AppScan {
    // An unrepresentable deadline is no deadline.
    let clock = Clock(Instant::now().checked_add(limits.max_duration));
    let files: Vec<FileResult> = paths
        .iter()
        .map(|p| match hash_file(p, limits, &clock) {
            Ok((sha, size)) => FileResult {
                sha256: Some(sha),
                size,
                known: hashes.is_some_and(|h| h.contains(&sha)),
                issue: None,
            },
            Err(issue) => FileResult {
                sha256: None,
                size: 0,
                known: false,
                issue: Some(issue),
            },
        })
        .collect();
    let mut scan = AppScan {
        files,
        ..AppScan::default()
    };
    if detect_trackers {
        let mut dex = DexPhase {
            trackers,
            limits,
            clock: &clock,
            read: 0,
            found: BTreeSet::new(),
            issues: Vec::new(),
            stop: false,
        };
        for (path, file) in paths.iter().zip(&scan.files) {
            match file.issue {
                // A file that was not hashed was not analysed either.
                Some(issue) => dex.report(issue),
                None if !dex.stop => dex.scan_file(path),
                None => {}
            }
        }
        scan.trackers = dex.found.into_iter().collect();
        scan.tracker_issues = dex.issues;
    }
    scan
}

/// SHA-256 and length of a regular file, read in chunks.
fn hash_file(path: &Path, limits: &AppLimits, clock: &Clock) -> Result<(Sha256, u64), ScanIssue> {
    // Refuse what is not a regular file before opening it (a FIFO would block).
    let meta = std::fs::metadata(path).map_err(|_| ScanIssue::Unreadable)?;
    if !meta.is_file() {
        return Err(ScanIssue::Unreadable);
    }
    if meta.len() > limits.max_file_bytes {
        return Err(ScanIssue::TooLarge);
    }
    let mut file = File::open(path).map_err(|_| ScanIssue::Unreadable)?;
    let mut hasher = sha2::Sha256::new();
    let mut buf = vec![0u8; HASH_CHUNK];
    let mut total = 0u64;
    loop {
        if clock.expired() {
            return Err(ScanIssue::TimeLimit);
        }
        let n = match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(_) => return Err(ScanIssue::Unreadable),
        };
        // The file may have grown since `metadata`: count what is read.
        total = total.saturating_add(n as u64);
        if total > limits.max_file_bytes {
            return Err(ScanIssue::TooLarge);
        }
        hasher.update(&buf[..n]);
    }
    Ok((hasher.finalize().into(), total))
}

/// State of the tracker phase across the files of one app.
struct DexPhase<'a> {
    trackers: &'a TrackerDb,
    limits: &'a AppLimits,
    clock: &'a Clock,
    /// Uncompressed DEX bytes read so far, probe bytes included.
    read: u64,
    found: BTreeSet<String>,
    issues: Vec<ScanIssue>,
    /// The deadline or the total DEX budget ended the phase.
    stop: bool,
}

impl DexPhase<'_> {
    fn report(&mut self, issue: ScanIssue) {
        if !self.issues.contains(&issue) {
            self.issues.push(issue);
        }
    }

    fn scan_file(&mut self, path: &Path) {
        if let Err(issue) = self.try_scan_file(path) {
            if issue == ScanIssue::TimeLimit {
                self.stop = true;
            }
            self.report(issue);
        }
    }

    /// Returns the issue that ended this file early; per-DEX issues that do
    /// not end it are reported directly.
    fn try_scan_file(&mut self, path: &Path) -> Result<(), ScanIssue> {
        if self.clock.expired() {
            return Err(ScanIssue::TimeLimit);
        }
        let mut reader = BufReader::new(File::open(path).map_err(|_| ScanIssue::Unreadable)?);
        // Bound the central directory before the ZIP reader parses it.
        let bound = declared_entry_bound(&mut reader, self.clock.0).map_err(|e| match e {
            BoundError::Io => ScanIssue::Unreadable,
            BoundError::TimeLimit => ScanIssue::TimeLimit,
        })?;
        if bound > u64::from(self.limits.max_entries) {
            return Err(ScanIssue::ZipLimit);
        }
        let file_len = reader
            .seek(std::io::SeekFrom::End(0))
            .map_err(|_| ScanIssue::Unreadable)?;
        let mut archive = zip::ZipArchive::new(reader).map_err(|_| ScanIssue::NotZip)?;
        if archive.len() as u64 > u64::from(self.limits.max_entries) {
            return Err(ScanIssue::ZipLimit);
        }
        if archive.has_duplicate_names() {
            // The reader keeps one of the copies; Android may use another.
            return Err(ScanIssue::Ambiguous);
        }
        // Sum of the compressed sizes claimed by the DEX entries read.
        let mut claimed_total = 0u64;
        for i in 0..archive.len() {
            if self.clock.expired() {
                return Err(ScanIssue::TimeLimit);
            }
            let is_dex = match archive.name_for_index(i) {
                Some(Ok(name)) => is_classes_dex_name(&name),
                // An unreadable name might be a DEX.
                _ => {
                    self.report(ScanIssue::DexInvalid);
                    continue;
                }
            };
            if !is_dex {
                continue;
            }
            let Ok(mut entry) = archive.by_index(i) else {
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
            let remaining = self.limits.max_total_dex_bytes.saturating_sub(self.read);
            let ratio_cap = claimed
                .max(1)
                .saturating_mul(self.limits.max_ratio)
                .max(RATIO_FLOOR);
            let cap = self.limits.max_dex_bytes.min(ratio_cap).min(remaining);
            // The declared size is only a capacity hint, bounded by `cap`.
            let hint = usize::try_from(entry.size().min(cap)).unwrap_or(0);
            let mut data = Vec::with_capacity(hint.saturating_add(1));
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
                    // The app's DEX budget is spent: nothing more is read.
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
