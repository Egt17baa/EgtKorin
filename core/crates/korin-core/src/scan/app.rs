// SPDX-License-Identifier: Apache-2.0
//! On-disk analysis of an installed app: the APK files of one package (base
//! and splits), read from their paths, never loaded whole.
//!
//! Two phases, in this order, so that the tracker phase can never cost a file
//! its hash:
//!
//! 1. Every path is opened once (non-blocking on Linux and Android, and only
//!    a regular file is kept), hashed (SHA-256, streaming, 64 KiB chunks) and
//!    matched against the known-malware set.
//! 2. With `detect_trackers`, every hashed file is read as a ZIP through the
//!    same handle, so the hash and the trackers describe the same file, and
//!    its top-level `classes*.dex` entries are decompressed one at a time,
//!    within [`AppLimits`], and matched against the tracker signatures.
//!    Anything that stops this phase short is reported in
//!    [`AppScan::tracker_issues`], never in the file's own result.
//!
//! All input is hostile: header values only ever tighten limits, and no
//! input makes this module panic.

use std::collections::BTreeSet;
use std::fs::File;
use std::io::{BufReader, ErrorKind, Read, Seek, SeekFrom};
use std::path::Path;
use std::time::{Duration, Instant};

use sha2::Digest;

use super::archive::{Limits, Zip64Search, declared_directory_bound};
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
    /// The archive repeats an entry name.
    Ambiguous,
    /// A DEX entry could not be read or is not a well-formed DEX.
    DexInvalid,
    /// A DEX entry is larger than `max_dex_bytes`, or the app's DEX
    /// exceeded `max_total_dex_bytes`, or its buffer could not be reserved.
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
    // Phase 1. The handles stay open (one per path) for phase 2.
    let hashed: Vec<Result<(File, Sha256, u64), ScanIssue>> = paths
        .iter()
        .map(|p| {
            let mut file = open_regular(p)?;
            let (sha, size) = hash_file(&mut file, limits, clock)?;
            Ok((file, sha, size))
        })
        .collect();
    let mut scan = AppScan {
        files: hashed
            .iter()
            .map(|h| match h {
                Ok((_, sha, size)) => FileResult {
                    sha256: Some(*sha),
                    size: *size,
                    known: hashes.is_some_and(|set| set.contains(sha)),
                    issue: None,
                },
                Err(issue) => FileResult {
                    sha256: None,
                    size: 0,
                    known: false,
                    issue: Some(*issue),
                },
            })
            .collect(),
        ..AppScan::default()
    };
    if detect_trackers {
        let mut dex = DexPhase {
            trackers,
            limits,
            clock,
            read: 0,
            found: BTreeSet::new(),
            issues: Vec::new(),
            stop: false,
        };
        for h in &hashed {
            match h {
                // A file that was not hashed was not analysed either.
                Err(issue) => dex.report(*issue),
                Ok((file, _, size)) if !dex.stop => dex.scan_file(file, *size),
                Ok(_) => {}
            }
        }
        scan.trackers = dex.found.into_iter().collect();
        scan.tracker_issues = dex.issues;
    }
    scan
}

/// Opens `path` for reading without blocking (a FIFO would block a plain
/// open until a writer appears) and keeps it only if the handle is a regular
/// file (fstat), so the check and the reads concern the same file.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn open_regular(path: &Path) -> Result<File, ScanIssue> {
    use rustix::fs::{Mode, OFlags, fcntl_getfl, fcntl_setfl, open};
    let flags = OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC | OFlags::NOCTTY;
    let file = File::from(open(path, flags, Mode::empty()).map_err(|_| ScanIssue::Unreadable)?);
    let meta = file.metadata().map_err(|_| ScanIssue::Unreadable)?;
    if !meta.is_file() {
        return Err(ScanIssue::Unreadable);
    }
    // Reads of a regular file ignore O_NONBLOCK; clear it all the same.
    let fl = fcntl_getfl(&file).map_err(|_| ScanIssue::Unreadable)?;
    fcntl_setfl(&file, fl - OFlags::NONBLOCK).map_err(|_| ScanIssue::Unreadable)?;
    Ok(file)
}

/// Other hosts (the CLI and tests off Linux): a plain open, which a FIFO can
/// block, then the same regular-file check on the handle.
#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn open_regular(path: &Path) -> Result<File, ScanIssue> {
    let file = File::open(path).map_err(|_| ScanIssue::Unreadable)?;
    let meta = file.metadata().map_err(|_| ScanIssue::Unreadable)?;
    if !meta.is_file() {
        return Err(ScanIssue::Unreadable);
    }
    Ok(file)
}

/// SHA-256 and length of an open regular file, read in chunks.
fn hash_file(
    file: &mut File,
    limits: &AppLimits,
    clock: &Clock,
) -> Result<(Sha256, u64), ScanIssue> {
    let meta = file.metadata().map_err(|_| ScanIssue::Unreadable)?;
    if meta.len() > limits.max_file_bytes {
        return Err(ScanIssue::TooLarge);
    }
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

    fn scan_file(&mut self, file: &File, hashed: u64) {
        if let Err(issue) = self.try_scan_file(file, hashed) {
            if issue == ScanIssue::TimeLimit {
                self.stop = true;
            }
            self.report(issue);
        }
    }

    /// Returns the issue that ended this file early; per-DEX issues that do
    /// not end it are reported directly.
    fn try_scan_file(&mut self, file: &File, hashed: u64) -> Result<(), ScanIssue> {
        if self.clock.expired() {
            return Err(ScanIssue::TimeLimit);
        }
        // `&File` reads and seeks the handle hashed in phase 1.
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
        if file_len != hashed {
            // Changed since it was hashed: the result would not describe it.
            return Err(ScanIssue::Unreadable);
        }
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

    /// Final review R4 M4: a file that changes between its hash (phase 1)
    /// and its DEX (phase 2) is refused, since what phase 2 found would
    /// describe a file other than the one hashed. Both phases use one
    /// handle, as in `scan_with_clock`.
    #[test]
    fn file_changed_between_hash_and_dex_is_refused() {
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
        let phase2 = |file: &File, hashed: u64| {
            let mut dex = DexPhase {
                trackers: &db,
                limits: &limits,
                clock: &clock,
                read: 0,
                found: BTreeSet::new(),
                issues: Vec::new(),
                stop: false,
            };
            dex.scan_file(file, hashed);
            (dex.found.into_iter().collect::<Vec<_>>(), dex.issues)
        };
        let mut file = open_regular(&path).unwrap();
        let (_, size) = hash_file(&mut file, &limits, &clock).unwrap();
        // Unchanged: the DEX of the file hashed is read.
        assert_eq!(phase2(&file, size), (vec!["fake".to_string()], vec![]));
        // Appended to after its hash: refused, nothing found.
        std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap()
            .write_all(b"appended after the hash")
            .unwrap();
        assert_eq!(phase2(&file, size), (vec![], vec![ScanIssue::Unreadable]));
    }
}
