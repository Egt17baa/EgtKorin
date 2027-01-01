// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
//! The analysis of a large file in pages: the same rules and the same walk as
//! [`analyze_file`](super::analyze_file), with larger limits, a few seconds at
//! a time (`docs/formats.md`, «Páginas de un archivo grande»).
//!
//! - **No state.** Each page says where the next one starts ([`PageCursor`],
//!   text for who asks); nothing is kept between two of them. The first one
//!   says the format and the facts of an APK, and the others only the entries
//!   and findings that follow.
//! - **The same file.** The cursor has the SHA-256 of the index of the ZIP
//!   (from its first directory record to its end), or of both ends of a file
//!   that is not one. With another one the page is [`CHANGED`] and nothing
//!   else: the analysis starts again, or stays incomplete.
//! - **The limits are of the whole file**, not of a page: the cursor has what
//!   the pages before it recorded, read and claimed.
//! - **The result is that of all the pages**: their lists and their issues
//!   together, and complete only with the page that has no next one and if no
//!   page has issues.
//! - An entry too large to hold is read as a stream: its hash and what its
//!   bytes look like. One that a ZIP reader may open is not opened, and that
//!   leaves the result incomplete.

use std::collections::HashSet;
use std::io::{Read, Seek};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use super::archive::{
    Deadline, Entry, EntryNames, HeaderSearch, Limits, PageVisitor, Progress, StreamLook, Walk,
    WalkIssue, hash_from, reader_has_end_record, walk_zip_page,
};
use super::axml::{ManifestInfo, parse_axml};
use super::file::{
    Analysis, Clocked, FileFormat, FileIssue, FileLimits, HEAD_LEN, Seen, Window,
    has_volume_marker, internal, is_hash_only, is_manifest, is_office, is_stream_hash_only,
    is_unopened_container, manifest_parent, pdf_search, sniff,
};
use super::media::media_format;
use super::reply::{
    ANALYZER_VERSION, Bounded, ELLIPSIS, FileReply, MAX_FILE_ENTRIES, MAX_FILE_FINDINGS,
    MAX_FILE_ISSUES, MAX_REPLY_BYTES, PROTOCOL_VERSION, RawApk, ReplyApk, ReplyEntry, ReplyError,
    ReplyFinding, check_consistent, check_lists, check_reply_len, is_file_issue, is_lower_sha256,
    is_platform_permission, json_error, json_len, present, shorten,
};
use super::trackers::TrackerDb;
use crate::hashset::Sha256;

const MIB: u64 = 1024 * 1024;
const GIB: u64 = 1024 * MIB;
/// The `kind` of a page's reply.
const KIND: &str = "page";
/// The issue of a page whose file is not the one of the page before. Only a
/// page has it, and then nothing else.
pub const CHANGED: &str = "changed";
/// Longest [`PageCursor`] as text, in bytes.
pub const MAX_CURSOR_BYTES: usize = 400;
/// Bytes of an entry's path in a page (`…` and its end if it is longer):
/// what tells it is its hash.
const ENTRY_PATH: usize = 64;
/// Bytes of a finding's path, in the same way.
const FINDING_PATH: usize = 1024;
/// Bytes of a reply kept for the cursor and the issues.
const RESERVE: usize = 2048;
/// A page with less room than this is full.
const FULL: usize = 1024;
/// Bytes of the end of a file that is not a ZIP that the cursor's hash covers.
const ENDS: u64 = 64 * 1024;

/// The limits of the analysis of a file in pages.
#[derive(Debug, Clone)]
pub struct PageLimits {
    /// Those of the whole file: 4 GiB of file, 10 000 entries, 8 GiB
    /// uncompressed, 15 minutes at most for one page; the others, as those of
    /// [`FileLimits`].
    pub file: FileLimits,
    /// Largest top-level entry read as a stream.
    pub max_streamed: u64,
    /// Most uncompressed bytes read to know the format and the facts of a ZIP
    /// in its first page: what one reading of a smaller file reads in all.
    pub max_facts: u64,
    /// A larger file whose first bytes are those of a picture, a video, a
    /// sound or a font is not read.
    pub max_media: u64,
    /// After this a page ends with the entry it is at.
    pub page_time: Duration,
    /// Most entries in a page.
    pub page_entries: usize,
}

impl Default for PageLimits {
    fn default() -> Self {
        let file = FileLimits::default();
        PageLimits {
            max_media: file.max_structure_bytes,
            max_facts: file.walk.max_total_uncompressed,
            file: FileLimits {
                max_structure_bytes: 4 * GIB,
                walk: Limits {
                    max_total_uncompressed: 8 * GIB,
                    ..file.walk
                },
                max_duration: Duration::from_secs(15 * 60),
                ..file
            },
            max_streamed: 8 * GIB,
            page_time: Duration::from_secs(3),
            page_entries: MAX_FILE_ENTRIES,
        }
    }
}

/// What a page reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stage {
    /// The search for JavaScript in a PDF, and then the one it says.
    Pdf(After),
    /// The search for a ZIP in a file that is not one.
    Raw,
    /// The entries of a ZIP.
    Zip,
}

/// What follows the search in a PDF.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum After {
    Raw,
    Zip,
    Nothing,
}

impl Stage {
    const ALL: [(&'static str, Stage); 5] = [
        ("pdf-raw", Stage::Pdf(After::Raw)),
        ("pdf-zip", Stage::Pdf(After::Zip)),
        ("pdf", Stage::Pdf(After::Nothing)),
        ("raw", Stage::Raw),
        ("zip", Stage::Zip),
    ];
}

/// Where a page starts. Its text ([`ToString`]) is for who asks for pages to
/// keep and to give back as it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PageCursor {
    format: FileFormat,
    stage: Stage,
    size: u64,
    /// Of the index of the ZIP, or of both ends of the file.
    mark: Sha256,
    /// In a ZIP, the next top-level entry; in the others, the next byte.
    next: u64,
    /// In a ZIP, the records of that entry already told; in the search for
    /// one, what is left of its budget.
    skip: u64,
    /// Of the entries before `next`.
    recorded: u64,
    read: u64,
    claimed: u64,
    /// Findings told so far.
    findings: u64,
}

impl std::fmt::Display for PageCursor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let stage = Stage::ALL.iter().find(|(_, s)| *s == self.stage);
        write!(
            f,
            "1.{ANALYZER_VERSION}.{}.{}.{}.{}",
            self.format.code(),
            stage.map_or("", |(name, _)| name),
            self.size,
            hex::encode(self.mark)
        )?;
        let counts = [self.next, self.skip, self.recorded, self.read, self.claimed];
        for n in counts.iter().chain([&self.findings]) {
            write!(f, ".{n}")?;
        }
        Ok(())
    }
}

impl PageCursor {
    /// The cursor that `text` is, exactly as a page wrote it.
    ///
    /// # Errors
    ///
    /// [`ReplyError::Cursor`]: it is none, or of another version of the
    /// analyzer.
    pub fn parse(text: &str) -> Result<PageCursor, ReplyError> {
        let read = || {
            if text.len() > MAX_CURSOR_BYTES {
                return None;
            }
            let fields: Vec<&str> = text.split('.').collect();
            let [_, _, format, stage, size, mark, counts @ ..] = fields.as_slice() else {
                return None;
            };
            let counts: Option<Vec<u64>> = counts.iter().map(|n| n.parse().ok()).collect();
            let [next, skip, recorded, read, claimed, findings] = *counts?.as_slice() else {
                return None;
            };
            let mark: Sha256 = is_lower_sha256(mark)
                .then(|| hex::decode(mark).ok()?.try_into().ok())
                .flatten()?;
            Some(PageCursor {
                format: FileFormat::ALL.into_iter().find(|f| f.code() == *format)?,
                stage: Stage::ALL.iter().find(|(name, _)| name == stage)?.1,
                size: size.parse().ok()?,
                mark,
                next,
                skip,
                recorded,
                read,
                claimed,
                findings,
            })
        };
        // Written back it is the same: both versions, and one form of each
        // number.
        read()
            .filter(|c| c.is_one() && c.to_string() == text)
            .ok_or(ReplyError::Cursor)
    }

    /// The format of the file, as the first page said.
    pub fn format(&self) -> FileFormat {
        self.format
    }

    /// Its fields agree.
    fn is_one(&self) -> bool {
        let is_zip = self.stage == Stage::Zip;
        let of_zip = matches!(
            self.format,
            FileFormat::Zip | FileFormat::Apk | FileFormat::OfficeOpenXml
        );
        let stage = match self.stage {
            Stage::Pdf(After::Zip) => matches!(self.format, FileFormat::Pdf | FileFormat::Apk),
            Stage::Pdf(_) => self.format == FileFormat::Pdf,
            Stage::Raw => !of_zip,
            Stage::Zip => true,
        };
        stage
            && !self.format.is_media()
            && self.findings <= MAX_FILE_FINDINGS as u64
            && (is_zip || (self.next <= self.size && self.recorded == 0))
            && self.told().is_some_and(|n| n <= MAX_FILE_ENTRIES as u64)
    }

    /// Entries that the pages before brought.
    fn told(&self) -> Option<u64> {
        match self.stage {
            Stage::Zip => self.recorded.checked_add(self.skip),
            Stage::Pdf(_) | Stage::Raw => Some(0),
        }
    }

    /// It is after `before`, of the same file: a chain of pages always ends.
    fn follows(&self, before: &PageCursor) -> bool {
        let place = |c: &PageCursor| {
            let told = if c.stage == Stage::Zip { c.skip } else { 0 };
            (!matches!(c.stage, Stage::Pdf(_)), c.next, told)
        };
        let same_stage = self.stage == before.stage;
        let is_next = matches!(
            (before.stage, self.stage),
            (Stage::Pdf(After::Raw), Stage::Raw) | (Stage::Pdf(After::Zip), Stage::Zip)
        );
        self.size == before.size
            && self.format == before.format
            && (same_stage || is_next)
            && (self.mark == before.mark || before.stage == Stage::Pdf(After::Zip))
            && place(self) > place(before)
            && self.recorded >= before.recorded
            && self.read >= before.read
            && self.findings >= before.findings
    }
}

/// One page: a file reply of a part of the file, and where the next starts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PageReply {
    /// The entries and findings of this page, and its issues; `apk` only in
    /// the first one.
    pub file: FileReply,
    /// The next page's [`PageCursor`], as text; `None`: this is the last.
    pub next: Option<String>,
}

impl PageReply {
    /// The last page of a file that cannot be read.
    pub fn unreadable(format: FileFormat) -> PageReply {
        PageReply {
            file: FileReply {
                format: format.code().to_string(),
                findings: Vec::new(),
                entries: Vec::new(),
                apk: None,
                issues: vec![FileIssue::Unreadable.code().to_string()],
            },
            next: None,
        }
    }

    /// Compact JSON, at most [`MAX_REPLY_BYTES`] for what [`analyze_page`]
    /// gives: `{"v":1,"kind":"page","analyzer":n,"format":…,"findings":[…],
    /// "entries":[…],"apk":…,"issues":[…],"next":…}`.
    pub fn to_json(&self) -> String {
        // Strings, booleans and integers: serialising them cannot fail.
        serde_json::to_string(&PageOut::of(&self.file, self.next.as_deref())).unwrap_or_default()
    }
}

#[derive(Serialize)]
struct PageOut<'a> {
    v: u32,
    kind: &'a str,
    analyzer: u32,
    format: &'a str,
    findings: &'a [ReplyFinding],
    entries: &'a [ReplyEntry],
    apk: Option<&'a ReplyApk>,
    issues: &'a [String],
    next: Option<&'a str>,
}

impl<'a> PageOut<'a> {
    fn of(r: &'a FileReply, next: Option<&'a str>) -> PageOut<'a> {
        PageOut {
            v: PROTOCOL_VERSION,
            kind: KIND,
            analyzer: ANALYZER_VERSION,
            format: &r.format,
            findings: &r.findings,
            entries: &r.entries,
            apk: r.apk.as_ref(),
            issues: &r.issues,
            next,
        }
    }
}

/// The reply of a page as its schema reads it.
#[derive(Deserialize)]
#[serde(remote = "Self", deny_unknown_fields)]
struct RawPage {
    v: u32,
    kind: String,
    analyzer: u32,
    format: String,
    findings: Bounded<ReplyFinding, MAX_FILE_FINDINGS>,
    entries: Bounded<ReplyEntry, MAX_FILE_ENTRIES>,
    /// Required, and may be `null`.
    #[serde(deserialize_with = "present")]
    apk: Option<Option<RawApk>>,
    issues: Bounded<String, MAX_FILE_ISSUES>,
    /// Required, and may be `null`.
    #[serde(deserialize_with = "present")]
    next: Option<Option<String>>,
}

crate::strict_json!(object RawPage);

/// Validates the reply to the page asked with `cursor` (`None`: the first),
/// as [`parse_reply`](super::parse_reply) does with a file's. Besides, a page
/// that is not the first has the format of its cursor and no `apk`;
/// [`CHANGED`] comes alone, and not in the first page; `next` is a cursor of
/// the same file further on, so a chain of pages always ends; and the page
/// brings as many entries and findings as both cursors count, or, if it is the
/// last, no more than are left: never more in all than a file may have.
///
/// # Errors
///
/// Those of [`parse_reply`](super::parse_reply), in its order, and
/// [`ReplyError::Cursor`]: of `cursor`, before anything else, or of `next`,
/// at the end.
pub fn parse_page(bytes: &[u8], cursor: Option<&str>) -> Result<PageReply, ReplyError> {
    let asked = cursor.map(PageCursor::parse).transpose()?;
    check_reply_len(bytes.len())?;
    let raw: RawPage = serde_json::from_slice(bytes).map_err(|e| json_error(&e.to_string()))?;
    if raw.v != PROTOCOL_VERSION {
        return Err(ReplyError::Protocol);
    }
    if raw.analyzer != ANALYZER_VERSION {
        return Err(ReplyError::Analyzer);
    }
    if raw.kind != KIND {
        return Err(ReplyError::WrongKind);
    }
    if !FileFormat::ALL.iter().any(|f| f.code() == raw.format) {
        return Err(ReplyError::UnknownFormat);
    }
    check_lists(&raw.findings.0, &raw.entries.0)?;
    let apk = raw.apk.flatten().map(RawApk::check).transpose()?;
    let mut seen = std::collections::BTreeSet::new();
    for code in &raw.issues.0 {
        if code != CHANGED && !is_file_issue(code) {
            return Err(ReplyError::UnknownIssue);
        }
        if !seen.insert(code.as_str()) {
            return Err(ReplyError::DuplicateIssue);
        }
    }
    let next = raw.next.flatten();
    let changed = seen.contains(CHANGED);
    let agrees = match &asked {
        None => !changed,
        Some(c) => {
            let alone = raw.findings.0.is_empty()
                && raw.entries.0.is_empty()
                && raw.issues.0.len() == 1
                && next.is_none();
            apk.is_none() && raw.format == c.format.code() && (!changed || alone)
        }
    };
    if !agrees {
        return Err(ReplyError::Inconsistent);
    }
    if asked.is_none() {
        check_consistent(&raw.format, apk.as_ref(), &seen)?;
    }
    let count = |c: &PageCursor| (c.told().unwrap_or(u64::MAX), c.findings);
    let (told, found) = asked.as_ref().map_or((0, 0), count);
    let told = told.saturating_add(raw.entries.0.len() as u64);
    let found = found.saturating_add(raw.findings.0.len() as u64);
    let agrees = if let Some(next) = &next {
        let next = PageCursor::parse(next)?;
        if next.format.code() != raw.format || asked.as_ref().is_some_and(|c| !next.follows(c)) {
            return Err(ReplyError::Cursor);
        }
        count(&next) == (told, found)
    } else {
        told <= MAX_FILE_ENTRIES as u64 && found <= MAX_FILE_FINDINGS as u64
    };
    if !agrees {
        return Err(ReplyError::Inconsistent);
    }
    Ok(PageReply {
        file: FileReply {
            format: raw.format,
            findings: raw.findings.0,
            entries: raw.entries.0,
            apk,
            issues: raw.issues.0,
        },
        next,
    })
}

/// One page of the analysis of the first `size` bytes of `r`: the first, or
/// the one that starts at `cursor`. It ends after `limits.page_time` with the
/// entry it is at, or when its reply is full. A page whose time (`deadline`,
/// or the limit of the file) runs out is the last one, with `time_limit`.
/// See the [module](self).
pub fn analyze_page<R: Read + Seek>(
    r: &mut R,
    size: u64,
    trackers: &TrackerDb,
    limits: &PageLimits,
    cursor: Option<&PageCursor>,
    deadline: &dyn Deadline,
) -> PageReply {
    let now = Instant::now();
    let pause_at = now.checked_add(limits.page_time);
    let clock = Clocked {
        outer: deadline,
        until: now.checked_add(limits.file.max_duration),
    };
    let mut page = Page {
        src: Window::new(r, size),
        limits,
        clock: &clock,
        pause_at,
        a: Analysis::new(),
        changed: false,
        findings: 0,
        next: None,
    };
    let start = match cursor {
        None => page.first(trackers),
        Some(c) => page.resume(c),
    };
    let (mut file, limited, _) = FileReply::from_analysis(&page.a_finished());
    if limited {
        file.mark_limited();
    }
    let mut told = Told::of(file, limits.page_entries);
    if let Some(start) = start {
        page.run(start, &mut told);
    }
    for issue in page.issues() {
        if !told.file.issues.contains(&issue) {
            told.file.issues.push(issue);
        }
    }
    if page.changed {
        told.file.findings.clear();
        told.file.entries.clear();
        told.file.issues = vec![CHANGED.to_string()];
        page.next = None;
    }
    PageReply {
        file: told.file,
        next: page.next.map(|c| c.to_string()),
    }
}

/// The lists of a page, and the room left in its reply.
struct Told {
    file: FileReply,
    used: usize,
    entries: usize,
}

impl Told {
    /// Starts with `file`, whose only large part may be its permissions: the
    /// ones of the platform first, and the others while they fit.
    fn of(mut file: FileReply, entries: usize) -> Told {
        let len = |file: &FileReply| json_len(&PageOut::of(file, None));
        if len(&file) > MAX_REPLY_BYTES - RESERVE
            && let Some(mut all) = file
                .apk
                .as_mut()
                .map(|a| std::mem::take(&mut a.permissions))
        {
            file.mark_limited();
            all.sort_by_key(|p| !is_platform_permission(p));
            let mut room = (MAX_REPLY_BYTES - RESERVE).saturating_sub(len(&file));
            all.retain(|p| {
                let cost = json_len(p) + 1;
                let fits = cost <= room;
                room = if fits { room - cost } else { 0 };
                fits
            });
            if let Some(apk) = file.apk.as_mut() {
                apk.permissions = all;
            }
        }
        Told {
            used: len(&file),
            file,
            entries,
        }
    }

    fn room(&self) -> usize {
        (MAX_REPLY_BYTES - RESERVE).saturating_sub(self.used)
    }

    fn is_full(&self) -> bool {
        self.file.entries.len() >= self.entries || self.room() < FULL
    }

    /// Adds an entry and its findings, if all of them fit.
    fn add(&mut self, entry: ReplyEntry, findings: Vec<ReplyFinding>) -> bool {
        let cost: usize = findings.iter().map(|f| json_len(f) + 1).sum();
        let cost = cost + json_len(&entry) + 1;
        if self.file.entries.len() >= self.entries || cost > self.room() {
            return false;
        }
        self.used += cost;
        self.file.entries.push(entry);
        self.file.findings.extend(findings);
        true
    }
}

/// A page being read.
struct Page<'a, 'r, R> {
    src: Window<'r, R>,
    limits: &'a PageLimits,
    clock: &'a Clocked<'a>,
    /// When it ends if it can.
    pause_at: Option<Instant>,
    a: Analysis,
    changed: bool,
    /// Findings told, by the pages before too.
    findings: u64,
    next: Option<PageCursor>,
}

impl<R: Read + Seek> Page<'_, '_, R> {
    fn a_finished(&mut self) -> super::FileAnalysis {
        std::mem::replace(&mut self.a, Analysis::new()).finish()
    }

    fn issues(&mut self) -> Vec<String> {
        self.a_finished().issues
    }

    /// The first page: the format, what is known of an APK, and where the
    /// entries start. `None`: there is nothing more to read.
    fn first(&mut self, trackers: &TrackerDb) -> Option<PageCursor> {
        let size = self.src.len;
        let large = size > self.limits.file.max_structure_bytes;
        let mut head = Vec::new();
        if (&mut self.src)
            .take(HEAD_LEN)
            .read_to_end(&mut head)
            .is_err()
        {
            self.a.issue(FileIssue::Unreadable);
            if large {
                self.a.issue(FileIssue::StructureTooLarge);
            }
            return None;
        }
        #[cfg(feature = "test-hooks")]
        if let Some(codes) = super::file::test_hook(&head) {
            self.a.probe = codes;
            return None;
        }
        let format = sniff(&head);
        let hash_only = format.is_hash_only()
            || is_unopened_container(&head)
            || has_volume_marker(&mut self.src);
        // A ZIP is also found by its end record, behind any other data.
        let zip = head.starts_with(b"PK\x03\x04")
            || head.starts_with(b"PK\x05\x06")
            || match reader_has_end_record(&mut self.src, size) {
                Ok(found) => found,
                Err(_) => {
                    self.a.issue(FileIssue::Unreadable);
                    if large {
                        self.a.issue(FileIssue::StructureTooLarge);
                    }
                    return None;
                }
            };
        if size > self.limits.max_media
            && format == FileFormat::Other
            && !hash_only
            && !zip
            && let Some(media) = media_format(&head)
        {
            self.a.format = media;
            self.a.issue(FileIssue::HashOnlyFormat);
            return None;
        }
        if large {
            self.a.issue(FileIssue::StructureTooLarge);
            return None;
        }
        self.a.format = format;
        if hash_only {
            self.a.issue(FileIssue::HashOnlyFormat);
        }
        let mut index = None;
        if zip {
            index = self.facts(trackers);
        }
        let after = match (zip, hash_only) {
            (true, _) => After::Zip,
            (false, false) => After::Raw,
            (false, true) => After::Nothing,
        };
        let stage = match (format, after) {
            (FileFormat::Pdf, _) => Stage::Pdf(after),
            (_, After::Zip) => Stage::Zip,
            (_, After::Raw) => Stage::Raw,
            (_, After::Nothing) => return None,
        };
        let mark = if stage == Stage::Zip {
            // Without an index the walk says why, and ends.
            index.unwrap_or_default()
        } else {
            self.ends()?
        };
        Some(PageCursor {
            format: self.a.format,
            stage,
            size,
            mark,
            next: 0,
            skip: if stage == Stage::Raw {
                HeaderSearch::new(size).budget
            } else {
                0
            },
            recorded: 0,
            read: 0,
            claimed: 0,
            findings: 0,
        })
    }

    /// The cursor of a page that is not the first, if the file is the same.
    fn resume(&mut self, c: &PageCursor) -> Option<PageCursor> {
        self.a.format = c.format;
        self.findings = c.findings;
        if c.size != self.src.len {
            self.changed = true;
            return None;
        }
        if c.stage != Stage::Zip {
            self.changed = self.ends()? != c.mark;
        }
        (!self.changed).then(|| c.clone())
    }

    /// The SHA-256 of both ends of the file.
    fn ends(&mut self) -> Option<Sha256> {
        let size = self.src.len;
        let start = hash_from(&mut self.src, 0, ENDS.min(size), self.clock);
        let end = hash_from(&mut self.src, size.saturating_sub(ENDS), size, self.clock);
        match (start, end) {
            (Ok(start), Ok(end)) => {
                let both = [start, end].concat();
                crate::hashset::sha256_reader(&both[..]).ok()
            }
            (Err(issue), _) | (_, Err(issue)) => {
                self.a.issue(FileIssue::of_walk(issue));
                None
            }
        }
    }

    /// The format of a ZIP and the facts of an APK, which every page needs:
    /// only the entries that say them are read. Returns the SHA-256 of its
    /// index.
    fn facts(&mut self, trackers: &TrackerDb) -> Option<Sha256> {
        let limits = &self.limits.file;
        let one_level = Limits {
            max_depth: 1,
            max_total_uncompressed: (limits.walk.max_total_uncompressed).min(self.limits.max_facts),
            ..limits.walk.clone()
        };
        let mut facts = Facts::default();
        let (walk, _) = walk_zip_page(
            &mut self.src,
            &one_level,
            &limits.top,
            0,
            self.clock,
            Progress::default(),
            &mut facts,
        );
        if walk.issues.contains(&WalkIssue::TimeLimit) {
            self.a.issue(FileIssue::TimeLimit);
        }
        if walk.issues.contains(&WalkIssue::Total) {
            // What was not read might have said another format.
            self.a.issue(FileIssue::Total);
        }
        let is_apk = facts.manifests > 0;
        self.a.zip_format(is_apk, facts.office);
        if is_apk {
            self.a.apk_facts(
                &mut self.src,
                trackers,
                limits,
                self.clock,
                facts.manifests,
                facts.manifest,
                &walk,
            );
        }
        facts.index
    }

    fn run(&mut self, mut at: PageCursor, told: &mut Told) {
        let pause_at = self.pause_at;
        let is_late = || pause_at.is_some_and(|p| Instant::now() >= p);
        if let Stage::Pdf(after) = at.stage {
            let mut pause = is_late;
            match pdf_search(&mut self.src, &mut at.next, self.clock, &mut pause) {
                Ok(None) => {
                    self.next = Some(at);
                    return;
                }
                Ok(Some(true)) => {
                    told.file.findings.push(ReplyFinding {
                        code: super::FindingCode::PdfJavaScript.code().to_string(),
                        path: String::new(),
                    });
                    self.findings += 1;
                }
                Ok(Some(false)) => {}
                Err(issue) => {
                    self.a.issue(issue);
                    if issue == FileIssue::TimeLimit {
                        return;
                    }
                }
            }
            at.findings = self.findings;
            (at.stage, at.next, at.skip) = match after {
                After::Zip => (Stage::Zip, 0, 0),
                After::Raw => (Stage::Raw, 0, HeaderSearch::new(at.size).budget),
                After::Nothing => return,
            };
            self.entries(at, after == After::Zip, told, &is_late);
        } else {
            self.entries(at, false, told, &is_late);
        }
    }

    /// The part after the one of a PDF. `is_new`: no page knows the index.
    fn entries(
        &mut self,
        at: PageCursor,
        is_new: bool,
        told: &mut Told,
        is_late: &dyn Fn() -> bool,
    ) {
        if at.stage == Stage::Raw {
            let mut search = HeaderSearch {
                at: at.next,
                budget: at.skip,
            };
            match search.run(&mut self.src, at.size, self.clock, &mut || is_late()) {
                Ok(Some(true)) => self.a.issue(FileIssue::Unreadable),
                Ok(Some(false)) => {}
                Ok(None) => {
                    self.next = Some(PageCursor {
                        next: search.at,
                        skip: search.budget,
                        ..at
                    });
                }
                Err(issue) => self.a.issue(FileIssue::of_walk(issue)),
            }
            return;
        }
        let from = Progress {
            next: usize::try_from(at.next).unwrap_or(usize::MAX),
            recorded: at.recorded,
            read: at.read,
            claimed: at.claimed,
        };
        let mut visitor = Entries {
            expected: (!is_new && at.mark != Sha256::default()).then_some(at.mark),
            index: None,
            changed: false,
            is_apk: at.format == FileFormat::Apk,
            seen: Vec::new(),
            parents: HashSet::new(),
            hash_only: false,
            capped: false,
            unit: from,
            skip: usize::try_from(at.skip).unwrap_or(usize::MAX),
            findings: self.findings,
            stopped: None,
            told,
            is_late,
        };
        let (mut walk, paused) = walk_zip_page(
            &mut self.src,
            &self.limits.file.walk,
            &self.limits.file.top,
            self.limits.max_streamed,
            self.clock,
            from,
            &mut visitor,
        );
        if !paused {
            // The entry that a limit ended in: what was read of it.
            let is_whole = visitor.flush(&mut walk);
            if is_whole || walk.issues.contains(&WalkIssue::TimeLimit) {
                visitor.stopped = None;
            }
        }
        for &issue in &walk.issues {
            self.a.issue(FileIssue::of_walk(issue));
        }
        if visitor.hash_only {
            self.a.issue(FileIssue::HashOnlyFormat);
        }
        if visitor.capped {
            self.a.issue(FileIssue::FindingsCap);
        }
        self.changed |= visitor.changed;
        self.findings = visitor.findings;
        self.next = visitor.stopped.map(|(unit, skip)| PageCursor {
            mark: visitor.index.unwrap_or(at.mark),
            next: unit.next as u64,
            skip: skip as u64,
            recorded: unit.recorded,
            read: unit.read,
            claimed: unit.claimed,
            findings: self.findings,
            ..at
        });
    }
}

/// Reads only the top-level entries that say what a ZIP is.
#[derive(Default)]
struct Facts {
    office: bool,
    manifests: usize,
    manifest: Option<ManifestInfo>,
    index: Option<Sha256>,
}

impl PageVisitor for Facts {
    fn wants(&mut self, names: &EntryNames) -> bool {
        is_manifest(names) || (!self.office && is_office(names))
    }

    fn entry(&mut self, _entry: &Entry, content: &[u8], names: &EntryNames) {
        self.office |= is_office(names);
        if is_manifest(names) {
            self.manifests += 1;
            if self.manifests == 1 {
                self.manifest = parse_axml(content);
            }
        }
    }

    fn index(&mut self, sha256: &Sha256, _entries: usize) -> bool {
        self.index = Some(*sha256);
        true
    }

    fn done(&mut self, walk: &mut Walk, _at: Progress) -> bool {
        walk.entries.clear();
        walk.unrecorded.clear();
        // Two manifests say no more than that there are two.
        self.manifests < 2
    }
}

/// The entries of a page. One top-level entry, with all that is inside it, is
/// read whole before any of it is told: only then is it known what it is.
struct Entries<'t> {
    /// The index of the pages before.
    expected: Option<Sha256>,
    index: Option<Sha256>,
    changed: bool,
    is_apk: bool,
    seen: Vec<Seen>,
    /// Paths of the archives of this entry that hold a manifest.
    parents: HashSet<String>,
    hash_only: bool,
    capped: bool,
    /// Where the entry being read starts, and how many of its records the
    /// page before told.
    unit: Progress,
    skip: usize,
    findings: u64,
    /// Where the next page starts.
    stopped: Option<(Progress, usize)>,
    told: &'t mut Told,
    is_late: &'t dyn Fn() -> bool,
}

impl Entries<'_> {
    /// Tells the records of the top-level entry just read; `false`: the page
    /// is full, and `stopped` says where.
    fn flush(&mut self, walk: &mut Walk) -> bool {
        let seen = std::mem::take(&mut self.seen);
        let parents = std::mem::take(&mut self.parents);
        let skip = std::mem::take(&mut self.skip);
        let entries = std::mem::take(&mut walk.entries);
        // Those with too long a name are only hashed.
        let unrecorded = std::mem::take(&mut walk.unrecorded);
        if skip > 0
            && skip >= entries.len() + unrecorded.len()
            && !walk.issues.contains(&WalkIssue::TimeLimit)
        {
            // The page before left some of them: it was another entry.
            self.changed = true;
            return false;
        }
        let seen = seen
            .into_iter()
            .map(Some)
            .chain(std::iter::repeat_with(|| None));
        let all = entries.into_iter().chain(unrecorded).zip(seen);
        for (at, (entry, seen)) in all.enumerate().skip(skip) {
            let codes = seen.iter().flat_map(|seen| {
                seen.findings(&entry.path, self.is_apk, parents.contains(&entry.path))
            });
            let path = internal(&entry.path);
            let mut findings: Vec<ReplyFinding> = codes
                .map(|code| ReplyFinding {
                    code: code.code().to_string(),
                    path: shorten(path, FINDING_PATH - ELLIPSIS.len()).into_owned(),
                })
                .collect();
            let left = (MAX_FILE_FINDINGS as u64).saturating_sub(self.findings);
            let found = findings.len();
            findings.truncate(usize::try_from(left).unwrap_or(usize::MAX));
            let told = findings.len();
            let entry = ReplyEntry {
                path: shorten(path, ENTRY_PATH - ELLIPSIS.len()).into_owned(),
                sha256: hex::encode(entry.sha256),
            };
            if !self.told.add(entry, findings) {
                self.stopped = Some((self.unit, at));
                return false;
            }
            self.capped |= told < found;
            self.findings += told as u64;
        }
        true
    }
}

impl PageVisitor for Entries<'_> {
    fn entry(&mut self, entry: &Entry, content: &[u8], names: &EntryNames) {
        if let Some(parent) = manifest_parent(&entry.path, names) {
            self.parents.insert(parent.to_string());
        }
        self.hash_only |= is_hash_only(content);
        self.seen.push(Seen::of(names, content));
    }

    fn may_stream(&mut self, names: &EntryNames) -> bool {
        // A manifest is read whole or not at all.
        !is_manifest(names)
    }

    fn streamed(&mut self, _entry: &Entry, look: &StreamLook, names: &EntryNames) {
        self.hash_only |= is_stream_hash_only(look);
        self.seen.push(Seen::of_stream(names, look));
    }

    fn index(&mut self, sha256: &Sha256, entries: usize) -> bool {
        // No page starts after the last entry.
        self.changed = self.expected.is_some_and(|e| e != *sha256) || self.unit.next > entries;
        self.index = Some(*sha256);
        !self.changed
    }

    fn done(&mut self, walk: &mut Walk, at: Progress) -> bool {
        if !self.flush(walk) {
            return false;
        }
        self.unit = at;
        if self.told.is_full() || (self.is_late)() {
            self.stopped = Some((at, 0));
            return false;
        }
        true
    }
}
