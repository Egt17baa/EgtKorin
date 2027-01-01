// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
//! Bounded, recursive ZIP walker. Treats the archive as hostile: uncompressed
//! sizes are counted while reading, and header values are only ever used to
//! *tighten* limits. The declared entry count is checked against the remaining
//! entry budget before the central directory is parsed, and every claimed
//! compressed size must lie inside the buffer (and their sum must fit in it)
//! before it is allowed to widen the ratio cap.

use std::collections::BTreeSet;
use std::io::{self, BufReader, Cursor, Read, Seek, SeekFrom};
use std::sync::Arc;

use sha2::Digest;
use zip::read::HasZipMetadata;

use crate::hashset::{Sha256, sha256_reader};

/// Minimum ratio-based cap: tiny entries that compress extremely well (a few
/// KB of text deflating to tens of bytes) must not trip `max_ratio`.
const RATIO_FLOOR: u64 = 1024 * 1024;
const ZIP_MAGIC: &[u8] = b"PK\x03\x04";
/// Longest entry name accepted; longer names are skipped (walk incomplete).
const MAX_NAME: usize = 1024;
/// Longest full `outer!/inner!/name` path accepted.
const MAX_PATH: usize = 4096;
/// Per-entry size cap inside nested archives (depth >= 2).
const NESTED_ENTRY_CAP: u64 = 32 * 1024 * 1024;
/// Size of the fixed part of the classic end-of-central-directory record.
const EOCD_LEN: usize = 22;
/// Tail searched for end records: the record, a maximal comment and slack
/// beyond the zip crate's own window, so no candidate it may use is missed.
const EOCD_WINDOW: usize = EOCD_LEN + (1 << 16) + 1024;
const EOCD_MAGIC: &[u8] = b"PK\x05\x06";
const EOCD64_LOCATOR_MAGIC: &[u8] = b"PK\x06\x07";
const EOCD64_LOCATOR_LEN: usize = 20;
const EOCD64_MAGIC: &[u8] = b"PK\x06\x06";
/// Fixed part of a ZIP64 end record, signature included.
const EOCD64_FIXED_LEN: usize = 56;
/// Signature and record-size field preceding a ZIP64 end record's body.
const EOCD64_OVERHEAD: u64 = 12;
/// Smallest `record_size` zip 9.9.0 accepts in a ZIP64 end record. APPNOTE
/// 4.3.14.1 defines the field as the record length minus its leading 12 bytes
/// (signature and the field itself), so a record without extensible data has
/// 56 - 12 = 44. zip checks `record_size < 44 - 4` (`blocks.rs`), so it also
/// accepts 40..=43; the bound must accept whatever zip does. Such a record
/// ends 52..=55 bytes after its signature, where the locator starts, so the
/// top byte of its little-endian 8-byte `cd_offset` field (bytes 48..56) is
/// a byte of the locator signature `PK\x06\x07`: 0x07, 0x06, 0x4B or 0x50
/// for sizes 40, 41, 42 and 43. `cd_offset` is then at least `0x06 << 56`,
/// far beyond any buffer, and the room check rejects it in zip and here.
const EOCD64_MIN_RECORD_SIZE: u64 = 40;
const CDFH_MAGIC: &[u8] = b"PK\x01\x02";
/// Smallest central-directory record (signature and fixed part).
const CDFH_MIN_LEN: u64 = 46;

/// Resource limits applied to a walk.
#[derive(Debug, Clone)]
pub struct Limits {
    /// Maximum archive nesting levels walked (the top-level archive is level 1).
    pub max_depth: u32,
    /// Maximum recorded entries across the whole walk.
    pub max_entries: u32,
    /// Maximum uncompressed bytes read across the whole walk, nested levels
    /// included. Each entry is read up to its cap plus one probe byte (to tell
    /// an entry over its cap from one that fits exactly), and every byte read
    /// counts, the probe byte too. Below the budget that byte fits in what is
    /// left; when the remaining budget is itself the entry's cap, the probe
    /// byte can be the one byte past it, and the walk then stops. So at most
    /// `max_total_uncompressed + 1` bytes are read, and recorded entries
    /// never exceed `max_total_uncompressed` in total.
    pub max_total_uncompressed: u64,
    /// Maximum uncompressed size of a single entry.
    pub max_entry_size: u64,
    /// Maximum uncompressed/compressed ratio of a single entry.
    pub max_ratio: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_depth: 3,
            max_entries: 10_000,
            max_total_uncompressed: 512 * 1024 * 1024,
            max_entry_size: 128 * 1024 * 1024,
            max_ratio: 100,
        }
    }
}

/// The limits of the top-level archive of a walk ([N4]): its entries are
/// capped by `max_entry` (nested entries by [`Limits::max_entry_size`] and
/// a fixed 32 MiB), and its central directory is bounded before the ZIP
/// reader parses it. The directory bounds also apply, at most, to nested
/// archives (whose own bounds are 32 MiB and 256 KiB).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TopLevel {
    /// Largest uncompressed top-level entry.
    pub max_entry: u64,
    /// Most bytes the ZIP reader may read to build the central directory
    /// (see `AppLimits::max_directory_bytes`): [`WalkIssue::Directory`].
    pub max_directory_bytes: u64,
    /// Most bytes the ZIP reader may search for the start of the central
    /// directory, summed over the end records it may try (see
    /// `AppLimits::max_searched_directory_bytes`): [`WalkIssue::Directory`].
    pub max_searched_directory_bytes: u64,
}

impl Default for TopLevel {
    /// 128 MiB per entry (the cap `korin scan` has always had), a 32 MiB
    /// directory and a 256 KiB search.
    fn default() -> Self {
        Self {
            max_entry: 128 * 1024 * 1024,
            max_directory_bytes: NESTED_DIRECTORY_BYTES,
            max_searched_directory_bytes: NESTED_SEARCHED_BYTES,
        }
    }
}

/// Directory bound of a nested archive (and default of the top level).
const NESTED_DIRECTORY_BYTES: u64 = 32 * 1024 * 1024;
/// Search bound of a nested archive (and default of the top level).
const NESTED_SEARCHED_BYTES: u64 = 256 * 1024;
/// Most that the directories of all the archives open at once may cost in
/// memory ([`DirectoryCost`]) for one more, inside them, to be opened.
const OPEN_DIRECTORIES_BYTES: u64 = 64 * 1024 * 1024;
/// Most that the directory of the outermost archive may cost.
const TOP_DIRECTORY_COST: u64 = 148 * 1024 * 1024;
/// What a directory may cost above its limit while it is opened: no entry is
/// in memory yet, so the room of the largest one is free.
const OPENING_ROOM: u64 = 64 * 1024 * 1024;
/// Heap that the ZIP reader needs for each record, besides its bytes.
const RECORD_COST: u64 = 210;
/// The same when it does not reserve the records beforehand: its tables
/// double as they grow.
const GROWING_RECORD_COST: u64 = 2 * RECORD_COST;
/// Heap of an extra field, besides its bytes.
const EXTRA_FIELD_COST: u64 = 48;
/// What an allocation of its own takes, however small.
const ALLOCATION_COST: u64 = 32;
/// Most heap per byte of a directory: fields of one byte of data.
const WORST_COST: u64 = 16;
/// Heap of a place in the table where the reader notes the records that come
/// before one it cannot read.
const FAILED_RECORD_COST: u64 = 88;
/// Uncompressed bytes read between two deadline checks inside an entry.
const READ_BLOCK: u64 = 64 * 1024;

/// A deadline the walk checks between entries and between 64 KiB blocks of
/// each entry. `scan::app`'s clock implements it.
pub trait Deadline {
    fn expired(&self) -> bool;
}

/// No deadline (`walk_zip`, `korin scan`).
struct NoDeadline;

impl Deadline for NoDeadline {
    fn expired(&self) -> bool {
        false
    }
}

/// Tests only: a deadline that expires at its `n`-th check (0: the first).
#[cfg(test)]
pub(crate) struct Countdown(pub(crate) std::cell::Cell<u64>);

#[cfg(test)]
impl Deadline for Countdown {
    fn expired(&self) -> bool {
        let n = self.0.get();
        if n == 0 {
            return true;
        }
        self.0.set(n - 1);
        false
    }
}

/// Why a walk is incomplete ([S15]): every cause has its variant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum WalkIssue {
    /// A nested archive deeper than [`Limits::max_depth`].
    Depth,
    /// More entries than [`Limits::max_entries`], or a nested directory
    /// declaring more than the entries left.
    Entries,
    /// [`Limits::max_total_uncompressed`] was reached; the walk stopped.
    Total,
    /// An entry larger than its cap ([`TopLevel::max_entry`] at the top,
    /// [`Limits::max_entry_size`] and 32 MiB nested), or without memory to
    /// read it.
    EntrySize,
    /// An entry expanding beyond [`Limits::max_ratio`] times its size.
    Ratio,
    /// A central directory over its byte or search bound.
    Directory,
    /// A ZIP64 locator that does not point at its end record (any level).
    Zip64Locator,
    /// Not a ZIP the reader accepts, or an entry that cannot be read:
    /// encrypted, an unsupported method, a bad header or name, claimed
    /// sizes outside the archive, a read error.
    Unreadable,
    /// The deadline passed; the walk stopped.
    TimeLimit,
    /// Readers disagree on an entry's name: a Unicode Path extra field
    /// names it differently from its header (Rust M1), or its local header
    /// differently from its directory record.
    UnicodePath,
    /// An archive repeats an entry name (see [`Walk::top_level_duplicates`]).
    Duplicates,
    /// An entry name or path too long to record (see [`Walk::unrecorded`]).
    NameTooLong,
}

impl WalkIssue {
    /// Every issue, in declaration order.
    pub const ALL: [WalkIssue; 12] = [
        WalkIssue::Depth,
        WalkIssue::Entries,
        WalkIssue::Total,
        WalkIssue::EntrySize,
        WalkIssue::Ratio,
        WalkIssue::Directory,
        WalkIssue::Zip64Locator,
        WalkIssue::Unreadable,
        WalkIssue::TimeLimit,
        WalkIssue::UnicodePath,
        WalkIssue::Duplicates,
        WalkIssue::NameTooLong,
    ];

    /// Stable code.
    pub fn code(self) -> &'static str {
        match self {
            WalkIssue::Depth => "depth",
            WalkIssue::Entries => "entries",
            WalkIssue::Total => "total",
            WalkIssue::EntrySize => "entry_size",
            WalkIssue::Ratio => "ratio",
            WalkIssue::Directory => "directory",
            WalkIssue::Zip64Locator => "zip64_locator",
            WalkIssue::Unreadable => "unreadable",
            WalkIssue::TimeLimit => "time_limit",
            WalkIssue::UnicodePath => "unicode_path",
            WalkIssue::Duplicates => "duplicates",
            WalkIssue::NameTooLong => "name_too_long",
        }
    }
}

/// A fully read file entry.
#[derive(Debug, Clone)]
pub struct Entry {
    /// `outer.zip!/inner/a.apk!/classes.dex`.
    pub path: String,
    /// Actual uncompressed size (as read).
    pub size: u64,
    pub sha256: Sha256,
}

/// Result of a walk.
#[derive(Debug, Clone, Default)]
pub struct Walk {
    pub entries: Vec<Entry>,
    /// True when any limit was hit or any entry/branch could not be read;
    /// always `!issues.is_empty()`.
    pub incomplete: bool,
    /// Why the walk is incomplete.
    pub issues: BTreeSet<WalkIssue>,
    /// True when the top-level archive repeats an entry name. The ZIP reader
    /// keeps only one of them, and Android may pick another, so callers must
    /// not trust name-based lookups (for example the manifest).
    pub top_level_duplicates: bool,
    /// Entries skipped because their name or path was too long. They are
    /// hashed (so known-malware lookups still work) but never visited or
    /// recursed into; `path` is truncated for display.
    pub unrecorded: Vec<Entry>,
}

impl Walk {
    fn flag(&mut self, issue: WalkIssue) {
        self.issues.insert(issue);
        self.incomplete = true;
    }
}

/// The visitor of a walk: each recorded entry, its contents and its names.
type Visit<'v> = dyn FnMut(&Entry, &[u8], &EntryNames) + 'v;

/// What the walk of a page tells who asked for it ([`walk_zip_page`]).
pub(crate) trait PageVisitor {
    /// Whether the top-level entry of these names is read; one that is not
    /// counts for nothing.
    fn wants(&mut self, _names: &EntryNames) -> bool {
        true
    }
    /// A recorded entry, at any level, with its contents.
    fn entry(&mut self, entry: &Entry, content: &[u8], names: &EntryNames);
    /// Whether the top-level entry of these names may be read as a stream if
    /// it is too large to hold.
    fn may_stream(&mut self, _names: &EntryNames) -> bool {
        true
    }
    /// A recorded top-level entry too large to hold, read as a stream.
    fn streamed(&mut self, _entry: &Entry, _look: &StreamLook, _names: &EntryNames) {}
    /// The SHA-256 of the archive's index, from its first directory record to
    /// the end, and how many entries it has: `false` stops the walk (another
    /// index than the one before).
    fn index(&mut self, _sha256: &Sha256, _entries: usize) -> bool {
        true
    }
    /// The top-level entry before `at` is done, with all that is inside it:
    /// what was recorded is in `walk`, for the visitor to take. `false` ends
    /// the page.
    fn done(&mut self, walk: &mut Walk, at: Progress) -> bool;
}

/// Where a page starts in the top-level directory, and what the pages before
/// it recorded, read and claimed: the limits are those of the whole archive.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Progress {
    /// The next top-level record.
    pub(crate) next: usize,
    /// Entries recorded so far, at any level.
    pub(crate) recorded: u64,
    /// Uncompressed bytes read so far.
    pub(crate) read: u64,
    /// Compressed bytes claimed by the top-level entries so far.
    pub(crate) claimed: u64,
}

/// A closure as the visitor of a walk in one go.
struct Whole<'a, 'v>(&'a mut Visit<'v>);

impl PageVisitor for Whole<'_, '_> {
    fn entry(&mut self, entry: &Entry, content: &[u8], names: &EntryNames) {
        (self.0)(entry, content, names);
    }

    fn done(&mut self, _walk: &mut Walk, _at: Progress) -> bool {
        true
    }
}

struct State<'a> {
    limits: &'a Limits,
    top: &'a TopLevel,
    deadline: &'a dyn Deadline,
    visit: &'a mut dyn PageVisitor,
    walk: Walk,
    total_read: u64,
    /// Entries recorded in the whole archive, those of earlier pages too.
    recorded: u64,
    /// What the directories of the archives open now cost in memory.
    open_directories: u64,
    /// Largest top-level entry read as a stream; 0: none is.
    max_streamed: u64,
    /// `Some`: a page of the top level, from there.
    page: Option<Progress>,
    /// The page ended before the archive did.
    paused: bool,
    stop: bool,
}

impl<'a> State<'a> {
    fn new(
        limits: &'a Limits,
        top: &'a TopLevel,
        deadline: &'a dyn Deadline,
        visit: &'a mut dyn PageVisitor,
    ) -> Self {
        State {
            limits,
            top,
            deadline,
            visit,
            walk: Walk::default(),
            total_read: 0,
            recorded: 0,
            open_directories: 0,
            max_streamed: 0,
            page: None,
            paused: false,
            stop: false,
        }
    }
}

impl State<'_> {
    /// Checks the deadline; once expired, the walk stops.
    fn expired(&mut self) -> bool {
        if self.deadline.expired() {
            self.walk.flag(WalkIssue::TimeLimit);
            self.stop = true;
        }
        self.stop
    }
}

/// Walk `bytes` as a ZIP named `name`, calling `visit` for every recorded
/// entry with its full contents. Never panics on malformed input. The same
/// walk as [`walk_zip_reader`], without a deadline, with the directory
/// bounds of [`TopLevel::default`] at every level and the top-level entry
/// cap of `limits.max_entry_size` (128 MiB by default).
pub fn walk_zip(
    bytes: &[u8],
    name: &str,
    limits: &Limits,
    visit: &mut dyn FnMut(&Entry, &[u8]),
) -> Walk {
    walk_bytes_named(bytes, name, limits, &mut |e, data, _| visit(e, data))
}

/// [`walk_zip`] with the entry names given to the visitor.
pub(crate) fn walk_bytes_named(
    bytes: &[u8],
    name: &str,
    limits: &Limits,
    visit: &mut Visit<'_>,
) -> Walk {
    // The default directory bounds; the top-level entry cap follows
    // `limits` (128 MiB with `Limits::default()`, as `TopLevel::default()`).
    let top = TopLevel {
        max_entry: limits.max_entry_size,
        ..TopLevel::default()
    };
    let mut visit = Whole(visit);
    let mut st = State::new(limits, &top, &NoDeadline, &mut visit);
    walk_level(&mut Cursor::new(bytes), name, 1, &mut st);
    st.walk
}

/// Walk the ZIP in `r` (named `name`) without loading it: the top level is
/// read through `r` (buffered), nested archives in memory. Before the ZIP
/// reader parses any level, its central directory is bounded
/// ([`WalkIssue::Directory`], [`WalkIssue::Zip64Locator`]). `deadline` is
/// checked before each level, each entry and each 64 KiB read of an entry;
/// once expired the walk stops ([`WalkIssue::TimeLimit`]). `visit` gets
/// every recorded entry with its contents and its names. Never panics.
pub fn walk_zip_reader<R: Read + Seek>(
    r: &mut R,
    name: &str,
    limits: &Limits,
    top: &TopLevel,
    deadline: &dyn Deadline,
    visit: &mut dyn FnMut(&Entry, &[u8], &EntryNames),
) -> Walk {
    let mut visit = Whole(visit);
    let mut st = State::new(limits, top, deadline, &mut visit);
    walk_level(&mut BufReader::new(r), name, 1, &mut st);
    st.walk
}

/// One page of [`walk_zip_reader`] with the name `""`: the top-level records
/// from `from.next` on, until `visit` ends it. The same walk, the same limits
/// over the whole archive, and the same issues, each in the page where it is
/// met; what judges the layout of the whole archive comes with its last
/// record. A top-level entry that declares more than [`TopLevel::max_entry`]
/// is read as a stream, up to `max_streamed` (0: none is, and it is over its
/// cap). Returns what the visitor left in the walk, and whether the page ended
/// before the archive did.
pub(crate) fn walk_zip_page<R: Read + Seek>(
    r: &mut R,
    limits: &Limits,
    top: &TopLevel,
    max_streamed: u64,
    deadline: &dyn Deadline,
    from: Progress,
    visit: &mut dyn PageVisitor,
) -> (Walk, bool) {
    let mut st = State::new(limits, top, deadline, visit);
    st.total_read = from.read;
    st.recorded = from.recorded;
    st.max_streamed = max_streamed;
    st.page = Some(from);
    walk_level(&mut BufReader::new(r), "", 1, &mut st);
    (st.walk, st.paused)
}

/// Longest prefix of `s` that fits in `n` bytes on a char boundary.
fn truncate_str(s: &str, n: usize) -> &str {
    let mut end = n.min(s.len());
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// First 256 bytes of `prefix!/name` followed by an ellipsis.
fn display_path(prefix: &str, name: &str) -> String {
    let mut d = String::with_capacity(264);
    for part in [prefix, "!/", name] {
        let room = 256 - d.len();
        d.push_str(truncate_str(part, room));
    }
    d.push('…');
    d
}

fn le_u16(b: &[u8], at: usize) -> Option<u64> {
    let v = b.get(at..at.checked_add(2)?)?;
    Some(u64::from(u16::from_le_bytes(v.try_into().ok()?)))
}

fn le_u32(b: &[u8], at: usize) -> Option<u64> {
    let v = b.get(at..at.checked_add(4)?)?;
    Some(u64::from(u32::from_le_bytes(v.try_into().ok()?)))
}

fn le_u64(b: &[u8], at: usize) -> Option<u64> {
    let v = b.get(at..at.checked_add(8)?)?;
    Some(u64::from_le_bytes(v.try_into().ok()?))
}

// Work counter for tests: buffer positions and end-record candidates
// examined by `declared_directory_bound`, so a test can assert that it stays linear
// without timing it. Compiled out of non-test builds (`probe` is then empty).
#[cfg(test)]
thread_local! {
    static PROBES: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

#[inline(always)]
fn probe() {
    #[cfg(test)]
    PROBES.with(|p| p.set(p.get() + 1));
}

#[cfg(test)]
fn reset_probes() {
    PROBES.with(|p| p.set(0));
}

#[cfg(test)]
fn probes() -> u64 {
    PROBES.with(std::cell::Cell::get)
}

/// The fields of a ZIP64 end record that the bound needs.
struct Eocd64 {
    disk_with_cd: u64,
    total: u64,
    cd_size: u64,
    cd_offset: u64,
}

/// Parses the ZIP64 end record whose bytes start `rec` (absolute offset
/// `at`) if zip 9.9 would accept it for a locator at `locator` (the
/// locator's own fields aside): its declared length ends exactly at the
/// locator, it is single-disk, and the declared records fit between the
/// directory offset and the record (zip rejects the record otherwise, before
/// reading any directory).
fn eocd64_parse(rec: &[u8], at: u64, locator: u64) -> Option<Eocd64> {
    if rec.get(..4)? != EOCD64_MAGIC {
        return None;
    }
    rec.get(..EOCD64_FIXED_LEN)?;
    let record_size = le_u64(rec, 4)?;
    let end = record_size.checked_add(EOCD64_OVERHEAD)?.checked_add(at)?;
    if record_size < EOCD64_MIN_RECORD_SIZE || end != locator {
        return None;
    }
    let r = Eocd64 {
        disk_with_cd: le_u32(rec, 20)?,
        total: le_u64(rec, 32)?,
        cd_size: le_u64(rec, 40)?,
        cd_offset: le_u64(rec, 48)?,
    };
    let single_disk = le_u32(rec, 16)? == 0 && le_u64(rec, 24)? == r.total;
    let room = r
        .total
        .saturating_mul(CDFH_MIN_LEN)
        .saturating_add(r.cd_offset);
    (single_disk && room <= at).then_some(r)
}

/// Positioned reads over a `Read + Seek` source of known length.
struct Src<'a, R: ?Sized> {
    r: &'a mut R,
    len: u64,
}

impl<R: Read + Seek + ?Sized> Src<'_, R> {
    fn fill(&mut self, at: u64, buf: &mut [u8]) -> io::Result<()> {
        self.r.seek(SeekFrom::Start(at))?;
        self.r.read_exact(buf)
    }

    /// The `N` bytes at `at`, or `None` when they are not all in the source.
    fn array<const N: usize>(&mut self, at: u64) -> io::Result<Option<[u8; N]>> {
        if at.checked_add(N as u64).is_none_or(|end| end > self.len) {
            return Ok(None);
        }
        let mut b = [0u8; N];
        self.fill(at, &mut b)?;
        Ok(Some(b))
    }
}

/// Heap zip 9.9 may hold per byte when it searches a range for the first
/// central-directory record (a directory whose declared size does not lead
/// to one): it keeps the position (8 bytes) of every 4-byte signature in the
/// range, twice while the search runs. Measured: 128 MiB for 32 MiB of
/// signatures.
const SEARCH_COST: u64 = 4;

/// What zip 9.9 may parse into memory for an archive, bounded before it
/// parses anything (see [`declared_directory_bound`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct DirectoryBound {
    /// Most central-directory records it parses.
    pub(crate) entries: u64,
    /// Most bytes it reads or searches to build the directory, counting
    /// [`SEARCH_COST`] for each byte searched.
    pub(crate) bytes: u64,
    /// Bytes it may search for a directory's first record, summed over every
    /// end record it may try: its cache of signature positions outlives each
    /// of them, and inserts the ones found in front of those it holds one at
    /// a time, so the time is quadratic in this sum (measured: 0.8 s for
    /// 512 KiB of signatures, 375 s for 8 MiB). Overlapping ranges count
    /// twice, which only overstates it. A directory that abuts its end
    /// record is found by one probe, not a search, and does not count.
    pub(crate) searched: u64,
    /// Records of every end record it may try, one after another.
    tried: u64,
    /// Where the records of the end record it is sure to use start, and how
    /// many it declares.
    sure: Option<(u64, u64)>,
    /// Bytes of the directories of the other end records it may try.
    unsure: u64,
    /// It may not reserve the records beforehand.
    grows: bool,
}

/// What a directory takes in memory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct DirectoryCost {
    /// While its archive is open.
    pub(crate) held: u64,
    /// With what is held only while it is opened.
    pub(crate) opening: u64,
}

impl DirectoryCost {
    /// Whether an archive that is in no other may be opened under this limit.
    pub(crate) fn fits(&self, limit: u64) -> bool {
        self.held <= limit && self.opening <= limit.saturating_add(OPENING_ROOM)
    }
}

impl DirectoryBound {
    /// What it costs in memory. Reads the directory once and keeps nothing of
    /// it; `deadline` is checked as it goes ([`io::ErrorKind::TimedOut`]).
    pub(crate) fn cost<R: Read + Seek + ?Sized>(
        &self,
        r: &mut R,
        deadline: &dyn Deadline,
    ) -> io::Result<DirectoryCost> {
        let parts = match self.sure {
            Some((start, total)) => parts_cost(r, start, total, deadline)?,
            None => 0,
        };
        let parts = parts.max(self.unsure.saturating_mul(WORST_COST));
        let record = if self.grows {
            GROWING_RECORD_COST
        } else {
            RECORD_COST
        };
        let held = self
            .entries
            .saturating_mul(record)
            .saturating_add(self.bytes)
            .saturating_add(parts);
        // A hash table of a power of two of places, seven eighths of them in
        // use, and the one before it while it grows.
        let places = self.tried.saturating_mul(8) / 7 + 1;
        let places = places
            .checked_next_power_of_two()
            .unwrap_or(u64::MAX / 1024);
        let failed = places.saturating_mul(FAILED_RECORD_COST) / 2 * 3;
        Ok(DirectoryCost {
            held,
            opening: held.saturating_add(failed),
        })
    }

    /// Notes a candidate of `total` records from `start` on, with `size`
    /// bytes of directory declared. `is_sure`: the crate tries no other after
    /// it.
    fn note(&mut self, total: u64, len: u64, start: u64, size: u64, is_sure: bool) {
        let bytes = len.saturating_sub(start);
        let most = bytes / CDFH_MIN_LEN;
        self.tried = self.tried.saturating_add(total.min(most));
        self.grows |= !is_sure || total > start || size / CDFH_MIN_LEN < total;
        if is_sure {
            self.sure = Some((start, total));
        } else {
            self.unsure = self.unsure.max(bytes);
        }
    }

    /// Counts a candidate the crate may use: `entries` records read from at
    /// the earliest `start` of a source of `len` bytes, or searched for from
    /// `start` on.
    fn widen(&mut self, entries: u64, len: u64, start: u64, searched: bool) {
        self.widen_until(entries, len, start, searched.then_some(len));
    }

    /// [`Self::widen`] for a candidate that, when `search_end` is given,
    /// searches `start..search_end` for its first record.
    fn widen_until(&mut self, entries: u64, len: u64, start: u64, search_end: Option<u64>) {
        let searched = search_end.is_some();
        if let Some(end) = search_end {
            self.searched = self.searched.saturating_add(end.saturating_sub(start));
        }
        let bytes = len.saturating_sub(start);
        let bytes = if searched {
            bytes.saturating_mul(SEARCH_COST)
        } else {
            bytes
        };
        self.entries = self.entries.max(entries);
        self.bytes = self.bytes.max(bytes);
    }
}

/// What the ZIP reader keeps of the extra fields and the comments of the
/// `total` records from `start` on, besides their bytes: each field parsed,
/// with its data apart; a name or a comment in Unicode twice; and a comment
/// that is not ASCII as it is written and as text, up to three times as long.
/// It ends where the reader does, at what is not a record.
fn parts_cost<R: Read + Seek + ?Sized>(
    r: &mut R,
    start: u64,
    total: u64,
    deadline: &dyn Deadline,
) -> io::Result<u64> {
    r.seek(SeekFrom::Start(start))?;
    let mut r = io::BufReader::with_capacity(READ_BLOCK as usize, r);
    let mut cost = 0u64;
    let mut part = Vec::new();
    for n in 0..total {
        if n % 256 == 0 && deadline.expired() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        let mut fixed = [0u8; CDFH_MIN_LEN as usize];
        match r.read_exact(&mut fixed) {
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => break,
            read => read?,
        }
        if &fixed[..4] != CDFH_MAGIC {
            break;
        }
        let mut read = |at: usize, part: &mut Vec<u8>| {
            part.clear();
            let len = u16::from_le_bytes([fixed[at], fixed[at + 1]]);
            (&mut r).take(u64::from(len)).read_to_end(part)
        };
        read(28, &mut part)?;
        read(30, &mut part)?;
        let mut extra = &part[..];
        while let (Some(id), Some(size)) = (le_u16(extra, 0), le_u16(extra, 2)) {
            cost += EXTRA_FIELD_COST;
            if size > 0 {
                cost += ALLOCATION_COST;
            }
            if [UNICODE_PATH_ID, UNICODE_COMMENT_ID].contains(&(id as u16)) {
                cost += size + ALLOCATION_COST;
            }
            extra = usize::try_from(size)
                .ok()
                .and_then(|size| extra.get(4 + size..))
                .unwrap_or_default();
        }
        read(32, &mut part)?;
        if !part.is_empty() {
            cost += ALLOCATION_COST;
        }
        if !part.is_ascii() {
            cost += 3 * part.len() as u64 + ALLOCATION_COST;
        }
    }
    Ok(cost)
}

/// Upper bound on the central-directory records zip 9.9 parses for the
/// archive in `r`, and on the bytes it reads to parse them, computed before
/// the crate parses anything, so a caller can refuse an archive whose
/// directory alone would exceed its entry or memory budget.
///
/// Mirrors the crate's selection: classic end records are tried from the
/// last one backwards, skipping those it rejects outright. The first record
/// it accepts *whose directory ends exactly where the record starts* is
/// final (the crate never falls back past such a record), so earlier
/// candidates, including fake ones in stored data, are not consulted. Records
/// it might use and then fall back from all count. Each count is clamped by
/// the bytes that could hold its records (at least 46 each). Reads the end
/// window (about 66 KiB) and a few fixed-size records. A ZIP64 locator whose
/// record is not where it points would make the crate search the whole
/// source, keeping every signature it finds and seeking twice per signature:
/// unbounded in time and memory on hostile input (about 40 MB and 0.4 s per
/// MiB of signatures, measured), and never needed by a well-formed archive.
/// This returns `Ok(None)` at once for such an archive, at every level.
/// Returns zero entries when there is no candidate (the crate then fails on
/// its own).
///
/// The bytes: the crate reads the declared number of records one after the
/// other from where the directory starts, up to the end of the source if
/// need be, whatever directory size the end record declares; so for each
/// candidate the bound is the bytes from the earliest start the crate may
/// use to the end of the source. That start is exact when the declared size
/// leads to a record (the crate's first choice); otherwise the crate
/// searches the bytes from the declared offset for the first record, and
/// each of them counts [`SEARCH_COST`]. A ZIP64 record's extensible data,
/// which the crate also reads, lies after its directory's start.
pub(crate) fn declared_directory_bound<R: Read + Seek + ?Sized>(
    r: &mut R,
) -> io::Result<Option<DirectoryBound>> {
    let len = r.seek(SeekFrom::End(0))?;
    let mut src = Src { r, len };
    let start = len.saturating_sub(EOCD_WINDOW as u64);
    // A candidate's locator lies up to 20 bytes before the window.
    let base = start.saturating_sub(EOCD64_LOCATOR_LEN as u64);
    let tail_len = usize::try_from(len - base).map_err(|_| io::ErrorKind::InvalidInput)?;
    let mut tail = vec![0u8; tail_len];
    src.fill(base, &mut tail)?;
    // Offset in `tail` of an absolute position at or after `base`.
    let rel = |abs: u64| usize::try_from(abs - base).unwrap_or(usize::MAX);
    let candidates: Vec<u64> = tail[rel(start)..]
        .windows(4)
        .inspect(|_| probe())
        .enumerate()
        .filter(|(_, w)| *w == EOCD_MAGIC)
        .map(|(i, _)| start + i as u64)
        .collect();
    let locator_of = |at: u64| -> Option<u64> {
        let total = le_u16(&tail, rel(at) + 10)?;
        let cd_size = le_u32(&tail, rel(at) + 12)?;
        let cd_offset = le_u32(&tail, rel(at) + 16)?;
        let maybe_zip64 = total == 0xFFFF || cd_size == 0xFFFF_FFFF || cd_offset == 0xFFFF_FFFF;
        let loc = at.checked_sub(EOCD64_LOCATOR_LEN as u64)?;
        let magic = tail.get(rel(loc)..rel(loc).checked_add(4)?);
        (maybe_zip64 && magic == Some(EOCD64_LOCATOR_MAGIC)).then_some(loc)
    };
    let mut max = DirectoryBound {
        entries: 0,
        bytes: 0,
        searched: 0,
        tried: 0,
        sure: None,
        unsure: 0,
        grows: false,
    };
    for &at in candidates.iter().rev() {
        probe();
        let Some(comment_len) = le_u16(&tail, rel(at) + 20) else {
            continue;
        };
        if at + EOCD_LEN as u64 + comment_len > len {
            continue;
        }
        if let Some(loc) = locator_of(at) {
            // ZIP64 path: the 16-bit counts of this record are never used.
            let l = rel(loc);
            let (Some(disk_with_cd), Some(eocd64_offset), Some(disks)) = (
                le_u32(&tail, l + 4),
                le_u64(&tail, l + 8),
                le_u32(&tail, l + 16),
            ) else {
                continue;
            };
            if eocd64_offset >= loc || disks > 1 {
                continue;
            }
            // The crate first tries the record where the locator points.
            let guess = src
                .array::<EOCD64_FIXED_LEN>(eocd64_offset)?
                .and_then(|rec| eocd64_parse(&rec, eocd64_offset, loc))
                .filter(|r| r.disk_with_cd == disk_with_cd);
            if let Some(r) = guess {
                // Found where the locator points: the archive offset is 0,
                // and the records start at the declared offset.
                max.widen(r.total, len, r.cd_offset, false);
                let is_sure = r.cd_offset.checked_add(r.cd_size) == Some(eocd64_offset);
                max.note(r.total, len, r.cd_offset, r.cd_size, is_sure);
                if is_sure {
                    return Ok(Some(max));
                }
                continue;
            }
            // Otherwise zip searches the whole source for a record ending
            // at the locator: refused.
            return Ok(None);
        }
        let field = |off| le_u16(&tail, rel(at) + off).unwrap_or(u64::MAX);
        let (disk, cd_disk, on_disk, total) = (field(4), field(6), field(8), field(10));
        let (Some(cd_size), Some(cd_offset)) =
            (le_u32(&tail, rel(at) + 12), le_u32(&tail, rel(at) + 16))
        else {
            continue;
        };
        if disk != 0 || cd_disk != 0 || on_disk != total {
            continue;
        }
        if total == 0 {
            if cd_offset > at {
                continue;
            }
            // No record is read; the end record's comment is.
            max.widen(0, len, at, false);
            return Ok(Some(max));
        }
        if cd_offset >= at {
            continue;
        }
        // Records are read from at or after `cd_offset`, each >= 46 bytes.
        let entries = total.min((len - cd_offset) / CDFH_MIN_LEN);
        let abutting = at
            .checked_sub(cd_size)
            .filter(|&s| s >= cd_offset && s + 4 <= at);
        if let Some(s) = abutting
            && src.array::<4>(s)?.as_ref().map(<[u8; 4]>::as_slice) == Some(CDFH_MAGIC)
        {
            // The crate's first choice, and final: no search.
            max.widen(entries, len, s, false);
            max.note(total, len, s, cd_size, true);
            return Ok(Some(max));
        }
        // The crate searches `cd_offset..at` for the first record.
        max.widen_until(entries, len, cd_offset, Some(at));
        max.note(total, len, cd_offset, cd_size, false);
    }
    Ok(Some(max))
}

/// Info-ZIP Unicode Path extra field (APPNOTE 4.6.9).
const UNICODE_PATH_ID: u16 = 0x7075;
/// Info-ZIP Unicode Comment extra field (APPNOTE 4.6.8).
const UNICODE_COMMENT_ID: u16 = 0x6375;
/// Version byte and CRC-32 before a Unicode Path field's name.
const UNICODE_PATH_HEADER: usize = 5;

/// The names one central-directory record gives its entry, read from the
/// record itself. zip 9.9 replaces the header name with a Unicode Path
/// field's name when the field's CRC matches the header name, and keeps no
/// public copy of the header name; Android's reader ignores the field.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct HeaderNames {
    /// The record's own name bytes.
    pub(crate) header: Vec<u8>,
    /// The name of every Unicode Path field of the record, in order.
    pub(crate) unicode_paths: Vec<Vec<u8>>,
}

/// Every name an entry may go by (Rust M1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntryNames {
    /// The name the ZIP reader gives (the one in [`Entry::path`]).
    pub shown: String,
    /// The header name, which Android uses (lossy UTF-8).
    pub raw: String,
    /// The names of the Unicode Path fields (lossy UTF-8), which other
    /// readers may use.
    pub unicode: Vec<String>,
    /// A Unicode Path field names the entry differently from its header:
    /// readers disagree on what the entry is called.
    pub differ: bool,
}

impl EntryNames {
    /// Whether `rule` holds for every name.
    pub fn all(&self, rule: impl Fn(&str) -> bool) -> bool {
        rule(&self.shown) && rule(&self.raw) && self.unicode.iter().all(|u| rule(u))
    }

    /// Whether `rule` holds for any of the names.
    pub fn any(&self, rule: impl Fn(&str) -> bool) -> bool {
        rule(&self.shown) || rule(&self.raw) || self.unicode.iter().any(|u| rule(u))
    }
}

/// The names of an entry the ZIP reader calls `shown`, given what its
/// central-directory record holds (`None`: no Unicode Path field, so the
/// header name is the one shown).
pub(crate) fn entry_names(shown: &str, header: Option<&HeaderNames>) -> EntryNames {
    let Some(h) = header else {
        return EntryNames {
            shown: shown.to_owned(),
            raw: shown.to_owned(),
            unicode: Vec::new(),
            differ: false,
        };
    };
    EntryNames {
        shown: shown.to_owned(),
        raw: String::from_utf8_lossy(&h.header).into_owned(),
        unicode: h
            .unicode_paths
            .iter()
            .map(|u| String::from_utf8_lossy(u).into_owned())
            .collect(),
        differ: h.unicode_paths.iter().any(|u| *u != h.header),
    }
}

/// The central-directory records that carry a Unicode Path field. Only where
/// they are: a directory may hold millions of these names, and each record is
/// read again when its entry is.
#[derive(Debug, Default)]
pub(crate) struct UnicodeRecords(Vec<u64>);

impl UnicodeRecords {
    /// The names in the record at `off`, if it is one of them.
    pub(crate) fn names<R: Read + Seek + ?Sized>(
        &self,
        r: &mut R,
        off: u64,
    ) -> io::Result<Option<HeaderNames>> {
        if self.0.binary_search(&off).is_err() {
            return Ok(None);
        }
        seek_near(r, off)?;
        let (header, extra, _) = central_record(r)?;
        Ok(Some(HeaderNames {
            header,
            unicode_paths: unicode_path_fields(&extra).map(<[u8]>::to_vec).collect(),
        }))
    }
}

/// The name and the extra field of the central-directory record at the
/// position of `r`, and the length of its comment, which is not read.
fn central_record<R: Read + ?Sized>(r: &mut R) -> io::Result<(Vec<u8>, Vec<u8>, usize)> {
    let mut fixed = [0u8; CDFH_MIN_LEN as usize];
    r.read_exact(&mut fixed)?;
    if &fixed[..4] != CDFH_MAGIC {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let field = |o: usize| usize::from(u16::from_le_bytes([fixed[o], fixed[o + 1]]));
    let mut header = vec![0u8; field(28)];
    r.read_exact(&mut header)?;
    let mut extra = vec![0u8; field(30)];
    r.read_exact(&mut extra)?;
    Ok((header, extra, field(32)))
}

/// Reads the central-directory records at `offsets` (absolute positions in
/// `r`, as the ZIP reader reports them in `central_header_start`) and
/// returns the ones that carry a Unicode Path
/// field. The offsets are visited in ascending order with forward relative
/// seeks, so a buffered `r` reads a contiguous directory once. A position
/// that does not hold a record is [`io::ErrorKind::InvalidData`] (the file
/// changed since the ZIP reader read it). `deadline` is checked before each
/// record; once expired the pass ends with [`io::ErrorKind::TimedOut`].
pub(crate) fn unicode_path_records<R: Read + Seek + ?Sized>(
    r: &mut R,
    mut offsets: Vec<u64>,
    deadline: &dyn Deadline,
) -> io::Result<UnicodeRecords> {
    offsets.sort_unstable();
    offsets.dedup();
    let mut found = Vec::new();
    let mut at = r.stream_position()?;
    for off in offsets {
        if deadline.expired() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        match off.checked_sub(at).and_then(|d| i64::try_from(d).ok()) {
            Some(delta) => r.seek_relative(delta)?,
            None => {
                r.seek(SeekFrom::Start(off))?;
            }
        }
        let (header, extra, comment_len) = central_record(r)?;
        r.seek_relative(comment_len as i64)?;
        at = off + CDFH_MIN_LEN + (header.len() + extra.len() + comment_len) as u64;
        if unicode_path_fields(&extra).next().is_some() {
            found.push(off);
        }
    }
    Ok(UnicodeRecords(found))
}

/// The names of the Unicode Path fields in a record's extra-field bytes.
/// Stops at the first field whose declared size overruns the bytes.
fn unicode_path_fields(mut extra: &[u8]) -> impl Iterator<Item = &[u8]> {
    let fields = std::iter::from_fn(move || {
        let id = le_u16(extra, 0)?;
        let end = 4 + usize::try_from(le_u16(extra, 2)?).ok()?;
        let data = extra.get(4..end)?;
        extra = extra.get(end..)?;
        Some((id, data))
    });
    fields
        .filter(|(id, _)| *id == u64::from(UNICODE_PATH_ID))
        .filter_map(|(_, data)| data.get(UNICODE_PATH_HEADER..))
}

/// Reads `entry` up to `cap` plus one probe byte (to tell an entry over its
/// cap from one that fits exactly), in blocks of [`READ_BLOCK`] with a
/// deadline check before each. Returns the bytes read, and whether the read
/// failed (`Some(issue)`); the bytes count against the total budget either
/// way. A buffer that cannot be reserved (a 32-bit address space without room
/// for it) is an entry too large to read, never an abort.
fn read_entry(
    entry: &mut impl Read,
    cap: u64,
    hint: usize,
    st: &mut State<'_>,
) -> (Vec<u8>, Option<WalkIssue>) {
    let limit = cap.saturating_add(1);
    let mut data = Vec::new();
    if data.try_reserve_exact(hint.saturating_add(1)).is_err() {
        return (data, Some(WalkIssue::EntrySize));
    }
    loop {
        if st.expired() {
            return (data, Some(WalkIssue::TimeLimit));
        }
        let want = (limit - data.len() as u64).min(READ_BLOCK);
        match entry.take(want).read_to_end(&mut data) {
            Ok(n) if (n as u64) < want => return (data, None),
            Ok(_) if data.len() as u64 >= limit => return (data, None),
            Ok(_) => {}
            Err(_) => return (data, Some(WalkIssue::Unreadable)),
        }
    }
}

/// Bytes of the start of a streamed entry kept to tell what it is.
const STREAM_HEAD: usize = 64 * 1024;

/// What a top-level entry read as a stream looks like ([`read_streamed`]).
#[derive(Default)]
pub(crate) struct StreamLook {
    /// Its first 64 KiB.
    pub(crate) head: Vec<u8>,
    /// Its last 512 bytes.
    pub(crate) last: Vec<u8>,
    /// It starts as a PE file, wherever its header is.
    pub(crate) pe: bool,
    pub(crate) pdf_javascript: bool,
    /// A ZIP, or what may be one: a reader may open it.
    pub(crate) zip: bool,
    /// A local header of a ZIP may be in it.
    pub(crate) local_header: bool,
}

/// Reads `entry` up to `cap` plus one probe byte without holding it, in
/// blocks of [`READ_BLOCK`] with a deadline check before each. Returns the
/// bytes read, and their SHA-256 with what they look like, or why not. What
/// only the bytes already gone could tell counts as a ZIP.
fn read_streamed(
    entry: &mut impl Read,
    cap: u64,
    st: &mut State<'_>,
) -> (u64, Result<(Sha256, StreamLook), WalkIssue>) {
    // Bytes of the end kept: an end record, and the locator before it.
    const KEEP: usize = EOCD_WINDOW + EOCD64_LOCATOR_LEN;
    let limit = cap.saturating_add(1);
    let mut hasher = sha2::Sha256::new();
    let mut look = StreamLook::default();
    let mut script = super::rules::PdfSearch::default();
    let mut is_pdf = false;
    let mut pe_at = None;
    // The last bytes read: `tail[0]` is at `read - tail.len()`.
    let mut tail: Vec<u8> = Vec::with_capacity(KEEP + READ_BLOCK as usize);
    let mut read = 0u64;
    loop {
        if st.expired() {
            return (read, Err(WalkIssue::TimeLimit));
        }
        if tail.len() > KEEP {
            tail.drain(..tail.len() - KEEP);
        }
        let old = tail.len();
        let want = (limit - read).min(READ_BLOCK);
        let n = match entry.take(want).read_to_end(&mut tail) {
            Ok(n) => n,
            Err(_) => return (read, Err(WalkIssue::Unreadable)),
        };
        let start = read - old as u64;
        read += n as u64;
        let end = (n as u64) < want;
        let new = &tail[old..];
        hasher.update(new);
        if look.head.len() < STREAM_HEAD {
            let more = new.len().min(STREAM_HEAD - look.head.len());
            look.head.extend_from_slice(&new[..more]);
            is_pdf = super::rules::is_pdf(&look.head);
            pe_at = super::rules::pe_header_at(&look.head);
        }
        // Its four bytes are in `tail` in one of the rounds: more than that
        // is kept of the round before.
        look.pe |= pe_at
            .and_then(|at| usize::try_from(at.checked_sub(start)?).ok())
            .and_then(|at| tail.get(at..at.checked_add(4)?))
            == Some(b"PE\0\0");
        // The last bytes of the round before may start a header.
        let from = old.saturating_sub(LFH_LEN as usize - 1);
        look.local_header = look.local_header
            || (from..tail.len()).any(|i| tail[i] == b'P' && plausible_local_header(&tail[i..]));
        if is_pdf && !look.pdf_javascript {
            look.pdf_javascript = script.feed(&tail[old..], end);
        }
        if end || read >= limit {
            break;
        }
    }
    let start = read - tail.len() as u64;
    let mut has_sig_at = |at: u64, sig: &[u8]| {
        let Some(at) = at.checked_sub(start) else {
            return true;
        };
        usize::try_from(at)
            .ok()
            .and_then(|at| tail.get(at..at.checked_add(4)?))
            == Some(sig)
    };
    look.zip =
        look.head.starts_with(ZIP_MAGIC) || end_record_opens(&tail, start, read, &mut has_sig_at);
    look.last = tail[tail.len().saturating_sub(512)..].to_vec();
    (read, Ok((hasher.finalize().into(), look)))
}

/// Bounds the central directory of the archive in `r` before the ZIP
/// reader parses it: what it costs in memory, or the issue that refuses it.
fn directory_cost<R: Read + Seek>(r: &mut R, depth: u32, st: &State<'_>) -> Result<u64, WalkIssue> {
    let bound = match declared_directory_bound(r) {
        Ok(Some(b)) => b,
        Ok(None) => return Err(WalkIssue::Zip64Locator),
        Err(_) => return Err(WalkIssue::Unreadable),
    };
    let (max_bytes, max_searched) = if depth >= 2 {
        (
            st.top.max_directory_bytes.min(NESTED_DIRECTORY_BYTES),
            st.top
                .max_searched_directory_bytes
                .min(NESTED_SEARCHED_BYTES),
        )
    } else {
        (
            st.top.max_directory_bytes,
            st.top.max_searched_directory_bytes,
        )
    };
    if bound.bytes > max_bytes || bound.searched > max_searched {
        return Err(WalkIssue::Directory);
    }
    // Parsing the central directory costs over 210 B of heap per record
    // before any entry is read. A nested archive is inflated data, so its
    // directory can be ~50x smaller in the input than in memory (N1: a
    // deflated 1 M-record directory is a 6.7 MB APK): refuse nested archives
    // whose directory may exceed what the walk can still record. A fake end
    // record can at worst skip that nested archive (which is itself recorded
    // and hashed). Of the top level, the first `max_entries` entries are
    // walked, whatever it has, if its directory fits in memory.
    if depth >= 2 {
        let budget = u64::from(st.limits.max_entries).saturating_sub(st.recorded);
        if bound.entries > budget {
            return Err(WalkIssue::Entries);
        }
    }
    let cost = bound.cost(r, st.deadline).map_err(|e| match e.kind() {
        io::ErrorKind::TimedOut => WalkIssue::TimeLimit,
        _ => WalkIssue::Unreadable,
    })?;
    let fits = if depth >= 2 {
        // The directories of the archives around it are still held.
        st.open_directories.saturating_add(cost.opening) <= OPEN_DIRECTORIES_BYTES
    } else {
        cost.fits(TOP_DIRECTORY_COST)
    };
    if !fits {
        return Err(WalkIssue::Directory);
    }
    Ok(cost.held)
}

/// Positions `r` at `at`, relative to where it is, so that a buffered
/// reader keeps its buffer when `at` is in it (Task 9 re-review r2-m1: an
/// absolute seek drops it, and a header read then refills 8 KiB).
fn seek_near<R: Read + Seek + ?Sized>(r: &mut R, at: u64) -> io::Result<()> {
    let here = r.stream_position()?;
    match i64::try_from(i128::from(at) - i128::from(here)) {
        Ok(delta) => r.seek_relative(delta),
        Err(_) => r.seek(SeekFrom::Start(at)).map(drop),
    }
}

/// Local header signature, fixed part and Zip64 field id.
const LFH_LEN: u64 = 30;
const ZIP64_EXTRA_ID: u64 = 0x0001;
/// General purpose flag: CRC and sizes follow the data (data descriptor).
const FLAG_DATA_DESCRIPTOR: u16 = 0x0008;
const DESCRIPTOR_MAGIC: &[u8] = b"PK\x07\x08";

/// What the local header of an entry says.
#[derive(Debug)]
pub(crate) struct LocalHeader {
    flags: u16,
    method: u16,
    crc: u32,
    /// `None`: a 32-bit field says 0xFFFFFFFF and no Zip64 field gives it.
    compressed: Option<u64>,
    uncompressed: Option<u64>,
    pub(crate) name: Vec<u8>,
    /// Where the entry's data starts, by this header.
    data_start: u64,
}

/// Reads the local header at `at` (its fixed part, name and, only when a
/// size needs it, its extra field).
pub(crate) fn local_header<R: Read + Seek + ?Sized>(r: &mut R, at: u64) -> io::Result<LocalHeader> {
    seek_near(r, at)?;
    let mut fixed = [0u8; LFH_LEN as usize];
    r.read_exact(&mut fixed)?;
    if &fixed[..4] != ZIP_MAGIC {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let u16_at = |o: usize| u16::from_le_bytes([fixed[o], fixed[o + 1]]);
    let u32_at =
        |o: usize| u32::from_le_bytes([fixed[o], fixed[o + 1], fixed[o + 2], fixed[o + 3]]);
    let (name_len, extra_len) = (u16_at(26), u16_at(28));
    let mut name = vec![0u8; usize::from(name_len)];
    r.read_exact(&mut name)?;
    let (c32, u32_) = (u32_at(18), u32_at(22));
    let mut compressed = Some(u64::from(c32));
    let mut uncompressed = Some(u64::from(u32_));
    if c32 == u32::MAX || u32_ == u32::MAX {
        let mut extra = vec![0u8; usize::from(extra_len)];
        r.read_exact(&mut extra)?;
        // APPNOTE 4.5.3: the 64-bit sizes of the fields that are 0xFFFFFFFF,
        // uncompressed first.
        let zip64 = extra_fields(&extra).find(|(id, _)| *id == ZIP64_EXTRA_ID);
        let mut at = 0;
        let mut next = |data: &[u8]| {
            let v = le_u64(data, at);
            at += 8;
            v
        };
        let data = zip64.map_or(&[][..], |(_, d)| d);
        if u32_ == u32::MAX {
            uncompressed = next(data);
        }
        if c32 == u32::MAX {
            compressed = next(data);
        }
    }
    let data_start = at
        .checked_add(LFH_LEN + u64::from(name_len) + u64::from(extra_len))
        .ok_or(io::ErrorKind::InvalidData)?;
    Ok(LocalHeader {
        flags: u16_at(6),
        method: u16_at(8),
        crc: u32_at(14),
        compressed,
        uncompressed,
        name,
        data_start,
    })
}

/// The `(id, data)` of each field of extra-field bytes, up to the first
/// whose declared size overruns them.
fn extra_fields(mut extra: &[u8]) -> impl Iterator<Item = (u64, &[u8])> {
    std::iter::from_fn(move || {
        let (id, size) = (le_u16(extra, 0)?, le_u16(extra, 2)?);
        let data = extra.get(4..4 + size as usize)?;
        extra = &extra[4 + size as usize..];
        Some((id, data))
    })
}

/// Where a local entry can end: right after its data, or, with bit 3,
/// after a data descriptor that matched in one of its four forms (with or
/// without signature, 4- or 8-byte sizes). Stored inline (review n1: no
/// heap list per directory record): the data's end and a mask of the
/// forms, bit 0 for no descriptor.
#[derive(Clone, Copy, Default)]
struct LocalEnds {
    data_end: u64,
    forms: u8,
}

impl LocalEnds {
    /// What each bit of `forms` adds to `data_end`.
    const LENGTHS: [u64; 5] = [0, 12, 16, 20, 24];

    fn is_empty(self) -> bool {
        self.forms == 0
    }

    fn iter(self) -> impl Iterator<Item = u64> {
        Self::LENGTHS
            .into_iter()
            .enumerate()
            .filter(move |(bit, _)| self.forms & (1 << bit) != 0)
            .filter_map(move |(_, len)| self.data_end.checked_add(len))
    }
}

/// Where the local entry ends when its header agrees with its directory
/// record on what a streaming reader (`ZipInputStream`) goes by: the data
/// descriptor flag, the method, and the CRC and sizes (in the header, or
/// in the data descriptor after the data, which is read to check it).
/// Empty when they disagree. Task 9 re-review o1: a reader that follows
/// the local headers must not get other data than the walk reads.
fn local_agrees<R: Read + Seek + ?Sized>(
    r: &mut R,
    local: &LocalHeader,
    entry: &impl HasZipMetadata,
) -> io::Result<LocalEnds> {
    let meta = entry.get_metadata();
    let descriptor = local.flags & FLAG_DATA_DESCRIPTOR != 0;
    if descriptor != meta.is_using_data_descriptor() {
        return Ok(LocalEnds::default());
    }
    let method_agrees = match meta.compression_method {
        zip::CompressionMethod::Stored => local.method == 0,
        zip::CompressionMethod::Deflated => local.method == 8,
        // Any other method is unreadable to the walk anyway.
        _ => true,
    };
    if !method_agrees {
        return Ok(LocalEnds::default());
    }
    let (crc, csize, usize_) = (meta.crc32, meta.compressed_size, meta.uncompressed_size);
    let Some(at) = local.data_start.checked_add(csize) else {
        return Ok(LocalEnds::default());
    };
    let mut ends = LocalEnds {
        data_end: at,
        forms: 0,
    };
    if !descriptor {
        let agrees = local.crc == crc
            && local.compressed == Some(csize)
            && local.uncompressed == Some(usize_);
        ends.forms = u8::from(agrees);
        return Ok(ends);
    }
    // With a descriptor the header's fields are zero (or the true values).
    let zero_or = |v: Option<u64>, want: u64| v.is_some_and(|v| v == 0 || v == want);
    if !(local.crc == 0 || local.crc == crc)
        || !zero_or(local.compressed, csize)
        || !zero_or(local.uncompressed, usize_)
    {
        return Ok(ends);
    }
    seek_near(r, at)?;
    let mut d = Vec::with_capacity(24);
    r.take(24).read_to_end(&mut d)?;
    // APPNOTE 4.3.9: an optional signature, the CRC, then both sizes in 4
    // bytes each (8 in a Zip64 entry). Every reading that matches agrees,
    // and the entry may end after any of them.
    // Bits of `LocalEnds::forms`: 12 and 20 bytes without the signature,
    // 16 and 24 with it.
    let bodies = [(0u8, Some(&d[..])), (1, d.strip_prefix(DESCRIPTOR_MAGIC))];
    for (signed, body) in bodies {
        let Some(b) = body else { continue };
        if le_u32(b, 0) != Some(u64::from(crc)) {
            continue;
        }
        if le_u32(b, 4) == Some(csize) && le_u32(b, 8) == Some(usize_) {
            ends.forms |= 1 << (1 + signed);
        }
        if le_u64(b, 4) == Some(csize) && le_u64(b, 12) == Some(usize_) {
            ends.forms |= 1 << (3 + signed);
        }
    }
    Ok(ends)
}

/// Most zipflinger virtual entries one level may skip (review I4); past
/// it the layout is not judged, and the walk is incomplete.
const MAX_VIRTUAL_ENTRIES: u32 = 1 << 16;

/// Past the zipflinger "virtual entries" from `at` (review I4): local
/// headers with no name, no flags, method 0, CRC 0 and sizes 0, whose
/// extra field fills a hole the Android Gradle Plugin's writer left. A
/// streaming reader reads each as an empty entry with no name: they hide
/// nothing. Stops at `limit`, past it, or at anything else; each one
/// costs one of `budget` (an error when spent), and every 256th checks the
/// deadline (review p1; a `TimedOut` error when expired).
fn skip_virtual_entries<R: Read + Seek + ?Sized>(
    r: &mut R,
    mut at: u64,
    limit: Option<u64>,
    budget: &mut u32,
    deadline: &dyn Deadline,
) -> io::Result<u64> {
    loop {
        if limit.is_some_and(|l| at >= l) {
            return Ok(at);
        }
        seek_near(r, at)?;
        let mut h = Vec::with_capacity(LFH_LEN as usize);
        (&mut *r).take(LFH_LEN).read_to_end(&mut h)?;
        let zero =
            |from: usize, to: usize| h.get(from..to).is_some_and(|b| b.iter().all(|&x| x == 0));
        let is_virtual =
            h.len() == LFH_LEN as usize && h.starts_with(ZIP_MAGIC) && zero(6, 10) && zero(14, 28);
        if !is_virtual {
            return Ok(at);
        }
        *budget = budget.checked_sub(1).ok_or(io::ErrorKind::QuotaExceeded)?;
        if budget.is_multiple_of(256) && deadline.expired() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        let extra = u64::from(u16::from_le_bytes([h[28], h[29]]));
        at = at
            .checked_add(LFH_LEN + extra)
            .ok_or(io::ErrorKind::InvalidData)?;
    }
}

/// Review I1: whether the local entries the directory names are all a
/// streaming reader (`ZipInputStream`, which reads local headers from the
/// start) can find. `spans` holds each entry's local header offset and
/// where it can end. The entries must follow each other, with nothing in
/// between but zipflinger virtual entries (review I4) that end exactly at
/// the next; data before the first must not start with a local header (a
/// ZIP in front of this one) once past virtual entries, and none must
/// follow the last past virtual entries (a signing block or other data
/// may). Reads 30 bytes per virtual entry, a bounded number; no search.
fn local_layout_is_contiguous<R: Read + Seek + ?Sized>(
    r: &mut R,
    mut spans: Vec<(u64, LocalEnds)>,
    deadline: &dyn Deadline,
) -> io::Result<bool> {
    spans.sort_unstable_by_key(|(start, _)| *start);
    let mut budget = MAX_VIRTUAL_ENTRIES;
    let is_local_header = |r: &mut R, at: u64| -> io::Result<bool> {
        seek_near(r, at)?;
        let mut sig = Vec::with_capacity(4);
        (&mut *r).take(4).read_to_end(&mut sig)?;
        Ok(sig == ZIP_MAGIC)
    };
    let first = spans.first().map(|(start, _)| *start);
    if first != Some(0) {
        let past = skip_virtual_entries(r, 0, first, &mut budget, deadline)?;
        if Some(past) != first && is_local_header(r, past)? {
            return Ok(false);
        }
    }
    for pair in spans.windows(2) {
        let next = pair[1].0;
        let mut reaches = false;
        for end in pair[0].1.iter() {
            if skip_virtual_entries(r, end, Some(next), &mut budget, deadline)? == next {
                reaches = true;
                break;
            }
        }
        if !reaches {
            return Ok(false);
        }
    }
    if let Some((_, ends)) = spans.last() {
        for end in ends.iter() {
            let past = skip_virtual_entries(r, end, None, &mut budget, deadline)?;
            if is_local_header(r, past)? {
                return Ok(false);
            }
        }
    }
    Ok(true)
}

/// Whether the last [`EOCD_WINDOW`] bytes of a `len`-byte source, `tail`
/// (which starts at `tail_start`), hold an end-of-central-directory record
/// that a ZIP reader may open (`java.util.zip.ZipFile`, libziparchive, the
/// ZIP reader here), even behind other data (Task 9 re-review o3): its
/// comment fits in the source, and it describes an empty ZIP, needs Zip64
/// (tried, never judged here), has a Zip64 locator just before it (review
/// I3: its directory is then before the Zip64 record, at offsets that may
/// be relative; the walk decides), or has a directory record signature
/// where it says the directory is or just before itself by the directory's
/// size (review m4: a record no reader opens hides nothing). `has_sig_at`
/// says whether a signature is at an offset; a read error there must
/// answer `true` (try it: never a skipped ZIP).
fn end_record_opens(
    tail: &[u8],
    tail_start: u64,
    len: u64,
    has_sig_at: &mut dyn FnMut(u64, &[u8]) -> bool,
) -> bool {
    let from = len
        .saturating_sub(EOCD_WINDOW as u64)
        .saturating_sub(tail_start);
    let Ok(from) = usize::try_from(from) else {
        return false;
    };
    let Some(t) = tail.get(from..) else {
        return false;
    };
    t.windows(4).enumerate().any(|(i, w)| {
        let at = tail_start + (from + i) as u64;
        let fits = le_u16(t, i + 20).is_some_and(|comment| {
            at.checked_add(EOCD_LEN as u64 + comment)
                .is_some_and(|end| end <= len)
        });
        if w != EOCD_MAGIC || !fits {
            return false;
        }
        let (Some(entries), Some(size), Some(offset)) =
            (le_u16(t, i + 10), le_u32(t, i + 12), le_u32(t, i + 16))
        else {
            return false;
        };
        if entries == 0 && size == 0 {
            return true;
        }
        if entries == 0xFFFF || size == 0xFFFF_FFFF || offset == 0xFFFF_FFFF {
            return true;
        }
        let locator = at.checked_sub(EOCD64_LOCATOR_LEN as u64);
        locator.is_some_and(|l| has_sig_at(l, EOCD64_LOCATOR_MAGIC))
            || has_sig_at(offset, CDFH_MAGIC)
            || at
                .checked_sub(size)
                .is_some_and(|d| has_sig_at(d, CDFH_MAGIC))
    })
}

/// Whether `bytes` are a ZIP the walk opens: a local header first, or an
/// end record at the end (a ZIP behind prepended data, such as a
/// self-extracting archive, Task 9 re-review o3; see [`end_record_opens`]).
pub(crate) fn looks_like_zip(bytes: &[u8]) -> bool {
    let mut has_sig_at = |at: u64, sig: &[u8]| {
        usize::try_from(at)
            .ok()
            .and_then(|at| bytes.get(at..at.checked_add(4)?))
            == Some(sig)
    };
    bytes.starts_with(ZIP_MAGIC) || end_record_opens(bytes, 0, bytes.len() as u64, &mut has_sig_at)
}

/// Compression methods a local header may plausibly name (stored, deflate,
/// deflate64, bzip2, LZMA, zstd, MP3, xz, AES).
const LFH_METHODS: [u16; 9] = [0, 8, 9, 12, 14, 93, 94, 95, 99];

/// Whether `b` starts with a plausible local file header: the signature, a
/// "version needed" of at most 6.3, a known method and a name of 1 to 4096
/// bytes. A stray `PK\3\4` in other data rarely passes.
fn plausible_local_header(b: &[u8]) -> bool {
    let Some(h) = b.get(..LFH_LEN as usize) else {
        return false;
    };
    let u16_at = |o: usize| u16::from_le_bytes([h[o], h[o + 1]]);
    h.starts_with(ZIP_MAGIC)
        && u16_at(4) & 0xFF <= 63
        && LFH_METHODS.contains(&u16_at(8))
        && (1..=4096).contains(&u16_at(26))
}

/// Random access to the bytes the
/// audit M5 search looks at, to confirm a candidate local header.
trait LookAt {
    fn len(&self) -> u64;
    /// Reads up to `buf.len()` bytes at `off`; fewer only at the end.
    fn read_at(&mut self, off: u64, buf: &mut [u8]) -> Result<usize, WalkIssue>;
    /// Checked before each block of a descriptor search.
    fn expired(&self) -> bool;
}

impl LookAt for &[u8] {
    fn len(&self) -> u64 {
        <[u8]>::len(self) as u64
    }

    fn read_at(&mut self, off: u64, buf: &mut [u8]) -> Result<usize, WalkIssue> {
        let from = usize::try_from(off).map_or(<[u8]>::len(self), |o| o.min(<[u8]>::len(self)));
        let n = buf.len().min(<[u8]>::len(self) - from);
        buf[..n].copy_from_slice(&self[from..from + n]);
        Ok(n)
    }

    fn expired(&self) -> bool {
        false
    }
}

struct ReaderAt<'a, R: Read + Seek + ?Sized> {
    r: &'a mut R,
    len: u64,
    deadline: &'a dyn Deadline,
}

impl<R: Read + Seek + ?Sized> LookAt for ReaderAt<'_, R> {
    fn len(&self) -> u64 {
        self.len
    }

    fn read_at(&mut self, off: u64, buf: &mut [u8]) -> Result<usize, WalkIssue> {
        if off >= self.len {
            return Ok(0);
        }
        let want = buf
            .len()
            .min(usize::try_from(self.len - off).unwrap_or(usize::MAX));
        self.r
            .seek(SeekFrom::Start(off))
            .map_err(|_| WalkIssue::Unreadable)?;
        let mut got = 0;
        while got < want {
            match self.r.read(&mut buf[got..want]) {
                Ok(0) => return Err(WalkIssue::Unreadable),
                Ok(n) => got += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(_) => return Err(WalkIssue::Unreadable),
            }
        }
        Ok(got)
    }

    fn expired(&self) -> bool {
        self.deadline.expired()
    }
}

/// Signatures of the records that may follow an entry's data: another local
/// header, a data descriptor, a directory record, the end records (ZIP64
/// too), a digital signature or archive extra data.
const NEXT_RECORDS: [[u8; 2]; 8] = [
    [3, 4],
    [7, 8],
    [1, 2],
    [5, 6],
    [6, 6],
    [6, 7],
    [5, 5],
    [6, 8],
];

/// Whether a ZIP record starts at `off`, or the bytes end there.
/// Its 4 bytes are paid from `budget` first (review 7 n1); none left counts
/// as a record, so the candidate as a ZIP.
fn record_or_end(
    src: &mut dyn LookAt,
    off: u64,
    budget: &mut SearchBudget,
) -> Result<bool, WalkIssue> {
    if off == src.len() {
        return Ok(true);
    }
    if !budget.take(4) {
        return Ok(true);
    }
    let mut sig = [0u8; 4];
    Ok(src.read_at(off, &mut sig)? == 4
        && sig.starts_with(b"PK")
        && NEXT_RECORDS.contains(&[sig[2], sig[3]]))
}

/// Bytes the confirmations of one M5 search may still read: each
/// candidate's header, name and extra field, charged before they are read
/// (review 6 I1), and the positions of a descriptor search, shared by every
/// candidate. When it runs out the
/// candidate counts as a ZIP: undecided is never "no ZIP".
struct SearchBudget(u64);

impl SearchBudget {
    /// Takes `n` bytes; `false` (and nothing taken) when fewer are left.
    fn take(&mut self, n: u64) -> bool {
        let ok = n <= self.0;
        if ok {
            self.0 -= n;
        }
        ok
    }
}

/// Whether the plausible local header at `at` is the
/// start of an entry a ZIP reader could read, not bytes that look like one
/// (x86-64 code comparing against `PK\3\4`). Its name is there and is a
/// name (no NUL or other control byte), and where its own sizes say its
/// data ends comes a ZIP record or the end of the bytes.
///
/// With the data-descriptor flag (bit 3) the sizes in the header may be 0:
/// a streaming writer (`java.util.zip.ZipOutputStream`, the `zip` crate's
/// stream writer, Info-ZIP to a pipe) writes them in the descriptor after
/// the data. The descriptor is then searched for: at some offset `p` past
/// the data start `d`, either `PK\7\8` with a compressed size of `p - d`
/// (4 or 8 bytes), which a streaming reader takes as the entry's end, or
/// the same descriptor without its optional signature followed by a ZIP
/// record or the end. A writer's output always passes:
/// APPNOTE 4.3.9 puts the descriptor right after the compressed data, so
/// its compressed size is exactly `p - d`, and after it comes the next
/// entry's local header, the central directory or, cut short, the end.
/// The search is bounded by `budget` and by the clock.
fn confirms_local_header(
    src: &mut dyn LookAt,
    at: u64,
    budget: &mut SearchBudget,
) -> Result<bool, WalkIssue> {
    let mut h = [0u8; LFH_LEN as usize];
    if !budget.take(LFH_LEN) {
        return Ok(true);
    }
    if src.read_at(at, &mut h)? < h.len() {
        return Ok(false);
    }
    let field = |o: usize, n: usize| -> u64 {
        h[o..o + n]
            .iter()
            .rev()
            .fold(0, |v, &b| (v << 8) | u64::from(b))
    };
    let (flags, name_len, extra_len) = (field(6, 2), field(26, 2), field(28, 2));
    // Review 6 I1: what may be read next is paid for first.
    if !budget.take(name_len + extra_len) {
        return Ok(true);
    }
    let mut name = vec![0u8; name_len as usize];
    if src.read_at(at + LFH_LEN, &mut name)? < name.len()
        || name.iter().any(|&b| b < 0x20 || b == 0x7f)
    {
        return Ok(false);
    }
    let data = at + LFH_LEN + name_len + extra_len;
    let mut size = field(18, 4);
    if size == 0xFFFF_FFFF {
        // ZIP64: the sizes are in the extra field (original, then
        // compressed). Without them the entry's end is not known here.
        let mut extra = vec![0u8; extra_len as usize];
        if src.read_at(at + LFH_LEN + name_len, &mut extra)? < extra.len() {
            return Ok(false);
        }
        let mut i = 0;
        let mut found = None;
        while let (Some(id), Some(n)) = (le_u16(&extra, i), le_u16(&extra, i + 2)) {
            if id == 1 && n >= 16 {
                found = le_u64(&extra, i + 12);
                break;
            }
            i += 4 + n as usize;
        }
        match found {
            Some(n) => size = n,
            None => return Ok(true),
        }
    }
    let descriptor = flags & 8 != 0;
    if !(descriptor && size == 0) {
        let Some(next) = data.checked_add(size) else {
            return Ok(false);
        };
        if record_or_end(src, next, budget)? {
            return Ok(true);
        }
        // An unsigned descriptor (CRC and two sizes of 4 or 8 bytes). Past
        // `u64::MAX` (review 6 m1) nothing follows: not confirmed here.
        if !descriptor {
            return Ok(false);
        }
        for skip in [12, 20] {
            if let Some(at) = next.checked_add(skip)
                && record_or_end(src, at, budget)?
            {
                return Ok(true);
            }
        }
        return Ok(false);
    }
    find_descriptor(src, data, budget)
}

/// The descriptor search of [`confirms_local_header`] from the data start
/// `data`, block by block.
fn find_descriptor(
    src: &mut dyn LookAt,
    data: u64,
    budget: &mut SearchBudget,
) -> Result<bool, WalkIssue> {
    const SLACK: usize = 24;
    let mut buf = vec![0u8; READ_BLOCK as usize + SLACK];
    let mut block = data;
    while block < src.len() {
        if src.expired() {
            return Err(WalkIssue::TimeLimit);
        }
        // The whole read, slack included, is paid for first (review 7 n1).
        let want = (buf.len() as u64).min(src.len() - block);
        if !budget.take(want) {
            return Ok(true);
        }
        let n = src.read_at(block, &mut buf[..want as usize])?;
        let b = &buf[..n];
        let span = n.min(READ_BLOCK as usize);
        for i in 0..span {
            let p = block + i as u64;
            let dist = p - data;
            let signed = b.get(i..i + 4) == Some(DESCRIPTOR_MAGIC);
            if signed && (le_u32(b, i + 8) == Some(dist) || le_u64(b, i + 8) == Some(dist)) {
                return Ok(true);
            }
            let off = if signed { i + 4 } else { i };
            // CRC, then the compressed size in 4 or 8 bytes.
            if le_u32(b, off + 4) == Some(dist)
                && record_or_end(src, p + off as u64 - i as u64 + 12, budget)?
            {
                return Ok(true);
            }
            if le_u64(b, off + 4) == Some(dist)
                && record_or_end(src, p + off as u64 - i as u64 + 20, budget)?
            {
                return Ok(true);
            }
        }
        block += span as u64;
    }
    Ok(false)
}

/// Bytes of a new search budget beyond eight times the bytes searched: room
/// for one header with the longest name and extra field it may declare.
const SEARCH_SLACK: u64 = 128 * 1024;

/// A new search budget: eight times the bytes plus [`SEARCH_SLACK`].
fn search_budget(len: u64) -> SearchBudget {
    SearchBudget(len.saturating_mul(8).saturating_add(SEARCH_SLACK))
}

/// Whether `bytes` hold a local file header anywhere (audit M5): for bytes
/// that are not walked as a ZIP, a ZIP some reader may still open (by its
/// local headers) that was not read. A candidate counts only when
/// [`confirms_local_header`] confirms it.
pub(crate) fn contains_local_header(bytes: &[u8]) -> bool {
    let mut src = bytes;
    contains_local_header_in(bytes, &mut src)
}

/// [`contains_local_header`] with the confirmations reading from `src` (the
/// same bytes; a test counts what it reads). No clock here: the bytes it
/// reads beyond one pass over `bytes` are at most the search budget, eight
/// times their length plus [`SEARCH_SLACK`].
fn contains_local_header_in(bytes: &[u8], src: &mut dyn LookAt) -> bool {
    let mut budget = search_budget(bytes.len() as u64);
    (0..bytes.len()).any(|i| {
        bytes[i] == b'P'
            && plausible_local_header(&bytes[i..])
            && confirms_local_header(src, i as u64, &mut budget).unwrap_or(true)
    })
}

/// [`contains_local_header`] on the `len` bytes of `r`, read in blocks of
/// [`READ_BLOCK`] with `deadline` checked before each (and before each
/// block of a descriptor search). A read error is
/// [`WalkIssue::Unreadable`], the deadline [`WalkIssue::TimeLimit`].
pub(crate) fn reader_contains_local_header<R: Read + Seek + ?Sized>(
    r: &mut R,
    len: u64,
    deadline: &dyn Deadline,
) -> Result<bool, WalkIssue> {
    let mut at = HeaderSearch::new(len);
    at.run(r, len, deadline, &mut || false)
        .map(|found| found == Some(true))
}

/// Where the search of [`reader_contains_local_header`] is, so that another
/// call can go on with it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct HeaderSearch {
    /// Every position before it is decided.
    pub(crate) at: u64,
    /// What is left of its search budget.
    pub(crate) budget: u64,
}

impl HeaderSearch {
    pub(crate) fn new(len: u64) -> HeaderSearch {
        HeaderSearch {
            at: 0,
            budget: search_budget(len).0,
        }
    }

    /// Goes on with the search until it ends or `pause` says so, asked after
    /// each block: `None`, and `self` is where to go on from.
    pub(crate) fn run<R: Read + Seek + ?Sized>(
        &mut self,
        r: &mut R,
        len: u64,
        deadline: &dyn Deadline,
        pause: &mut dyn FnMut() -> bool,
    ) -> Result<Option<bool>, WalkIssue> {
        // Bytes carried to the next block, so a header split by its edge is seen.
        let keep = LFH_LEN as usize - 1;
        let mut budget = SearchBudget(self.budget);
        let mut buf: Vec<u8> = Vec::with_capacity(READ_BLOCK as usize + keep);
        // Offset of `buf[0]`, and of the next byte to read.
        let mut base = self.at.min(len);
        let mut next = base;
        loop {
            if deadline.expired() {
                return Err(WalkIssue::TimeLimit);
            }
            r.seek(SeekFrom::Start(next))
                .map_err(|_| WalkIssue::Unreadable)?;
            let n = (&mut *r)
                .take(READ_BLOCK.min(len - next))
                .read_to_end(&mut buf)
                .map_err(|_| WalkIssue::Unreadable)?;
            next += n as u64;
            let end = next == len || n == 0;
            // Positions before `decided` have every byte a header needs.
            let decided = if end {
                buf.len()
            } else {
                buf.len().saturating_sub(keep)
            };
            for i in 0..decided {
                if buf[i] == b'P' && plausible_local_header(&buf[i..]) {
                    let mut src = ReaderAt {
                        r: &mut *r,
                        len,
                        deadline,
                    };
                    if confirms_local_header(&mut src, base + i as u64, &mut budget)? {
                        return Ok(Some(true));
                    }
                }
            }
            if end {
                return Ok(Some(false));
            }
            buf.drain(..decided);
            base += decided as u64;
            (self.at, self.budget) = (base, budget.0);
            if pause() {
                return Ok(None);
            }
        }
    }
}

/// Whether the `len` bytes of `r` end with an end record that a ZIP reader
/// may open (see [`end_record_opens`]); reads the last [`EOCD_WINDOW`]
/// bytes and 4 bytes where a record says its directory is.
pub(crate) fn reader_has_end_record<R: Read + Seek + ?Sized>(
    r: &mut R,
    len: u64,
) -> io::Result<bool> {
    let start = len.saturating_sub(EOCD_WINDOW as u64);
    let mut tail =
        vec![0u8; usize::try_from(len - start).map_err(|_| io::ErrorKind::InvalidInput)?];
    r.seek(SeekFrom::Start(start))?;
    r.read_exact(&mut tail)?;
    let mut has_sig_at = |at: u64, want: &[u8]| {
        if let Some(sig) = at
            .checked_sub(start)
            .and_then(|o| usize::try_from(o).ok())
            .and_then(|o| tail.get(o..o.checked_add(4)?))
        {
            return sig == want;
        }
        if at.checked_add(4).is_none_or(|end| end > len) {
            return false;
        }
        let mut sig = [0u8; 4];
        // A read error: try it as a ZIP (the walk then says it failed).
        r.seek(SeekFrom::Start(at))
            .and_then(|_| r.read_exact(&mut sig))
            .map_or(true, |()| sig == want)
    };
    Ok(end_record_opens(&tail, start, len, &mut has_sig_at))
}

/// The parsed directory of one archive level, and what its entries have told
/// so far.
struct Level<'p> {
    archive: Arc<zip::read::ZipArchiveMetadata>,
    /// The names of the records with a Unicode Path field (Rust M1), which
    /// the ZIP reader replaces with the field's.
    headers: UnicodeRecords,
    prefix: &'p str,
    depth: u32,
    /// The top level of a page.
    is_page: bool,
    buffer_len: u64,
    /// Sum of the compressed sizes claimed so far in this archive.
    claimed_total: u64,
    /// Each entry's local header offset and where it can end (review I1).
    spans: Vec<(u64, LocalEnds)>,
}

/// Walks one archive level read through `r`; nested archives are walked
/// from memory.
fn walk_level<R: Read + Seek>(r: &mut R, prefix: &str, depth: u32, st: &mut State<'_>) {
    if st.expired() {
        return;
    }
    let cost = match directory_cost(r, depth, st) {
        Ok(cost) => cost,
        Err(issue) => {
            st.walk.flag(issue);
            st.stop |= issue == WalkIssue::TimeLimit;
            return;
        }
    };
    st.open_directories = st.open_directories.saturating_add(cost);
    walk_open_level(r, prefix, depth, st);
    st.open_directories = st.open_directories.saturating_sub(cost);
}

/// [`walk_level`] once its directory may be parsed.
fn walk_open_level<R: Read + Seek>(r: &mut R, prefix: &str, depth: u32, st: &mut State<'_>) {
    let Ok(buffer_len) = r.seek(SeekFrom::End(0)) else {
        st.walk.flag(WalkIssue::Unreadable);
        return;
    };
    // The parsed directory, without the archive's hold on the reader:
    // entries are read through `r`, which the record pass needs too.
    let Ok(archive) = zip::ZipArchive::new(&mut *r).map(|a| a.metadata()) else {
        st.walk.flag(WalkIssue::Unreadable);
        return;
    };
    if archive.has_duplicate_names() {
        st.walk.flag(WalkIssue::Duplicates);
        if depth == 1 {
            st.walk.top_level_duplicates = true;
        }
    }
    // Rust M1: the header name of every record with a Unicode Path field,
    // which the ZIP reader replaces with the field's.
    let records = (0..archive.len())
        .filter_map(|i| archive.entry(i).ok().map(|e| e.central_header_start()))
        .collect();
    let headers = match unicode_path_records(r, records, st.deadline) {
        Ok(h) => h,
        Err(e) if e.kind() == io::ErrorKind::TimedOut => {
            st.walk.flag(WalkIssue::TimeLimit);
            st.stop = true;
            return;
        }
        Err(_) => {
            st.walk.flag(WalkIssue::Unreadable);
            return;
        }
    };
    let page = if depth == 1 { st.page } else { None };
    if page.is_some() && !index_is_known(r, &archive, buffer_len, st) {
        return;
    }
    let from = page.unwrap_or_default();
    // Sized once by the parsed directory, 24 bytes a record (review n1); in a
    // page only for what is left of it.
    let left = archive.len().saturating_sub(from.next);
    let mut level = Level {
        archive,
        headers,
        prefix,
        depth,
        is_page: page.is_some(),
        buffer_len,
        claimed_total: from.claimed,
        spans: Vec::with_capacity(left),
    };
    for i in from.next..level.archive.len() {
        if st.expired() {
            return;
        }
        if matches!(walk_entry(r, i, &mut level, st), Flow::Stop) || st.stop {
            return;
        }
        if level.is_page {
            let at = Progress {
                next: i + 1,
                recorded: st.recorded,
                read: st.total_read,
                claimed: level.claimed_total,
            };
            if !st.visit.done(&mut st.walk, at) {
                st.paused = true;
                return;
            }
        }
    }
    // What the pages before this one checked of each entry, for the layout
    // of them all.
    let len = level.archive.len();
    for i in 0..from.next.min(len) {
        if i % 256 == 0 && st.expired() {
            return;
        }
        if let Some(span) = span_of(r, i, &level) {
            level.spans.push(span);
        }
    }
    let Level { archive, spans, .. } = level;
    // Review I1: a local entry no record names is read by a streaming
    // reader and never by this walk. An entry whose local header could not
    // be checked, or a name the directory holds twice (the ZIP reader keeps
    // one record, so the other's local entry is a gap), has already made
    // the walk incomplete.
    if spans.len() == archive.len() && !archive.has_duplicate_names() {
        match local_layout_is_contiguous(r, spans, st.deadline) {
            Ok(true) => {}
            Err(e) if e.kind() == io::ErrorKind::TimedOut => {
                st.walk.flag(WalkIssue::TimeLimit);
                st.stop = true;
            }
            Ok(false) | Err(_) => st.walk.flag(WalkIssue::Unreadable),
        }
    }
}

/// Whether the next entry of a level is read after one.
enum Flow {
    Next,
    Stop,
}

/// Where the entry `i` starts and can end, as [`walk_entry`] tells it.
fn span_of<R: Read + Seek>(r: &mut R, i: usize, level: &Level<'_>) -> Option<(u64, LocalEnds)> {
    let entry = level.archive.entry(i).ok()?;
    let local = local_header(r, entry.header_start()).ok()?;
    let ends = local_agrees(r, &local, &entry).ok()?;
    (!ends.is_empty()).then(|| (entry.header_start(), ends))
}

/// Gives the page's visitor the SHA-256 of the archive's index: from its
/// first directory record to the end of the `len` bytes of `r`. `false`: the
/// walk stops, with its issue if the index could not be read.
fn index_is_known<R: Read + Seek>(
    r: &mut R,
    archive: &zip::read::ZipArchiveMetadata,
    len: u64,
    st: &mut State<'_>,
) -> bool {
    let first = (0..archive.len())
        .filter_map(|i| archive.entry(i).ok().map(|e| e.central_header_start()))
        .min();
    // No record: the end records, and what may be before them.
    let start = first.unwrap_or_else(|| len.saturating_sub(EOCD_WINDOW as u64));
    match hash_from(r, start.min(len), len, st.deadline) {
        Ok(sha256) => st.visit.index(&sha256, archive.len()),
        Err(issue) => {
            st.walk.flag(issue);
            false
        }
    }
}

/// The SHA-256 of the bytes of `r` from `start` to `end`.
pub(crate) fn hash_from<R: Read + Seek + ?Sized>(
    r: &mut R,
    start: u64,
    end: u64,
    deadline: &dyn Deadline,
) -> Result<Sha256, WalkIssue> {
    r.seek(SeekFrom::Start(start))
        .map_err(|_| WalkIssue::Unreadable)?;
    let mut hasher = sha2::Sha256::new();
    let mut buf = vec![0u8; READ_BLOCK as usize];
    let mut left = end.saturating_sub(start);
    while left > 0 {
        if deadline.expired() {
            return Err(WalkIssue::TimeLimit);
        }
        let want = usize::try_from(left).map_or(buf.len(), |l| l.min(buf.len()));
        r.read_exact(&mut buf[..want])
            .map_err(|_| WalkIssue::Unreadable)?;
        hasher.update(&buf[..want]);
        left -= want as u64;
    }
    Ok(hasher.finalize().into())
}

/// Reads the entry `i` of a level, and what is inside it.
fn walk_entry<R: Read + Seek>(
    r: &mut R,
    i: usize,
    level: &mut Level<'_>,
    st: &mut State<'_>,
) -> Flow {
    let Ok(entry) = level.archive.entry(i) else {
        st.walk.flag(WalkIssue::Unreadable);
        return Flow::Next;
    };
    // The names come first: zip 9.9 decides "directory" from the name
    // it shows, which a Unicode Path field may replace (review I1).
    let Ok(shown) = entry.name() else {
        st.walk.flag(WalkIssue::Unreadable);
        return Flow::Next;
    };
    let Ok(header) = level.headers.names(r, entry.central_header_start()) else {
        st.walk.flag(WalkIssue::Unreadable);
        return Flow::Next;
    };
    let names = entry_names(&shown, header.as_ref());
    if names.differ {
        st.walk.flag(WalkIssue::UnicodePath);
    }
    if level.is_page && !st.visit.wants(&names) {
        return Flow::Next;
    }
    // Re-review I2 (and part of o1): the local header may name the
    // entry differently from its directory record; a streaming reader
    // (`ZipInputStream`) goes by the local name.
    let central_raw = header
        .as_ref()
        .map_or(entry.name_raw(), |h| h.header.as_slice());
    let Ok(local) = local_header(r, entry.header_start()) else {
        st.walk.flag(WalkIssue::Unreadable);
        return Flow::Next;
    };
    if local.name != central_raw {
        st.walk.flag(WalkIssue::UnicodePath);
    }
    // o1: the local header's flags, method, CRC and sizes (or its data
    // descriptor) must agree with the directory record, or a reader
    // that follows the local headers may get other data.
    match local_agrees(r, &local, &entry) {
        Ok(ends) if !ends.is_empty() => level.spans.push((entry.header_start(), ends)),
        _ => st.walk.flag(WalkIssue::Unreadable),
    }
    // Skipped as a directory only when every name ends in `/` (Android
    // treats only `/` as a directory; zip also takes `\`) and it holds
    // no data; otherwise it is read as the file another reader sees.
    if names.all(|n| n.ends_with('/')) && entry.compressed_size() == 0 && entry.size() == 0 {
        return Flow::Next;
    }
    if st.recorded >= u64::from(st.limits.max_entries) {
        st.walk.flag(WalkIssue::Entries);
        st.stop = true;
        return Flow::Stop;
    }
    let Ok(mut file) = entry.with_reader(&mut *r, zip::read::ZipReadOptions::new()) else {
        // Encrypted, unsupported method, bad local header...
        st.walk.flag(WalkIssue::Unreadable);
        return Flow::Next;
    };
    // The claimed compressed size widens the ratio cap, so it must
    // describe bytes that exist: inside the archive, and not shared with
    // other entries (their sum cannot exceed the archive).
    let claimed = file.compressed_size();
    let in_bounds = file
        .data_start()
        .and_then(|start| start.checked_add(claimed))
        .is_some_and(|end| end <= level.buffer_len);
    if !in_bounds {
        st.walk.flag(WalkIssue::Unreadable);
        return Flow::Next;
    }
    level.claimed_total = level.claimed_total.saturating_add(claimed);
    if level.claimed_total > level.buffer_len {
        // Overlapping entries: nothing in this archive can be trusted.
        st.walk.flag(WalkIssue::Unreadable);
        return Flow::Stop;
    }
    let entry_name = &names.shown;
    let too_long = entry_name.len() > MAX_NAME
        || level
            .prefix
            .len()
            .saturating_add(2)
            .saturating_add(entry_name.len())
            > MAX_PATH;
    let path = if too_long {
        display_path(level.prefix, entry_name)
    } else {
        format!("{}!/{entry_name}", level.prefix)
    };
    let remaining = st
        .limits
        .max_total_uncompressed
        .saturating_sub(st.total_read);
    // [N4] The top level has its own cap; nested entries have
    // `max_entry_size`, never more than 32 MiB.
    let streamed = level.is_page
        && st.max_streamed > 0
        && file.size() > st.top.max_entry
        && st.visit.may_stream(&names);
    let size_cap = if level.depth >= 2 {
        st.limits.max_entry_size.min(NESTED_ENTRY_CAP)
    } else if streamed {
        st.max_streamed
    } else {
        st.top.max_entry
    };
    let ratio_cap = claimed
        .max(1)
        .saturating_mul(st.limits.max_ratio)
        .max(RATIO_FLOOR);
    let cap = size_cap.min(ratio_cap).min(remaining);
    let issue_over = |cap: u64| {
        if cap == remaining {
            WalkIssue::Total
        } else if ratio_cap < size_cap {
            WalkIssue::Ratio
        } else {
            WalkIssue::EntrySize
        }
    };
    if streamed {
        let (read, seen) = read_streamed(&mut file, cap, st);
        drop(file);
        st.total_read = st.total_read.saturating_add(read);
        let (sha256, look) = match seen {
            Ok(seen) if read <= cap => seen,
            other => {
                let issue = other.err().unwrap_or_else(|| issue_over(cap));
                st.walk.flag(issue);
                st.stop |= issue == WalkIssue::Total;
                return if st.stop { Flow::Stop } else { Flow::Next };
            }
        };
        let entry = Entry {
            path,
            size: read,
            sha256,
        };
        if look.zip {
            // Its hash is compared; what is inside is not read.
            st.walk.flag(WalkIssue::EntrySize);
        } else if look.local_header {
            st.walk.flag(WalkIssue::Unreadable);
        }
        st.recorded += 1;
        if too_long {
            st.walk.flag(WalkIssue::NameTooLong);
            st.walk.unrecorded.push(entry);
        } else {
            st.visit.streamed(&entry, &look, &names);
            st.walk.entries.push(entry);
        }
        return Flow::Next;
    }
    // The declared size is only a capacity hint, bounded by `cap`.
    let hint = usize::try_from(file.size().min(cap)).unwrap_or(0);
    // The probe byte past `cap` is counted below; see
    // `Limits::max_total_uncompressed` for why the total stays within
    // the budget plus that single byte.
    let (data, failed) = read_entry(&mut file, cap, hint, st);
    st.total_read = st.total_read.saturating_add(data.len() as u64);
    if let Some(issue) = failed {
        st.walk.flag(issue);
        if st.stop {
            return Flow::Stop;
        }
        return Flow::Next;
    }
    if data.len() as u64 > cap {
        let issue = issue_over(cap);
        st.walk.flag(issue);
        if issue == WalkIssue::Total {
            // The total budget was the binding limit: stop the whole walk.
            st.stop = true;
            return Flow::Stop;
        }
        return Flow::Next;
    }
    drop(file);

    let Ok(sha256) = sha256_reader(&data[..]) else {
        st.walk.flag(WalkIssue::Unreadable);
        return Flow::Next;
    };
    let entry = Entry {
        path,
        size: data.len() as u64,
        sha256,
    };
    st.recorded += 1;
    if too_long {
        st.walk.flag(WalkIssue::NameTooLong);
        st.walk.unrecorded.push(entry);
        return Flow::Next;
    }
    st.visit.entry(&entry, &data, &names);
    let nested = looks_like_zip(&data);
    if !nested && contains_local_header(&data) {
        // Audit M5: a ZIP that is not walked (its end record is not at
        // the end) but that a reader may open by its local headers.
        st.walk.flag(WalkIssue::Unreadable);
    }
    let path = entry.path.clone();
    st.walk.entries.push(entry);
    if nested {
        if level.depth < st.limits.max_depth {
            walk_level(&mut Cursor::new(&data[..]), &path, level.depth + 1, st);
        } else {
            st.walk.flag(WalkIssue::Depth);
        }
    }
    Flow::Next
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    /// Bytes that count what the confirmations read (review 6 I1).
    struct Counting<'a> {
        bytes: &'a [u8],
        read: u64,
    }

    impl LookAt for Counting<'_> {
        fn len(&self) -> u64 {
            self.bytes.len() as u64
        }

        fn read_at(&mut self, off: u64, buf: &mut [u8]) -> Result<usize, WalkIssue> {
            let mut s = self.bytes;
            let n = s.read_at(off, buf)?;
            self.read += n as u64;
            Ok(n)
        }

        fn expired(&self) -> bool {
            false
        }
    }

    /// Review 6 I1, by operation count: a plausible header every 31 bytes
    /// that declares a 4096-byte name (unread before, about 132 bytes read
    /// per byte of input), or a 65 535-byte extra field with a ZIP64 size.
    /// What the confirmations read stays within the search budget plus one
    /// header's worth, and the bytes are flagged when it runs out.
    #[test]
    fn confirmation_reads_stay_within_the_budget() {
        let header = |size: u32, name: u16, extra: u16| {
            let mut h = b"PK\x03\x04\x14\x00\x00\x00\x00\x00".to_vec();
            h.extend_from_slice(&[0; 8]);
            h.extend_from_slice(&size.to_le_bytes());
            h.extend_from_slice(&size.to_le_bytes());
            h.extend_from_slice(&name.to_le_bytes());
            h.extend_from_slice(&extra.to_le_bytes());
            h.push(b'a');
            h
        };
        for one in [header(0, 4096, 0), header(u32::MAX, 1, 0xFFFF)] {
            let mut bytes = vec![b'x'; 100];
            while bytes.len() < 1 << 20 {
                bytes.extend_from_slice(&one);
            }
            let mut src = Counting {
                bytes: &bytes,
                read: 0,
            };
            let flagged = contains_local_header_in(&bytes, &mut src);
            let bound = search_budget(bytes.len() as u64).0;
            assert!(src.read <= bound, "read {} > {bound}", src.read);
            assert!(flagged);
        }
    }

    /// Review 7 n1: every read of a confirmation is paid for, so what they
    /// read is at most the budget itself. Eight streamed candidates (data
    /// descriptor flag, sizes 0) each search to the end, past a ramp that
    /// matches the first one's unsigned descriptor size every 4 bytes, so
    /// each match reads the 4 bytes after it.
    #[test]
    fn descriptor_search_reads_stay_within_the_budget() {
        let mut streamed = b"PK\x03\x04\x14\x00\x08\x00\x00\x00".to_vec();
        streamed.extend_from_slice(&[0; 16]);
        streamed.extend_from_slice(&1u16.to_le_bytes());
        streamed.extend_from_slice(&0u16.to_le_bytes());
        streamed.push(b'a');
        let mut bytes = vec![b'x'; 100];
        for _ in 0..8 {
            bytes.extend_from_slice(&streamed);
        }
        for k in 0..(1u32 << 18) {
            bytes.extend_from_slice(&(4 * k.saturating_sub(1)).to_le_bytes());
        }
        let mut src = Counting {
            bytes: &bytes,
            read: 0,
        };
        let flagged = contains_local_header_in(&bytes, &mut src);
        let bound = search_budget(bytes.len() as u64).0;
        assert!(src.read <= bound, "read {} > {bound}", src.read);
        assert!(flagged);
    }

    /// Review 7 n2: each place the search budget can run out counts the
    /// candidate as a ZIP on its own: the header, the name and extra, the
    /// record after the data, and a descriptor search block. Each probe
    /// leaves just too little for one of them; with enough the same
    /// candidate is not a ZIP.
    #[test]
    fn each_budget_check_alone_counts_as_zip() {
        // A stored entry with a 4096-byte name, 8 bytes of data and junk
        // after it, and a streamed one (descriptor flag, sizes 0) whose
        // data never holds a descriptor.
        let entry = |flags: u16, size: u32| {
            let mut h = b"PK\x03\x04\x14\x00".to_vec();
            h.extend_from_slice(&flags.to_le_bytes());
            h.extend_from_slice(&[0; 10]);
            h.extend_from_slice(&size.to_le_bytes());
            h.extend_from_slice(&size.to_le_bytes());
            h.extend_from_slice(&4096u16.to_le_bytes());
            h.extend_from_slice(&0u16.to_le_bytes());
            h.extend_from_slice(&[b'n'; 4096]);
            h.extend_from_slice(&[b'd'; 8]);
            h.extend_from_slice(&[b'x'; 200]);
            h
        };
        let confirm = |bytes: &[u8], budget: u64| {
            let mut src = bytes;
            confirms_local_header(&mut src, 0, &mut SearchBudget(budget)).unwrap()
        };
        let stored = entry(0, 8);
        let streamed = entry(8, 0);
        let header = LFH_LEN;
        let name = header + 4096;
        // Enough for everything: neither is a ZIP.
        assert!(!confirm(&stored, 1 << 20), "stored, enough");
        assert!(!confirm(&streamed, 1 << 20), "streamed, enough");
        // Only the header check can run out.
        assert!(confirm(&stored, header - 1), "header");
        // Only the name and extra check.
        assert!(confirm(&stored, name - 1), "name");
        // Only the record after the data (its 4 bytes).
        assert!(confirm(&stored, name + 3), "record after the data");
        // Only a descriptor search block.
        assert!(confirm(&streamed, name + 10), "descriptor block");
    }

    fn stored_zip(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut w = zip::ZipWriter::new(Cursor::new(Vec::new()));
        let opts = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Stored);
        for (name, data) in files {
            w.start_file(*name, opts).unwrap();
            w.write_all(data).unwrap();
        }
        w.finish().unwrap().into_inner()
    }

    /// Bytes read by a walk of `zip` with a total budget of `max` (the ratio
    /// and entry caps out of the way).
    fn total_read(zip: &[u8], max: u64) -> (u64, Walk) {
        let limits = Limits {
            max_total_uncompressed: max,
            max_ratio: u64::MAX,
            ..Limits::default()
        };
        let top = TopLevel {
            max_entry: limits.max_entry_size,
            ..TopLevel::default()
        };
        let mut visit = Whole(&mut |_, _, _| {});
        let mut st = State::new(&limits, &top, &NoDeadline, &mut visit);
        walk_level(&mut Cursor::new(zip), "t.zip", 1, &mut st);
        (st.total_read, st.walk)
    }

    /// T9: the probe byte read past a cap counts toward the total budget,
    /// which is therefore exceeded by at most that one byte, once: the walk
    /// stops when the budget is the binding cap.
    #[test]
    fn total_budget_is_exceeded_by_at_most_the_probe_byte() {
        let (a, b) = ([1u8; 60], [2u8; 60]);
        // Second entry over the remaining 40 bytes: 60 + 41 read, then stop.
        let (read, w) = total_read(&stored_zip(&[("a", &a), ("b", &b), ("c", b"c")]), 100);
        assert_eq!(read, 101);
        assert!(w.incomplete);
        assert_eq!(w.entries.len(), 1);
        // Exact fit, then a budget of 0 left: one probe byte, then stop.
        let (read, w) = total_read(&stored_zip(&[("a", &[1u8; 100]), ("b", b"bb")]), 100);
        assert_eq!(read, 101);
        assert!(w.incomplete);
        assert_eq!(w.entries.len(), 1);
        // Entries over their own (smaller) cap never push past the budget.
        let (read, w) = total_read(&stored_zip(&[("a", &a), ("b", &b)]), 1000);
        assert_eq!(read, 120);
        assert!(!w.incomplete);
    }

    /// A ZIP64 end record at offset 0 with `record_size` = `size`, every
    /// count and offset 0, followed by room for a locator.
    fn eocd64_record(size: u64) -> Vec<u8> {
        let mut r = EOCD64_MAGIC.to_vec();
        r.extend_from_slice(&size.to_le_bytes());
        r.resize(EOCD64_FIXED_LEN + EOCD64_LOCATOR_LEN, 0);
        r
    }

    /// Wave D m1: zip 9.9.0 accepts a `record_size` down to 40 (its check is
    /// `record_size < MIN_SIZE - 4` with `MIN_SIZE` = 44), so the bound must
    /// too, even though APPNOTE 4.3.14 makes 44 the smallest valid value.
    #[test]
    fn eocd64_min_record_size_matches_zip() {
        for size in [40, 43, 44] {
            let r = eocd64_record(size);
            let locator = EOCD64_OVERHEAD + size;
            assert!(eocd64_parse(&r, 0, locator).is_some(), "record_size {size}");
        }
        let r = eocd64_record(39);
        assert!(eocd64_parse(&r, 0, 51).is_none());
    }

    /// Wave D m3 and fix round 1, now at every level (Plan 5b Task 9): a
    /// buffer dense with ZIP64 signatures and an end window of thousands of
    /// (EOCD, locator) pairs whose locators point at no record is refused
    /// as soon as the crate's search would be needed, without any pass over
    /// the buffer (the counted search it replaced was linear; the crate's
    /// own is unbounded).
    #[test]
    fn displaced_zip64_locator_is_refused_without_a_pass() {
        let mut inner = ZIP_MAGIC.to_vec();
        while inner.len() < 1024 * 1024 {
            inner.extend_from_slice(EOCD64_MAGIC);
        }
        // Each EOCD claims ZIP64 (16-bit count 0xFFFF); its locator points
        // at offset 0, which is not a ZIP64 end record.
        let pairs = 66_000 / 42;
        for _ in 0..pairs {
            inner.extend_from_slice(EOCD64_LOCATOR_MAGIC);
            inner.extend_from_slice(&0u32.to_le_bytes()); // disk with the record
            inner.extend_from_slice(&0u64.to_le_bytes()); // record offset
            inner.extend_from_slice(&1u32.to_le_bytes()); // total disks
            inner.extend_from_slice(EOCD_MAGIC);
            inner.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0xFF, 0xFF]); // disks, counts
            inner.extend_from_slice(&[0; 10]); // size, offset, comment length
        }
        reset_probes();
        let r = declared_directory_bound(&mut Cursor::new(&inner)).unwrap();
        assert_eq!(r, None);
        let probes = probes();
        assert!(probes < 100 * 1024, "{probes} probes: no full pass");
    }

    /// What each part of a record costs, and that the pass stops at the
    /// deadline and at what is not a record.
    #[test]
    fn the_parts_of_a_directory_are_counted() {
        let record = |name: &[u8], extra: &[u8], comment: &[u8]| {
            let mut r = CDFH_MAGIC.to_vec();
            r.resize(CDFH_MIN_LEN as usize, 0);
            for (at, part) in [(28, name), (30, extra), (32, comment)] {
                r[at..at + 2].copy_from_slice(&(part.len() as u16).to_le_bytes());
            }
            [&r[..], name, extra, comment].concat()
        };
        let cost = |records: &[u8], total: u64| {
            let src = [&b"before"[..], records].concat();
            parts_cost(&mut Cursor::new(src), 6, total, &NoDeadline).unwrap()
        };
        let field = |id: u16, data: &[u8]| {
            let size = (data.len() as u16).to_le_bytes();
            [&id.to_le_bytes()[..], &size, data].concat()
        };
        let empty = field(0xCAFE, b"");
        for (extra, comment, want) in [
            (vec![], &b""[..], 0),
            (empty.clone(), b"", 48),
            (empty.repeat(3), b"", 3 * 48),
            (field(0xCAFE, b"abc"), b"", 48 + 32),
            (field(UNICODE_PATH_ID, b"12345name"), b"", 48 + 32 + 9 + 32),
            (field(UNICODE_COMMENT_ID, b"12345"), b"", 48 + 32 + 5 + 32),
            // The last one says more than there is.
            ([&empty[..], &[1, 2, 9, 0]].concat(), b"", 48 + 48 + 32),
            (vec![], b"ascii", 32),
            (vec![], b"\xB0\xB0", 32 + 6 + 32),
        ] {
            let one = record(b"name", &extra, comment);
            assert_eq!(cost(&one, 1), want, "{extra:?} {comment:?}");
            assert_eq!(cost(&one.repeat(3), 3), 3 * want);
            assert_eq!(cost(&one.repeat(3), 2), 2 * want);
            let broken = [&one[..], &b"XXXX"[..], &one[4..], &one[..]].concat();
            assert_eq!(cost(&broken, 3), want);
            // Cut short.
            assert_eq!(cost(&one, 9), want);
        }
        let many = record(b"name", &empty, b"").repeat(600);
        for n in 0..3 {
            let clock = Countdown(std::cell::Cell::new(n));
            let e = parts_cost(&mut Cursor::new(&many), 0, 600, &clock).unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::TimedOut, "{n}");
        }
        let clock = Countdown(std::cell::Cell::new(3));
        assert!(parts_cost(&mut Cursor::new(&many), 0, 600, &clock).is_ok());
    }

    /// An end record that the reader may leave for another counts as the
    /// worst directory of its size.
    #[test]
    fn a_directory_that_is_not_sure_counts_the_most() {
        let bound = DirectoryBound {
            entries: 10,
            bytes: 1_000,
            searched: 0,
            tried: 0,
            sure: None,
            unsure: 0,
            grows: false,
        };
        let cost = |bound: DirectoryBound| {
            bound
                .cost(&mut Cursor::new(Vec::new()), &NoDeadline)
                .unwrap()
        };
        assert_eq!(cost(bound).held, 1_000 + 10 * 210);
        let grows = DirectoryBound {
            grows: true,
            ..bound
        };
        assert_eq!(cost(grows).held, 1_000 + 10 * 420);
        let unsure = DirectoryBound {
            unsure: 900,
            ..bound
        };
        assert_eq!(cost(unsure).held, 1_000 + 10 * 210 + 900 * 16);
        let tried = DirectoryBound {
            tried: 7 * 1_024,
            ..bound
        };
        let c = cost(tried);
        // 8 193 places are 16 384.
        assert_eq!(c.opening - c.held, 16_384 * 88 / 2 * 3);
        // What a real one says: sure, and with its records reserved.
        let b = declared_directory_bound(&mut Cursor::new(stored_zip(&[("a", b"1"), ("b", b"2")])));
        let b = b.unwrap().unwrap();
        assert_eq!(
            (b.sure, b.unsure, b.grows, b.tried),
            (Some((64, 2)), 0, false, 2)
        );
        // Not where it says: the reader looks for it, and may try another.
        let mut z = stored_zip(&[("a", b"1"), ("b", b"2")]);
        let size = z.len() - 10;
        z[size] = 7;
        let b = declared_directory_bound(&mut Cursor::new(&z))
            .unwrap()
            .unwrap();
        assert_eq!((b.sure, b.grows, b.tried), (None, true, 2));
        assert_eq!(b.unsure, z.len() as u64 - 64);
        assert!(
            !DirectoryCost {
                held: TOP_DIRECTORY_COST + 1,
                opening: 0
            }
            .fits(TOP_DIRECTORY_COST)
        );
        assert!(
            !DirectoryCost {
                held: 0,
                opening: TOP_DIRECTORY_COST + OPENING_ROOM + 1
            }
            .fits(TOP_DIRECTORY_COST)
        );
        let most = DirectoryCost {
            held: TOP_DIRECTORY_COST,
            opening: TOP_DIRECTORY_COST + OPENING_ROOM,
        };
        assert!(most.fits(TOP_DIRECTORY_COST));
    }

    /// T1-M4: the Unicode Path pass over the central directory checks the
    /// deadline before each record and stops with `TimedOut`.
    #[test]
    fn unicode_path_pass_checks_the_deadline() {
        let names: Vec<String> = (0..50).map(|i| format!("f{i}")).collect();
        let files: Vec<(&str, &[u8])> = names.iter().map(|n| (n.as_str(), &b"x"[..])).collect();
        let z = stored_zip(&files);
        let a = zip::ZipArchive::new(Cursor::new(&z)).unwrap();
        let records: Vec<u64> = (0..a.len())
            .map(|i| a.by_index_data(i).unwrap().central_header_start())
            .collect();
        let mut r = Cursor::new(&z);
        let none = unicode_path_records(&mut r, records.clone(), &NoDeadline).unwrap();
        assert!(none.0.is_empty());
        for n in [0, 1, 25, 49] {
            let deadline = Countdown(std::cell::Cell::new(n));
            let err =
                unicode_path_records(&mut Cursor::new(&z), records.clone(), &deadline).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::TimedOut, "after {n} checks");
        }
        let deadline = Countdown(std::cell::Cell::new(50));
        assert!(unicode_path_records(&mut Cursor::new(&z), records, &deadline).is_ok());
    }

    /// Rust M1: Unicode Path fields are found among others, one too short
    /// for its version and CRC names nothing, and a field that overruns the
    /// extra bytes ends the parse.
    #[test]
    fn unicode_path_fields_parse_hostile_extra_bytes() {
        let field = |id: u16, data: &[u8]| {
            let mut f = id.to_le_bytes().to_vec();
            f.extend_from_slice(&(data.len() as u16).to_le_bytes());
            f.extend_from_slice(data);
            f
        };
        let mut extra = field(0x5455, &[1, 2, 3, 4, 5]);
        extra.extend(field(UNICODE_PATH_ID, b"\x01CRC!classes.dex"));
        extra.extend(field(UNICODE_PATH_ID, &[1, 0, 0]));
        extra.extend(field(UNICODE_PATH_ID, b"\x01CRC!b"));
        assert_eq!(
            unicode_path_fields(&extra).collect::<Vec<_>>(),
            [&b"classes.dex"[..], b"b"]
        );
        let mut overrun = field(UNICODE_PATH_ID, b"\x01CRC!a");
        overrun.extend_from_slice(&UNICODE_PATH_ID.to_le_bytes());
        overrun.extend_from_slice(&100u16.to_le_bytes());
        overrun.extend_from_slice(b"\x01CRC!short");
        assert!(unicode_path_fields(&overrun).eq([b"a"]));
        assert!(unicode_path_fields(&[0x75]).next().is_none());
        let names = entry_names(
            "classes2.bin",
            Some(&HeaderNames {
                header: b"classes2.dex".to_vec(),
                unicode_paths: vec![b"classes2.bin".to_vec()],
            }),
        );
        assert!(names.differ);
        assert!(names.any(|n| n == "classes2.dex"));
        let same = entry_names("a", None);
        assert!(!same.differ);
        assert_eq!((same.shown.as_str(), same.raw.as_str()), ("a", "a"));
    }
}
