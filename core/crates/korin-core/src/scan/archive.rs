// SPDX-License-Identifier: Apache-2.0
//! Bounded, recursive ZIP walker. Treats the archive as hostile: uncompressed
//! sizes are counted while reading, and header values are only ever used to
//! *tighten* limits. The declared entry count is checked against the remaining
//! entry budget before the central directory is parsed, and every claimed
//! compressed size must lie inside the buffer (and their sum must fit in it)
//! before it is allowed to widen the ratio cap.

use std::collections::{HashMap, HashSet};
use std::io::{self, Cursor, Read, Seek, SeekFrom};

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
    /// True when any limit was hit or any entry/branch could not be read.
    pub incomplete: bool,
    /// True when the top-level archive repeats an entry name. The ZIP reader
    /// keeps only one of them, and Android may pick another, so callers must
    /// not trust name-based lookups (for example the manifest).
    pub top_level_duplicates: bool,
    /// Entries skipped because their name or path was too long. They are
    /// hashed (so known-malware lookups still work) but never visited or
    /// recursed into; `path` is truncated for display.
    pub unrecorded: Vec<Entry>,
}

struct State<'a> {
    limits: &'a Limits,
    walk: Walk,
    total_read: u64,
    stop: bool,
}

/// Walk `bytes` as a ZIP named `name`, calling `visit` for every recorded
/// entry with its full contents. Never panics on malformed input.
pub fn walk_zip(
    bytes: &[u8],
    name: &str,
    limits: &Limits,
    visit: &mut dyn FnMut(&Entry, &[u8]),
) -> Walk {
    let mut st = State {
        limits,
        walk: Walk::default(),
        total_read: 0,
        stop: false,
    };
    walk_level(bytes, name, 1, &mut st, visit);
    st.walk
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
// examined by `nested_entry_bound`, so a test can assert that it stays linear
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

/// What [`declared_entry_bound`] does when zip 9.9 would have to search the
/// whole archive for a ZIP64 end record (a locator that does not point at
/// its record).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Zip64Search {
    /// Make the same search, bounded, and count what it finds. For archives
    /// already in memory, whose size is bounded by the caller.
    Scan,
    /// Give up at once: the crate's own search keeps every signature it
    /// finds and seeks twice per signature, so on hostile input it is
    /// unbounded in time and memory (about 40 MB and 0.4 s per MiB of
    /// signatures, measured). A well-formed archive never needs it.
    Refuse,
}

/// Chunk size of the full pass over the source.
const SCAN_CHUNK: usize = 64 * 1024;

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

/// For every locator position in `locators`, the largest entry count of any
/// acceptable ZIP64 end record ending there. One pass over the source in
/// chunks that overlap by a record's fixed part, so every record is parsed
/// from the chunk that holds its signature; O(1) lookups and at most one map
/// entry per locator. Each position is examined once.
fn eocd64_counts_by_locator<R: Read + Seek + ?Sized>(
    src: &mut Src<'_, R>,
    locators: &HashSet<u64>,
) -> io::Result<HashMap<u64, u64>> {
    let mut counts = HashMap::new();
    let mut buf = vec![0u8; SCAN_CHUNK + EOCD64_FIXED_LEN - 1];
    let mut pos = 0u64;
    while pos < src.len {
        let n = usize::try_from((src.len - pos).min(buf.len() as u64)).unwrap_or(buf.len());
        let chunk = &mut buf[..n];
        src.fill(pos, chunk)?;
        let step = n.min(SCAN_CHUNK);
        for i in 0..step {
            probe();
            if chunk.get(i..i + 4) != Some(EOCD64_MAGIC) {
                continue;
            }
            let at = pos + i as u64;
            let Some(end) = le_u64(chunk, i + 4)
                .and_then(|size| size.checked_add(EOCD64_OVERHEAD))
                .and_then(|len| len.checked_add(at))
                .filter(|end| locators.contains(end))
            else {
                continue;
            };
            if let Some(r) = eocd64_parse(&chunk[i..], at, end) {
                let c = counts.entry(end).or_insert(0);
                *c = r.total.max(*c);
            }
        }
        pos += step as u64;
    }
    Ok(counts)
}

/// Upper bound on the central-directory records zip 9.9 parses for `bytes`
/// (a nested archive in memory). `u64::MAX` if the bound cannot be computed,
/// which cannot happen for an in-memory source.
fn nested_entry_bound(bytes: &[u8]) -> u64 {
    match declared_entry_bound(&mut Cursor::new(bytes), Zip64Search::Scan) {
        Ok(Some(n)) => n,
        _ => u64::MAX,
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
}

impl DirectoryBound {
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

/// Upper bound on the central-directory records zip 9.9 parses for the
/// archive in `r`: [`declared_directory_bound`] without the bytes.
pub(crate) fn declared_entry_bound<R: Read + Seek + ?Sized>(
    r: &mut R,
    search: Zip64Search,
) -> io::Result<Option<u64>> {
    Ok(declared_directory_bound(r, search)?.map(|b| b.entries))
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
/// source: with [`Zip64Search::Refuse`] this returns `Ok(None)` at once;
/// with [`Zip64Search::Scan`] it makes one streaming pass in 64 KiB chunks
/// with bounded memory. Returns zero entries when there is no candidate
/// (the crate then fails on its own).
///
/// The bytes: the crate reads the declared number of records one after the
/// other from where the directory starts, up to the end of the source if
/// need be, whatever directory size the end record declares; so for each
/// candidate the bound is the bytes from the earliest start the crate may
/// use to the end of the source. That start is exact when the declared size
/// leads to a record (the crate's first choice); otherwise the crate
/// searches the bytes from the declared offset for the first record, and
/// each of them counts [`SEARCH_COST`]. A ZIP64 record's extensible data,
/// which the crate also reads, lies after its directory's start. With
/// [`Zip64Search::Scan`], a record found by the search counts the whole
/// source as searched.
pub(crate) fn declared_directory_bound<R: Read + Seek + ?Sized>(
    r: &mut R,
    search: Zip64Search,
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
    let mut by_locator: Option<HashMap<u64, u64>> = None;
    let mut max = DirectoryBound {
        entries: 0,
        bytes: 0,
        searched: 0,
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
                if r.cd_offset.checked_add(r.cd_size) == Some(eocd64_offset) {
                    return Ok(Some(max));
                }
                continue;
            }
            // Otherwise any acceptable record ending at the locator.
            if search == Zip64Search::Refuse {
                return Ok(None);
            }
            let counts = match &by_locator {
                Some(c) => c,
                None => {
                    let locators = candidates.iter().filter_map(|&a| locator_of(a)).collect();
                    &*by_locator.insert(eocd64_counts_by_locator(&mut src, &locators)?)
                }
            };
            if let Some(&c) = counts.get(&loc) {
                max.widen(c, len, 0, true);
            }
            continue;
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
            return Ok(Some(max));
        }
        // The crate searches `cd_offset..at` for the first record.
        max.widen_until(entries, len, cd_offset, Some(at));
    }
    Ok(Some(max))
}

/// Info-ZIP Unicode Path extra field (APPNOTE 4.6.9).
const UNICODE_PATH_ID: u16 = 0x7075;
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
pub(crate) struct EntryNames {
    /// The name the ZIP reader gives.
    pub(crate) shown: String,
    /// The header name, which Android uses (lossy UTF-8).
    pub(crate) raw: String,
    /// The names of the Unicode Path fields (lossy UTF-8), which other
    /// readers may use.
    pub(crate) unicode: Vec<String>,
    /// A Unicode Path field names the entry differently from its header:
    /// readers disagree on what the entry is called.
    pub(crate) differ: bool,
}

impl EntryNames {
    /// Whether `rule` holds for any of the names.
    pub(crate) fn any(&self, rule: impl Fn(&str) -> bool) -> bool {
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

/// Reads the central-directory records at `offsets` (absolute positions in
/// `r`, as the ZIP reader reports them in `central_header_start`) and
/// returns, by offset, the names of the records that carry a Unicode Path
/// field. The offsets are visited in ascending order with forward relative
/// seeks, so a buffered `r` reads a contiguous directory once. A position
/// that does not hold a record is [`io::ErrorKind::InvalidData`] (the file
/// changed since the ZIP reader read it).
pub(crate) fn unicode_path_records<R: Read + Seek + ?Sized>(
    r: &mut R,
    mut offsets: Vec<u64>,
) -> io::Result<HashMap<u64, HeaderNames>> {
    offsets.sort_unstable();
    offsets.dedup();
    let mut found = HashMap::new();
    let mut at = r.stream_position()?;
    for off in offsets {
        match off.checked_sub(at).and_then(|d| i64::try_from(d).ok()) {
            Some(delta) => r.seek_relative(delta)?,
            None => {
                r.seek(SeekFrom::Start(off))?;
            }
        }
        let mut fixed = [0u8; CDFH_MIN_LEN as usize];
        r.read_exact(&mut fixed)?;
        if &fixed[..4] != CDFH_MAGIC {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let field = |o: usize| usize::from(u16::from_le_bytes([fixed[o], fixed[o + 1]]));
        let (name_len, extra_len, comment_len) = (field(28), field(30), field(32));
        let mut header = vec![0u8; name_len];
        r.read_exact(&mut header)?;
        let mut extra = vec![0u8; extra_len];
        r.read_exact(&mut extra)?;
        r.seek_relative(comment_len as i64)?;
        at = off + CDFH_MIN_LEN + (name_len + extra_len + comment_len) as u64;
        let unicode_paths = unicode_path_fields(&extra);
        if !unicode_paths.is_empty() {
            found.insert(
                off,
                HeaderNames {
                    header,
                    unicode_paths,
                },
            );
        }
    }
    Ok(found)
}

/// The names of the Unicode Path fields in a record's extra-field bytes.
/// Stops at the first field whose declared size overruns the bytes.
fn unicode_path_fields(mut extra: &[u8]) -> Vec<Vec<u8>> {
    let mut names = Vec::new();
    while let (Some(id), Some(size)) = (le_u16(extra, 0), le_u16(extra, 2)) {
        let Some(data) = extra.get(4..4 + size as usize) else {
            break;
        };
        if id == u64::from(UNICODE_PATH_ID)
            && let Some(name) = data.get(UNICODE_PATH_HEADER..)
        {
            names.push(name.to_vec());
        }
        extra = &extra[4 + size as usize..];
    }
    names
}

fn walk_level(
    bytes: &[u8],
    prefix: &str,
    depth: u32,
    st: &mut State<'_>,
    visit: &mut dyn FnMut(&Entry, &[u8]),
) {
    // Parsing the central directory costs about 210 B of heap per record
    // before any entry is read. A nested archive is inflated data, so its
    // directory can be ~50x smaller in the input than in memory (N1: a
    // deflated 1 M-record directory is a 6.7 MB APK): refuse nested archives
    // whose directory may exceed what the walk can still record. A fake end
    // record can at worst skip that nested archive (which is itself recorded
    // and hashed). The top level gets no pre-check: it is the caller's own
    // buffer, zip bounds its directory by the real bytes (>= 46 per record),
    // and its first `max_entries` entries are always walked.
    if depth >= 2 {
        let recorded = st.walk.entries.len() + st.walk.unrecorded.len();
        let budget = u64::from(st.limits.max_entries).saturating_sub(recorded as u64);
        if nested_entry_bound(bytes) > budget {
            st.walk.incomplete = true;
            return;
        }
    }
    let Ok(mut archive) = zip::ZipArchive::new(Cursor::new(bytes)) else {
        st.walk.incomplete = true;
        return;
    };
    if archive.has_duplicate_names() {
        st.walk.incomplete = true;
        if depth == 1 {
            st.walk.top_level_duplicates = true;
        }
    }
    let buffer_len = bytes.len() as u64;
    // Sum of the compressed sizes claimed so far in this archive.
    let mut claimed_total = 0u64;
    for i in 0..archive.len() {
        if st.stop {
            return;
        }
        let mut file = match archive.by_index(i) {
            Ok(f) => f,
            Err(_) => {
                // Encrypted, unsupported method, bad header...
                st.walk.incomplete = true;
                continue;
            }
        };
        if file.is_dir() {
            continue;
        }
        let recorded = st.walk.entries.len() + st.walk.unrecorded.len();
        if recorded as u64 >= u64::from(st.limits.max_entries) {
            st.walk.incomplete = true;
            st.stop = true;
            return;
        }
        // The claimed compressed size widens the ratio cap, so it must
        // describe bytes that exist: inside the buffer, and not shared with
        // other entries (their sum cannot exceed the buffer).
        let claimed = file.compressed_size();
        let in_bounds = file
            .data_start()
            .and_then(|start| start.checked_add(claimed))
            .is_some_and(|end| end <= buffer_len);
        if !in_bounds {
            st.walk.incomplete = true;
            continue;
        }
        claimed_total = claimed_total.saturating_add(claimed);
        if claimed_total > buffer_len {
            // Overlapping entries: nothing in this archive can be trusted.
            st.walk.incomplete = true;
            return;
        }
        let Ok(entry_name) = file.name() else {
            st.walk.incomplete = true;
            continue;
        };
        let too_long = entry_name.len() > MAX_NAME
            || prefix
                .len()
                .saturating_add(2)
                .saturating_add(entry_name.len())
                > MAX_PATH;
        let path = if too_long {
            display_path(prefix, &entry_name)
        } else {
            format!("{prefix}!/{entry_name}")
        };
        let remaining = st
            .limits
            .max_total_uncompressed
            .saturating_sub(st.total_read);
        let size_cap = if depth >= 2 {
            st.limits.max_entry_size.min(NESTED_ENTRY_CAP)
        } else {
            st.limits.max_entry_size
        };
        let cap = size_cap
            .min(
                file.compressed_size()
                    .max(1)
                    .saturating_mul(st.limits.max_ratio)
                    .max(RATIO_FLOOR),
            )
            .min(remaining);
        // The declared size is only a capacity hint, bounded by `cap`.
        let hint = usize::try_from(file.size().min(cap)).unwrap_or(0);
        let mut data = Vec::with_capacity(hint.saturating_add(1));
        // One byte past `cap` tells "over the cap" from "exactly the cap". It
        // is counted below; see `Limits::max_total_uncompressed` for why the
        // total stays within the budget plus that single byte.
        let read = (&mut file)
            .take(cap.saturating_add(1))
            .read_to_end(&mut data);
        st.total_read = st.total_read.saturating_add(data.len() as u64);
        if read.is_err() {
            st.walk.incomplete = true;
            continue;
        }
        if data.len() as u64 > cap {
            st.walk.incomplete = true;
            if cap == remaining {
                // The total budget was the binding limit: stop the whole walk.
                st.stop = true;
                return;
            }
            continue;
        }
        drop(file);

        let Ok(sha256) = sha256_reader(&data[..]) else {
            st.walk.incomplete = true;
            continue;
        };
        if too_long {
            st.walk.incomplete = true;
            st.walk.unrecorded.push(Entry {
                path,
                size: data.len() as u64,
                sha256,
            });
            continue;
        }
        let entry = Entry {
            path,
            size: data.len() as u64,
            sha256,
        };
        visit(&entry, &data);
        let nested = data.starts_with(ZIP_MAGIC);
        let path = entry.path.clone();
        st.walk.entries.push(entry);
        if nested {
            if depth < st.limits.max_depth {
                walk_level(&data, &path, depth + 1, st, visit);
            } else {
                st.walk.incomplete = true;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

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
        let mut st = State {
            limits: &limits,
            walk: Walk::default(),
            total_read: 0,
            stop: false,
        };
        walk_level(zip, "t.zip", 1, &mut st, &mut |_, _| {});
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

    /// Wave D m3 (was a wall-clock assertion; I1 regression): a nested
    /// buffer dense with ZIP64 signatures and an end window of thousands of
    /// (EOCD, locator) pairs used to cost O(buffer x locators). The work
    /// counter must stay linear in the buffer.
    #[test]
    fn dense_zip64_signatures_bound_is_linear() {
        let mut inner = ZIP_MAGIC.to_vec();
        while inner.len() < 1024 * 1024 {
            inner.extend_from_slice(EOCD64_MAGIC);
        }
        // (locator, EOCD) pairs filling the end window. Each EOCD claims
        // ZIP64 (16-bit count 0xFFFF); its locator points at offset 0, which
        // is not a ZIP64 end record, so every candidate falls through to the
        // search for any record ending at its locator.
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
        assert_eq!(nested_entry_bound(&inner), 0);
        let probes = probes();
        let len = inner.len() as u64;
        // One pass over the buffer, one over the end window, one step per
        // candidate: well under 2 x len. The quadratic version did one pass
        // per locator (about `pairs` x len).
        assert!(probes >= len, "the buffer pass is counted: {probes}");
        assert!(probes <= 2 * len, "{probes} probes for {len} bytes");
    }

    /// Fix round 1: with `Zip64Search::Refuse` the same archive is refused
    /// as soon as the search would be needed, without any pass over it.
    #[test]
    fn refused_zip64_search_skips_the_pass() {
        let mut inner = ZIP_MAGIC.to_vec();
        while inner.len() < 1024 * 1024 {
            inner.extend_from_slice(EOCD64_MAGIC);
        }
        inner.extend_from_slice(EOCD64_LOCATOR_MAGIC);
        inner.extend_from_slice(&0u32.to_le_bytes());
        inner.extend_from_slice(&0u64.to_le_bytes());
        inner.extend_from_slice(&1u32.to_le_bytes());
        inner.extend_from_slice(EOCD_MAGIC);
        inner.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0xFF, 0xFF]);
        inner.extend_from_slice(&[0; 10]);
        reset_probes();
        let r = declared_entry_bound(&mut Cursor::new(&inner), Zip64Search::Refuse).unwrap();
        assert_eq!(r, None);
        let probes = probes();
        assert!(probes < 100 * 1024, "{probes} probes: no full pass");
        let r = declared_entry_bound(&mut Cursor::new(&inner), Zip64Search::Scan).unwrap();
        assert_eq!(r, Some(0));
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
            unicode_path_fields(&extra),
            vec![b"classes.dex".to_vec(), b"b".to_vec()]
        );
        let mut overrun = field(UNICODE_PATH_ID, b"\x01CRC!a");
        overrun.extend_from_slice(&UNICODE_PATH_ID.to_le_bytes());
        overrun.extend_from_slice(&100u16.to_le_bytes());
        overrun.extend_from_slice(b"\x01CRC!short");
        assert_eq!(unicode_path_fields(&overrun), vec![b"a".to_vec()]);
        assert!(unicode_path_fields(&[0x75]).is_empty());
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
