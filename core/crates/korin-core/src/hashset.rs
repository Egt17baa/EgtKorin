// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
//! `KHS1` SHA-256 hash set, streaming SHA-256 and hash-list parsing (plain
//! lines and one named CSV column).

use sha2::Digest;
use std::io::Read;

const MAGIC: &[u8; 4] = b"KHS1";
const VERSION: u16 = 1;
const HEADER: usize = 12;
const ENTRY: usize = 32;
const BUF_SIZE: usize = 64 * 1024;

/// A SHA-256 digest.
pub type Sha256 = [u8; 32];

/// Computes the SHA-256 of everything `r` yields, reading in 64 KiB chunks.
pub fn sha256_reader(mut r: impl Read) -> std::io::Result<Sha256> {
    let mut hasher = sha2::Sha256::new();
    let mut buf = vec![0u8; BUF_SIZE];
    loop {
        match r.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => hasher.update(&buf[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(hasher.finalize().into())
}

/// Errors when parsing a `KHS1` blob.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum HashSetError {
    #[error("bad magic")]
    BadMagic,
    #[error("unsupported version {0}")]
    UnsupportedVersion(u16),
    #[error("truncated or wrong length")]
    Truncated,
    #[error("hashes not strictly ascending")]
    NotSorted,
    #[error("reserved header field is not zero")]
    ReservedNonZero,
    #[error("set contains the SHA-256 of the empty file")]
    EmptyFileHash,
    /// The set cannot be serialised: `KHS1` stores the count as a u32.
    #[error("set has more than u32::MAX hashes")]
    TooLarge,
    /// The memory for the parsed hashes could not be reserved (reported,
    /// never a process abort).
    #[error("not enough memory for the hash list")]
    OutOfMemory,
}

/// SHA-256 of zero bytes. Never a valid malware hash: every empty file would
/// match it.
pub const EMPTY_SHA256: Sha256 = [
    0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f, 0xb9, 0x24,
    0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c, 0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52, 0xb8, 0x55,
];

/// Set of SHA-256 hashes (sorted lexicographically, unique).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HashSet256 {
    hashes: Vec<Sha256>,
}

impl HashSet256 {
    /// Sorts and deduplicates the given hashes. The SHA-256 of the empty
    /// input is silently dropped.
    pub fn build(hashes: impl IntoIterator<Item = Sha256>) -> HashSet256 {
        let mut hashes: Vec<Sha256> = hashes.into_iter().filter(|h| *h != EMPTY_SHA256).collect();
        hashes.sort_unstable();
        hashes.dedup();
        HashSet256 { hashes }
    }

    /// Number of unique hashes in the set.
    pub fn len(&self) -> usize {
        self.hashes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.hashes.is_empty()
    }

    /// True if `h` is in the set.
    pub fn contains(&self, h: &Sha256) -> bool {
        *h != EMPTY_SHA256 && self.hashes.binary_search(h).is_ok()
    }

    /// Serialises to the `KHS1` format (little-endian header). Fails with
    /// [`HashSetError::TooLarge`] if the set holds more than `u32::MAX` hashes.
    pub fn to_bytes(&self) -> Result<Vec<u8>, HashSetError> {
        let count = u32::try_from(self.hashes.len()).map_err(|_| HashSetError::TooLarge)?;
        let mut out = Vec::with_capacity(HEADER + ENTRY * self.hashes.len());
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&VERSION.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&count.to_le_bytes());
        for h in &self.hashes {
            out.extend_from_slice(h);
        }
        Ok(out)
    }

    /// Parses a `KHS1` blob: the reserved field must be zero, length must be
    /// exactly `12 + 32 * count`, hashes strictly ascending and the empty-file
    /// hash absent. [`HashSetError::OutOfMemory`] if the hashes cannot be
    /// copied for lack of memory.
    pub fn from_bytes(b: &[u8]) -> Result<HashSet256, HashSetError> {
        HashSet256::from_bytes_with_reserve(b, |v, n| v.try_reserve_exact(n))
    }

    /// [`HashSet256::from_bytes`] with the reservation of the hash copy as a
    /// parameter: `reserve(vec, n)` must make room for `n` hashes.
    ///
    /// **For tests only** (a reservation that fails on demand); production
    /// code uses [`HashSet256::from_bytes`].
    #[doc(hidden)]
    pub fn from_bytes_with_reserve(
        b: &[u8],
        reserve: impl FnOnce(&mut Vec<Sha256>, usize) -> Result<(), std::collections::TryReserveError>,
    ) -> Result<HashSet256, HashSetError> {
        let header = b.get(..HEADER).ok_or(HashSetError::Truncated)?;
        if header.get(..4) != Some(MAGIC.as_slice()) {
            return Err(HashSetError::BadMagic);
        }
        let version = u16::from_le_bytes([header[4], header[5]]);
        if version != VERSION {
            return Err(HashSetError::UnsupportedVersion(version));
        }
        if header.get(6..8) != Some([0u8, 0].as_slice()) {
            return Err(HashSetError::ReservedNonZero);
        }
        let count = u32::from_le_bytes([header[8], header[9], header[10], header[11]]) as usize;
        let expected = count
            .checked_mul(ENTRY)
            .and_then(|n| n.checked_add(HEADER))
            .ok_or(HashSetError::Truncated)?;
        if b.len() != expected {
            return Err(HashSetError::Truncated);
        }
        let (entries, _) = b[HEADER..].as_chunks::<ENTRY>();
        // Fallible: a list too large for the memory left is an error, never
        // a process abort.
        let mut hashes: Vec<Sha256> = Vec::new();
        reserve(&mut hashes, entries.len()).map_err(|_| HashSetError::OutOfMemory)?;
        hashes.extend_from_slice(entries);
        if hashes.windows(2).any(|w| w[0] >= w[1]) {
            return Err(HashSetError::NotSorted);
        }
        if hashes.binary_search(&EMPTY_SHA256).is_ok() {
            return Err(HashSetError::EmptyFileHash);
        }
        Ok(HashSet256 { hashes })
    }
}

/// Parses a hash list: one 64-hex hash per line, or CSV lines where some
/// field (optionally double-quoted) is a 64-hex hash; the first such field
/// wins. `#` comment lines and blank lines are ignored, a leading BOM and
/// CRLF line endings are tolerated.
///
/// Returns the hashes in input order (not deduplicated) and the number of
/// non-empty, non-comment lines that contained no hash.
pub fn parse_hash_lines(text: &str) -> (Vec<Sha256>, usize) {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut hashes = Vec::new();
    let mut skipped = 0;
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let found = line
            .split(',')
            .map(|f| f.trim_matches(|c: char| c.is_whitespace() || c == '"'))
            .find_map(parse_hex64);
        match found {
            Some(h) => hashes.push(h),
            None => skipped += 1,
        }
    }
    (hashes, skipped)
}

/// Longest CSV line [`parse_hash_csv_column`] reads, in bytes.
pub const CSV_MAX_LINE: usize = 64 * 1024;
/// Most fields a CSV line may have for [`parse_hash_csv_column`].
pub const CSV_MAX_FIELDS: usize = 256;

/// Why a CSV hash list cannot be read at all. A bad row is never an error:
/// it is skipped and counted.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum CsvHashError {
    #[error(
        "no CSV header (no line other than blank lines and comments, or a header with an unterminated quote)"
    )]
    NoHeader,
    #[error("the CSV header has no column with that name")]
    MissingColumn,
    #[error("the CSV header names that column more than once")]
    DuplicateColumn,
    #[error("the CSV header is longer than 64 KiB or has more than 256 fields")]
    HeaderTooLarge,
}

/// Why a CSV line could not be split into fields.
enum CsvLine {
    Fields(Vec<String>),
    /// A quote not closed on the line, or text after a closing quote.
    Malformed,
    TooManyFields,
}

/// Splits one line into fields: comma separated, RFC 4180 double quotes on
/// one line (`""` inside quotes is a quote). A quote starts a quoted field
/// only at the start of the field (after spaces); elsewhere it is a plain
/// character. After the closing quote only spaces may come before the comma.
/// Every field is trimmed of surrounding whitespace.
fn split_csv_line(line: &str) -> CsvLine {
    let mut fields = Vec::new();
    let mut field = String::new();
    let mut chars = line.chars().peekable();
    loop {
        // Start of a field.
        while chars.peek().is_some_and(|c| *c != ',' && c.is_whitespace()) {
            chars.next();
        }
        if chars.peek() == Some(&'"') {
            chars.next();
            loop {
                match chars.next() {
                    None => return CsvLine::Malformed,
                    Some('"') if chars.peek() == Some(&'"') => {
                        chars.next();
                        field.push('"');
                    }
                    Some('"') => break,
                    Some(c) => field.push(c),
                }
            }
            while chars.peek().is_some_and(|c| *c != ',' && c.is_whitespace()) {
                chars.next();
            }
            if chars.peek().is_some_and(|c| *c != ',') {
                return CsvLine::Malformed;
            }
        } else {
            while let Some(c) = chars.next_if(|c| *c != ',') {
                field.push(c);
            }
        }
        if fields.len() == CSV_MAX_FIELDS {
            return CsvLine::TooManyFields;
        }
        fields.push(field.trim().to_owned());
        field.clear();
        if chars.next().is_none() {
            return CsvLine::Fields(fields);
        }
    }
}

/// Reads the hashes of one named column of a CSV file (Echap `samples.csv`).
///
/// The header is the first line that is not blank and does not start with
/// `#`; the column is the header field equal to `column` (exact, after
/// trimming spaces and quotes). Only that field of each row is read, never
/// another column. A leading BOM, CRLF, blank lines and `#` comment lines
/// before the header are tolerated. After the header, a row that starts
/// with `#` is skipped and counted (CORE-P28: never dropped silently).
/// A row is skipped (counted) if it has an unterminated quote, more than
/// [`CSV_MAX_LINE`] bytes, more than [`CSV_MAX_FIELDS`] fields, a field
/// count other than the header's, or a column value that is not exactly 64
/// hex digits (either case). Like [`parse_hash_lines`], the empty-file
/// SHA-256 is returned: [`HashSet256::build`] is where it is dropped.
///
/// Returns the hashes in input order and the number of skipped rows (the
/// header does not count).
pub fn parse_hash_csv_column(
    text: &str,
    column: &str,
) -> Result<(Vec<Sha256>, usize), CsvHashError> {
    parse_hash_csv(text, column, None).map(|r| (r.hashes, r.skipped))
}

/// What [`parse_hash_csv_excluding`] read.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct CsvHashes {
    /// The hashes of the rows kept, in input order.
    pub hashes: Vec<Sha256>,
    /// Rows skipped, as in [`parse_hash_csv_column`].
    pub skipped: usize,
    /// Valid rows dropped because of their app, by the app name as the row writes it (trimmed).
    pub excluded: std::collections::BTreeMap<String, usize>,
}

/// [`parse_hash_csv_column`], dropping every valid row whose `app_column` value (trimmed, any
/// ASCII case) is in `apps` (lowercase). Plan 5c Task FP-3 (decisions-7 §65.1 point 2): the
/// samples of the apps Echap's watchware file names, of Traccar and of Bark leave the hash list.
/// `app_column` is read only to decide; its value is never a hash. A header without
/// `app_column`, or with it twice, is an error like the hash column's.
pub fn parse_hash_csv_excluding(
    text: &str,
    column: &str,
    app_column: &str,
    apps: &std::collections::HashSet<String>,
) -> Result<CsvHashes, CsvHashError> {
    parse_hash_csv(text, column, Some((app_column, apps)))
}

fn column_index(names: &[String], column: &str) -> Result<usize, CsvHashError> {
    let mut matching = names
        .iter()
        .enumerate()
        .filter(|(_, n)| n.as_str() == column);
    let (index, _) = matching.next().ok_or(CsvHashError::MissingColumn)?;
    if matching.next().is_some() {
        return Err(CsvHashError::DuplicateColumn);
    }
    Ok(index)
}

fn parse_hash_csv(
    text: &str,
    column: &str,
    exclude: Option<(&str, &std::collections::HashSet<String>)>,
) -> Result<CsvHashes, CsvHashError> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut lines = text.lines().filter(|l| !l.trim().is_empty());
    let header = lines
        .by_ref()
        .find(|l| !l.trim().starts_with('#'))
        .ok_or(CsvHashError::NoHeader)?;
    if header.len() > CSV_MAX_LINE {
        return Err(CsvHashError::HeaderTooLarge);
    }
    let names = match split_csv_line(header) {
        CsvLine::Fields(f) => f,
        CsvLine::Malformed => return Err(CsvHashError::NoHeader),
        CsvLine::TooManyFields => return Err(CsvHashError::HeaderTooLarge),
    };
    let index = column_index(&names, column)?;
    let exclude = match exclude {
        Some((app_column, apps)) => Some((column_index(&names, app_column)?, apps)),
        None => None,
    };
    let mut out = CsvHashes::default();
    for line in lines {
        if line.trim().starts_with('#') {
            out.skipped += 1;
            continue;
        }
        let fields = match (line.len() <= CSV_MAX_LINE).then(|| split_csv_line(line)) {
            Some(CsvLine::Fields(f)) if f.len() == names.len() => f,
            _ => {
                out.skipped += 1;
                continue;
            }
        };
        let Some(hash) = fields.get(index).and_then(|v| parse_hex64(v)) else {
            out.skipped += 1;
            continue;
        };
        if let Some((app_index, apps)) = exclude {
            let app = fields.get(app_index).map_or("", |a| a.trim());
            if apps.contains(&app.to_ascii_lowercase()) {
                *out.excluded.entry(app.to_owned()).or_default() += 1;
                continue;
            }
        }
        out.hashes.push(hash);
    }
    Ok(out)
}

fn parse_hex64(field: &str) -> Option<Sha256> {
    let mut out = [0u8; 32];
    hex::decode_to_slice(field, &mut out).ok()?;
    Some(out)
}
