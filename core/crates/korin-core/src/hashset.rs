// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
//! `KHS1` SHA-256 hash set, streaming SHA-256 and hash-list parsing (plain
//! lines, one named CSV column, and the rows of a stalkerware source).

use sha2::Digest;
use std::collections::{BTreeMap, HashSet};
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

/// Why a CSV hash list cannot be read at all. A bad row is skipped and counted, never an error, but
/// for [`CsvHashError::ExcludedRowRejected`].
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
    /// Only of [`parse_stalkerware_csv`]: what that row has is not known, so it cannot be taken out.
    #[error("a row that cannot be read names an app or a package that is taken out")]
    ExcludedRowRejected,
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

/// The app names whose rows are taken out.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExcludedApps {
    /// In lowercase: a name in any case is one of them.
    pub names: HashSet<String>,
    /// The [`app_name_hash`] of names: those exact ones only.
    pub hashes: HashSet<Sha256>,
}

impl ExcludedApps {
    fn contains(&self, app: &str) -> bool {
        self.names.contains(&app.to_lowercase()) || self.hashes.contains(&app_name_hash(app))
    }
}

/// The value that stands for an app's name in the project's own files: the SHA-256 of its exact text.
pub fn app_name_hash(app: &str) -> Sha256 {
    sha2::Sha256::digest(app.as_bytes()).into()
}

/// What [`parse_hash_csv_excluding`] read.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct CsvHashes {
    /// The hashes of the rows kept, in input order.
    pub hashes: Vec<Sha256>,
    /// Rows skipped, as in [`parse_hash_csv_column`].
    pub skipped: usize,
    /// Valid rows dropped because of their app, by the app name as the row writes it (trimmed).
    pub excluded: BTreeMap<String, usize>,
}

/// [`parse_hash_csv_column`], dropping every valid row whose `app_column` value (trimmed, in any
/// case) is in `apps`. Plan 5c Task FP-3: the
/// samples of the apps that the source's own names file and the project name leave the hash list.
/// `app_column` is read only to decide; its value is never a hash. A header without
/// `app_column`, or with it twice, is an error like the hash column's.
pub fn parse_hash_csv_excluding(
    text: &str,
    column: &str,
    app_column: &str,
    apps: &ExcludedApps,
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

/// The rows of a CSV file under its header.
struct CsvRows<'a> {
    /// The fields of the header.
    names: Vec<String>,
    /// The lines after it, blank ones left out.
    lines: Vec<&'a str>,
}

impl<'a> CsvRows<'a> {
    fn new(text: &'a str) -> Result<Self, CsvHashError> {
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
        Ok(CsvRows {
            names,
            lines: lines.collect(),
        })
    }

    /// The fields of each row, or `None` for one that is skipped (a comment, or not as the header).
    fn fields(&self) -> impl Iterator<Item = Option<Vec<String>>> {
        self.lines.iter().map(|line| {
            if line.trim().starts_with('#') || line.len() > CSV_MAX_LINE {
                return None;
            }
            match split_csv_line(line) {
                CsvLine::Fields(f) if f.len() == self.names.len() => Some(f),
                _ => None,
            }
        })
    }
}

fn parse_hash_csv(
    text: &str,
    column: &str,
    exclude: Option<(&str, &ExcludedApps)>,
) -> Result<CsvHashes, CsvHashError> {
    let rows = CsvRows::new(text)?;
    let index = column_index(&rows.names, column)?;
    let exclude = match exclude {
        Some((app_column, apps)) => Some((column_index(&rows.names, app_column)?, apps)),
        None => None,
    };
    let mut out = CsvHashes::default();
    for fields in rows.fields() {
        let Some(fields) = fields else {
            out.skipped += 1;
            continue;
        };
        let Some(hash) = fields.get(index).and_then(|v| parse_hex64(v)) else {
            out.skipped += 1;
            continue;
        };
        if let Some((app_index, apps)) = exclude {
            let app = fields.get(app_index).map_or("", |a| a.trim());
            if apps.contains(app) {
                *out.excluded.entry(app.to_owned()).or_default() += 1;
                continue;
            }
        }
        out.hashes.push(hash);
    }
    Ok(out)
}

/// First line of the text [`package_certificate_value`] hashes: it keeps the value of a pair apart
/// from the SHA-256 of any file.
pub const PACKAGE_CERTIFICATE_PREFIX: &str = "egtkorin-package-certificate-v1";
/// Longest package name, in bytes.
const PACKAGE_MAX_BYTES: usize = 255;

/// The value that stands for an app's package name together with one of its signing certificates:
/// the SHA-256 of [`PACKAGE_CERTIFICATE_PREFIX`], a line feed, the package exactly as written, a
/// line feed and the 40 digits in lowercase. Never one without the other.
///
/// The certificate is named by the SHA-1 of its DER bytes because the source gives nothing else: it
/// is an identifier here, never a proof of integrity.
///
/// None if the package name or the 40 hex digits are not valid.
pub fn package_certificate_value(package: &str, sha1_hex: &str) -> Option<Sha256> {
    if !is_package_name(package)
        || sha1_hex.len() != 40
        || !sha1_hex.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return None;
    }
    let mut hasher = sha2::Sha256::new();
    hasher.update(PACKAGE_CERTIFICATE_PREFIX);
    hasher.update("\n");
    hasher.update(package);
    hasher.update("\n");
    hasher.update(sha1_hex.to_ascii_lowercase());
    Some(hasher.finalize().into())
}

/// `[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+`, at most [`PACKAGE_MAX_BYTES`] bytes.
fn is_package_name(package: &str) -> bool {
    let is_segment = |s: &str| {
        s.starts_with(|c: char| c.is_ascii_alphabetic())
            && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
    };
    package.len() <= PACKAGE_MAX_BYTES
        && package.contains('.')
        && package.split('.').all(is_segment)
}

/// The columns [`parse_stalkerware_csv`] reads, by their header names.
pub struct StalkerwareColumns<'a> {
    /// The SHA-256 of the file.
    pub hash: &'a str,
    /// The package name.
    pub package: &'a str,
    /// The SHA-1 of the signing certificate.
    pub certificate: &'a str,
    /// The app's name, read only to take rows out.
    pub app: &'a str,
}

/// What [`parse_stalkerware_csv`] lets in and what it takes out: certificates in lowercase, packages
/// as written.
pub struct StalkerwareRules<'a> {
    /// The [`app_name_hash`] of the names that a person has looked at: a row of any other is not used.
    pub reviewed: &'a HashSet<Sha256>,
    pub apps: &'a ExcludedApps,
    pub packages: &'a HashSet<String>,
    /// Certificates that anybody can sign with (public test keys): they identify nobody, so a row
    /// with one gives its file hash and never its pair.
    pub certificates: &'a HashSet<String>,
}

/// What [`parse_stalkerware_csv`] read.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct StalkerwareRows {
    /// The file hashes of the rows kept, in input order.
    pub hashes: Vec<Sha256>,
    /// The [`package_certificate_value`] of the rows kept that have one, in input order.
    pub pairs: Vec<Sha256>,
    /// Valid rows not used because nobody has looked at their app's name, and how many names.
    pub not_reviewed: usize,
    pub names_not_reviewed: usize,
    /// Rows skipped, as in [`parse_hash_csv_column`].
    pub skipped: usize,
    /// Rows kept whose certificate column is not empty and makes no pair.
    pub bad_pairs: usize,
    /// Valid rows taken out, by the app name as the row writes it.
    pub excluded: BTreeMap<String, usize>,
    /// Rows kept without their pair because of their certificate.
    pub excluded_certificates: usize,
}

/// Every valid file hash and pair of the rows that [`parse_stalkerware_csv`] takes out by their app
/// or their package: none of them may be in the finished list. It is a second pass with the same
/// reader of rows and the same comparison of names: it sees a mistake in what the list keeps, never
/// one in reading a row or in comparing a name. The reading that is apart is the one of
/// `scripts/check_echap.py`.
pub fn stalkerware_excluded_values(
    text: &str,
    columns: &StalkerwareColumns,
    rules: &StalkerwareRules,
) -> Result<HashSet<Sha256>, CsvHashError> {
    let csv = CsvRows::new(text)?;
    let hash = column_index(&csv.names, columns.hash)?;
    let package = column_index(&csv.names, columns.package)?;
    let certificate = column_index(&csv.names, columns.certificate)?;
    let app = column_index(&csv.names, columns.app)?;
    let (mut packages, mut values) = (rules.packages.clone(), HashSet::new());
    // Once for the packages of the apps, and once for the rows with them.
    for only_packages in [true, false] {
        for fields in csv.fields().flatten() {
            let get = |i: usize| fields.get(i).map_or("", String::as_str);
            let by_name = rules.apps.contains(get(app));
            if only_packages {
                if by_name && is_package_name(get(package)) {
                    packages.insert(get(package).to_owned());
                }
            } else if by_name || packages.contains(get(package)) {
                values.extend(parse_hex64(get(hash)));
                values.extend(package_certificate_value(get(package), get(certificate)));
            }
        }
    }
    Ok(values)
}

/// Reads the rows of a stalkerware source: each gives its file hash and, with a package and a
/// certificate, their pair. A row gives neither if its app or its package is excluded, if its
/// package is that of a row whose app is, or if its hash or its pair is also that of a row taken
/// out: taking out wins over the order, over a reviewed name and over any other name the same app
/// has. A row that is not taken out and whose app is not `reviewed` is not used: it gives nothing,
/// takes nothing out and is counted apart.
///
/// The limits of a row are those of [`parse_hash_csv_column`]. A column that is missing or repeated
/// is an error, and so is a skipped row that is of an excluded app or package, or that names one anywhere in its line.
pub fn parse_stalkerware_csv(
    text: &str,
    columns: &StalkerwareColumns,
    rules: &StalkerwareRules,
) -> Result<StalkerwareRows, CsvHashError> {
    struct Row {
        hash: Sha256,
        pair: Option<Sha256>,
        /// Whether its certificate column is not empty.
        signed: bool,
        /// Whether that certificate is an excluded one.
        shared: bool,
        app: String,
        excluded: bool,
    }
    let csv = CsvRows::new(text)?;
    let hash = column_index(&csv.names, columns.hash)?;
    let package = column_index(&csv.names, columns.package)?;
    let certificate = column_index(&csv.names, columns.certificate)?;
    let app = column_index(&csv.names, columns.app)?;
    let packages: HashSet<String> = csv
        .fields()
        .flatten()
        .filter(|f| f.get(app).is_some_and(|a| rules.apps.contains(a)))
        .filter_map(|mut f| f.get_mut(package).map(std::mem::take))
        .filter(|p| is_package_name(p))
        .chain(rules.packages.iter().cloned())
        .collect();
    // Of a row that is skipped, whatever is wrong with it.
    let is_edge = |c: char| c.is_whitespace() || c == '"' || c == '#';
    let names_an_excluded = |line: &str| {
        let lower = line.to_lowercase();
        let mut parts = line.split(',').map(|p| p.trim_matches(is_edge));
        rules.apps.names.iter().any(|a| lower.contains(a.as_str()))
            || parts.any(|p| rules.apps.hashes.contains(&app_name_hash(p)))
            || packages.iter().any(|p| line.contains(p.as_str()))
    };
    let mut out = StalkerwareRows::default();
    let mut rows = Vec::new();
    let mut gone: HashSet<Sha256> = HashSet::new();
    let mut not_reviewed = HashSet::new();
    for (line, fields) in csv.lines.iter().zip(csv.fields()) {
        let get = |i: usize| {
            let fields = fields.as_ref();
            fields.and_then(|f| f.get(i)).map_or("", String::as_str)
        };
        let excluded = rules.apps.contains(get(app)) || packages.contains(get(package));
        let Some(hash) = parse_hex64(get(hash)) else {
            if excluded || names_an_excluded(line) {
                return Err(CsvHashError::ExcludedRowRejected);
            }
            out.skipped += 1;
            continue;
        };
        if !excluded && !rules.reviewed.contains(&app_name_hash(get(app))) {
            out.not_reviewed += 1;
            not_reviewed.insert(get(app).to_owned());
            continue;
        }
        let pair = package_certificate_value(get(package), get(certificate));
        if excluded {
            gone.extend(std::iter::once(hash).chain(pair));
        }
        rows.push(Row {
            hash,
            pair,
            signed: !get(certificate).is_empty(),
            shared: rules
                .certificates
                .contains(&get(certificate).to_ascii_lowercase()),
            app: get(app).to_owned(),
            excluded,
        });
    }
    out.names_not_reviewed = not_reviewed.len();
    for row in rows {
        if row.excluded || gone.contains(&row.hash) || row.pair.is_some_and(|p| gone.contains(&p)) {
            *out.excluded.entry(row.app).or_default() += 1;
            continue;
        }
        out.hashes.push(row.hash);
        match row.pair {
            _ if row.shared => out.excluded_certificates += 1,
            Some(pair) => out.pairs.push(pair),
            None if row.signed => out.bad_pairs += 1,
            None => {}
        }
    }
    Ok(out)
}

fn parse_hex64(field: &str) -> Option<Sha256> {
    let mut out = [0u8; 32];
    hex::decode_to_slice(field, &mut out).ok()?;
    Some(out)
}
