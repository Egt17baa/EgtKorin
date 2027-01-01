// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
//! File rules and scan orchestration over untrusted bytes.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs::File;
use std::io::{self, Read};
use std::path::Path;

use serde::Serialize;

use super::archive::{
    Entry, EntryNames, Limits, contains_local_header, looks_like_zip, walk_bytes_named,
};
use super::axml::parse_axml;
use super::dex::dex_types;
use super::file::is_hash_only;
use super::trackers::TrackerDb;
use crate::check::fold::{fold_for_match, is_hangul_filler, is_invisible_in_text};
use crate::hashset::{HashSet256, Sha256, sha256_reader};

/// Maximum findings kept; reaching it marks the report incomplete.
pub(crate) const MAX_FINDINGS: usize = 1000;

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
pub enum Finding {
    KnownMalware {
        path: String,
        sha256: String,
    },
    DoubleExtension {
        path: String,
    },
    OfficeMacro {
        path: String,
    },
    EmbeddedApk {
        path: String,
    },
    /// An ELF, or a PE with a valid `e_lfanew` -> `PE\0\0` header, inside a
    /// container. In a top-level APK, PE files and `lib/<abi>/*.so` are not
    /// reported.
    EmbeddedExecutable {
        path: String,
    },
    PdfJavaScript {
        path: String,
    },
}

/// The verdict of a [`ScanReport`]: `Malware` with a known hash, `Risk`
/// with any other finding, and otherwise `Clean` only when the whole file
/// was analysed; `Incomplete` when part of it was not (audit F4: what was
/// not read is never reported clean).
#[derive(Debug, PartialEq, Eq, Serialize)]
pub enum Verdict {
    Clean,
    Risk,
    Malware,
    Incomplete,
}

#[derive(Debug, Serialize)]
pub struct ApkReport {
    pub package: Option<String>,
    pub permissions: Vec<String>,
    pub trackers: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct ScanReport {
    pub verdict: Verdict,
    /// Lowercase hex SHA-256 of the whole file.
    pub sha256: String,
    pub findings: Vec<Finding>,
    pub apk: Option<ApkReport>,
    /// Part of the file was not analysed: a walk limit was hit, a DEX failed
    /// to parse, the APK manifest was ambiguous, unreadable or named no
    /// package, or the findings cap was reached. Never treat it as clean.
    pub incomplete: bool,
}

pub struct ScanContext<'a> {
    pub hashes: &'a HashSet256,
    pub trackers: &'a TrackerDb,
    pub limits: Limits,
}

const DOC_EXTS: &[&str] = &[
    "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "jpg", "jpeg", "png", "gif", "mp3", "mp4",
    "txt", "zip",
];
const EXEC_EXTS: &[&str] = &[
    "apk", "exe", "scr", "bat", "cmd", "com", "js", "vbs", "jar", "sh",
];

fn basename(path: &str) -> &str {
    let after_bang = path.rsplit("!/").next().unwrap_or(path);
    after_bang.rsplit('/').next().unwrap_or(after_bang)
}

/// White space (any Unicode space), the characters that are not drawn
/// ([`is_invisible_in_text`]) or show as blank ([`is_hangul_filler`]), and
/// dots: padding a name can put around an extension so that it reads as
/// another (CORE-P25).
fn is_pad(c: char) -> bool {
    c == '.' || c.is_whitespace() || is_invisible_in_text(c) || is_hangul_filler(c)
}

/// Whether `ext` (lowercase) reads as one of [`DOC_EXTS`]: also with letters
/// that look like its own ([`fold_for_match`]).
fn is_doc_ext(ext: &str) -> bool {
    if ext.is_ascii() {
        return DOC_EXTS.contains(&ext);
    }
    let shown = fold_for_match(ext);
    DOC_EXTS.iter().any(|doc| fold_for_match(doc) == shown)
}

/// A document extension ([`is_doc_ext`]) followed by an executable one, the
/// last two parts of the base name, each with its padding ([`is_pad`]) trimmed:
/// `factura.pdf\u{2003}.apk` and `factura.pdf.apk.` count.
pub(crate) fn has_double_extension(path: &str) -> bool {
    let base = basename(path).to_ascii_lowercase();
    let Some((rest, last)) = base.trim_end_matches(is_pad).rsplit_once('.') else {
        return false;
    };
    let Some((_, second)) = rest.trim_end_matches(is_pad).rsplit_once('.') else {
        return false;
    };
    let (last, second) = (last.trim_matches(is_pad), second.trim_matches(is_pad));
    is_doc_ext(second) && EXEC_EXTS.contains(&last)
}

pub(crate) fn is_delim(b: u8) -> bool {
    b.is_ascii_whitespace() || matches!(b, b'/' | b'(' | b'<' | b'[' | b'>' | b']' | b')' | 0)
}

/// Bytes at the start of a file where readers look for the `%PDF-` header.
const PDF_HEADER_WINDOW: usize = 1024;

/// Whether `head` (the first bytes of a file) has the `%PDF-` header within
/// its first 1024 bytes, where PDF readers accept it (audit M1: not only at
/// byte 0).
pub(crate) fn is_pdf(head: &[u8]) -> bool {
    head[..head.len().min(PDF_HEADER_WINDOW)]
        .windows(5)
        .any(|w| w == b"%PDF-")
}

/// Decoded bytes of a name the JavaScript rule needs: `JavaScript` and one
/// more.
const PDF_NAME_DECODED: usize = b"JavaScript".len() + 1;
/// Raw bytes after `/` the rule reads to decode them (each may be a `#xx`
/// escape) and see whether the name ends: what a stream must carry from one
/// block to the next.
pub(crate) const PDF_NAME_RAW: usize = 1 + 3 * PDF_NAME_DECODED;

/// Whether the name at `/` (at `buf[0]`) is `/JavaScript…` or `/JS`, with
/// its `#xx` escapes decoded as PDF readers do (audit M1): `/J#61vaScript`
/// is `/JavaScript`. A name ends at white space or a delimiter; `/JS` must
/// end there, `/JavaScript` may go on (as the rule always read it).
pub(crate) fn pdf_name_is_javascript(buf: &[u8]) -> bool {
    let hex = |b: u8| char::from(b).to_digit(16);
    let mut name = [0u8; PDF_NAME_DECODED];
    let mut n = 0;
    let mut j = 1;
    while n < PDF_NAME_DECODED {
        let Some(&b) = buf.get(j) else { break };
        if is_delim(b) || matches!(b, b'{' | b'}' | b'%') {
            break;
        }
        let escaped = (b == b'#')
            .then(|| Some(hex(*buf.get(j + 1)?)? * 16 + hex(*buf.get(j + 2)?)?))
            .flatten();
        match escaped {
            Some(v) => {
                name[n] = u8::try_from(v).unwrap_or(0);
                j += 3;
            }
            None => {
                name[n] = b;
                j += 1;
            }
        }
        n += 1;
    }
    name[..n].starts_with(b"JavaScript") || &name[..n] == b"JS"
}

pub(crate) fn pdf_has_javascript(bytes: &[u8]) -> bool {
    if !is_pdf(bytes) {
        return false;
    }
    (0..bytes.len()).any(|i| bytes[i] == b'/' && pdf_name_is_javascript(&bytes[i..]))
}

/// The search of [`pdf_has_javascript`] on bytes that come in parts: the last
/// [`PDF_NAME_RAW`] and one more are searched again with the next ones, so a
/// name split by the edge of a part is found.
#[derive(Default)]
pub(crate) struct PdfSearch {
    kept: Vec<u8>,
}

impl PdfSearch {
    /// Whether the name is in what was fed so far; `end`: nothing follows.
    pub(crate) fn feed(&mut self, part: &[u8], end: bool) -> bool {
        self.kept.extend_from_slice(part);
        // Positions before `decided` have every byte their match needs.
        let decided = if end {
            self.kept.len()
        } else {
            self.kept.len().saturating_sub(PDF_NAME_RAW + 1)
        };
        let found =
            (0..decided).any(|i| self.kept[i] == b'/' && pdf_name_is_javascript(&self.kept[i..]));
        self.kept.drain(..decided);
        found
    }

    /// Bytes still to be searched.
    pub(crate) fn pending(&self) -> u64 {
        self.kept.len() as u64
    }
}

/// Executable formats recognised by their headers.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum ExecKind {
    Elf,
    /// Windows PE (also .NET assemblies), which Android never executes.
    Pe,
}

/// A PE file: the `MZ` DOS header whose `e_lfanew` (offset 0x3C) points, in
/// bounds, at the `PE\0\0` signature. `MZ` alone also starts text and data.
pub(crate) fn is_pe(b: &[u8]) -> bool {
    pe_header_at(b)
        .and_then(|at| usize::try_from(at).ok())
        .and_then(|at| b.get(at..at.checked_add(4)?))
        .is_some_and(|sig| sig == b"PE\0\0")
}

/// Where the `MZ` header that `b` starts with says the PE one is.
pub(crate) fn pe_header_at(b: &[u8]) -> Option<u64> {
    let at = b.starts_with(b"MZ").then(|| b.get(0x3C..0x40)).flatten()?;
    Some(u64::from(u32::from_le_bytes(at.try_into().ok()?)))
}

pub(crate) fn exec_kind(b: &[u8]) -> Option<ExecKind> {
    if b.starts_with(b"\x7fELF") {
        Some(ExecKind::Elf)
    } else if is_pe(b) {
        Some(ExecKind::Pe)
    } else {
        None
    }
}

pub(crate) fn ends_with_ci(s: &str, suffix: &str) -> bool {
    s.len() >= suffix.len()
        && s.as_bytes()[s.len() - suffix.len()..].eq_ignore_ascii_case(suffix.as_bytes())
}

/// `lib/<abi>/<name>.so` directly under the top-level archive.
pub(crate) fn is_native_lib(path: &str, name: &str) -> bool {
    let Some(rest) = path.strip_prefix(name).and_then(|r| r.strip_prefix("!/")) else {
        return false;
    };
    if rest.contains("!/") {
        return false;
    }
    let mut segs = rest.split('/');
    matches!(
        (segs.next(), segs.next(), segs.next(), segs.next()),
        (Some("lib"), Some(_), Some(file), None) if ends_with_ci(file, ".so")
    )
}

/// Whether `path` is the entry `shown` directly under the top-level archive
/// `name`.
fn is_top_level(path: &str, name: &str, shown: &str) -> bool {
    path.strip_prefix(name)
        .and_then(|r| r.strip_prefix("!/"))
        .is_some_and(|r| r == shown)
}

/// `classes.dex` or `classes<digits>.dex`, at the top level of an APK.
pub(crate) fn is_classes_dex_name(entry: &str) -> bool {
    if entry == "classes.dex" {
        return true;
    }
    entry
        .strip_prefix("classes")
        .and_then(|r| r.strip_suffix(".dex"))
        .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
}

/// Findings in first-seen order, deduplicated in O(1) and capped.
///
/// `KnownMalware` has its own cap so that a flood of lesser findings can
/// never hide a malware verdict.
#[derive(Default)]
struct Findings {
    list: Vec<Finding>,
    seen: HashSet<Finding>,
    malware: usize,
    capped: bool,
}

impl Findings {
    fn push(&mut self, f: Finding) {
        let is_malware = matches!(f, Finding::KnownMalware { .. });
        let (count, cap) = if is_malware {
            (self.malware, MAX_FINDINGS)
        } else {
            (self.list.len() - self.malware, MAX_FINDINGS)
        };
        if count < cap {
            if self.seen.insert(f.clone()) {
                self.malware += usize::from(is_malware);
                self.list.push(f);
            }
        } else if !self.seen.contains(&f) {
            self.capped = true;
        }
    }
}

fn verdict_of(findings: &[Finding], incomplete: bool) -> Verdict {
    if findings
        .iter()
        .any(|f| matches!(f, Finding::KnownMalware { .. }))
    {
        Verdict::Malware
    } else if !findings.is_empty() {
        Verdict::Risk
    } else if incomplete {
        Verdict::Incomplete
    } else {
        Verdict::Clean
    }
}

/// Per-entry finding kinds recorded by the visitor; the paths are looked up
/// by entry index after the walk instead of being cloned per entry.
#[derive(Clone, Copy)]
enum Hit {
    KnownMalware([u8; 32]),
    DoubleExtension,
    OfficeMacro,
    PdfJavaScript,
}

fn finding_at(path: &str, hit: Hit) -> Finding {
    let path = path.to_string();
    match hit {
        Hit::KnownMalware(h) => Finding::KnownMalware {
            path,
            sha256: hex::encode(h),
        },
        Hit::DoubleExtension => Finding::DoubleExtension { path },
        Hit::OfficeMacro => Finding::OfficeMacro { path },
        Hit::PdfJavaScript => Finding::PdfJavaScript { path },
    }
}

/// Longest display name kept by [`scan_bytes`], in bytes.
const MAX_DISPLAY_NAME: usize = 255;

/// The display form of a caller-supplied name: its last `/`-separated
/// component (trailing slashes ignored), cut to its last
/// [`MAX_DISPLAY_NAME`] bytes on a char boundary so that extensions survive.
fn display_name(name: &str) -> &str {
    let trimmed = name.trim_end_matches('/');
    let base = trimmed.rsplit('/').next().unwrap_or(trimmed);
    let mut start = base.len().saturating_sub(MAX_DISPLAY_NAME);
    while !base.is_char_boundary(start) {
        start += 1;
    }
    &base[start..]
}

/// Scans an in-memory file. Never panics on malformed input.
///
/// `name` is a short *display name* (for example the file name the user
/// picked), not a filesystem path: it prefixes every finding path, and its
/// length counts against the walker's path limit. It is clamped to its
/// basename and to its last 255 bytes, so passing a full or SAF-derived path
/// is harmless but only the last component is reported.
pub fn scan_bytes(name: &str, bytes: &[u8], ctx: &ScanContext) -> ScanReport {
    let name = display_name(name);
    let top: Sha256 = sha256_reader(bytes).unwrap_or([0; 32]);
    let mut findings = Findings::default();

    if ctx.hashes.contains(&top) {
        findings.push(Finding::KnownMalware {
            path: name.to_string(),
            sha256: hex::encode(top),
        });
    }
    if has_double_extension(name) {
        findings.push(Finding::DoubleExtension {
            path: name.to_string(),
        });
    }
    if pdf_has_javascript(bytes) {
        findings.push(Finding::PdfJavaScript {
            path: name.to_string(),
        });
    }

    // Audit F2, review I2: a format without a reader here (RAR, 7z, gzip,
    // tar, OLE2, or another container recognised but not opened), the file
    // or an entry, was only hashed: its contents were not read.
    let mut incomplete = is_hash_only(bytes);
    let mut apk = None;
    // A ZIP behind prepended data (found by its end record) is walked too
    // (Task 9 re-review o3); one that does not open leaves the report
    // incomplete.
    if !looks_like_zip(bytes) && contains_local_header(bytes) {
        // Audit M5: a ZIP that is not walked (its end record is not at the
        // end) but that a reader may open by its local headers.
        incomplete = true;
    }
    if looks_like_zip(bytes) {
        let manifest_path = format!("{name}!/AndroidManifest.xml");
        let mut manifest: Option<Vec<u8>> = None;
        let mut manifest_seen = 0usize;
        let mut dex_failed = false;
        let mut tracker_ids: BTreeSet<String> = BTreeSet::new();
        // Entry indices (visit order equals `walk.entries` order).
        let mut next = 0usize;
        let mut hits: Vec<(usize, Hit)> = Vec::new();
        let mut exec_candidates: Vec<(usize, ExecKind)> = Vec::new();
        let mut apk_named: Vec<usize> = Vec::new();
        let mut hash_only = false;

        let walk = walk_bytes_named(
            bytes,
            name,
            &ctx.limits,
            &mut |e: &Entry, content: &[u8], names: &EntryNames| {
                let idx = next;
                next += 1;
                if ctx.hashes.contains(&e.sha256) {
                    hits.push((idx, Hit::KnownMalware(e.sha256)));
                }
                // The name rules apply to every name the entry goes by (its
                // header name and its Unicode Path names, Rust M1); the
                // finding carries the path the ZIP reader shows.
                if names.any(has_double_extension) {
                    hits.push((idx, Hit::DoubleExtension));
                }
                if names.any(|n| ends_with_ci(n, "vbaproject.bin")) {
                    hits.push((idx, Hit::OfficeMacro));
                }
                if names.any(|n| ends_with_ci(n, ".apk")) {
                    apk_named.push(idx);
                }
                if let Some(kind) = exec_kind(content) {
                    exec_candidates.push((idx, kind));
                }
                hash_only |= is_hash_only(content);
                if pdf_has_javascript(content) {
                    hits.push((idx, Hit::PdfJavaScript));
                }
                if e.path == manifest_path {
                    manifest_seen += 1;
                    // Copy only the first; duplicates are never parsed.
                    manifest = (manifest_seen == 1).then(|| content.to_vec());
                }
                if is_top_level(&e.path, name, &names.shown) && names.any(is_classes_dex_name) {
                    if let Some(t) = dex_types(content) {
                        // Detect now so only one DEX's descriptors are alive at a time.
                        tracker_ids.extend(ctx.trackers.detect(&t.names));
                        // Audit M2: names not read may be a tracker's.
                        dex_failed |= t.skipped;
                    } else {
                        dex_failed = true;
                    }
                }
            },
        );
        incomplete |= walk.incomplete || dex_failed || hash_only;
        // Entries whose names were too long to record are still hashed.
        for e in &walk.unrecorded {
            if ctx.hashes.contains(&e.sha256) {
                findings.push(Finding::KnownMalware {
                    path: e.path.clone(),
                    sha256: hex::encode(e.sha256),
                });
            }
        }
        let entries = &walk.entries;
        let path_of = |i: usize| entries.get(i).map_or("", |e| e.path.as_str());
        let is_apk = manifest_seen > 0;

        for (i, hit) in hits {
            if findings.capped && !matches!(hit, Hit::KnownMalware(_)) {
                continue; // nothing new can be kept; avoid building dropped paths
            }
            findings.push(finding_at(path_of(i), hit));
        }
        // Nested ZIP containing an AndroidManifest.xml (only when top is not an APK).
        if !is_apk {
            for &i in &apk_named {
                findings.push(Finding::EmbeddedApk {
                    path: path_of(i).to_string(),
                });
            }
            let index: HashMap<&str, usize> = entries
                .iter()
                .enumerate()
                .map(|(i, e)| (e.path.as_str(), i))
                .collect();
            let mut parents: Vec<usize> = entries
                .iter()
                .filter_map(|e| e.path.strip_suffix("!/AndroidManifest.xml"))
                .filter_map(|p| index.get(p).copied())
                .collect();
            parents.sort_unstable();
            parents.dedup();
            for i in parents {
                findings.push(Finding::EmbeddedApk {
                    path: path_of(i).to_string(),
                });
            }
        }
        for (i, kind) in exec_candidates {
            if findings.capped {
                break;
            }
            let p = path_of(i);
            // Inside an APK only ELF outside `lib/<abi>/` matters: native
            // libraries are expected there, and PE files (Unity/Mono and
            // Xamarin ship .NET assemblies) cannot run on Android.
            if is_apk && (kind == ExecKind::Pe || is_native_lib(p, name)) {
                continue;
            }
            findings.push(Finding::EmbeddedExecutable {
                path: p.to_string(),
            });
        }

        if is_apk {
            // A duplicated manifest name is ambiguous: Android may install a
            // different copy than the one the ZIP reader exposes.
            let ambiguous = manifest_seen > 1 || walk.top_level_duplicates;
            if ambiguous {
                incomplete = true;
            }
            let info = if ambiguous {
                None
            } else {
                manifest.as_deref().and_then(parse_axml)
            };
            // A manifest that cannot be read, or that names no package (every
            // installable manifest does), leaves the permission list unknown:
            // like a DEX that fails to parse, the scan is not complete.
            let unread = info
                .as_ref()
                .is_none_or(|i| i.truncated || i.package.as_deref().is_none_or(str::is_empty));
            if unread {
                incomplete = true;
            }
            let (package, permissions) = match info {
                Some(i) => (i.package, i.permissions),
                None => (None, Vec::new()),
            };
            apk = Some(ApkReport {
                package,
                permissions,
                trackers: tracker_ids.into_iter().collect(),
            });
        }
    }

    incomplete |= findings.capped;
    let findings = findings.list;
    ScanReport {
        verdict: verdict_of(&findings, incomplete),
        sha256: hex::encode(top),
        findings,
        apk,
        incomplete,
    }
}

/// Scans a file on disk. Files larger than `max_full_scan` are only hashed
/// (streaming) and the report is marked incomplete. The size is enforced on
/// the bytes actually read, not only on the metadata length.
pub fn scan_path(path: &Path, ctx: &ScanContext, max_full_scan: u64) -> io::Result<ScanReport> {
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "file".to_string());
    let mut file = File::open(path)?;
    if file.metadata()?.len() > max_full_scan {
        return hash_only(&name, file, ctx);
    }
    let mut buf = Vec::new();
    (&mut file)
        .take(max_full_scan.saturating_add(1))
        .read_to_end(&mut buf)?;
    if buf.len() as u64 > max_full_scan {
        // The file grew past the limit: hash what was read plus the rest.
        return hash_only(&name, io::Cursor::new(buf).chain(file), ctx);
    }
    Ok(scan_bytes(&name, &buf, ctx))
}

fn hash_only(name: &str, reader: impl Read, ctx: &ScanContext) -> io::Result<ScanReport> {
    let hash = sha256_reader(reader)?;
    let mut findings = Vec::new();
    if ctx.hashes.contains(&hash) {
        findings.push(Finding::KnownMalware {
            path: name.to_string(),
            sha256: hex::encode(hash),
        });
    }
    if has_double_extension(name) {
        findings.push(Finding::DoubleExtension {
            path: name.to_string(),
        });
    }
    Ok(ScanReport {
        verdict: verdict_of(&findings, true),
        sha256: hex::encode(hash),
        findings,
        apk: None,
        incomplete: true,
    })
}
