// SPDX-License-Identifier: Apache-2.0
//! File rules and scan orchestration over untrusted bytes.

use std::fs::File;
use std::io::{self, Read};
use std::path::Path;

use serde::Serialize;

use super::archive::{Entry, Limits, walk_zip};
use super::axml::parse_axml;
use super::dex::dex_type_names;
use super::trackers::TrackerDb;
use crate::hashset::{HashSet256, Sha256, sha256_reader};

const ZIP_MAGIC: &[u8] = b"PK\x03\x04";

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub enum Finding {
    KnownMalware { path: String, sha256: String },
    DoubleExtension { path: String },
    OfficeMacro { path: String },
    EmbeddedApk { path: String },
    EmbeddedExecutable { path: String },
    PdfJavaScript { path: String },
}

#[derive(Debug, PartialEq, Eq, Serialize)]
pub enum Verdict {
    Clean,
    Risk,
    Malware,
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

fn has_double_extension(path: &str) -> bool {
    let base = basename(path).to_ascii_lowercase();
    let Some((rest, last)) = base.rsplit_once('.') else {
        return false;
    };
    let Some((_, second)) = rest.rsplit_once('.') else {
        return false;
    };
    DOC_EXTS.contains(&second) && EXEC_EXTS.contains(&last)
}

fn is_delim(b: u8) -> bool {
    b.is_ascii_whitespace() || matches!(b, b'/' | b'(' | b'<' | b'[' | b'>' | b']' | b')' | 0)
}

fn find_all<'a>(hay: &'a [u8], needle: &'a [u8]) -> impl Iterator<Item = usize> + 'a {
    hay.windows(needle.len())
        .enumerate()
        .filter(move |(_, w)| *w == needle)
        .map(|(i, _)| i)
}

fn pdf_has_javascript(bytes: &[u8]) -> bool {
    if !bytes.starts_with(b"%PDF-") {
        return false;
    }
    if find_all(bytes, b"/JavaScript").next().is_some() {
        return true;
    }
    find_all(bytes, b"/JS").any(|i| bytes.get(i + 3).is_none_or(|&b| is_delim(b)))
}

fn is_exec_header(b: &[u8]) -> bool {
    b.starts_with(b"\x7fELF") || b.starts_with(b"MZ")
}

/// `lib/<abi>/<name>.so` directly under the top-level archive.
fn is_native_lib(path: &str, name: &str) -> bool {
    let Some(rest) = path.strip_prefix(name).and_then(|r| r.strip_prefix("!/")) else {
        return false;
    };
    if rest.contains("!/") {
        return false;
    }
    let segs: Vec<&str> = rest.split('/').collect();
    segs.len() == 3 && segs[0] == "lib" && segs[2].to_ascii_lowercase().ends_with(".so")
}

fn is_classes_dex(path: &str, name: &str) -> bool {
    let Some(rest) = path.strip_prefix(name).and_then(|r| r.strip_prefix("!/")) else {
        return false;
    };
    if rest == "classes.dex" {
        return true;
    }
    rest.strip_prefix("classes")
        .and_then(|r| r.strip_suffix(".dex"))
        .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
}

fn push_unique(findings: &mut Vec<Finding>, f: Finding) {
    if !findings.contains(&f) {
        findings.push(f);
    }
}

fn verdict_of(findings: &[Finding]) -> Verdict {
    if findings
        .iter()
        .any(|f| matches!(f, Finding::KnownMalware { .. }))
    {
        Verdict::Malware
    } else if findings.is_empty() {
        Verdict::Clean
    } else {
        Verdict::Risk
    }
}

/// Scans an in-memory file. Never panics on malformed input.
pub fn scan_bytes(name: &str, bytes: &[u8], ctx: &ScanContext) -> ScanReport {
    let top: Sha256 = sha256_reader(bytes).unwrap_or([0; 32]);
    let mut findings = Vec::new();

    if ctx.hashes.contains(&top) {
        push_unique(
            &mut findings,
            Finding::KnownMalware {
                path: name.to_string(),
                sha256: hex::encode(top),
            },
        );
    }
    if has_double_extension(name) {
        push_unique(
            &mut findings,
            Finding::DoubleExtension {
                path: name.to_string(),
            },
        );
    }
    if pdf_has_javascript(bytes) {
        push_unique(
            &mut findings,
            Finding::PdfJavaScript {
                path: name.to_string(),
            },
        );
    }

    let mut incomplete = false;
    let mut apk = None;
    if bytes.starts_with(ZIP_MAGIC) {
        let manifest_path = format!("{name}!/AndroidManifest.xml");
        let mut manifest: Option<Vec<u8>> = None;
        let mut type_names: Vec<Vec<String>> = Vec::new();
        let mut exec_candidates: Vec<String> = Vec::new();
        let mut per_entry: Vec<Finding> = Vec::new();
        let mut apk_named: Vec<String> = Vec::new();
        let mut paths: Vec<String> = Vec::new();

        let walk = walk_zip(
            bytes,
            name,
            &ctx.limits,
            &mut |e: &Entry, content: &[u8]| {
                paths.push(e.path.clone());
                if ctx.hashes.contains(&e.sha256) {
                    per_entry.push(Finding::KnownMalware {
                        path: e.path.clone(),
                        sha256: hex::encode(e.sha256),
                    });
                }
                if has_double_extension(&e.path) {
                    per_entry.push(Finding::DoubleExtension {
                        path: e.path.clone(),
                    });
                }
                let lower = e.path.to_ascii_lowercase();
                if lower.ends_with("vbaproject.bin") {
                    per_entry.push(Finding::OfficeMacro {
                        path: e.path.clone(),
                    });
                }
                if lower.ends_with(".apk") {
                    apk_named.push(e.path.clone());
                }
                if is_exec_header(content) {
                    exec_candidates.push(e.path.clone());
                }
                if pdf_has_javascript(content) {
                    per_entry.push(Finding::PdfJavaScript {
                        path: e.path.clone(),
                    });
                }
                if e.path == manifest_path {
                    manifest = Some(content.to_vec());
                }
                if is_classes_dex(&e.path, name)
                    && let Some(names) = dex_type_names(content)
                {
                    type_names.push(names);
                }
            },
        );
        incomplete = walk.incomplete;
        let is_apk = paths.contains(&manifest_path);

        // Nested ZIP containing an AndroidManifest.xml (only when top is not an APK).
        if !is_apk {
            for p in apk_named {
                per_entry.push(Finding::EmbeddedApk { path: p });
            }
            let set: std::collections::HashSet<&str> = paths.iter().map(String::as_str).collect();
            for p in &paths {
                let want = format!("{p}!/AndroidManifest.xml");
                if set.contains(want.as_str()) {
                    per_entry.push(Finding::EmbeddedApk { path: p.clone() });
                }
            }
        }
        for p in exec_candidates {
            if is_apk && is_native_lib(&p, name) {
                continue;
            }
            per_entry.push(Finding::EmbeddedExecutable { path: p });
        }
        for f in per_entry {
            push_unique(&mut findings, f);
        }

        if is_apk {
            let info = manifest.as_deref().and_then(parse_axml);
            let mut all: Vec<String> = Vec::new();
            for names in &type_names {
                all.extend(ctx.trackers.detect(names));
            }
            all.sort();
            all.dedup();
            let (package, permissions) = match info {
                Some(i) => (i.package, i.permissions),
                None => (None, Vec::new()),
            };
            apk = Some(ApkReport {
                package,
                permissions,
                trackers: all,
            });
        }
    }

    ScanReport {
        verdict: verdict_of(&findings),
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
        push_unique(
            &mut findings,
            Finding::DoubleExtension {
                path: name.to_string(),
            },
        );
    }
    Ok(ScanReport {
        verdict: verdict_of(&findings),
        sha256: hex::encode(hash),
        findings,
        apk: None,
        incomplete: true,
    })
}
