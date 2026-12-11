// SPDX-License-Identifier: Apache-2.0
//! The analyzer's reply: what the isolated process (`:analyzer`) sends back
//! to the app, and its validation in the app's process (spec 5b §5.1, «El
//! resultado es no fiable»; `docs/formats.md`, «Respuesta del analizador»).
//!
//! The analyzer encodes its result with [`encode_app_reply`]. The app never
//! trusts those bytes: [`parse_reply`] checks them against a strict schema
//! (exact fields, the expected kind, both versions, bounded lists of known
//! values, no repeats) before anything reads them, and a reply that does not
//! validate counts as «No se pudo analizar». The size is checked first, from
//! the length alone ([`check_reply_len`]), so the JNI layer can refuse an
//! oversized array before copying it.

use std::collections::BTreeSet;
use std::fmt;

use serde::de::{self, Deserializer, SeqAccess, Visitor};
use serde::{Deserialize, Serialize};

use super::app::{AppTrackers, ScanIssue};

/// Version of the reply's shape and of the AIDL contract of the isolated
/// process. A reply with another `v` is refused.
pub const PROTOCOL_VERSION: u32 = 1;
/// Version of the analyzer's rules and limits: raised with every change that
/// can alter a result, so the app re-analyses what an older analyzer saw. A
/// reply with another `analyzer` is refused. This is the only copy: the app
/// reads it through `nativeAnalyzerVersion`.
pub const ANALYZER_VERSION: u32 = 1;
/// Largest reply accepted, in bytes.
pub const MAX_REPLY_BYTES: usize = 256 * 1024;
/// Most tracker ids in an app reply.
pub const MAX_TRACKERS: usize = 256;
/// Longest tracker id, in bytes (`[a-z0-9-]{1,64}`).
pub const MAX_TRACKER_ID_BYTES: usize = 64;
/// Most issue codes in an app reply.
pub const MAX_APP_ISSUES: usize = 16;
/// Largest `dex_bytes` of an app reply: the 512 MiB DEX budget of one app,
/// plus the one probe byte the tracker step may read past it.
pub const MAX_REPLY_DEX_BYTES: u64 = 512 * 1024 * 1024 + 1;
/// Longest detail of a JSON error kept in [`ReplyError::Json`] (it may
/// quote the reply).
const MAX_DETAIL_CHARS: usize = 200;

/// Every issue code an analyzer reply about a file may carry, in the order
/// of the table «Códigos de `issues`» in `docs/formats.md` (the rows whose
/// origin is the analyzer; a Rust test compares the two): the codes of
/// `scan::file` ([`FileIssue`](super::FileIssue)) and `result_limit`, which
/// the reply's encoder adds when it drops entries (Plan 5b Task 11). The
/// `probe_*` codes of the debug-only test hook are not here [S16].
pub const ISSUE_CODES: &[&str] = &[
    "structure_too_large",
    "hash_only_format",
    "depth",
    "entries",
    "total",
    "entry_size",
    "ratio",
    "directory",
    "zip64_locator",
    "unicode_path",
    "duplicate_names",
    "name_too_long",
    "dex_invalid",
    "dex_too_large",
    "manifest",
    "launcher_unknown",
    "unreadable",
    "time_limit",
    "findings_cap",
    "result_limit",
];

/// Every finding code of a file reply ([`FindingCode`](super::FindingCode)),
/// in the order of the table «Códigos de hallazgos» in `docs/formats.md`.
pub const FINDING_CODES: &[&str] = &[
    "office_macro",
    "embedded_apk",
    "embedded_executable",
    "pdf_javascript",
    "double_extension",
    "misleading_name",
];

/// What a reply answers: the tracker step of an app, or the analysis of one
/// file (Plan 5b Task 11; refused until then).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ReplyKind {
    App,
    File,
}

impl ReplyKind {
    /// The `kind` of the reply, as the app names it (`app`, `file`).
    pub fn code(self) -> &'static str {
        match self {
            ReplyKind::App => "app",
            ReplyKind::File => "file",
        }
    }

    /// The kind named `code`, if any.
    pub fn from_code(code: &str) -> Option<ReplyKind> {
        [ReplyKind::App, ReplyKind::File]
            .into_iter()
            .find(|k| k.code() == code)
    }
}

/// A validated reply to the tracker step of an app.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppReply {
    /// Tracker ids, each `[a-z0-9-]{1,64}`, without repeats.
    pub trackers: Vec<String>,
    /// `ScanIssue` codes, without repeats.
    pub issues: Vec<String>,
    /// Uncompressed DEX bytes read, probe bytes included.
    pub dex_bytes: u64,
}

/// A validated reply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reply {
    App(AppReply),
}

impl Reply {
    /// The reply as canonical JSON: the same fields, in the same order, as
    /// the analyzer writes them (`docs/formats.md`).
    pub fn to_json(&self) -> String {
        match self {
            Reply::App(r) => app_json(&r.trackers, &r.issues, r.dex_bytes),
        }
    }
}

/// Why a reply was refused. The text is what `nativeParseAnalysis` throws.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ReplyError {
    #[error("reply too large")]
    TooLarge,
    #[error("invalid reply JSON: {0}")]
    Json(String),
    #[error("unsupported protocol version")]
    Protocol,
    #[error("analyzer version mismatch")]
    Analyzer,
    #[error("wrong reply kind")]
    WrongKind,
    #[error("file replies are not supported yet")]
    FileUnsupported,
    #[error("invalid tracker id")]
    TrackerId,
    #[error("duplicate tracker")]
    DuplicateTracker,
    #[error("unknown issue code")]
    UnknownIssue,
    #[error("duplicate issue")]
    DuplicateIssue,
    #[error("dex_bytes out of range")]
    DexBytes,
}

/// The size gate of a reply, usable before its bytes are copied.
///
/// # Errors
///
/// [`ReplyError::TooLarge`] over [`MAX_REPLY_BYTES`].
pub fn check_reply_len(len: usize) -> Result<(), ReplyError> {
    if len > MAX_REPLY_BYTES {
        return Err(ReplyError::TooLarge);
    }
    Ok(())
}

/// The reply of the tracker step (`nativeAnalyzeAppFds`): compact JSON
/// `{"v":1,"kind":"app","analyzer":1,"trackers":[…],"issues":[…],"dex_bytes":n}`.
pub fn encode_app_reply(t: &AppTrackers) -> Vec<u8> {
    let issues: Vec<&str> = t.issues.iter().map(|i| i.code()).collect();
    app_json(&t.trackers, &issues, t.dex_bytes_read).into_bytes()
}

fn app_json(trackers: &[impl AsRef<str>], issues: &[impl AsRef<str>], dex_bytes: u64) -> String {
    #[derive(Serialize)]
    struct Out<'a> {
        v: u32,
        kind: ReplyKind,
        analyzer: u32,
        trackers: Vec<&'a str>,
        issues: Vec<&'a str>,
        dex_bytes: u64,
    }
    let out = Out {
        v: PROTOCOL_VERSION,
        kind: ReplyKind::App,
        analyzer: ANALYZER_VERSION,
        trackers: trackers.iter().map(AsRef::as_ref).collect(),
        issues: issues.iter().map(AsRef::as_ref).collect(),
        dex_bytes,
    };
    // Strings, integers and a unit enum: serialising them cannot fail.
    serde_json::to_string(&out).unwrap_or_default()
}

/// Validates a reply of the `expected` kind.
///
/// # Errors
///
/// In this order: [`ReplyError::TooLarge`] (from the length alone);
/// [`ReplyError::Json`] for anything the schema refuses (not JSON, a missing,
/// repeated or unknown field, a wrong type, a list over its cap: 256
/// trackers, 16 issues); [`ReplyError::Protocol`], [`ReplyError::Analyzer`],
/// [`ReplyError::WrongKind`], [`ReplyError::FileUnsupported`]; then, for an
/// app reply, [`ReplyError::TrackerId`], [`ReplyError::DuplicateTracker`],
/// [`ReplyError::UnknownIssue`], [`ReplyError::DuplicateIssue`] and
/// [`ReplyError::DexBytes`].
pub fn parse_reply(bytes: &[u8], expected: ReplyKind) -> Result<Reply, ReplyError> {
    check_reply_len(bytes.len())?;
    let raw: RawReply = serde_json::from_slice(bytes)
        .map_err(|e| ReplyError::Json(e.to_string().chars().take(MAX_DETAIL_CHARS).collect()))?;
    if raw.v != PROTOCOL_VERSION {
        return Err(ReplyError::Protocol);
    }
    if raw.analyzer != ANALYZER_VERSION {
        return Err(ReplyError::Analyzer);
    }
    if raw.kind != expected {
        return Err(ReplyError::WrongKind);
    }
    if raw.kind == ReplyKind::File {
        return Err(ReplyError::FileUnsupported);
    }
    let mut seen = BTreeSet::new();
    for id in &raw.trackers.0 {
        if !is_tracker_id(id) {
            return Err(ReplyError::TrackerId);
        }
        if !seen.insert(id.as_str()) {
            return Err(ReplyError::DuplicateTracker);
        }
    }
    let mut seen = BTreeSet::new();
    for code in &raw.issues.0 {
        let issue = ScanIssue::from_code(code).ok_or(ReplyError::UnknownIssue)?;
        if !seen.insert(issue.code()) {
            return Err(ReplyError::DuplicateIssue);
        }
    }
    if raw.dex_bytes > MAX_REPLY_DEX_BYTES {
        return Err(ReplyError::DexBytes);
    }
    Ok(Reply::App(AppReply {
        trackers: raw.trackers.0,
        issues: raw.issues.0,
        dex_bytes: raw.dex_bytes,
    }))
}

/// `[a-z0-9-]{1,64}`, the tracker ids of `trackers.json`.
fn is_tracker_id(id: &str) -> bool {
    (1..=MAX_TRACKER_ID_BYTES).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// The reply as the schema reads it. Every field is required, unknown and
/// repeated fields are errors (`serde` refuses a repeated field of a
/// struct), and each list stops at its cap while it is read.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawReply {
    v: u32,
    kind: ReplyKind,
    analyzer: u32,
    trackers: Bounded<MAX_TRACKERS>,
    issues: Bounded<MAX_APP_ISSUES>,
    dex_bytes: u64,
}

/// A list of strings of at most `MAX` elements: the element past the cap is
/// an error as soon as it is read, so a hostile reply cannot grow the list.
struct Bounded<const MAX: usize>(Vec<String>);

impl<'de, const MAX: usize> Deserialize<'de> for Bounded<MAX> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V<const MAX: usize>;
        impl<'de, const MAX: usize> Visitor<'de> for V<MAX> {
            type Value = Bounded<MAX>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "a list of at most {MAX} strings")
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut out = Vec::new();
                while let Some(s) = seq.next_element::<String>()? {
                    if out.len() == MAX {
                        return Err(de::Error::custom(format!("more than {MAX} elements")));
                    }
                    out.push(s);
                }
                Ok(Bounded(out))
            }
        }
        d.deserialize_seq(V::<MAX>)
    }
}
