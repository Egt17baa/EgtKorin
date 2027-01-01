// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
//! Scanning helpers: bounded inspection of untrusted containers.

pub mod app;
pub mod archive;
pub mod axml;
pub mod dex;
pub mod file;
pub mod media;
pub mod names;
pub mod pages;
pub mod positional;
pub mod reply;
pub mod rules;
pub mod trackers;

pub use app::hash_file;
pub use app::{
    AppBudget, AppLimits, AppTrackers, FileResult, ScanIssue, app_trackers, hash_app_files,
};
pub use archive::{
    Deadline, Entry, EntryNames, Limits, TopLevel, Walk, WalkIssue, walk_zip, walk_zip_reader,
};
pub use axml::{ManifestInfo, parse_axml};
pub use dex::{DexTypes, dex_type_names, dex_types};
pub use file::{
    ApkFacts, FileAnalysis, FileFinding, FileFormat, FileIssue, FileLimits, FindingCode,
    analyze_file,
};
pub use media::{media_format, media_without_zip};
pub use names::{MAX_NAME_BYTES, NameFindings, TAIL_NAME_BYTES, name_findings};
pub use pages::{PageCursor, PageLimits, PageReply, analyze_page, parse_page};
pub use positional::PositionalFile;
pub use reply::{
    ANALYZER_VERSION, AppReply, FileReply, PROTOCOL_VERSION, Reply, ReplyApk, ReplyEntry,
    ReplyError, ReplyFinding, ReplyKind, encode_app_reply, encode_file_reply, parse_reply,
};
pub use rules::{ApkReport, Finding, ScanContext, ScanReport, Verdict, scan_bytes, scan_path};
pub use trackers::{MAX_TRACKER_JSON_BYTES, TrackerDb, TrackerDbError, TrackerSig};
