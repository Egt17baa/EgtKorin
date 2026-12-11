// SPDX-License-Identifier: Apache-2.0
//! Scanning helpers: bounded inspection of untrusted containers.

pub mod app;
pub mod archive;
pub mod axml;
pub mod dex;
pub mod positional;
pub mod reply;
pub mod rules;
pub mod trackers;

pub use app::{
    AppBudget, AppLimits, AppTrackers, FileResult, ScanIssue, app_trackers, hash_app_files,
};
pub use archive::{
    Deadline, Entry, EntryNames, Limits, TopLevel, Walk, WalkIssue, walk_zip, walk_zip_reader,
};
pub use axml::{ManifestInfo, parse_axml};
pub use dex::dex_type_names;
pub use positional::PositionalFile;
pub use reply::{
    ANALYZER_VERSION, AppReply, PROTOCOL_VERSION, Reply, ReplyError, ReplyKind, encode_app_reply,
    parse_reply,
};
pub use rules::{ApkReport, Finding, ScanContext, ScanReport, Verdict, scan_bytes, scan_path};
pub use trackers::{TrackerDb, TrackerDbError, TrackerSig};
