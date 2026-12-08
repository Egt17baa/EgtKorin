// SPDX-License-Identifier: Apache-2.0
//! Scanning helpers: bounded inspection of untrusted containers.

pub mod app;
pub mod archive;
pub mod axml;
pub mod dex;
pub mod rules;
pub mod trackers;

pub use app::{AppLimits, AppScan, FileResult, ScanIssue, scan_app_files};
pub use archive::{Entry, Limits, Walk, walk_zip};
pub use axml::{ManifestInfo, parse_axml};
pub use dex::dex_type_names;
pub use rules::{ApkReport, Finding, ScanContext, ScanReport, Verdict, scan_bytes, scan_path};
pub use trackers::{TrackerDb, TrackerDbError, TrackerSig};
