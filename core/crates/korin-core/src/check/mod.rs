// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
//! The link, message and QR checker (spec 5c). It never opens, visits, downloads or resolves what it
//! checks: everything here works on the text it is given.
//!
//! - [`data`]: the checker's own data files, the brands and the tracking parameters
//!   ([`parse_brands`], [`parse_tracking_params`]).
//! - [`clean`]: tracking parameter removal from a link, which never changes the level
//!   ([`clean_url`], [`CleanOutcome`]).
//! - [`confusables`]: confusable skeletons from Unicode's `confusables.txt` ([`skeleton`]).
//! - [`extract`](mod@extract): links, bare domains and e-mail domains in a text ([`extract()`],
//!   [`Extracted`]).
//! - [`fold`]: the folding that compares brand names with the words of a message
//!   ([`fold_for_match`]).
//! - `clock`: the deadline of one check, shared by everything that reads its text.
//! - `gate`: the gate of plain writing, which every text of a complete check has passed.
//! - `net`: the last net, which looks for the listed names in view that nothing else has named.
//! - [`limits`]: the bounds every input is held to ([`CheckLimits`]).
//! - [`lists`]: the lists one check reads, with the DNS filter's own matching rules
//!   ([`CheckLists`]).
//! - [`message`]: what the text of a message says about its links ([`message_context`],
//!   [`message_analyzers`]).
//! - [`psl`]: the Public Suffix List in the KPS1 format ([`PublicSuffixes`],
//!   [`kps1_from_psl_dat`]).
//! - [`qr`]: the content of a QR code once read, with the wifi password never returned
//!   ([`classify_qr`], [`QrSummary`], [`QrKind`]).
//! - `readings`: every name a stretch of text can be read as, and which one may be clean.
//! - [`run`]: the whole check of a text or a QR code's content and its JSON report
//!   ([`check_text`], [`check_qr`], [`CheckReport`]).
//! - [`scripts`]: a coarse script of each character and mixed-script labels ([`script_of`],
//!   [`is_mixed_script`]).
//! - [`signals`]: the analyzers, one per family of signals, and what they find ([`Analyzer`],
//!   [`analyzers`], [`Signal`], [`IssueCode`]).
//! - [`url`]: the bounded, WHATWG-style URL and host parser ([`parse_url`], [`parse_host`]).
//! - [`verdict`]: the level aggregator ([`Level`], [`level_of`]).

mod calls;
pub mod clean;
mod clock;
pub mod confusables;
pub mod data;
mod doubts;
pub mod extract;
pub mod fold;
mod form;
mod gate;
mod inside;
pub mod limits;
pub mod lists;
pub mod message;
mod net;
pub mod psl;
pub mod qr;
mod readings;
pub mod run;
pub mod scripts;
pub mod signals;
pub mod url;
pub mod verdict;

pub use clean::{CleanOutcome, clean_url};
pub use confusables::{CONFUSABLES_SHA256, CONFUSABLES_VERSION, skeleton};
pub use data::{Brand, CheckDataError, TrackingParams, parse_brands, parse_tracking_params};
pub use extract::{Extracted, ItemSource, QrRead, QrValue, RawItem, extract, item_spans};
pub use fold::fold_for_match;
pub use limits::CheckLimits;
pub use lists::{
    CheckLists, CheckListsInput, ListInput, ListSlot, MissingWhy, NOTE_NO_LIST_MALWARE, NOTES,
    reserved_never_block,
};
pub use message::{AskClass, MessageAnalyzer, MessageContext, message_analyzers, message_context};
pub use psl::{PslError, PublicSuffixes, kps1_from_psl_dat};
pub use qr::{QrError, QrKind, QrSummary, classify_qr};
pub use run::{
    CheckReport, ItemReport, MAX_REPORT_BYTES, QrReport, REPORT_VERSION, check_qr, check_text,
};
pub use scripts::{ScriptClass, is_mixed_script, script_of};
pub use signals::{
    Analyzer, CheckedItem, Findings, IssueCode, LONG_HOST_BYTES, MANY_SUBDOMAINS_LABELS, Severity,
    Signal, SignalCode, analyze, analyze_with, analyzers,
};
pub use url::{
    DangerousScheme, Host, HostKind, ParsedUrl, Scheme, UrlError, parse_host, parse_url,
};
pub use verdict::{Level, level_of};
