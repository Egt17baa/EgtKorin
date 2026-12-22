// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
//! The lists one check reads ([`CheckLists`]), loaded once per context (`docs/formats.md`,
//! «Comprobador: contexto de listas»).
//!
//! - **Danger** (spec 5c §2.3, §11 bis.2): [`CheckLists::danger`] is a [`DnsEngine`] with only the
//!   `phishing` and `malware` lists and, as its allowlist, the never-block names granted for every
//!   category, as the app configures the DNS filter. A host is «Danger» exactly when
//!   [`DnsEngine::blocking_entry`] gives a category: the filter's own matching and precedence
//!   rules, so the checker and the filter never contradict each other.
//! - **The user's exceptions** (spec 5c §11 bis.3): [`CheckLists::user`] is a [`DnsEngine`] with no
//!   list and the user's allowlist. «You allowed this domain» is [`CheckLists::user_allows`]:
//!   `user.allow_depth_for(host, cat) >= depth`, the filter's rule for phishing and malware, for
//!   **every** `(cat, depth)` of [`DnsEngine::blocking_entries`] in the danger context, not only
//!   the first. It never changes the level.
//! - **Never-block** goes to the danger context only as the filter receives it: the same
//!   selection and cap as the app ([`reserved_never_block`]), so a name the filter does not allow
//!   is never allowed here.
//! - **Caution lists and data**: the shortener and hosting lists (KFL2), the Public Suffix List
//!   (KPS1), the brands (`marcas.json`) and the tracking parameters.
//!
//! **Missing is never empty.** A list that was not given, could not be read, or does not validate
//! is recorded in [`CheckLists::missing`] with its [`MissingWhy`], and its accessor gives `None`
//! (for `phishing` and `malware`, the danger context simply has no such list, and only `missing`
//! says so). A caller must report every missing slot; it can never mistake a list that failed to
//! load for a list in which nothing matched.
//!
//! **Absent by the manifest is not missing** (plan 5c Task FP-7, amendment 66, decisions-7 §70.3,
//! the owner's Q4 «Decirlo y seguir»). Only `malware` may be [`ListInput::AbsentByManifest`]: the
//! installed signed manifest does not name it and the channel did not withhold it, so it is outside
//! what this generation checks. It is recorded as [`MissingWhy::AbsentByManifest`], gives no issue
//! and makes every report carry the note `no_list:malware` ([`CheckLists::notes`]). Any other slot
//! given as absent is [`MissingWhy::NotGiven`], a missing list as before: `phishing` absent is a
//! gap, and so are the «Precaución» lists and the data. A malware list that was named but cannot be
//! read, or that the channel withheld, never reaches here as absent: the app sends it as a path
//! (unreadable) or as missing.

use std::collections::HashSet;

use super::data::{Brand, TrackingParams, parse_brands, parse_tracking_params};
use super::limits::{NEVER_BLOCK_BYTES, NEVER_BLOCK_ENTRIES};
use super::message::BrandNames;
use super::psl::PublicSuffixes;
use crate::dns::{AllowEntry, BlockMode, Category, DnsEngine};
use crate::domain::normalize;
use crate::filter::DomainSet;

/// What a never-block name is granted for: every category, as the app sends it to the filter
/// (`EngineConfig.kt`, `AllowEntry.neverBlock`).
const ALL_CATEGORIES: [Category; 4] = [
    Category::Malware,
    Category::Phishing,
    Category::Trackers,
    Category::Ads,
];

/// The note of a report whose `malware` list is absent by the manifest (plan 5c Task FP-7).
pub const NOTE_NO_LIST_MALWARE: &str = "no_list:malware";

/// Every note a report may carry (`docs/formats.md`, «Notas del informe»).
pub const NOTES: [&str; 1] = [NOTE_NO_LIST_MALWARE];

/// One list or data file of the checker.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ListSlot {
    Phishing,
    Malware,
    Shorteners,
    Hosting,
    Psl,
    Brands,
    Params,
}

impl ListSlot {
    /// Every slot, in this order.
    pub const ALL: [ListSlot; 7] = [
        ListSlot::Phishing,
        ListSlot::Malware,
        ListSlot::Shorteners,
        ListSlot::Hosting,
        ListSlot::Psl,
        ListSlot::Brands,
        ListSlot::Params,
    ];

    /// The slot's name in reports and in the configuration (`docs/formats.md`), in snake case.
    #[must_use]
    pub fn code(self) -> &'static str {
        match self {
            ListSlot::Phishing => "phishing",
            ListSlot::Malware => "malware",
            ListSlot::Shorteners => "shorteners",
            ListSlot::Hosting => "hosting",
            ListSlot::Psl => "psl",
            ListSlot::Brands => "brands",
            ListSlot::Params => "params",
        }
    }
}

/// Why a slot of [`CheckLists`] has no list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MissingWhy {
    /// The caller gave nothing for it.
    NotGiven,
    /// The caller gave it, but it could not be read or does not validate.
    Unreadable,
    /// `malware` only: the installed signed manifest does not name it (plan 5c Task FP-7). Not an
    /// issue: a note ([`CheckLists::notes`]).
    AbsentByManifest,
}

/// What the caller has for one slot.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ListInput<'a> {
    /// Nothing ([`MissingWhy::NotGiven`]).
    #[default]
    NotGiven,
    /// Given, but the caller could not read it (a file that does not open, for example):
    /// [`MissingWhy::Unreadable`].
    Unreadable,
    /// The file's bytes: KFL2 for `phishing`, `malware`, `shorteners` and `hosting`; KPS1 for
    /// `psl`; UTF-8 text for `brands` (`marcas.json`) and `params`. Bytes that do not validate are
    /// [`MissingWhy::Unreadable`].
    Bytes(&'a [u8]),
    /// The installed signed manifest does not name this kind and the channel did not withhold it
    /// (plan 5c Task FP-7): [`MissingWhy::AbsentByManifest`] for `malware`, and
    /// [`MissingWhy::NotGiven`] for every other slot.
    AbsentByManifest,
}

/// Everything [`CheckLists::load`] reads.
#[derive(Debug, Clone, Default)]
pub struct CheckListsInput<'a> {
    pub phishing: ListInput<'a>,
    pub malware: ListInput<'a>,
    pub shorteners: ListInput<'a>,
    pub hosting: ListInput<'a>,
    pub psl: ListInput<'a>,
    pub brands: ListInput<'a>,
    pub params: ListInput<'a>,
    /// The user's exceptions of the DNS filter, each with the categories it was granted for.
    /// Invalid names are dropped, as in [`DnsEngine::set_allow_entries`].
    pub allow: Vec<AllowEntry>,
    /// The never-block names: the output of the app's `EngineConfig.parseNeverBlock` (N1), already
    /// normalised (the JNI bridge refuses any other name), or the names the app already selected
    /// from it. The danger context keeps only [`reserved_never_block`] of them, the names the
    /// filter receives, each granted for every category as the app sends it.
    pub never_block: Vec<String>,
}

/// The lists of one checker context. Built once by [`CheckLists::load`], then read-only.
#[derive(Debug)]
pub struct CheckLists {
    danger: DnsEngine,
    user: DnsEngine,
    shorteners: Option<DomainSet>,
    hosting: Option<DomainSet>,
    psl: Option<PublicSuffixes>,
    brands: Option<Vec<Brand>>,
    /// The names and tokens of `brands`, compiled for the message signals.
    brand_names: Option<BrandNames>,
    params: Option<TrackingParams>,
    missing: Vec<(ListSlot, MissingWhy)>,
}

/// Parses one slot's input with `parse`; records it in `missing` if it is not there.
fn load_slot<T>(
    slot: ListSlot,
    input: ListInput<'_>,
    parse: impl FnOnce(&[u8]) -> Option<T>,
    missing: &mut Vec<(ListSlot, MissingWhy)>,
) -> Option<T> {
    let loaded = match input {
        ListInput::NotGiven => Err(MissingWhy::NotGiven),
        ListInput::Unreadable => Err(MissingWhy::Unreadable),
        ListInput::Bytes(b) => parse(b).ok_or(MissingWhy::Unreadable),
        // Only `malware` may be outside the generation's scope (§70.3.1).
        ListInput::AbsentByManifest if slot == ListSlot::Malware => {
            Err(MissingWhy::AbsentByManifest)
        }
        ListInput::AbsentByManifest => Err(MissingWhy::NotGiven),
    };
    loaded.map_err(|why| missing.push((slot, why))).ok()
}

fn kfl2(b: &[u8]) -> Option<DomainSet> {
    DomainSet::from_bytes(b).ok()
}

fn utf8(b: &[u8]) -> Option<&str> {
    std::str::from_utf8(b).ok()
}

/// JSON bytes of a never-block entry in the filter's `allow` array, comma included, as the app
/// counts them (`EngineConfig.size(AllowEntry.neverBlock(name))`): the categories in the app's
/// order (`FilterCategory`: ads, trackers, phishing, malware). A normalised name needs no escape.
fn never_block_entry_bytes(name: &str) -> usize {
    format!(r#"{{"domain":"{name}","categories":["ads","trackers","phishing","malware"]}}"#).len()
        + 1
}

/// The never-block names the DNS filter receives, chosen as the app chooses them
/// (`EngineConfig.parseNeverBlock` then `EngineConfig.reserved`): each name normalised, invalid
/// ones dropped, repeats counted once (the first is kept), file order kept, then at most
/// [`NEVER_BLOCK_ENTRIES`] names and at most [`NEVER_BLOCK_BYTES`] of their JSON. Idempotent, so it
/// gives the same result whether the caller sends the whole file or the names the app already
/// selected. A name past the cap is not allowed by the filter, so it is not allowed in
/// [`CheckLists::danger`] either.
#[must_use]
pub fn reserved_never_block(names: &[String]) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut bytes = 0usize;
    names
        .iter()
        .filter_map(|n| normalize(n))
        .filter(|n| seen.insert(n.clone()))
        .take(NEVER_BLOCK_ENTRIES)
        .take_while(|n| {
            bytes += never_block_entry_bytes(n);
            bytes <= NEVER_BLOCK_BYTES
        })
        .collect()
}

impl CheckLists {
    /// Loads every slot of `input`. Never fails: a slot that is not given, cannot be read or does
    /// not validate goes to [`CheckLists::missing`] (see the module documentation).
    #[must_use]
    pub fn load(input: CheckListsInput<'_>) -> CheckLists {
        let mut missing = Vec::new();
        let phishing = load_slot(ListSlot::Phishing, input.phishing, kfl2, &mut missing);
        let malware = load_slot(ListSlot::Malware, input.malware, kfl2, &mut missing);
        let shorteners = load_slot(ListSlot::Shorteners, input.shorteners, kfl2, &mut missing);
        let hosting = load_slot(ListSlot::Hosting, input.hosting, kfl2, &mut missing);
        let psl = load_slot(
            ListSlot::Psl,
            input.psl,
            |b| PublicSuffixes::from_kps1(b).ok(),
            &mut missing,
        );
        let brands = load_slot(
            ListSlot::Brands,
            input.brands,
            |b| parse_brands(utf8(b)?).ok(),
            &mut missing,
        );
        let params = load_slot(
            ListSlot::Params,
            input.params,
            |b| parse_tracking_params(utf8(b)?).ok(),
            &mut missing,
        );

        // The block mode is never used: the checker only asks `blocking_entry`.
        let mut danger = DnsEngine::new(BlockMode::NxDomain);
        if let Some(set) = phishing {
            danger.set_list(Category::Phishing, set);
        }
        if let Some(set) = malware {
            danger.set_list(Category::Malware, set);
        }
        danger.set_allow_entries(
            reserved_never_block(&input.never_block)
                .iter()
                .map(|name| AllowEntry::new(name, &ALL_CATEGORIES))
                .collect(),
        );
        let mut user = DnsEngine::new(BlockMode::NxDomain);
        user.set_allow_entries(input.allow);

        let brand_names = brands.as_deref().map(BrandNames::compile);
        CheckLists {
            danger,
            user,
            shorteners,
            hosting,
            psl,
            brands,
            brand_names,
            params,
            missing,
        }
    }

    /// The danger context: `phishing` and `malware` with never-block as their allowlist. Its
    /// [`DnsEngine::blocking_entry`] decides «Danger». A missing `phishing` or `malware` list is
    /// absent here and named in [`CheckLists::missing`].
    #[must_use]
    pub fn danger(&self) -> &DnsEngine {
        &self.danger
    }

    /// `name`, normalised, is itself an entry of a danger list that no never-block name overrides, and
    /// not only a subdomain of one.
    pub(crate) fn is_danger_entry(&self, name: &str) -> bool {
        let labels = name.split('.').count();
        let mut entries = self.danger.blocking_entries(name);
        entries.any(|(_, depth)| usize::from(depth) == labels)
    }

    /// `name`, normalised, is never blocked, although `listed`, a part of it that a danger list has,
    /// is: a never-block name longer than `listed` says so, and nothing else blocks it.
    pub(crate) fn is_spared(&self, name: &str, listed: &str) -> bool {
        let labels = listed.split('.').count();
        let is_allowed = |cat| {
            let depth = self.danger.allow_depth_for(name, cat);
            depth.is_some_and(|depth| usize::from(depth) > labels)
        };
        let mut entries = self.danger.blocking_entries(listed);
        self.danger.blocking_entry(name).is_none() && entries.all(|(cat, _)| is_allowed(cat))
    }

    /// The user context: no list, the user's exceptions as its allowlist. Only
    /// [`DnsEngine::allow_depth_for`] means anything here.
    #[must_use]
    pub fn user(&self) -> &DnsEngine {
        &self.user
    }

    /// «You allowed this domain in the filter» (spec 5c §11 bis.3): the normalised `host` is
    /// «Danger» and the user's exceptions override **every** block the danger context has for it,
    /// each by the filter's rule for phishing and malware: for every `(cat, depth)` of
    /// [`DnsEngine::blocking_entries`], `user.allow_depth_for(host, cat) >= depth`. Then the filter,
    /// which merges the user's exceptions with never-block, lets `host` through every danger list.
    /// `false` if `host` is not «Danger», or if any block stays. It never changes the level.
    #[must_use]
    pub fn user_allows(&self, host: &str) -> bool {
        let mut blocks = self.danger.blocking_entries(host).peekable();
        blocks.peek().is_some()
            && blocks.all(|(cat, depth)| {
                self.user
                    .allow_depth_for(host, cat)
                    .is_some_and(|a| a >= depth)
            })
    }

    /// The shortener list (KFL2), unless missing.
    #[must_use]
    pub fn shorteners(&self) -> Option<&DomainSet> {
        self.shorteners.as_ref()
    }

    /// The free hosting and dynamic DNS list (KFL2), unless missing. Its exact entries for hosts
    /// where anyone can publish under a path are read with [`DomainSet::matches_exact_entry`],
    /// the rest only for subdomains, with [`DomainSet::matches_proper_parent`].
    #[must_use]
    pub fn hosting(&self) -> Option<&DomainSet> {
        self.hosting.as_ref()
    }

    /// The Public Suffix List, unless missing.
    #[must_use]
    pub fn psl(&self) -> Option<&PublicSuffixes> {
        self.psl.as_ref()
    }

    /// The brands of `marcas.json`, unless missing (never an empty slice).
    #[must_use]
    pub fn brands(&self) -> Option<&[Brand]> {
        self.brands.as_deref()
    }

    /// The compiled names and tokens of the brands, unless `marcas.json` is missing.
    pub(crate) fn brand_names(&self) -> Option<&BrandNames> {
        self.brand_names.as_ref()
    }

    /// The tracking parameters, unless missing.
    #[must_use]
    pub fn params(&self) -> Option<&TrackingParams> {
        self.params.as_ref()
    }

    /// Every slot that has no list, once each, in [`ListSlot::ALL`] order.
    #[must_use]
    pub fn missing(&self) -> &[(ListSlot, MissingWhy)] {
        &self.missing
    }

    /// The notes every report of this context carries, in this order: `no_list:malware` when
    /// `malware` is [`MissingWhy::AbsentByManifest`] (plan 5c Task FP-7). A note never lowers or
    /// raises a level; it says what the check did not look at.
    #[must_use]
    pub fn notes(&self) -> Vec<&'static str> {
        let absent = self.missing_why(ListSlot::Malware) == Some(MissingWhy::AbsentByManifest);
        if absent {
            vec![NOTE_NO_LIST_MALWARE]
        } else {
            Vec::new()
        }
    }

    /// Why `slot` has no list; `None` if it has one.
    #[must_use]
    pub fn missing_why(&self, slot: ListSlot) -> Option<MissingWhy> {
        self.missing
            .iter()
            .find(|(s, _)| *s == slot)
            .map(|&(_, why)| why)
    }
}
