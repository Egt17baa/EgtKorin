// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
//! Bounded parser for binary `AndroidManifest.xml` (AXML).
//!
//! The input is attacker-controlled: every offset is bounds-checked and
//! nothing is allocated from declared counts.

use std::collections::{BTreeSet, HashSet};

const RES_XML: u16 = 0x0003;
const RES_STRING_POOL: u16 = 0x0001;
const RES_XML_START_ELEMENT: u16 = 0x0102;
const RES_XML_END_ELEMENT: u16 = 0x0103;
const RES_XML_RESOURCE_MAP: u16 = 0x0180;
/// XML node chunk types: namespace start and end, element start and end,
/// CDATA.
const RES_XML_FIRST_NODE: u16 = 0x0100;
const RES_XML_LAST_NODE: u16 = 0x0104;
const RES_XML_END_NAMESPACE: u16 = 0x0101;
const UTF8_FLAG: u32 = 0x100;
const TYPE_STRING: u8 = 0x03;
/// `TypedValue.TYPE_NULL` (`@null`, or no data).
const TYPE_NULL: u8 = 0x00;
/// `TYPE_FLOAT`, `TYPE_DIMENSION`, `TYPE_FRACTION`: plain numbers.
const TYPE_FLOAT: u8 = 0x04;
const TYPE_FRACTION: u8 = 0x06;
const NO_VALUE: u32 = 0xFFFF_FFFF;
const ANDROID_NAME_RES_ID: u32 = 0x0101_0003;
const ANDROID_PERMISSION_RES_ID: u32 = 0x0101_0006;
/// Resource id of `android:enabled`.
const ANDROID_ENABLED_RES_ID: u32 = 0x0101_000e;
/// Value types `TypedArray.getBoolean` reads as a number (int and boolean).
const TYPE_FIRST_INT: u8 = 0x10;
const TYPE_LAST_INT: u8 = 0x1f;
/// Resource ids of `android:mimeType`, `android:scheme` and `android:host`,
/// the `<data>` attributes that decide whether a filter takes an intent
/// with no data (review I6).
const ANDROID_MIME_TYPE_RES_ID: u32 = 0x0101_0026;
const ANDROID_SCHEME_RES_ID: u32 = 0x0101_0027;
const ANDROID_HOST_RES_ID: u32 = 0x0101_0028;
/// Resource id of `android:mimeGroup` (public-final.xml).
const ANDROID_MIME_GROUP_RES_ID: u32 = 0x0101_0615;
const ANDROID_NS: &[u8] = b"http://schemas.android.com/apk/res/android";
const BIND_ACCESSIBILITY: &[u8] = b"android.permission.BIND_ACCESSIBILITY_SERVICE";
const BIND_LISTENER: &[u8] = b"android.permission.BIND_NOTIFICATION_LISTENER_SERVICE";
const BIND_DEVICE_ADMIN: &[u8] = b"android.permission.BIND_DEVICE_ADMIN";
const ACTION_MAIN: &[u8] = b"android.intent.action.MAIN";
const CATEGORY_LAUNCHER: &[u8] = b"android.intent.category.LAUNCHER";
const ATTR_MIN_SIZE: usize = 20;
/// Longest string (code units for UTF-16, bytes for UTF-8) that is decoded.
const MAX_STR: usize = 4096;
/// Budget for decoded attribute values per parse; each distinct value index
/// is charged its decoded length plus `VALUE_COST`. Parsing stops, keeping
/// what was found, when it is exhausted.
const MAX_DECODED: usize = 4 * 1024 * 1024;
const VALUE_COST: usize = 16;
/// Maximum distinct permissions kept.
const MAX_PERMISSIONS: usize = 1024;

/// Facts extracted from a binary manifest.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ManifestInfo {
    pub package: Option<String>,
    /// Sorted, deduplicated, non-empty (at most 1024 distinct).
    pub permissions: Vec<String>,
    /// Parsing stopped collecting early: the decode budget ran out, more than 1024 distinct
    /// permissions were declared, or a malformed chunk ended the walk; or an element was not
    /// read whole: a name, an attribute table or a wanted value that cannot be read (audit
    /// F1). What was found is kept, but the facts may be incomplete.
    pub truncated: bool,
    /// A `service` whose `android:permission` is `BIND_ACCESSIBILITY_SERVICE`.
    pub accessibility_service: bool,
    /// A `service` whose `android:permission` is `BIND_NOTIFICATION_LISTENER_SERVICE`.
    pub notification_listener: bool,
    /// A `receiver` whose `android:permission` is `BIND_DEVICE_ADMIN`.
    pub device_admin: bool,
    /// Some enabled `activity` or `activity-alias` that Android's manifest parser takes
    /// has an `intent-filter` it takes whose actions, categories and data (read at any
    /// depth inside it, as AOSP's `parseIntentInfo` reads them) accept the launcher
    /// intent (`MAIN`, `LAUNCHER`, no type, no data): `Some(true)`. `Some(false)` when
    /// the whole manifest was read without finding one. `None` when it was not
    /// ([`Self::truncated`]); when the only candidates depend on what only the device
    /// knows (an `android:enabled` or `<data>` value that is a resource reference, a
    /// `mimeGroup`, a `uses-static-library` whose children depend on the target SDK);
    /// or when the tree Android reads is not known here (an `android:featureFlag` on the
    /// launcher path, or an `<application>` under a tag this parse does not model).
    /// `None` is never "not hidden": `scan::file` reports it as `launcher_unknown`.
    pub launcher: Option<bool>,
}

fn u16_at(b: &[u8], off: usize) -> Option<u16> {
    let s = b.get(off..off.checked_add(2)?)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

fn u32_at(b: &[u8], off: usize) -> Option<u32> {
    let s = b.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

struct StringPool<'a> {
    chunk: &'a [u8],
    count: u32,
    style_count: u32,
    utf8: bool,
    offsets_start: usize,
    strings_start: usize,
    styles_start: usize,
}

impl<'a> StringPool<'a> {
    fn parse(chunk: &'a [u8], header_size: usize) -> Option<Self> {
        if header_size < 28 {
            return None;
        }
        let count = u32_at(chunk, 8)?;
        let flags = u32_at(chunk, 16)?;
        let strings_start = usize::try_from(u32_at(chunk, 20)?).ok()?;
        Some(StringPool {
            chunk,
            count,
            style_count: u32_at(chunk, 12)?,
            utf8: flags & UTF8_FLAG != 0,
            offsets_start: header_size,
            strings_start,
            styles_start: usize::try_from(u32_at(chunk, 24)?).ok()?,
        })
    }

    /// Whether `idx` names a string of this pool.
    fn has(&self, idx: u32) -> bool {
        idx < self.count
    }

    /// Review S1 (fix round 5): whether every string is in the exact form
    /// aapt2 writes, so that this parser and Android read the same text.
    /// The offsets end where the string data starts; the string data ends
    /// where the styles start (or at the end of the chunk without styles);
    /// each string lies inside it, with minimal lengths, its terminator at
    /// its declared length and no NUL before it; UTF-8 is strict (no
    /// overlong form, no surrogate) with a UTF-16 length that matches;
    /// UTF-16 is at an even offset with no lone surrogate. Strings may not
    /// overlap: the bytes checked never exceed the string data, so the
    /// check is linear in the chunk.
    fn canonical(&self) -> bool {
        let Some(idx_end) = (self.count as usize)
            .checked_add(self.style_count as usize)
            .and_then(|n| n.checked_mul(4))
            .and_then(|n| n.checked_add(self.offsets_start))
        else {
            return false;
        };
        if self.count == 0 {
            return self.style_count == 0;
        }
        let end = if self.style_count == 0 {
            if self.styles_start != 0 {
                return false;
            }
            self.chunk.len()
        } else {
            self.styles_start
        };
        if self.strings_start != idx_end || end <= self.strings_start || end > self.chunk.len() {
            return false;
        }
        let data = &self.chunk[self.strings_start..end];
        let mut budget = data.len();
        (0..self.count).all(|i| {
            let Some(rel) = u32_at(self.chunk, self.offsets_start + 4 * i as usize)
                .and_then(|r| usize::try_from(r).ok())
            else {
                return false;
            };
            let used = if self.utf8 {
                canonical_utf8(data, rel)
            } else {
                canonical_utf16(data, rel)
            };
            used.is_some_and(|n| {
                let fits = n <= budget;
                budget = budget.saturating_sub(n);
                fits
            })
        })
    }

    /// Absolute position of string `idx` in the chunk.
    fn locate(&self, idx: u32) -> Option<usize> {
        if idx >= self.count {
            return None;
        }
        let off_pos = self
            .offsets_start
            .checked_add((idx as usize).checked_mul(4)?)?;
        let rel = usize::try_from(u32_at(self.chunk, off_pos)?).ok()?;
        self.strings_start.checked_add(rel)
    }

    /// Raw bytes of the UTF-16 string at `pos` (two bytes per unit).
    fn raw_utf16(&self, pos: usize) -> Option<&'a [u8]> {
        let first = u16_at(self.chunk, pos)?;
        let (len, data) = if first & 0x8000 != 0 {
            let second = u16_at(self.chunk, pos.checked_add(2)?)?;
            (
                (usize::from(first & 0x7fff) << 16) | usize::from(second),
                pos.checked_add(4)?,
            )
        } else {
            (usize::from(first), pos.checked_add(2)?)
        };
        if len > MAX_STR {
            return None;
        }
        self.chunk.get(data..data.checked_add(len.checked_mul(2)?)?)
    }

    fn varint8(&self, pos: usize) -> Option<(usize, usize)> {
        let b0 = *self.chunk.get(pos)?;
        if b0 & 0x80 != 0 {
            let b1 = *self.chunk.get(pos.checked_add(1)?)?;
            Some(((usize::from(b0 & 0x7f) << 8) | usize::from(b1), 2))
        } else {
            Some((usize::from(b0), 1))
        }
    }

    /// Raw bytes of the UTF-8 string at `pos`.
    fn raw_utf8(&self, pos: usize) -> Option<&'a [u8]> {
        let (_chars, n1) = self.varint8(pos)?;
        let p2 = pos.checked_add(n1)?;
        let (blen, n2) = self.varint8(p2)?;
        let data = p2.checked_add(n2)?;
        if blen > MAX_STR {
            return None;
        }
        self.chunk.get(data..data.checked_add(blen)?)
    }

    /// Decodes string `idx`. Only call this for values that are kept.
    fn get(&self, idx: u32) -> Option<String> {
        let pos = self.locate(idx)?;
        if self.utf8 {
            std::str::from_utf8(self.raw_utf8(pos)?)
                .ok()
                .map(str::to_owned)
        } else {
            let (pairs, _) = self.raw_utf16(pos)?.as_chunks::<2>();
            let units: Vec<u16> = pairs.iter().map(|c| u16::from_le_bytes(*c)).collect();
            String::from_utf16(&units).ok()
        }
    }

    /// True when string `idx` equals the ASCII bytes `want`, compared in
    /// place without allocating (cost is bounded by `want.len()`).
    /// Whether string `idx` is empty; `None` when it cannot be read.
    fn is_empty_str(&self, idx: u32) -> Option<bool> {
        let pos = self.locate(idx)?;
        let raw = if self.utf8 {
            self.raw_utf8(pos)
        } else {
            self.raw_utf16(pos)
        };
        raw.map(<[u8]>::is_empty)
    }

    fn eq_ascii(&self, idx: u32, want: &[u8]) -> bool {
        let Some(pos) = self.locate(idx) else {
            return false;
        };
        if self.utf8 {
            self.raw_utf8(pos).is_some_and(|raw| raw == want)
        } else {
            self.raw_utf16(pos).is_some_and(|raw| {
                raw.len() == want.len() * 2
                    && raw
                        .as_chunks::<2>()
                        .0
                        .iter()
                        .zip(want)
                        .all(|(&[lo, hi], &w)| lo == w && hi == 0)
            })
        }
    }
}

/// A length prefix of a UTF-8 pool string in its minimal form: one byte up
/// to 0x7f, else two with the high bit set. Value and bytes used.
fn canonical_len8(data: &[u8], pos: usize) -> Option<(usize, usize)> {
    let b0 = *data.get(pos)?;
    if b0 & 0x80 == 0 {
        return Some((usize::from(b0), 1));
    }
    let n = (usize::from(b0 & 0x7f) << 8) | usize::from(*data.get(pos.checked_add(1)?)?);
    (n > 0x7f).then_some((n, 2))
}

/// The bytes the canonical UTF-8 string at `pos` of `data` takes, from its
/// lengths to its terminator; `None` when it is not canonical.
fn canonical_utf8(data: &[u8], pos: usize) -> Option<usize> {
    let (units, n1) = canonical_len8(data, pos)?;
    let (len, n2) = canonical_len8(data, pos.checked_add(n1)?)?;
    let start = pos.checked_add(n1 + n2)?;
    let bytes = data.get(start..start.checked_add(len)?)?;
    let text = std::str::from_utf8(bytes).ok()?;
    (data.get(start + len) == Some(&0)
        && !bytes.contains(&0)
        && text.encode_utf16().count() == units)
        .then_some(n1 + n2 + len + 1)
}

/// The bytes the canonical UTF-16 string at `pos` of `data` takes; `None`
/// when it is not canonical.
fn canonical_utf16(data: &[u8], pos: usize) -> Option<usize> {
    if !pos.is_multiple_of(2) {
        return None;
    }
    let first = usize::from(u16_at(data, pos)?);
    let (len, n) = if first & 0x8000 == 0 {
        (first, 2)
    } else {
        let len = ((first & 0x7fff) << 16) | usize::from(u16_at(data, pos.checked_add(2)?)?);
        if len <= 0x7fff {
            return None;
        }
        (len, 4)
    };
    let start = pos.checked_add(n)?;
    let bytes = data.get(start..start.checked_add(len.checked_mul(2)?)?)?;
    let units = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c));
    let whole = char::decode_utf16(units).all(|c| c.is_ok_and(|c| c != '\0'));
    (whole && u16_at(data, start + 2 * len) == Some(0)).then_some(n + 2 * len + 2)
}

/// Review S1: whether every string a node names is in the pool: an
/// element's namespace and name and each attribute's namespace, name, raw
/// value and string value; a namespace node's prefix and URI. A missing
/// namespace or raw value (`NO_VALUE`) is allowed where Android allows it.
fn references_ok(ty: u16, chunk: &[u8], hs: usize, pool: &StringPool<'_>) -> bool {
    let opt = |i: u32| i == NO_VALUE || pool.has(i);
    let at = |o: usize| hs.checked_add(o).and_then(|o| u32_at(chunk, o));
    match ty {
        RES_XML_START_ELEMENT => {
            at(0).is_some_and(opt)
                && at(4).is_some_and(|i| pool.has(i))
                && attributes(chunk, hs).is_some_and(|mut attrs| {
                    attrs.all(|a| {
                        opt(a.ns)
                            && pool.has(a.name)
                            && opt(a.raw)
                            && (a.data_type != TYPE_STRING || pool.has(a.data))
                    })
                })
        }
        RES_XML_FIRST_NODE | RES_XML_END_NAMESPACE => {
            at(0).is_some_and(opt) && at(4).is_some_and(|i| pool.has(i))
        }
        _ => true,
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Kind {
    Manifest,
    Application,
    Permission,
    Service,
    Receiver,
}

fn element_kind(pool: &StringPool<'_>, idx: u32) -> Option<Kind> {
    const NAMES: [(&[u8], Kind); 6] = [
        (b"manifest", Kind::Manifest),
        (b"application", Kind::Application),
        (b"uses-permission", Kind::Permission),
        (b"uses-permission-sdk-23", Kind::Permission),
        (b"service", Kind::Service),
        (b"receiver", Kind::Receiver),
    ];
    NAMES
        .iter()
        .find(|(name, _)| pool.eq_ascii(idx, name))
        .map(|&(_, kind)| kind)
}

/// What a parser loop of AOSP does with a start tag (review I7, q1):
/// handles it from its attributes and goes on with its children in the
/// same loop (`Open`), hands it and its subtree to another loop (`Enter`),
/// or skips it with its subtree (`Skip`: `ParsingUtils.unknownTag`, or a
/// handler that reads the subtree for something else). `Unsure`: a handler
/// this parse does not model, whose subtree may or may not be read.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Step {
    Open,
    Enter,
    Skip,
    Unsure,
}

/// The loop that reads the current element's children.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Loop {
    /// Outside the root element, or under a root that is not `<manifest>`.
    None,
    /// `ParsingPackageUtils.parseBaseApkTags`.
    Manifest,
    /// `ParsingPackageUtils.parseBaseApplication`.
    Application,
    /// `ParsedActivityUtils.parseActivityOrAlias`; `alias` for an alias.
    Activity { alias: bool },
    /// `ParsedIntentInfoUtils.parseIntentInfo`.
    Filter,
}

/// What `loop_` does with the tag `name` (ParsingPackageUtils,
/// ParsedActivityUtils, ParsedIntentInfoUtils, main branch).
fn step(loop_: Loop, name: &[u8]) -> Step {
    match loop_ {
        Loop::None => Step::Skip,
        Loop::Manifest => match name {
            b"application" => Step::Enter,
            // Attributes only.
            b"overlay"
            | b"uses-configuration"
            | b"uses-feature"
            | b"supports-screens"
            | b"protected-broadcast"
            | b"original-package"
            | b"adopt-permissions"
            | b"restrict-update" => Step::Open,
            // Handled by code this parse does not model (or only on some
            // target SDKs).
            b"uses-sdk"
            | b"permission"
            | b"permission-group"
            | b"permission-tree"
            | b"attribution"
            | b"feature"
            | b"instrumentation"
            | b"install-constraints" => Step::Unsure,
            // Read their children (`uses-permission`, `key-sets`,
            // `feature-group`, `queries`), skipped, or unknown.
            _ => Step::Skip,
        },
        Loop::Application => match name {
            b"activity" | b"activity-alias" => Step::Enter,
            b"meta-data"
            | b"property"
            | b"sdk-library"
            | b"static-library"
            | b"library"
            | b"uses-library"
            | b"uses-native-library"
            | b"uses-package"
            | b"profileable" => Step::Open,
            // Reads its `additional-certificate` children only from target
            // SDK 27.
            b"uses-static-library" => Step::Unsure,
            // Components, `processes`, `uses-sdk-library` (which read their
            // subtree) and unknown tags.
            _ => Step::Skip,
        },
        Loop::Activity { alias } => match name {
            b"intent-filter" => Step::Enter,
            b"meta-data" | b"property" => Step::Open,
            b"layout" if !alias => Step::Open,
            // `preferred` filters are not the activity's; the rest unknown.
            _ => Step::Skip,
        },
        Loop::Filter => match name {
            b"action" | b"category" | b"data" => Step::Open,
            // `uri-relative-filter-group` reads its own `data`.
            _ => Step::Skip,
        },
    }
}

/// The launcher rule, walked as AOSP's manifest parser walks the tree
/// (reviews I2, I5, I6, I7, q1, q2): which `<application>`, activities and
/// intent filters Android takes, and what each filter declares.
#[derive(Default)]
struct Components {
    depth: usize,
    /// The root element is `<manifest>`.
    root: bool,
    /// Inside a subtree that no loop reads: from this depth.
    skip: Option<usize>,
    /// The skipped subtree's root has `android:featureFlag`: with the flag
    /// off, AOSP drops only that element and its loop reads the children.
    flagged_skip: bool,
    /// Inside a subtree that a loop may or may not read: from this depth.
    unsure: Option<usize>,
    /// The application Android takes was seen (a later one is ignored).
    application_seen: bool,
    /// The open `<application>`, unless it is surely disabled.
    application: Option<usize>,
    /// The open `<application>`'s `android:enabled` is unresolved, or the
    /// application may not be the one Android takes.
    application_unknown: bool,
    /// The open activity, and whether it is an alias.
    activity: Option<(usize, bool)>,
    /// The open activity (or its application) is unresolved or may not be
    /// read (review I5).
    activity_unknown: bool,
    filter: Option<usize>,
    main: bool,
    category_launcher: bool,
    /// What the open filter's `<data>` declare (review I6).
    data: FilterData,
    /// A launcher that is surely enabled.
    launcher: bool,
    /// A launcher that may or may not be one.
    launcher_unknown: bool,
    /// The tree Android reads is not known here: an element on the
    /// launcher path (`application`, `activity`, `activity-alias`,
    /// `intent-filter`, `action`, `category`, `data`) has
    /// `android:featureFlag`, or a flagged element whose subtree is skipped
    /// holds one (AOSP drops a flagged element, not its subtree, by the
    /// device's flags; review I9), or an `<application>` is under a tag this
    /// parse does not model (it may or may not be the one Android takes).
    unknown_tree: bool,
}

impl Components {
    /// The loop that reads the children of the current element.
    fn current_loop(&self) -> Loop {
        if self.filter.is_some() {
            Loop::Filter
        } else if let Some((_, alias)) = self.activity {
            Loop::Activity { alias }
        } else if self.application.is_some() {
            Loop::Application
        } else if self.root {
            Loop::Manifest
        } else {
            Loop::None
        }
    }

    /// A start element at `self.depth` (already counted), named `name`
    /// (`None`: unreadable), with `enabled` its `android:enabled` and
    /// `flagged` whether it has `android:featureFlag`.
    fn start(&mut self, name: Option<&[u8]>, flagged: bool, enabled: impl FnOnce() -> Enabled) {
        if self.skip.is_some() {
            if self.flagged_skip && name.is_none_or(|n| LAUNCHER_PATH.contains(&n)) {
                self.unknown_tree = true;
            }
            return;
        }
        if self.depth == 1 {
            self.root = name == Some(b"manifest".as_slice());
            if !self.root {
                self.skip = Some(1);
            }
            return;
        }
        let loop_ = self.current_loop();
        let Some(name) = name else {
            self.skip = Some(self.depth);
            return;
        };
        let unsure = self.unsure.is_some();
        let step = step(loop_, name);
        if flagged && (step == Step::Enter || (loop_ == Loop::Filter && step == Step::Open)) {
            self.unknown_tree = true;
        }
        match step {
            Step::Skip => {
                self.skip = Some(self.depth);
                self.flagged_skip = flagged;
            }
            Step::Unsure => {
                self.unsure.get_or_insert(self.depth);
            }
            Step::Open => {}
            Step::Enter => match loop_ {
                Loop::Manifest => {
                    if self.application_seen {
                        // Ignored, and its children are read by the
                        // manifest loop, which skips components.
                        return;
                    }
                    self.application_seen = true;
                    self.unknown_tree |= unsure;
                    match enabled() {
                        // Its components are all disabled.
                        Enabled::No => self.skip = Some(self.depth),
                        e => {
                            self.application = Some(self.depth);
                            self.application_unknown = e == Enabled::Unknown;
                        }
                    }
                }
                Loop::Application => match enabled() {
                    Enabled::No => self.skip = Some(self.depth),
                    e => {
                        self.activity = Some((self.depth, name == b"activity-alias"));
                        self.activity_unknown =
                            self.application_unknown || unsure || e == Enabled::Unknown;
                    }
                },
                Loop::Activity { .. } => {
                    self.filter = Some(self.depth);
                    self.main = false;
                    self.category_launcher = false;
                    self.data = FilterData::default();
                }
                Loop::Filter | Loop::None => {}
            },
        }
    }

    fn end(&mut self) {
        if self.filter == Some(self.depth) {
            if self.main && self.category_launcher {
                match self.data.takes_no_data() {
                    Some(true) if !self.activity_unknown => self.launcher = true,
                    Some(true) | None => self.launcher_unknown = true,
                    Some(false) => {}
                }
            }
            self.filter = None;
        }
        if self.activity.is_some_and(|(d, _)| d == self.depth) {
            self.activity = None;
        }
        if self.application == Some(self.depth) {
            self.application = None;
        }
        if self.skip == Some(self.depth) {
            self.skip = None;
            self.flagged_skip = false;
        }
        if self.unsure == Some(self.depth) {
            self.unsure = None;
        }
        self.depth = self.depth.saturating_sub(1);
    }

    /// The launcher fact once the whole manifest was walked.
    fn launcher(&self, truncated: bool) -> Option<bool> {
        if self.unknown_tree {
            None
        } else if self.launcher {
            Some(true)
        } else {
            (!truncated && !self.launcher_unknown).then_some(false)
        }
    }

    /// Whether the current element is an `action`, `category` or `data`
    /// that the filter loop reads.
    fn in_filter_loop(&self) -> bool {
        self.skip.is_none() && self.filter.is_some_and(|f| self.depth > f)
    }
}

/// The `<data>` facts of one intent filter that decide, as Android's
/// `IntentFilter.matchData` does, whether it takes the launcher intent,
/// which has no type and no data (review I6).
#[derive(Default)]
struct FilterData {
    /// Some `mimeType`.
    mime_type: bool,
    /// Some non-empty `scheme`.
    scheme: bool,
    /// Some empty `scheme` (`matchData` looks a missing scheme up as "").
    empty_scheme: bool,
    /// Some `host` (an authority).
    host: bool,
    /// A value only the device resolves, or a `<data>` that cannot be read.
    unknown: bool,
}

impl FilterData {
    /// Whether the filter takes an intent with no type and no data:
    /// `matchData` refuses it with any type; with schemes, unless one is
    /// empty and there is no authority; it takes it with neither. `None`:
    /// it depends on a value this parse cannot read.
    fn takes_no_data(&self) -> Option<bool> {
        if self.mime_type {
            return Some(false);
        }
        if self.unknown {
            return None;
        }
        let schemes = self.scheme || self.empty_scheme;
        Some(!schemes || (self.empty_scheme && !self.host))
    }

    /// Records the `scheme`, `mimeType` and `host` of a `<data>` start
    /// element: read by resource id, or by namespace and name when an
    /// attribute has none (as the other attributes here).
    fn record(&mut self, pool: &StringPool<'_>, res_map: Option<&[u8]>, chunk: &[u8], ext: usize) {
        let Some(attrs) = attributes(chunk, ext) else {
            self.unknown = true;
            return;
        };
        for a in attrs {
            let id = match res_id(res_map, a.name) {
                Some(id) if id != 0 => id,
                _ if !pool.eq_ascii(a.ns, ANDROID_NS) => continue,
                _ if pool.eq_ascii(a.name, b"scheme") => ANDROID_SCHEME_RES_ID,
                _ if pool.eq_ascii(a.name, b"mimeType") => ANDROID_MIME_TYPE_RES_ID,
                _ if pool.eq_ascii(a.name, b"host") => ANDROID_HOST_RES_ID,
                _ if pool.eq_ascii(a.name, b"mimeGroup") => ANDROID_MIME_GROUP_RES_ID,
                _ => continue,
            };
            // Review q2: a MIME group gets its types at run time.
            if id == ANDROID_MIME_GROUP_RES_ID {
                self.unknown = true;
                continue;
            }
            if ![
                ANDROID_SCHEME_RES_ID,
                ANDROID_MIME_TYPE_RES_ID,
                ANDROID_HOST_RES_ID,
            ]
            .contains(&id)
            {
                continue;
            }
            // Only a plain string is known here; a reference is resolved
            // (or dropped) by the device.
            let empty = match (a.data_type, a.value) {
                (TYPE_STRING, Some(v)) => pool.is_empty_str(v),
                _ => None,
            };
            let Some(empty) = empty else {
                self.unknown = true;
                continue;
            };
            match id {
                ANDROID_SCHEME_RES_ID if empty => self.empty_scheme = true,
                ANDROID_SCHEME_RES_ID => self.scheme = true,
                ANDROID_MIME_TYPE_RES_ID => self.mime_type = true,
                _ => self.host = true,
            }
        }
    }
}

fn res_id(map: Option<&[u8]>, name_idx: u32) -> Option<u32> {
    let off = (name_idx as usize).checked_mul(4)?;
    u32_at(map?, off)
}

/// Tracks value string indices already decoded and the decode budget spent.
#[derive(Default)]
struct Decoded {
    seen: HashSet<(Kind, u32)>,
    spent: usize,
}

impl Decoded {
    fn exhausted(&self) -> bool {
        self.spent > MAX_DECODED
    }
}

/// One attribute of a start element: namespace, name and the string index
/// of its value (the typed value when it is a string, else the raw value;
/// `None` when it has neither).
struct Attr {
    ns: u32,
    name: u32,
    /// The raw string (`NO_VALUE`: none), which `XmlBlock` returns as the
    /// attribute's string value.
    raw: u32,
    value: Option<u32>,
    /// The typed value: its type and data.
    data_type: u8,
    data: u32,
}

/// The attributes of the start element `chunk` (extension at `ext`).
/// `None` when they cannot all be read: an `attributeSize` under 20 (which
/// Android still reads, each attribute at `attributeStart + attributeSize *
/// i`; audit F1), or an attribute that does not fit in the chunk. A caller
/// that needs them must then treat the element as unread, never as an
/// element without attributes.
fn attributes(chunk: &[u8], ext: usize) -> Option<impl Iterator<Item = Attr> + '_> {
    let attr_start = usize::from(u16_at(chunk, ext.checked_add(8)?)?);
    let attr_size = usize::from(u16_at(chunk, ext.checked_add(10)?)?);
    let attr_count = usize::from(u16_at(chunk, ext.checked_add(12)?)?);
    if attr_size < ATTR_MIN_SIZE {
        return None;
    }
    let base = ext.checked_add(attr_start)?;
    if let Some(last) = attr_count.checked_sub(1) {
        let end = last
            .checked_mul(attr_size)
            .and_then(|o| base.checked_add(o))
            .and_then(|a| a.checked_add(ATTR_MIN_SIZE))?;
        if end > chunk.len() {
            return None;
        }
    }
    Some((0..attr_count).map_while(move |i| {
        let a = i.checked_mul(attr_size).and_then(|o| base.checked_add(o))?;
        if a.checked_add(ATTR_MIN_SIZE)? > chunk.len() {
            return None;
        }
        let raw = u32_at(chunk, a + 8)?;
        let data_type = *chunk.get(a + 15)?;
        let data = u32_at(chunk, a + 16)?;
        // When dataType is 0x03 and the data index is invalid there is no
        // rawValue fallback: the attribute has no value.
        let value = if data_type == TYPE_STRING {
            Some(data)
        } else {
            (raw != NO_VALUE).then_some(raw)
        };
        Some(Attr {
            ns: u32_at(chunk, a)?,
            name: u32_at(chunk, a + 4)?,
            raw,
            value,
            data_type,
            data,
        })
    }))
}

/// An attribute that could be `android:permission` (review R1, worst
/// case): its resource id, or its name `permission` in any namespace and
/// with any resource id. Android reads only the first; this counts them
/// all, never less.
fn is_permission_attr(pool: &StringPool<'_>, res_map: Option<&[u8]>, a: &Attr) -> bool {
    res_id(res_map, a.name) == Some(ANDROID_PERMISSION_RES_ID)
        || pool.eq_ascii(a.name, b"permission")
}

/// Whether a component is enabled for Android.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Enabled {
    Yes,
    No,
    /// Only the device can tell (a resource reference, an unreadable value).
    Unknown,
}

/// Whether the start element `chunk` is enabled for Android: `Yes` with no
/// `android:enabled` (read by resource id, or by namespace and name when it
/// has none) or with one that `TypedArray.getBoolean` reads as true (a
/// nonzero number or boolean, or the string "1", "true" or "TRUE"); `No`
/// with a number, boolean or string it reads as false (review m3). A
/// reference, an attribute or any other value, or attributes that cannot
/// be read, is `Unknown` (review I5: an unknown fact, not an invented one).
fn is_enabled(pool: &StringPool<'_>, res_map: Option<&[u8]>, chunk: &[u8], ext: usize) -> Enabled {
    let Some(attrs) = attributes(chunk, ext) else {
        return Enabled::Unknown;
    };
    let yes_no = |b: bool| if b { Enabled::Yes } else { Enabled::No };
    for a in attrs {
        let is_enabled_attr = match res_id(res_map, a.name) {
            Some(id) if id != 0 => id == ANDROID_ENABLED_RES_ID,
            _ => pool.eq_ascii(a.ns, ANDROID_NS) && pool.eq_ascii(a.name, b"enabled"),
        };
        if !is_enabled_attr {
            continue;
        }
        return match a.data_type {
            TYPE_FIRST_INT..=TYPE_LAST_INT => yes_no(a.data != 0),
            TYPE_STRING => yes_no(a.value.is_some_and(|v| {
                [&b"1"[..], b"true", b"TRUE"]
                    .iter()
                    .any(|t| pool.eq_ascii(v, t))
            })),
            _ => Enabled::Unknown,
        };
    }
    Enabled::Yes
}

/// `android:name` as Android reads it on an `action` or `category`: by
/// namespace and name, not by resource id.
fn is_android_name_attr(pool: &StringPool<'_>, a: &Attr) -> bool {
    pool.eq_ascii(a.ns, ANDROID_NS) && pool.eq_ascii(a.name, b"name")
}

/// The facts of a `service`, `receiver` or `application` start element.
/// Attributes that cannot be read, a permission value that cannot be read,
/// or one that is not a plain string (review I1: a reference only the
/// device resolves), leave the manifest truncated (audit F1): the
/// capability may be there. Several attributes that could be the
/// permission are ambiguous (which one Android reads depends on their
/// order and resource ids) and truncate too. An application's permission
/// strings go to [`AppPermission`], a worst-case union applied to every
/// service and receiver once the manifest is walked (review N1, R1).
fn handle_component(
    kind: Kind,
    chunk: &[u8],
    ext: usize,
    pool: &StringPool<'_>,
    res_map: Option<&[u8]>,
    info: &mut ManifestInfo,
    app: &mut AppPermission,
) -> Option<()> {
    let Some(attrs) = attributes(chunk, ext) else {
        info.truncated = true;
        return None;
    };
    let mut found = 0usize;
    let mut bind = Bind::default();
    for a in attrs {
        if !is_permission_attr(pool, res_map, &a) {
            continue;
        }
        found += 1;
        match permission_value(pool, &a) {
            PermissionValue::Null | PermissionValue::Number => {}
            PermissionValue::String(v) => bind.add(pool, v),
            // Review I1: a reference only the device resolves, or a string
            // that cannot be read: the capability may be there.
            PermissionValue::Unknown => info.truncated = true,
        }
    }
    if found > 1 {
        info.truncated = true;
    }
    match kind {
        Kind::Application => {
            app.applications = app.applications.saturating_add(1);
            app.with_permission |= found > 0;
            app.bind.merge(bind);
        }
        Kind::Service => {
            app.service = true;
            info.accessibility_service |= bind.accessibility;
            info.notification_listener |= bind.listener;
        }
        Kind::Receiver => {
            app.receiver = true;
            info.device_admin |= bind.device_admin;
        }
        Kind::Manifest | Kind::Permission => {}
    }
    Some(())
}

/// The BIND permissions a set of permission strings names.
#[derive(Default, Clone, Copy)]
struct Bind {
    accessibility: bool,
    listener: bool,
    device_admin: bool,
}

impl Bind {
    fn add(&mut self, pool: &StringPool<'_>, v: u32) {
        self.accessibility |= pool.eq_ascii(v, BIND_ACCESSIBILITY);
        self.listener |= pool.eq_ascii(v, BIND_LISTENER);
        self.device_admin |= pool.eq_ascii(v, BIND_DEVICE_ADMIN);
    }

    fn merge(&mut self, o: Bind) {
        self.accessibility |= o.accessibility;
        self.listener |= o.listener;
        self.device_admin |= o.device_admin;
    }
}

/// What every `<application>` in the manifest gives its components
/// (review N1, R1). Android gives the permission of the one it takes to
/// each service or receiver without its own; which one it takes, and
/// whether a component's own is read, depends on the tree and attribute
/// order. So the BIND permissions of any application count for every
/// service and receiver (a false capability is acceptable, a missed one
/// is not), and a second application where one has a permission is
/// ambiguous: truncated.
#[derive(Default)]
struct AppPermission {
    applications: usize,
    with_permission: bool,
    bind: Bind,
    service: bool,
    receiver: bool,
}

impl AppPermission {
    fn apply(&self, info: &mut ManifestInfo) {
        if self.service {
            info.accessibility_service |= self.bind.accessibility;
            info.notification_listener |= self.bind.listener;
        }
        if self.receiver {
            info.device_admin |= self.bind.device_admin;
        }
        if self.applications > 1 && self.with_permission {
            info.truncated = true;
        }
    }
}

/// An `android:permission` value as Android reads it
/// (`getNonConfigurationString`, after `obtainAttributes` resolves
/// references on the device).
enum PermissionValue {
    /// `@null` (`TYPE_NULL`): no permission.
    Null,
    /// A number, coerced to a string that is never a permission name.
    Number,
    /// A readable string (its pool index).
    String(u32),
    /// A reference, an attribute, an unknown type, or a string that cannot
    /// be read.
    Unknown,
}

fn permission_value(pool: &StringPool<'_>, a: &Attr) -> PermissionValue {
    match a.data_type {
        TYPE_STRING if pool.is_empty_str(a.data).is_some() => PermissionValue::String(a.data),
        TYPE_NULL => PermissionValue::Null,
        TYPE_FLOAT..=TYPE_FRACTION | TYPE_FIRST_INT..=TYPE_LAST_INT => PermissionValue::Number,
        _ => PermissionValue::Unknown,
    }
}

/// The elements whose presence decides a launcher: a feature flag on one
/// (or on a skipped element holding one) leaves the launcher unknown.
const LAUNCHER_PATH: [&[u8]; 7] = [
    b"application",
    b"activity",
    b"activity-alias",
    b"intent-filter",
    b"action",
    b"category",
    b"data",
];

/// The tag names the launcher rule tells apart; any other is unknown.
const LAUNCHER_TAGS: [&[u8]; 39] = [
    b"manifest",
    b"application",
    b"overlay",
    b"uses-configuration",
    b"uses-feature",
    b"supports-screens",
    b"protected-broadcast",
    b"original-package",
    b"adopt-permissions",
    b"restrict-update",
    b"uses-sdk",
    b"permission",
    b"permission-group",
    b"permission-tree",
    b"attribution",
    b"feature",
    b"instrumentation",
    b"install-constraints",
    b"activity",
    b"activity-alias",
    b"meta-data",
    b"property",
    b"sdk-library",
    b"static-library",
    b"library",
    b"uses-library",
    b"uses-native-library",
    b"uses-package",
    b"profileable",
    b"uses-static-library",
    b"intent-filter",
    b"layout",
    b"action",
    b"category",
    b"data",
    b"service",
    b"receiver",
    b"provider",
    b"uri-relative-filter-group",
];

/// An element name no loop knows (any name not in [`LAUNCHER_TAGS`]).
const UNKNOWN_TAG: &[u8] = b"?";

/// The launcher rule's view of a start element: the loop that reads it
/// (see [`Components`]), its `android:featureFlag`, and, in an intent
/// filter, its `action`, `category` or `data` facts.
fn launcher_start(
    chunk: &[u8],
    ext: usize,
    pool: &StringPool<'_>,
    res_map: Option<&[u8]>,
    name_idx: u32,
    comp: &mut Components,
) {
    let name = LAUNCHER_TAGS
        .iter()
        .copied()
        .find(|t| pool.eq_ascii(name_idx, t))
        .unwrap_or(UNKNOWN_TAG);
    // `AconfigFlags.skipCurrentElement` reads it by namespace and name; an
    // element whose attributes cannot be read may have one.
    let flagged = comp.skip.is_none()
        && comp.depth > 1
        && attributes(chunk, ext).is_none_or(|mut attrs| {
            attrs.any(|a| pool.eq_ascii(a.ns, ANDROID_NS) && pool.eq_ascii(a.name, b"featureFlag"))
        });
    comp.start(Some(name), flagged, || {
        is_enabled(pool, res_map, chunk, ext)
    });
    if !comp.in_filter_loop() {
        return;
    }
    match name {
        b"data" => comp.data.record(pool, res_map, chunk, ext),
        b"action" | b"category" => {
            // `getAttributeValue(ANDROID, "name")`: the first such attribute
            // (ResXMLParser::indexOfAttribute), by its raw string; with no
            // raw string the name is null (review I8).
            let Some(raw) = attributes(chunk, ext)
                .and_then(|mut attrs| attrs.find(|a| is_android_name_attr(pool, a)))
                .map(|a| a.raw)
                .filter(|&r| r != NO_VALUE)
            else {
                return;
            };
            if name == b"action" {
                comp.main |= pool.eq_ascii(raw, ACTION_MAIN);
            } else {
                comp.category_launcher |= pool.eq_ascii(raw, CATEGORY_LAUNCHER);
            }
        }
        _ => {}
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_start(
    chunk: &[u8],
    header_size: usize,
    pool: &StringPool<'_>,
    res_map: Option<&[u8]>,
    info: &mut ManifestInfo,
    perms: &mut BTreeSet<String>,
    dec: &mut Decoded,
    comp: &mut Components,
    app: &mut AppPermission,
) -> Option<()> {
    let ext = header_size;
    let Some(name_idx) = ext.checked_add(4).and_then(|o| u32_at(chunk, o)) else {
        // No name: no loop knows it, and it may be a `uses-permission`.
        comp.start(None, false, || Enabled::Unknown);
        info.truncated = true;
        return None;
    };
    launcher_start(chunk, ext, pool, res_map, name_idx, comp);
    if pool.is_empty_str(name_idx).is_none() {
        // A name that cannot be read may be any of the kinds below.
        info.truncated = true;
        return None;
    }
    let kind = element_kind(pool, name_idx)?;
    if !matches!(kind, Kind::Manifest | Kind::Permission) {
        return handle_component(kind, chunk, ext, pool, res_map, info, app);
    }
    let Some(attrs) = attributes(chunk, ext) else {
        // Audit F1: its package or permission may be there.
        info.truncated = true;
        return None;
    };
    for a in attrs {
        let wanted = match kind {
            Kind::Manifest => pool.eq_ascii(a.name, b"package"),
            _ => {
                pool.eq_ascii(a.name, b"name")
                    || res_id(res_map, a.name) == Some(ANDROID_NAME_RES_ID)
            }
        };
        if !wanted {
            continue;
        }
        let Some(value_idx) = a.value else {
            continue;
        };
        if dec.exhausted() {
            info.truncated = true;
            return None;
        }
        // A repeated value index yields the same string: skip it undecoded.
        if !dec.seen.insert((kind, value_idx)) {
            continue;
        }
        dec.spent = dec.spent.saturating_add(VALUE_COST);
        let Some(value) = pool.get(value_idx) else {
            // Audit M3: a wanted value (longer than `MAX_STR`, invalid
            // UTF-8 or UTF-16, out of the pool) that is not decoded.
            info.truncated = true;
            continue;
        };
        dec.spent = dec.spent.saturating_add(value.len());
        match kind {
            Kind::Manifest => {
                if info.package.is_none() {
                    info.package = Some(value);
                }
            }
            _ if value.is_empty() => {}
            _ => {
                if perms.len() < MAX_PERMISSIONS || perms.contains(&value) {
                    perms.insert(value);
                } else {
                    info.truncated = true;
                }
            }
        }
    }
    Some(())
}

/// Review N1 (fix round 4): whether the chunks follow the canonical layout
/// aapt2 writes: an 8-byte file header, one string pool first (header 28),
/// at most one resource map right after it (header 8), then only XML nodes
/// with 16-byte headers. Android takes the last pool and map before the
/// first node and skips them after it, while this parser keeps its own
/// choice; any other layout could make the two read different strings or
/// ids, so it leaves the manifest truncated instead of copying Android.
struct Layout {
    ok: bool,
    chunks: usize,
    maps: usize,
    nodes: bool,
}

impl Layout {
    fn new(file_header: usize) -> Self {
        Layout {
            ok: file_header == 8,
            chunks: 0,
            maps: 0,
            nodes: false,
        }
    }

    fn chunk(&mut self, ty: u16, hs: usize) {
        let fits = match ty {
            RES_STRING_POOL => self.chunks == 0 && hs == 28,
            RES_XML_RESOURCE_MAP => self.chunks == 1 && hs == 8,
            RES_XML_FIRST_NODE..=RES_XML_LAST_NODE => {
                self.nodes = true;
                self.chunks > 0 && hs == 16
            }
            _ => false,
        };
        if ty == RES_XML_RESOURCE_MAP {
            self.maps += 1;
        }
        self.ok &= fits && !(self.nodes && ty == RES_XML_RESOURCE_MAP) && self.maps <= 1;
        self.chunks += 1;
    }

    fn canonical(&self) -> bool {
        self.ok && self.chunks > 0
    }
}

/// Parse a binary AndroidManifest. Returns `None` when the buffer is not a
/// valid AXML file header, or when parsing stopped early with nothing found.
/// A chunk layout other than the canonical one leaves it truncated
/// (review N1).
pub fn parse_axml(bytes: &[u8]) -> Option<ManifestInfo> {
    if u16_at(bytes, 0)? != RES_XML {
        return None;
    }
    let file_header = usize::from(u16_at(bytes, 2)?);
    let total = usize::try_from(u32_at(bytes, 4)?).ok()?;
    if file_header < 8 || total > bytes.len() || total < file_header {
        return None;
    }
    let buf = &bytes[..total];

    let mut info = ManifestInfo::default();
    let mut perms = BTreeSet::new();
    let mut pool: Option<StringPool<'_>> = None;
    let mut res_map: Option<&[u8]> = None;
    let mut dec = Decoded::default();
    let mut comp = Components::default();
    let mut app = AppPermission::default();
    let mut pos = file_header;
    let mut clean = true;
    let mut layout = Layout::new(file_header);
    // Review S1: a string not in aapt2's form, or a node naming a string
    // the pool does not have.
    let mut divergent = false;

    while pos < total {
        let (Some(ty), Some(hs), Some(sz)) =
            (u16_at(buf, pos), u16_at(buf, pos + 2), u32_at(buf, pos + 4))
        else {
            clean = false;
            break;
        };
        let hs = usize::from(hs);
        let end = usize::try_from(sz)
            .ok()
            .filter(|&s| s >= 8)
            .and_then(|s| pos.checked_add(s))
            .filter(|&e| e <= total);
        let Some(end) = end else {
            clean = false;
            break;
        };
        let chunk = &buf[pos..end];
        if hs < 8 || hs > chunk.len() {
            clean = false;
            break;
        }
        layout.chunk(ty, hs);
        if let Some(p) = pool.as_ref()
            && !references_ok(ty, chunk, hs, p)
        {
            divergent = true;
        }
        if dec.exhausted() {
            info.truncated = true;
            break; // stop collecting, keep what was found
        }
        match ty {
            RES_STRING_POOL => {
                if pool.is_none() {
                    pool = StringPool::parse(chunk, hs);
                    // Review S1: strings not in aapt2's form may read
                    // otherwise on the device.
                    if !pool.as_ref().is_some_and(StringPool::canonical) {
                        divergent = true;
                    }
                }
            }
            RES_XML_RESOURCE_MAP => res_map = chunk.get(hs..),
            RES_XML_START_ELEMENT if hs >= 16 => {
                comp.depth = comp.depth.saturating_add(1);
                // Audit F1: an element whose attributes cannot all be read
                // is not read whole, whatever it is.
                if attributes(chunk, hs).is_none() {
                    info.truncated = true;
                }
                if let Some(p) = pool.as_ref() {
                    let _ = handle_start(
                        chunk, hs, p, res_map, &mut info, &mut perms, &mut dec, &mut comp, &mut app,
                    );
                } else {
                    // No string pool: the element may be anything.
                    comp.start(None, false, || Enabled::Unknown);
                    info.truncated = true;
                }
            }
            RES_XML_END_ELEMENT if hs >= 16 => comp.end(),
            // An element node too short to read: what it holds is unknown.
            RES_XML_START_ELEMENT | RES_XML_END_ELEMENT => info.truncated = true,
            _ => {}
        }
        pos = end;
    }

    info.permissions = perms.into_iter().collect();
    if !clean && info.package.is_none() && info.permissions.is_empty() {
        return None;
    }
    // A malformed chunk stopped the walk: whatever followed it was never seen.
    // Where Android may read other strings or ids than this parse (review
    // N1, S1), even a launcher found here may not be there: unknown.
    let divergent = divergent || !layout.canonical();
    info.truncated |= !clean || divergent;
    app.apply(&mut info);
    info.launcher = if divergent {
        None
    } else {
        comp.launcher(info.truncated)
    };
    Some(info)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Builds a string-pool chunk from pre-encoded string records.
    fn pool_chunk(utf8: bool, records: &[Vec<u8>]) -> Vec<u8> {
        let strings_start = 28 + 4 * records.len();
        let mut data = Vec::new();
        let mut offs = Vec::new();
        for r in records {
            offs.push(data.len() as u32);
            data.extend_from_slice(r);
        }
        let mut c = Vec::new();
        c.extend_from_slice(&1u16.to_le_bytes());
        c.extend_from_slice(&28u16.to_le_bytes());
        c.extend_from_slice(&((strings_start + data.len()) as u32).to_le_bytes());
        c.extend_from_slice(&(records.len() as u32).to_le_bytes());
        c.extend_from_slice(&0u32.to_le_bytes());
        c.extend_from_slice(&(if utf8 { UTF8_FLAG } else { 0 }).to_le_bytes());
        c.extend_from_slice(&(strings_start as u32).to_le_bytes());
        c.extend_from_slice(&0u32.to_le_bytes());
        for o in offs {
            c.extend_from_slice(&o.to_le_bytes());
        }
        c.extend_from_slice(&data);
        c
    }

    fn utf8_rec(s: &str, long_form: bool) -> Vec<u8> {
        let n = s.len();
        let mut r = Vec::new();
        for _ in 0..2 {
            // char count, then byte count
            if long_form {
                r.push(0x80 | (n >> 8) as u8);
            }
            r.push((n & 0xff) as u8);
        }
        r.extend_from_slice(s.as_bytes());
        r.push(0);
        r
    }

    fn utf16_rec(units: &[u16], long_form: bool) -> Vec<u8> {
        let mut r = Vec::new();
        if long_form {
            r.extend_from_slice(&(0x8000u16 | (units.len() >> 16) as u16).to_le_bytes());
            r.extend_from_slice(&(units.len() as u16).to_le_bytes());
        } else {
            r.extend_from_slice(&(units.len() as u16).to_le_bytes());
        }
        for u in units {
            r.extend_from_slice(&u.to_le_bytes());
        }
        r.extend_from_slice(&0u16.to_le_bytes());
        r
    }

    #[test]
    fn eq_ascii_utf8() {
        for long_form in [false, true] {
            let chunk = pool_chunk(
                true,
                &[
                    utf8_rec("name", long_form),
                    utf8_rec("names", long_form),
                    utf8_rec("héllo", long_form),
                ],
            );
            let pool = StringPool::parse(&chunk, 28).unwrap();
            assert!(pool.eq_ascii(0, b"name"));
            assert!(!pool.eq_ascii(1, b"name"));
            assert!(!pool.eq_ascii(2, b"hello"));
            assert!(!pool.eq_ascii(0, b"nam"));
            assert!(!pool.eq_ascii(9, b"name"));
            assert_eq!(pool.get(0).as_deref(), Some("name"));
        }
    }

    #[test]
    fn eq_ascii_utf16_short_and_0x8000_prefix() {
        let name: Vec<u16> = "name".encode_utf16().collect();
        let wide: Vec<u16> = vec![u16::from(b'n') | 0x0100, 97, 109, 101];
        for long_form in [false, true] {
            let chunk = pool_chunk(
                false,
                &[
                    utf16_rec(&name, long_form),
                    utf16_rec(&wide, long_form),
                    utf16_rec(&name[..3], long_form),
                ],
            );
            let pool = StringPool::parse(&chunk, 28).unwrap();
            assert!(pool.eq_ascii(0, b"name"), "long_form={long_form}");
            // A unit with a non-zero high byte never matches an ASCII byte.
            assert!(!pool.eq_ascii(1, b"name"));
            assert!(!pool.eq_ascii(2, b"name"));
            assert!(pool.eq_ascii(2, b"nam"));
            assert!(!pool.eq_ascii(7, b"name"));
            assert_eq!(pool.get(0).as_deref(), Some("name"));
        }
    }
}
