// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
//! Bounds of the checker (plan 5c, global constraints, «Límites»). The app applies them first and
//! the engine applies them again: nothing here trusts that the caller did.

/// Bytes of a DNS label, after IDNA.
pub const MAX_LABEL_BYTES: usize = 63;
/// Bytes of a domain name, after IDNA and without its trailing dot.
pub const MAX_NAME_BYTES: usize = 253;
/// Bytes of a URL scheme. A longer scheme is not a scheme the checker knows of: the link is
/// unparsable.
pub const MAX_SCHEME_BYTES: usize = 32;
/// Bytes of the text given to [`crate::check::parse_host`]. Any name that fits
/// [`MAX_NAME_BYTES`] after IDNA fits here even fully percent-encoded (253 code points of at most
/// 4 bytes, each byte written as `%XX`, is 3036 bytes).
pub const MAX_HOST_INPUT_BYTES: usize = 4096;

/// Per-check bounds (spec 5c §5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CheckLimits {
    /// Bytes of UTF-8 text in one check. More is an explained `limit` error, never a cut.
    pub text_bytes: usize,
    /// Distinct links or domains checked; the rest are counted and the result is incomplete.
    pub items: usize,
    /// Bytes of one link, as given (before trimming).
    pub link_bytes: usize,
    /// Bytes of a QR code's content.
    pub qr_bytes: usize,
    /// Bytes of the `part` of a signal.
    pub part_bytes: usize,
    /// Signals per link or domain.
    pub signals_per_item: usize,
}

impl Default for CheckLimits {
    fn default() -> Self {
        Self {
            text_bytes: 65_536,
            items: 20,
            link_bytes: 4096,
            qr_bytes: 4096,
            part_bytes: 256,
            signals_per_item: 32,
        }
    }
}

/// Bytes of a KPS1 file (plan 5c, «Límites»). More is rejected before it is read.
pub const MAX_KPS1_BYTES: usize = 2 * 1024 * 1024;
/// Rules in a KPS1 file (plan 5c, «Límites»). The real list has about ten thousand.
pub const MAX_PSL_RULES: usize = 50_000;
/// Bytes of the `public_suffix_list.dat` text given to [`crate::check::kps1_from_psl_dat`]. The
/// real file, comments included, is about 350 KiB.
pub const MAX_PSL_DAT_BYTES: usize = 8 * 1024 * 1024;

/// Bytes of the vendored `confusables.txt` (checked at compile time). Version 18.0.0 is about
/// 745 KiB.
pub const MAX_CONFUSABLES_BYTES: usize = 2 * 1024 * 1024;
/// Code points of one prototype in `confusables.txt`, after the skeleton's ASCII lower-casing:
/// one code point never becomes more than this many in [`crate::check::skeleton`]. Version 18.0.0
/// needs 18 (U+FDFA ARABIC LIGATURE SALLALLAHOU ALAYHE WASALLAM); a longer entry is not loaded.
pub const MAX_PROTOTYPE_CHARS: usize = 18;
/// UTF-8 bytes of [`crate::check::skeleton`]'s output per byte of its input: the skeleton of `s` is
/// never longer than `s.len()` times this. Version 18.0.0 needs 10 (U+FDFA, 3 bytes, becomes 30);
/// a test over every scalar value checks it is enough and reached.
pub const MAX_SKELETON_BYTES_PER_INPUT_BYTE: usize = 10;

/// Bytes of a `marcas.json` given to [`crate::check::parse_brands`] (plan 5c, «Límites»). More is
/// rejected before it is parsed.
pub const MAX_BRANDS_JSON_BYTES: usize = 256 * 1024;
/// Brands in a `marcas.json` (plan 5c, «Límites»). The project's list has about forty.
pub const MAX_BRANDS: usize = 500;
/// Tokens of one brand. Not a number of the plan: it bounds the work of the brand analyzer per
/// link (500 brands × 32 tokens) whatever the file holds.
pub const MAX_BRAND_TOKENS: usize = 32;
/// Official domains of one brand, and homonyms of one brand. Not a number of the plan, for the
/// same reason as [`MAX_BRAND_TOKENS`]; [`MAX_BRANDS_JSON_BYTES`] bounds the whole file. 256 holds
/// a holder's own published list of its country sites (director §128.2, R-156).
pub const MAX_BRAND_DOMAINS: usize = 256;
/// Bytes of a brand id.
pub const MAX_BRAND_ID_BYTES: usize = 64;
/// Characters of a brand token, at least (plan 5c, «Límites»: a shorter token is too common a word
/// to name a brand). A token shorter than [`MIN_LOOKALIKE_TOKEN_CHARS`] matches only exactly
/// (director §100.2).
pub const MIN_BRAND_TOKEN_CHARS: usize = 3;
/// Characters of a brand token, at least, for it to be matched by anything but equality: by
/// skeleton (`confusable_brand`) or, in a path, by skeleton or with repeated letters removed
/// (`brand_in_path`). A shorter token (3 characters) matches only as an exact whole part (director
/// §100.2: a trivial look-alike of three letters is an ordinary word, `lng` is not `ing`).
pub const MIN_LOOKALIKE_TOKEN_CHARS: usize = 4;
/// Bytes of a tracking parameter list given to [`crate::check::parse_tracking_params`] (plan 5c,
/// «Límites»). More is rejected before it is read.
pub const MAX_PARAMS_BYTES: usize = 64 * 1024;
/// Lines of a tracking parameter list, comments and blank lines included (plan 5c, «Límites»).
pub const MAX_PARAMS_LINES: usize = 1000;
/// Bytes of one tracking parameter name or prefix (without its `*`).
pub const MAX_PARAM_BYTES: usize = 64;

/// Never-block names the DNS filter receives, at most: the app's `AllowListPolicy.NEVER_BLOCK_ENTRIES`
/// (`android/…/filter/AllowListPolicy.kt`), the source of truth; a test keeps the two equal. The
/// checker applies the same cap ([`crate::check::reserved_never_block`]) so that it never treats as
/// allowed a name the filter does not allow.
pub const NEVER_BLOCK_ENTRIES: usize = 256;
/// Bytes of JSON the never-block entries may take in the filter's `allow` array, commas included:
/// the app's `AllowListPolicy.NEVER_BLOCK_BYTES`, kept equal by the same test. With names of at
/// most 253 bytes (each entry is the name plus 67 bytes) [`NEVER_BLOCK_ENTRIES`] always binds
/// first; the checker applies it anyway, as the app does.
pub const NEVER_BLOCK_BYTES: usize = 96 * 1024;
