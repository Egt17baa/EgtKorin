// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
//! Confusable skeletons (UTS #39 §4) from Unicode's `confusables.txt`, vendored unmodified in
//! `data/confusables.txt` (Unicode-3.0, the owner's named exception; spec 5c §10). The table is
//! compiled into the library with `include_str!` and parsed once, on first use; nothing is
//! downloaded.
//!
//! [`skeleton`] has no normalization data (no crate is added for it): before the prototype it folds,
//! with its own table, the Latin letters of U+00C0–U+017F that have a canonical decomposition to
//! their base letter. Other precomposed letters and decomposed sequences (a letter followed by a
//! combining mark) are not folded. Hosts from [`crate::check::parse_host`] are already NFC and
//! lower-case (UTS #46), so the folded range covers the accented Latin a host can carry in Latin-1
//! and Latin Extended-A.

use std::sync::LazyLock;

use super::limits::{MAX_CONFUSABLES_BYTES, MAX_PROTOTYPE_CHARS};

/// The vendored table, byte for byte as published by Unicode.
const DATA: &str = include_str!("../../data/confusables.txt");
const _: () = assert!(DATA.len() <= MAX_CONFUSABLES_BYTES);

/// The `# Version:` value of the vendored `confusables.txt`.
pub const CONFUSABLES_VERSION: &str = "18.0.0";
/// SHA-256 (lower-case hex) of the vendored `confusables.txt`; the same value is in the
/// `unicode-confusables` card of `docs/legal/fuentes-de-datos.md`.
pub const CONFUSABLES_SHA256: &str =
    "6ed3ee967c9dfdf6677d563c9985182fbc50a2efb7d6059cd57b2e2ce18f5b92";

/// Base letter of each code point of U+00C0–U+017F (index `c - 0xC0`), or `_` when it has no
/// canonical decomposition (Æ, Ð, ×, Ø, Þ, ß, Đ, Ħ, ı, Ĳ, ĸ, Ŀ, Ł, ŉ, Ŋ, Œ, Ŧ, ſ and their
/// lower-case forms, ÷): those are left to `confusables.txt`. Generated from the Unicode
/// Character Database (the first code point of the full canonical decomposition).
const FOLD: &[u8; 192] = b"AAAAAA_CEEEEIIII_NOOOOO__UUUUY__\
aaaaaa_ceeeeiiii_nooooo__uuuuy_y\
AaAaAaCcCcCcCcDd__EeEeEeEeEeGgGg\
GgGgHh__IiIiIiIiI___JjKk_LlLlLl_\
___NnNnNn___OoOoOo__RrRrRrSsSsSs\
SsTtTt__UuUuUuUuUuUuWwYyYZzZzZz_";

fn fold(c: char) -> char {
    let i = (c as u32).wrapping_sub(0xC0) as usize;
    match FOLD.get(i) {
        Some(&b) if b != b'_' => char::from(b),
        _ => c,
    }
}

/// One mapping: `source` becomes `pool[start..end]`.
struct Entry {
    source: char,
    start: u32,
    end: u32,
}

/// The parsed table: entries sorted by source, prototypes in one string.
struct Table {
    entries: Vec<Entry>,
    pool: String,
    /// Data lines that were not loaded (malformed, repeated or too long). Zero for the vendored
    /// file (unit test).
    #[cfg_attr(not(test), allow(dead_code))]
    rejected: usize,
}

impl Table {
    fn prototype(&self, c: char) -> Option<&str> {
        let i = self.entries.binary_search_by(|e| e.source.cmp(&c)).ok()?;
        let e = &self.entries[i];
        self.pool.get(e.start as usize..e.end as usize)
    }
}

static TABLE: LazyLock<Table> = LazyLock::new(|| parse(DATA));

fn parse_code_point(hex: &str) -> Option<char> {
    if hex.is_empty() || hex.len() > 6 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    char::from_u32(u32::from_str_radix(hex, 16).ok()?)
}

/// One data line, `source ; prototype ; MA # comment`, or `None`.
fn parse_line(line: &str) -> Option<(char, Vec<char>)> {
    let data = line.split('#').next().unwrap_or("");
    let mut fields = data.split(';').map(str::trim);
    let source = parse_code_point(fields.next()?)?;
    let target: Option<Vec<char>> = fields
        .next()?
        .split_ascii_whitespace()
        .map(parse_code_point)
        .collect();
    let target = target?;
    if fields.next()? != "MA" || fields.next().is_some() {
        return None;
    }
    if target.is_empty() || target.len() > MAX_PROTOTYPE_CHARS {
        return None;
    }
    Some((source, target))
}

fn parse(text: &str) -> Table {
    let mut raw: Vec<(char, Vec<char>)> = Vec::new();
    let mut rejected = 0;
    for line in text.lines() {
        if line.starts_with('#') || line.trim().is_empty() {
            continue;
        }
        match parse_line(line) {
            Some(m) => raw.push(m),
            None => rejected += 1,
        }
    }
    raw.sort_by_key(|m| m.0);
    let before = raw.len();
    raw.dedup_by_key(|m| m.0);
    rejected += before - raw.len();

    let lookup = |c: char| -> Option<&[char]> {
        let i = raw.binary_search_by(|m| m.0.cmp(&c)).ok()?;
        Some(&raw[i].1)
    };
    let mut entries = Vec::with_capacity(raw.len());
    let mut pool = String::new();
    let mut proto = String::new();
    for (source, target) in &raw {
        proto.clear();
        for &t in target {
            push_lower(&mut proto, t, |l| lookup(l).map(|p| p.iter().copied()));
        }
        let (Ok(start), Ok(end)) = (
            u32::try_from(pool.len()),
            u32::try_from(pool.len() + proto.len()),
        ) else {
            rejected += 1;
            continue;
        };
        if proto.chars().count() > MAX_PROTOTYPE_CHARS {
            rejected += 1;
            continue;
        }
        pool.push_str(&proto);
        entries.push(Entry {
            source: *source,
            start,
            end,
        });
    }
    Table {
        entries,
        pool,
        rejected,
    }
}

/// Pushes `c` ASCII-lower-cased. A lower-cased letter with a prototype of its own (only `m` → `rn`
/// in 18.0.0) is pushed as that prototype, lower-cased: otherwise a character whose prototype is
/// `M` (Greek Μ) would get the skeleton `m` while `m` itself gets `rn`.
fn push_lower<I: Iterator<Item = char>>(
    out: &mut String,
    c: char,
    prototype: impl Fn(char) -> Option<I>,
) {
    if !c.is_ascii_uppercase() {
        out.push(c);
        return;
    }
    let lower = c.to_ascii_lowercase();
    match prototype(lower) {
        Some(p) => out.extend(p.map(|p| p.to_ascii_lowercase())),
        None => out.push(lower),
    }
}

/// The confusable skeleton of `s`: each character is folded (Latin letters with a diacritic of
/// U+00C0–U+017F to their base), mapped to its `confusables.txt` prototype, and ASCII-lower-cased.
/// Two strings that look alike have the same skeleton (`раураl`, in Cyrillic but its `l`, and
/// `paypal` both give `paypal`). A skeleton is only for comparing; it is not a name to show.
///
/// `s` is a label or a host **in NFC**, as [`crate::check::Host::unicode`] gives it: not
/// [`crate::check::Host::ascii`] (the skeleton of `xn--…` compares nothing), and not raw or
/// decomposed text (a letter followed by a combining mark is not folded, so it would not meet its
/// precomposed look-alike).
///
/// Linear in `s`: each character becomes at most [`MAX_PROTOTYPE_CHARS`] characters, and the
/// output is at most [`MAX_SKELETON_BYTES_PER_INPUT_BYTE`] times `s.len()` bytes. The function has
/// no error to report, so it neither checks nor cuts the length: **callers bound the input** (a
/// host from [`crate::check::parse_host`] has at most 253 code points, so its skeleton is at most
/// 253 × 18 code points) and must not truncate it, since the skeleton of a cut string is not the
/// skeleton of the name. `skeleton(&skeleton(s)) == skeleton(s)`.
///
/// [`MAX_SKELETON_BYTES_PER_INPUT_BYTE`]: super::limits::MAX_SKELETON_BYTES_PER_INPUT_BYTE
#[must_use]
pub fn skeleton(s: &str) -> String {
    let table = &*TABLE;
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        let c = fold(c);
        match table.prototype(c) {
            Some(p) => out.push_str(p),
            None => push_lower(&mut out, c, |l| table.prototype(l).map(str::chars)),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vendored_table_loads_whole() {
        let total: usize = DATA
            .lines()
            .find_map(|l| l.strip_prefix("# total: "))
            .and_then(|n| n.trim().parse().ok())
            .expect("a `# total:` line");
        assert_eq!(TABLE.rejected, 0);
        assert_eq!(TABLE.entries.len(), total);
        assert!(TABLE.entries.windows(2).all(|w| w[0].source < w[1].source));
    }

    #[test]
    fn prototypes_are_fixed_points() {
        // No prototype character has a prototype of its own (after lower-casing), so one pass is
        // the whole skeleton.
        for e in &TABLE.entries {
            let p = &TABLE.pool[e.start as usize..e.end as usize];
            assert_eq!(skeleton(p), p, "U+{:04X}", e.source as u32);
        }
    }

    #[test]
    fn malformed_lines_are_rejected_not_loaded() {
        let t = parse(
            "0430 ;\t0061 ;\tMA\t# ok\n\
             0430 ;\t0062 ;\tMA\t# repeated\n\
             zz ;\t0061 ;\tMA\n\
             0431 ;\t ;\tMA\n\
             0432 ;\t0061 ;\tSL\n\
             0433 ;\t0061\n\
             110000 ;\t0061 ;\tMA\n\
             0434 ;\t0061 0061 0061 0061 0061 0061 0061 0061 0061 0061 0061 0061 0061 0061 0061 0061 0061 0061 0061 ;\tMA\n",
        );
        assert_eq!(t.entries.len(), 1);
        assert_eq!(t.rejected, 7);
        assert_eq!(t.prototype('\u{430}'), Some("a"));
    }

    #[test]
    fn fold_table_matches_its_range() {
        assert_eq!(fold('\u{BF}'), '\u{BF}');
        assert_eq!(fold('\u{C0}'), 'A');
        assert_eq!(fold('\u{17E}'), 'z');
        assert_eq!(fold('\u{17F}'), '\u{17F}');
        assert_eq!(fold('\u{180}'), '\u{180}');
        assert_eq!(fold('a'), 'a');
        assert!(FOLD.iter().all(|&b| b == b'_' || b.is_ascii_alphabetic()));
    }
}
