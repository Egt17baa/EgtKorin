// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
//! A coarse script for each character and mixed-script labels (spec 5c §2.3).
//!
//! The table is our own: Unicode block ranges, which are facts, written by hand. It is not
//! `Scripts.txt` (that file would need another licence exception), so it is coarse: a whole block
//! takes the script of most of its letters (the few Common signs inside a script's block, such as
//! the Arabic comma or the Devanagari danda, count as that script), and every script without a class
//! of its own is [`ScriptClass::Other`]. Digits, punctuation, symbols and combining marks are
//! [`ScriptClass::Common`] and never make a label mixed.
//!
//! Checked against `Scripts.txt` 18.0.0 (not vendored): every letter, letter number and mark of
//! Latin, Greek, Cyrillic, Armenian, Hebrew, Arabic, Devanagari, Thai, Georgian, Hangul, Han,
//! Hiragana, Katakana and Bopomofo has its class here, except letters outside the Basic
//! Multilingual Plane (Latin, Greek, Cyrillic and Arabic extensions, Arabic mathematical letters,
//! the kana supplements and extensions, a few Han and Devanagari letters), which are
//! [`ScriptClass::Other`]: mixed with any named class, but next to another `Other` script they are
//! not seen, since any two `Other` scripts are not told apart (a known limit). Some characters are
//! kept on a named class so that a mix with an `Other` script is still seen (`Other` is one shared
//! bucket; moving them there would hide such mixes): the Coptic letters U+03E2–U+03EF on Greek,
//! Small Seal U+3D000–U+3FC3F on Han, and eight letters that `Scripts.txt` calls Common but whose
//! `ScriptExtensions.txt` names their scripts (U+0374 Greek, U+0640 Arabic, U+3006 Han, U+30FC,
//! U+FF70, U+FF9E and U+FF9F Katakana; U+A788 Latin), plus U+A9CF (Javanese, Other). The other
//! differences only count a Common sign inside a script block as that script, which can make a
//! label mixed but never hides a mix.

/// The script of a character, as far as the checker needs to tell them apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ScriptClass {
    /// Digits, punctuation, symbols, spaces and combining marks: no script of their own.
    Common,
    /// Latin, with its phonetic and fullwidth forms.
    Latin,
    /// Greek and Coptic letters, Greek Extended.
    Greek,
    /// Cyrillic and its supplements.
    Cyrillic,
    /// Armenian.
    Armenian,
    /// Hebrew.
    Hebrew,
    /// Arabic and its supplements and presentation forms.
    Arabic,
    /// Devanagari.
    Devanagari,
    /// Thai.
    Thai,
    /// Georgian.
    Georgian,
    /// Hangul jamo and syllables.
    Hangul,
    /// Han ideographs and radicals.
    Han,
    /// Hiragana.
    Hiragana,
    /// Katakana, with its halfwidth forms.
    Katakana,
    /// Bopomofo.
    Bopomofo,
    /// Any other script, and code points the table does not know.
    Other,
}

use ScriptClass::{
    Arabic, Armenian, Bopomofo, Common, Cyrillic, Devanagari, Georgian, Greek, Han, Hangul, Hebrew,
    Hiragana, Katakana, Latin, Thai,
};

/// `(first, last, class)`, sorted and disjoint (checked at compile time). A code point in no range
/// is [`ScriptClass::Other`].
const RANGES: &[(u32, u32, ScriptClass)] = &[
    (0x0000, 0x0040, Common),
    (0x0041, 0x005A, Latin),
    (0x005B, 0x0060, Common),
    (0x0061, 0x007A, Latin),
    (0x007B, 0x00A9, Common),
    (0x00AA, 0x00AA, Latin),
    (0x00AB, 0x00B9, Common),
    (0x00BA, 0x00BA, Latin),
    (0x00BB, 0x00BF, Common),
    (0x00C0, 0x00D6, Latin),
    (0x00D7, 0x00D7, Common),
    (0x00D8, 0x00F6, Latin),
    (0x00F7, 0x00F7, Common),
    (0x00F8, 0x02AF, Latin), // Latin-1 letters, Extended-A and -B, IPA
    (0x02B0, 0x02B8, Latin), // modifier letters ʰ…ʸ
    (0x02B9, 0x02DF, Common),
    (0x02E0, 0x02E4, Latin),    // modifier letters ˠ…ˤ
    (0x02E5, 0x02E9, Common),   // tone letters
    (0x02EA, 0x02EB, Bopomofo), // Bopomofo tone marks
    (0x02EC, 0x036F, Common),   // modifiers, combining diacritics
    (0x0370, 0x03FF, Greek),    // Coptic U+03E2–U+03EF kept on Greek (module doc)
    (0x0400, 0x052F, Cyrillic),
    (0x0530, 0x058F, Armenian),
    (0x0590, 0x05FF, Hebrew),
    (0x0600, 0x06FF, Arabic),
    (0x0750, 0x077F, Arabic),
    (0x0870, 0x08FF, Arabic),
    (0x0900, 0x097F, Devanagari),
    (0x0E00, 0x0E7F, Thai),
    (0x10A0, 0x10FF, Georgian),
    (0x1100, 0x11FF, Hangul),
    (0x1AB0, 0x1AFF, Common), // combining diacritics extended
    (0x1C80, 0x1C8F, Cyrillic),
    (0x1C90, 0x1CBF, Georgian),
    (0x1CD0, 0x1CFF, Common),   // Vedic extensions
    (0x1D00, 0x1D25, Latin),    // phonetic extensions
    (0x1D26, 0x1D2A, Greek),    // small capital gamma…psi
    (0x1D2B, 0x1D2B, Cyrillic), // small capital el
    (0x1D2C, 0x1D5C, Latin),
    (0x1D5D, 0x1D61, Greek), // modifier beta…chi
    (0x1D62, 0x1D65, Latin),
    (0x1D66, 0x1D6A, Greek), // subscript beta…chi
    (0x1D6B, 0x1D77, Latin),
    (0x1D78, 0x1D78, Cyrillic), // modifier en
    (0x1D79, 0x1DBE, Latin),
    (0x1DBF, 0x1DBF, Greek),  // modifier theta
    (0x1DC0, 0x1DFF, Common), // combining diacritics supplement
    (0x1E00, 0x1EFF, Latin),
    (0x1F00, 0x1FFF, Greek),
    (0x2000, 0x2070, Common), // punctuation, superscripts
    (0x2071, 0x2071, Latin),
    (0x2072, 0x207E, Common),
    (0x207F, 0x207F, Latin),
    (0x2080, 0x208F, Common),
    (0x2090, 0x209F, Latin),  // subscript letters ₐ…ₜ
    (0x20A0, 0x2125, Common), // currency, combining marks, letterlike forms
    (0x2126, 0x2126, Greek),  // ohm sign
    (0x2127, 0x2129, Common),
    (0x212A, 0x212B, Latin), // kelvin and angstrom signs
    (0x212C, 0x2131, Common),
    (0x2132, 0x2132, Latin),
    (0x2133, 0x214D, Common),
    (0x214E, 0x214E, Latin),
    (0x214F, 0x215F, Common),
    (0x2160, 0x2188, Latin),  // Roman numerals, reversed c
    (0x2189, 0x27FF, Common), // number forms, arrows, symbols
    // U+2800–U+28FF are Braille patterns: Other.
    (0x2900, 0x2BFF, Common), // arrows, symbols, shapes
    (0x2C60, 0x2C7F, Latin),
    (0x2D00, 0x2D2F, Georgian),
    (0x2DE0, 0x2DFF, Cyrillic),
    (0x2E00, 0x2E7F, Common),
    (0x2E80, 0x2FDF, Han), // CJK and Kangxi radicals
    (0x2FF0, 0x3004, Common),
    (0x3005, 0x3007, Han),
    (0x3008, 0x3020, Common),
    (0x3021, 0x3029, Han),
    (0x302A, 0x302D, Common),
    (0x302E, 0x302F, Hangul), // Hangul tone marks
    (0x3030, 0x3037, Common),
    (0x3038, 0x303B, Han),
    (0x303C, 0x303F, Common),
    (0x3040, 0x309F, Hiragana),
    (0x30A0, 0x30FF, Katakana),
    (0x3100, 0x312F, Bopomofo),
    (0x3130, 0x318F, Hangul),
    (0x3190, 0x319F, Common),
    (0x31A0, 0x31BF, Bopomofo),
    (0x31C0, 0x31EF, Common),
    (0x31F0, 0x31FF, Katakana),
    (0x3200, 0x321E, Hangul), // parenthesized Hangul
    (0x321F, 0x325F, Common),
    (0x3260, 0x327E, Hangul), // circled Hangul
    (0x327F, 0x32CF, Common),
    (0x32D0, 0x32FE, Katakana), // circled Katakana
    (0x32FF, 0x32FF, Common),
    (0x3300, 0x3357, Katakana), // squared Katakana words
    (0x3358, 0x33FF, Common),
    (0x3400, 0x4DBF, Han),
    (0x4DC0, 0x4DFF, Common),
    (0x4E00, 0x9FFF, Han),
    (0xA640, 0xA69F, Cyrillic),
    (0xA700, 0xA71F, Common),
    (0xA720, 0xA7FF, Latin),
    (0xA8E0, 0xA8FF, Devanagari),
    (0xA960, 0xA97F, Hangul),
    (0xAB30, 0xAB64, Latin),
    (0xAB65, 0xAB65, Greek), // small capital omega
    (0xAB66, 0xAB6F, Latin),
    (0xAC00, 0xD7FF, Hangul), // syllables, jamo extended-B
    (0xF900, 0xFAFF, Han),
    (0xFB00, 0xFB06, Latin),
    (0xFB13, 0xFB17, Armenian),
    (0xFB1D, 0xFB4F, Hebrew),
    (0xFB50, 0xFDFF, Arabic),
    (0xFE00, 0xFE2D, Common), // variation selectors, vertical forms, half marks
    (0xFE2E, 0xFE2F, Cyrillic), // combining titlo halves
    (0xFE30, 0xFE6F, Common), // compatibility and small forms
    (0xFE70, 0xFEFE, Arabic),
    (0xFEFF, 0xFF20, Common),
    (0xFF21, 0xFF3A, Latin),
    (0xFF3B, 0xFF40, Common),
    (0xFF41, 0xFF5A, Latin),
    (0xFF5B, 0xFF65, Common),
    (0xFF66, 0xFF9F, Katakana),
    (0xFFA0, 0xFFDF, Hangul),
    (0xFFE0, 0xFFFF, Common),
    (0x1D400, 0x1D7FF, Common),   // mathematical alphanumerics
    (0x1F000, 0x1F1FF, Common),   // game symbols, enclosed alphanumerics
    (0x1F200, 0x1F200, Hiragana), // square hiragana hoka
    (0x1F201, 0x1FBFF, Common),   // enclosed ideographic supplement, emoji, pictographs
    (0x20000, 0x3FFFF, Han),      // CJK extensions B and later; Small Seal U+3D000… kept on Han
    (0xE0000, 0xE01EF, Common),   // tags, variation selectors supplement
];

const _: () = {
    let mut i = 0;
    while i < RANGES.len() {
        assert!(RANGES[i].0 <= RANGES[i].1);
        assert!(i == 0 || RANGES[i - 1].1 < RANGES[i].0);
        i += 1;
    }
};

/// The coarse script of `c`, from the block-range table.
#[must_use]
pub fn script_of(c: char) -> ScriptClass {
    let cp = c as u32;
    // The last range that starts at or before `cp`.
    let i = RANGES.partition_point(|r| r.0 <= cp);
    match i.checked_sub(1).map(|i| RANGES[i]) {
        Some((_, last, class)) if cp <= last => class,
        _ => ScriptClass::Other,
    }
}

const fn bit(class: ScriptClass) -> u32 {
    1 << class as u32
}

/// The combinations UTS #39 «Highly Restrictive» allows; any subset of one of them is not mixed.
const ALLOWED: [u32; 3] = [
    bit(Latin) | bit(Han) | bit(Hiragana) | bit(Katakana),
    bit(Latin) | bit(Han) | bit(Bopomofo),
    bit(Latin) | bit(Han) | bit(Hangul),
];

/// Whether `label` mixes scripts: two or more classes other than [`ScriptClass::Common`], unless
/// all of them fit one combination UTS #39 «Highly Restrictive» allows (`{Latin, Han, Hiragana,
/// Katakana}`, `{Latin, Han, Bopomofo}`, `{Latin, Han, Hangul}`). [`ScriptClass::Other`] with any
/// other class is mixed. Linear, no allocation.
///
/// Two scripts that are both [`ScriptClass::Other`] (say Tamil and Ethiopic) look like one: `false`
/// here only means "no mix this coarse table can see", never that the label is safe.
#[must_use]
pub fn is_mixed_script(label: &str) -> bool {
    let mut seen = 0u32;
    for c in label.chars() {
        let class = script_of(c);
        if class != Common {
            seen |= bit(class);
        }
    }
    seen.count_ones() >= 2 && !ALLOWED.iter().any(|&a| seen & !a == 0)
}
