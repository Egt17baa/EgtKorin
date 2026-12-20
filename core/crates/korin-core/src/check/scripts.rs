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
    (0x00F8, 0x02AF, Latin),  // Latin-1 letters, Extended-A and -B, IPA
    (0x02B0, 0x036F, Common), // spacing modifier letters, combining diacritics
    (0x0370, 0x03FF, Greek),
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
    (0x1CD0, 0x1CFF, Common), // Vedic extensions
    (0x1D00, 0x1DBF, Latin),  // phonetic extensions
    (0x1DC0, 0x1DFF, Common), // combining diacritics supplement
    (0x1E00, 0x1EFF, Latin),
    (0x1F00, 0x1FFF, Greek),
    (0x2000, 0x2BFF, Common), // punctuation, symbols, letterlike forms, arrows, shapes
    (0x2C60, 0x2C7F, Latin),
    (0x2D00, 0x2D2F, Georgian),
    (0x2DE0, 0x2DFF, Cyrillic),
    (0x2E00, 0x2E7F, Common),
    (0x2E80, 0x2FDF, Han), // CJK and Kangxi radicals
    (0x2FF0, 0x3004, Common),
    (0x3005, 0x3007, Han),
    (0x3008, 0x3020, Common),
    (0x3021, 0x3029, Han),
    (0x302A, 0x3037, Common),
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
    (0x3200, 0x33FF, Common), // enclosed CJK, CJK compatibility
    (0x3400, 0x4DBF, Han),
    (0x4DC0, 0x4DFF, Common),
    (0x4E00, 0x9FFF, Han),
    (0xA640, 0xA69F, Cyrillic),
    (0xA700, 0xA71F, Common),
    (0xA720, 0xA7FF, Latin),
    (0xA8E0, 0xA8FF, Devanagari),
    (0xA960, 0xA97F, Hangul),
    (0xAB30, 0xAB6F, Latin),
    (0xAC00, 0xD7FF, Hangul), // syllables, jamo extended-B
    (0xF900, 0xFAFF, Han),
    (0xFB00, 0xFB06, Latin),
    (0xFB13, 0xFB17, Armenian),
    (0xFB1D, 0xFB4F, Hebrew),
    (0xFB50, 0xFDFF, Arabic),
    (0xFE00, 0xFE6F, Common), // variation selectors, vertical, half marks, small forms
    (0xFE70, 0xFEFE, Arabic),
    (0xFEFF, 0xFF20, Common),
    (0xFF21, 0xFF3A, Latin),
    (0xFF3B, 0xFF40, Common),
    (0xFF41, 0xFF5A, Latin),
    (0xFF5B, 0xFF65, Common),
    (0xFF66, 0xFF9F, Katakana),
    (0xFFA0, 0xFFDF, Hangul),
    (0xFFE0, 0xFFFF, Common),
    (0x1D400, 0x1D7FF, Common), // mathematical alphanumerics
    (0x1F000, 0x1FBFF, Common), // game symbols, emoji, pictographs
    (0x20000, 0x3FFFF, Han),    // CJK extensions B and later, planes 2 and 3
    (0xE0000, 0xE01EF, Common), // tags, variation selectors supplement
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
