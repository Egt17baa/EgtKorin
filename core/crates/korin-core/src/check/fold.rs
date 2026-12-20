// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
//! The folding that compares a brand name with the words of a message (Task 10b, «`fold_for_match`»):
//! the reader compares the names of `marcas.json` with it ([`crate::check::parse_brands`]), and the
//! message matcher applies it to both sides.

use super::confusables::skeleton;

/// The characters that do not show: the soft hyphen, the combining grapheme joiner, the Mongolian
/// free variation selectors, the zero-width space, non-joiner and joiner, the word joiner, the
/// variation selectors and the BOM. [`fold_for_match`] drops them, the message's words run across
/// them, and the extractor ignores them inside a link (`check::extract`): one list for all three.
pub(crate) fn is_zero_width(c: char) -> bool {
    matches!(c,
        '\u{00AD}'
        | '\u{034F}'
        | '\u{180B}'..='\u{180F}'
        | '\u{200B}'..='\u{200D}'
        | '\u{2060}'
        | '\u{FE00}'..='\u{FE0F}'
        | '\u{FEFF}')
}

/// A combining diacritical mark of U+0300–U+036F: the accents of text written decomposed (`a`
/// followed by U+0301). [`fold_for_match`] drops them, and the message's words run across them.
pub(crate) fn is_combining_accent(c: char) -> bool {
    matches!(c, '\u{0300}'..='\u{036F}')
}

/// `s` folded for matching: lowercase, without the zero-width characters of
/// [`is_zero_width`] and the combining accents of [`is_combining_accent`], without the diacritics of the Latin letters of U+00C0–U+017F (`á` → `a`,
/// `ñ` → `n`, `ü` → `u`: the fixed table of [`skeleton`]), through [`skeleton`] (look-alikes of
/// other scripts and widths become their prototype) and lowercase again. Two names that fold the
/// same are the same name for the matcher. For comparing only, never for showing.
///
/// Linear in `s`, the output bounded as [`skeleton`]'s; callers bound the input.
#[must_use]
pub fn fold_for_match(s: &str) -> String {
    let lower: String = s
        .chars()
        .filter(|&c| !is_zero_width(c) && !is_combining_accent(c))
        .flat_map(char::to_lowercase)
        .collect();
    skeleton(&lower).to_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn folds_case_accents_width_and_zero_width() {
        for s in [
            "paquetix",
            "PAQUETIX",
            "Páquetix",
            "PÁQUETIX",
            "\u{FF30}\u{FF21}\u{FF31}\u{FF35}\u{FF25}\u{FF34}\u{FF29}\u{FF38}",
            "Paque\u{200B}tix",
            "Paque\u{AD}tix\u{FE0F}",
            "Pa\u{301}quetix",
        ] {
            assert_eq!(fold_for_match(s), fold_for_match("paquetix"), "{s:?}");
        }
        assert_eq!(
            fold_for_match("Ñandú Envíos"),
            fold_for_match("nandu envios")
        );
        assert_ne!(fold_for_match("paquetix"), fold_for_match("paquetis"));
        assert_ne!(fold_for_match("Ejemplo Norte"), fold_for_match("Ejemplo"));
    }

    #[test]
    fn folding_is_idempotent() {
        for s in ["Páquetix", "ЕJЕМPLO", "Paque-tix S.A. & D'Ejemplo", "Ñandú"] {
            let once = fold_for_match(s);
            assert_eq!(fold_for_match(&once), once, "{s:?}");
        }
    }
}
