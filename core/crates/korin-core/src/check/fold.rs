// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
//! The folding that compares a brand name with the words of a message (Task 10b, «`fold_for_match`»):
//! the reader compares the names of `marcas.json` with it ([`crate::check::parse_brands`]), and the
//! message matcher applies it to both sides.

use super::confusables::skeleton;

/// The characters that do not show and are dropped before comparing: the soft hyphen, the
/// combining grapheme joiner, the Mongolian free variation selectors, the zero-width space,
/// non-joiner and joiner, the word joiner, the variation selectors and the BOM. The same set the
/// extractor ignores inside a link (`check::extract`).
fn is_zero_width(c: char) -> bool {
    matches!(c,
        '\u{00AD}'
        | '\u{034F}'
        | '\u{180B}'..='\u{180F}'
        | '\u{200B}'..='\u{200D}'
        | '\u{2060}'
        | '\u{FE00}'..='\u{FE0F}'
        | '\u{FEFF}')
}

/// `s` folded for matching: lowercase, without the zero-width characters of
/// [`is_zero_width`], without the diacritics of the Latin letters of U+00C0–U+017F (`á` → `a`,
/// `ñ` → `n`, `ü` → `u`: the fixed table of [`skeleton`]), through [`skeleton`] (look-alikes of
/// other scripts and widths become their prototype) and lowercase again. Two names that fold the
/// same are the same name for the matcher. For comparing only, never for showing.
///
/// `s` is text in NFC (a letter followed by a combining accent is not folded). Linear in `s`, the
/// output bounded as [`skeleton`]'s; callers bound the input.
#[must_use]
pub fn fold_for_match(s: &str) -> String {
    let lower: String = s
        .chars()
        .filter(|&c| !is_zero_width(c))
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
