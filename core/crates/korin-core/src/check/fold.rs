// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
//! The folding that compares a brand name with the words of a message (Task 10b, «`fold_for_match`»):
//! the reader compares the names of `marcas.json` with it ([`crate::check::parse_brands`]), and the
//! message matcher applies it to both sides.

use super::confusables::skeleton;

/// The characters that do not show: the soft hyphen, the combining grapheme joiner, the Mongolian
/// free variation selectors, the zero-width space, non-joiner and joiner, the word joiner, the
/// variation selectors and the BOM: the common ones among the code points UTS-46 **ignores** (the
/// extractor reads the rest, such as U+2064, as [`crate::check::parse_host`] does). It ignores
/// them inside a link (`check::extract`), so that one inside a name does not hide the name a
/// browser opens; the message matcher skips them too, through [`is_invisible_in_text`].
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

/// What the message matcher skips (director §106.1): [`is_zero_width`], the bidirectional
/// controls U+200E, U+200F, U+061C, U+202A–U+202E and U+2066–U+2069, and the other
/// default-ignorable code points no text view draws (review I-1 of Task 10b commit 3): the
/// invisible operators U+2061–U+2064, the deprecated format characters U+206A–U+206F, the tags
/// U+E0000–U+E0FFF (with the variation selectors supplement), the shorthand format controls
/// U+1BCA0–U+1BCA3, the Khmer inherent vowels U+17B4–U+17B5 and the musical format controls
/// U+1D173–U+1D17A. The extractor ignores those
/// UTS-46 ignores and still ends a host at the others (UTS-46 disallows the controls: a name no
/// browser opens is not checked as if it were another); only the words of a message,
/// [`fold_for_match`] and the trim of the sender line skip them.
pub(crate) fn is_invisible_in_text(c: char) -> bool {
    is_zero_width(c)
        || matches!(c,
            '\u{200E}'
            | '\u{200F}'
            | '\u{061C}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
            | '\u{2061}'..='\u{2064}'
            | '\u{206A}'..='\u{206F}'
            | '\u{17B4}'..='\u{17B5}'
            | '\u{1BCA0}'..='\u{1BCA3}'
            | '\u{1D173}'..='\u{1D17A}'
            | '\u{E0000}'..='\u{E0FFF}')
}

/// The hangul fillers U+115F, U+1160, U+3164 and U+FFA0: letters that show as blank. They separate
/// words like a space (the message's words end at one, and [`fold_for_match`] reads one as a
/// space), so «paquete<U+3164>retenido» is two words, never one that matches nothing; one inside
/// a word splits it (a limit for list R).
pub(crate) fn is_hangul_filler(c: char) -> bool {
    matches!(c, '\u{115F}' | '\u{1160}' | '\u{3164}' | '\u{FFA0}')
}

/// A combining diacritical mark of U+0300–U+036F: the accents of text written decomposed (`a`
/// followed by U+0301). [`fold_for_match`] drops them, and the message's words run across them.
pub(crate) fn is_combining_accent(c: char) -> bool {
    matches!(c, '\u{0300}'..='\u{036F}')
}

/// `s` folded for matching: lowercase, without the invisible characters of
/// [`is_invisible_in_text`] (a hangul filler of [`is_hangul_filler`] read as a space) and the combining accents of [`is_combining_accent`], without the
/// diacritics of the Latin letters of U+00C0–U+017F (`á` → `a`,
/// `ñ` → `n`, `ü` → `u`: the fixed table of [`skeleton`]), through [`skeleton`] (look-alikes of
/// other scripts and widths become their prototype) and lowercase again. Two names that fold the
/// same are the same name for the matcher. For comparing only, never for showing.
///
/// Linear in `s`, the output bounded as [`skeleton`]'s; callers bound the input.
#[must_use]
pub fn fold_for_match(s: &str) -> String {
    let lower: String = s
        .chars()
        .filter(|&c| !is_invisible_in_text(c) && !is_combining_accent(c))
        .map(|c| if is_hangul_filler(c) { ' ' } else { c })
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
            "Paque\u{200E}tix\u{2069}",
            "\u{202E}Paque\u{61C}tix",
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
