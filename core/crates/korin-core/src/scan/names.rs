// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
//! The rule on a file's own name (spec 5b §5.3, N20): a misleading double
//! extension (`factura.pdf.apk`), or a direction control that makes a name
//! show differently from what it is (`factura\u{202E}fdp.apk` shows as
//! `factura.apk.pdf`). The analyzer applies the same two rules to the names
//! of the entries of an archive (`scan::file`).

use super::rules::has_double_extension;

/// Bytes of a name the rule reads: the first 255, cut on a char boundary.
pub const MAX_NAME_BYTES: usize = 255;

/// What the name rule found in a name.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NameFindings {
    /// A document extension followed by an executable one.
    pub double_extension: bool,
    /// A direction control: U+202A–U+202E or U+2066–U+2069.
    pub direction_controls: bool,
}

/// The name rule on the first [`MAX_NAME_BYTES`] bytes of `name` (cut back
/// to a char boundary). Never panics.
pub fn name_findings(name: &str) -> NameFindings {
    let mut end = name.len().min(MAX_NAME_BYTES);
    while !name.is_char_boundary(end) {
        end -= 1;
    }
    let name = &name[..end];
    NameFindings {
        double_extension: has_double_extension(name),
        direction_controls: has_direction_controls(name),
    }
}

/// Whether `s` holds a direction control (embedding, override or isolate:
/// U+202A–U+202E, U+2066–U+2069).
pub(crate) fn has_direction_controls(s: &str) -> bool {
    s.chars()
        .any(|c| matches!(c, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'))
}
