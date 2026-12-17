// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
//! The rule on a file's own name (spec 5b §5.3, N20): a misleading double
//! extension (`factura.pdf.apk`), or a direction control that makes a name
//! show differently from what it is (`factura\u{202E}fdp.apk` shows as
//! `factura.apk.pdf`). The analyzer applies the same two rules to the names
//! of the entries of an archive (`scan::file`).

use super::rules::has_double_extension;

/// Bytes of a name the rule reads whole: what the 4096 UTF-16 units the
/// app sends take at most in UTF-8, 3 bytes each (audit F3, review I3).
pub const MAX_NAME_BYTES: usize = 3 * 4096;
/// Bytes at the end of a longer name that are also read: where its
/// extensions are.
pub const TAIL_NAME_BYTES: usize = 255;

/// What the name rule found in a name.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NameFindings {
    /// A document extension followed by an executable one.
    pub double_extension: bool,
    /// A direction control: U+202A–U+202E or U+2066–U+2069.
    pub direction_controls: bool,
    /// The name is longer than [`MAX_NAME_BYTES`]: only its first
    /// [`MAX_NAME_BYTES`] and last [`TAIL_NAME_BYTES`] bytes were read, so
    /// the result is not complete (never a "no finding" for the whole name).
    pub unread: bool,
}

/// The name rule on `name`: on the whole of it up to [`MAX_NAME_BYTES`];
/// past that, on its head and on its last [`TAIL_NAME_BYTES`] bytes (cut on
/// char boundaries), with [`NameFindings::unread`] set. Never panics.
pub fn name_findings(name: &str) -> NameFindings {
    if name.len() <= MAX_NAME_BYTES {
        return NameFindings {
            double_extension: has_double_extension(name),
            direction_controls: has_direction_controls(name),
            unread: false,
        };
    }
    let mut end = MAX_NAME_BYTES;
    while !name.is_char_boundary(end) {
        end -= 1;
    }
    let head = &name[..end];
    let mut start = name.len() - TAIL_NAME_BYTES;
    while !name.is_char_boundary(start) {
        start += 1;
    }
    let tail = &name[start..];
    NameFindings {
        double_extension: has_double_extension(tail),
        direction_controls: has_direction_controls(head) || has_direction_controls(tail),
        unread: true,
    }
}

/// Whether `s` holds a direction control (embedding, override or isolate:
/// U+202A–U+202E, U+2066–U+2069).
pub(crate) fn has_direction_controls(s: &str) -> bool {
    s.chars()
        .any(|c| matches!(c, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'))
}
