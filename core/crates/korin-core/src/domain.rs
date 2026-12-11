// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
//! Domain name normalisation and label iteration.

/// Normalises a domain: ASCII lowercase, single trailing dot removed.
/// Returns `None` if empty, longer than 253 bytes, has an empty or >63-byte
/// label, or contains characters outside `[a-z0-9-_.]`.
pub fn normalize(raw: &str) -> Option<String> {
    let lower = raw.to_ascii_lowercase();
    let d = lower.strip_suffix('.').unwrap_or(&lower);
    if d.is_empty() || d.len() > 253 {
        return None;
    }
    let ok_chars = d
        .bytes()
        .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.'));
    if !ok_chars || d.split('.').any(|l| l.is_empty() || l.len() > 63) {
        return None;
    }
    Some(d.to_string())
}

/// Yields `name` itself, then each proper parent with at least two labels, most specific first,
/// each with its label count. For `a.b.example.com`: `(a.b.example.com, 4)`, `(b.example.com, 3)`,
/// `(example.com, 2)`. `name` should be normalised (see [`normalize`]).
pub fn name_and_parents(name: &str) -> impl Iterator<Item = (&str, usize)> {
    let labels = name.bytes().filter(|&b| b == b'.').count() + 1;
    let parents = name
        .match_indices('.')
        .zip(1..)
        .filter_map(move |((dot, _), k)| Some((name.get(dot + 1..)?, labels - k)))
        .take_while(|&(_, n)| n >= 2);
    std::iter::once((name, labels)).chain(parents)
}
