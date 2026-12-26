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
    // One step and not a chain of adapters: the loops that match a name run it for each DNS question,
    // and the compiler did not always put the chain inside them.
    let mut next = Some((name, labels));
    std::iter::from_fn(move || {
        let now = next.take();
        next = now.and_then(|(name, labels)| {
            let (_, parent) = name.split_once('.')?;
            Some((parent, labels - 1)).filter(|&(_, labels)| labels >= 2)
        });
        now
    })
}

#[cfg(test)]
mod tests {
    use super::name_and_parents;

    /// The same as a chain of adapters: the reference.
    fn by_chain(name: &str) -> impl Iterator<Item = (&str, usize)> {
        let labels = name.bytes().filter(|&b| b == b'.').count() + 1;
        let parents = name
            .match_indices('.')
            .zip(1..)
            .filter_map(move |((dot, _), k)| Some((name.get(dot + 1..)?, labels - k)))
            .take_while(|&(_, n)| n >= 2);
        std::iter::once((name, labels)).chain(parents)
    }

    fn assert_same(name: &str) {
        let mut steps = name_and_parents(name);
        let found: Vec<_> = steps.by_ref().collect();
        assert_eq!(found, by_chain(name).collect::<Vec<_>>(), "{name:?}");
        assert_eq!((steps.next(), steps.next()), (None, None), "{name:?}");
    }

    #[test]
    fn name_and_parents_gives_what_the_chain_gave() {
        assert_eq!(
            name_and_parents("a.b.example.com").collect::<Vec<_>>(),
            [
                ("a.b.example.com", 4),
                ("b.example.com", 3),
                ("example.com", 2)
            ]
        );
        let mut texts = vec![String::new()];
        let mut seen = 0;
        for len in 0..=9 {
            for text in &texts {
                assert_same(text);
                seen += 1;
            }
            if len < 9 {
                texts = texts
                    .iter()
                    .flat_map(|text| ['a', '.', 'é'].map(|c| format!("{text}{c}")))
                    .collect();
            }
        }
        assert_eq!(seen, 29_524);
        for label in ["a", "xn--a", &"b".repeat(63)] {
            for labels in 0..=128 {
                assert_same(&vec![label; labels].join("."));
            }
        }
    }
}
