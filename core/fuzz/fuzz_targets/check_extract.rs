// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
#![no_main]
//! `check::extract` over arbitrary text (bytes read as lossy UTF-8), with and without a small PSL:
//! never a panic; at most `CheckLimits::items` items (20), distinct; `more` is zero unless the
//! items are full; without a PSL there is no `Domain` item and `bare_domains_searched` is false;
//! a domain or e-mail item has a dot (or an escape, or a character past ASCII, that may be one) and
//! no full stop other than `.`; a link is at most `link_bytes` bytes or `parse_url` refuses it as `TooLong`, and a domain or e-mail item is at most
//! 4 096 bytes or `parse_host` refuses it as `TooLong` (Task 10 reports both); the items found
//! with a PSL include every link found without one (a PSL only adds links).
//!
//! Nothing found in one part of a text hides what is in another (the false clean of review R4-1):
//! the text is split in two at a point the input chooses, and joined again by a space and by a
//! line break. A space ends every reading of a link, so the joined text keeps every item of both
//! parts. A line break does not end a host part read on to its last `@`, so that item of the
//! first part may change, but every item of the second part is still there.
//!
//! And the oracle of `check_oracle`, shared with the sweep `check_run_oracle.rs`: about a name
//! made from the input, bad news comes from any reading and good news only from the whole.
use korin_core::check::limits::MAX_HOST_INPUT_BYTES;
use korin_core::check::{
    CheckLimits, ItemSource, PublicSuffixes, UrlError, extract, parse_host, parse_url,
};
use libfuzzer_sys::fuzz_target;

#[path = "../../crates/korin-core/tests/support/check_oracle.rs"]
mod check_oracle;

const KPS1: &str = "KPS1\nco.uk\ncom\nes\nexample\ntest\nuk\nxn--p1ai\n";

/// A name of these characters alone needs no reading.
fn is_plain(c: char) -> bool {
    c.is_ascii() && c != '%'
}

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    check_oracle::assert_agrees(&text);
    let limits = CheckLimits::default();
    let psl = PublicSuffixes::from_kps1(KPS1.as_bytes()).expect("the fuzz KPS1 loads");
    let with = extract(&text, Some(&psl), &limits);
    let without = extract(&text, None, &limits);
    assert!(with.bare_domains_searched);
    assert!(!without.bare_domains_searched);
    for got in [&with, &without] {
        assert!(got.items.len() <= limits.items);
        assert!(got.more == 0 || got.items.len() == limits.items);
        for (i, item) in got.items.iter().enumerate() {
            assert!(!item.text.is_empty());
            assert!(got.items[..i].iter().all(|o| o.text != item.text));
            match item.source {
                ItemSource::Link => {
                    if item.text.len() > limits.link_bytes {
                        assert_eq!(
                            parse_url(&item.text, &limits).err(),
                            Some(UrlError::TooLong)
                        );
                    }
                }
                ItemSource::Domain | ItemSource::Email => {
                    // A dot written as an escape, or a character with one, counts too.
                    assert!(item.text.contains('.') || !item.text.chars().all(is_plain));
                    assert!(!item.text.contains(['\u{3002}', '\u{FF0E}', '\u{FF61}']));
                    assert!(!item.text.starts_with('.') && !item.text.ends_with('.'));
                    if item.text.len() > MAX_HOST_INPUT_BYTES {
                        assert_eq!(parse_host(&item.text).err(), Some(UrlError::TooLong));
                    }
                }
            }
        }
    }
    assert!(without.items.iter().all(|i| i.source != ItemSource::Domain));
    // A PSL only adds links (the reading of a host without a glued last word): when neither result
    // is cut, every link found without one is found with one. (Not in the same order: an added
    // link can come before the same link written out later in the text.)
    if with.more == 0 && without.more == 0 {
        for link in without
            .items
            .iter()
            .filter(|i| i.source == ItemSource::Link)
        {
            assert!(
                with.items.contains(link),
                "{link:?} is found without a PSL but not with one"
            );
        }
    }
    // Split at a character boundary chosen by the first byte.
    let cut = text.len() * usize::from(data.first().copied().unwrap_or(0)) / 256;
    let cut = (0..=cut)
        .rev()
        .find(|&k| text.is_char_boundary(k))
        .unwrap_or(0);
    let (first, second) = text.split_at(cut);
    for psl in [Some(&psl), None] {
        let of_first = extract(first, psl, &limits);
        let of_second = extract(second, psl, &limits);
        for (joint, parts) in [(" ", vec![&of_first, &of_second]), ("\n", vec![&of_second])] {
            let joined = extract(&format!("{first}{joint}{second}"), psl, &limits);
            if joined.more > 0 {
                continue;
            }
            for item in parts.iter().flat_map(|part| &part.items) {
                assert!(
                    joined.items.iter().any(|j| j.text == item.text),
                    "{item:?} of a part is lost when the parts are joined by {joint:?}"
                );
            }
        }
    }
});
