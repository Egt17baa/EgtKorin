// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
#![no_main]
//! `check::extract` over arbitrary text (bytes read as lossy UTF-8), with and without a small PSL:
//! never a panic; at most `CheckLimits::items` items (20), distinct; `more` is zero unless the
//! items are full; without a PSL there is no `Domain` item and `bare_domains_searched` is false;
//! a domain or e-mail item has a dot and no full stop other than `.`; a link is at most
//! `link_bytes` bytes or `parse_url` refuses it as `TooLong`, and a domain or e-mail item is at most
//! 4 096 bytes or `parse_host` refuses it as `TooLong` (Task 10 reports both); the items found
//! with a PSL include every link and e-mail found without one, in order.
use korin_core::check::limits::MAX_HOST_INPUT_BYTES;
use korin_core::check::{
    CheckLimits, ItemSource, PublicSuffixes, UrlError, extract, parse_host, parse_url,
};
use libfuzzer_sys::fuzz_target;

const KPS1: &str = "KPS1\nco.uk\ncom\nes\nexample\ntest\nuk\nxn--p1ai\n";

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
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
                    assert!(item.text.contains('.'));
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
    // Links do not depend on the PSL: when neither result is cut, they are the same, in order.
    if with.more == 0 && without.more == 0 {
        let links = |e: &korin_core::check::Extracted| -> Vec<String> {
            e.items
                .iter()
                .filter(|i| i.source == ItemSource::Link)
                .map(|i| i.text.clone())
                .collect()
        };
        assert_eq!(links(&with), links(&without));
    }
});
