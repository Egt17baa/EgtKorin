// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
#![no_main]
//! `check::clean_url` over every link `check::parse_url` accepts from arbitrary text (bytes read as
//! lossy UTF-8): never a panic; only an `http` or `https` link with a host is cleaned, and without a
//! parameter list it is never `Cleaned`. A `Cleaned` link parses again to the same scheme, host
//! (`host.ascii` and all), port and userinfo, as written (nothing a browser would trim), is shorter
//! than the link given, keeps everything before the query byte for byte, names at least one
//! removed segment that was in the query, and has nothing more to clean.
use korin_core::check::{
    CheckLimits, CleanOutcome, Scheme, clean_url, parse_tracking_params, parse_url,
};
use libfuzzer_sys::fuzz_target;

const PARAMS: &str = "utm_*\nfbclid\ngclid\nmc_*\n_hs*\nref\n";

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    let limits = CheckLimits::default();
    let params = parse_tracking_params(PARAMS).expect("the fuzz parameter list loads");
    let Ok(url) = parse_url(&text, &limits) else {
        return;
    };
    let applicable = matches!(url.scheme, Scheme::Http | Scheme::Https) && url.host.is_some();
    let without = clean_url(&url, None, &limits);
    assert_eq!(
        without,
        if applicable {
            CleanOutcome::NotCleaned
        } else {
            CleanOutcome::NotApplicable
        }
    );
    match clean_url(&url, Some(&params), &limits) {
        CleanOutcome::Cleaned { url: out, removed } => {
            assert!(applicable);
            assert!(out.len() < url.input.len());
            let again = parse_url(&out, &limits).expect("a cleaned link parses");
            assert_eq!(again.input, out);
            assert_eq!(again.scheme, url.scheme);
            assert_eq!(
                again.host.as_ref().map(|h| &h.ascii),
                url.host.as_ref().map(|h| &h.ascii)
            );
            assert_eq!(again.host, url.host);
            assert_eq!(again.port, url.port);
            assert_eq!(again.userinfo, url.userinfo);
            let range = url.query.clone().expect("a cleaned link had a query");
            let query = &url.input[range.clone()];
            let before = &url.input[..range.start - 1];
            assert!(out.starts_with(before));
            assert!(out.ends_with(&url.input[range.end..]));
            assert!(!removed.is_empty());
            assert!(
                removed
                    .iter()
                    .all(|name| !name.is_empty() && query.contains(name.as_str()))
            );
            assert_eq!(
                clean_url(&again, Some(&params), &limits),
                CleanOutcome::Unchanged
            );
        }
        CleanOutcome::Unchanged | CleanOutcome::NotCleaned => assert!(applicable),
        CleanOutcome::NotApplicable => assert!(!applicable),
    }
});
