// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
//! The third judge of the link check: texts and QR codes with a disguised link, made outside the
//! engine (`scripts/disguised_links.py`, which says how each line is written). With the host of the
//! link listed the result is always «Peligro»; with nothing listed, a text that cuts its name is
//! never clean.

use std::thread;
use std::time::{Duration, Instant};

use korin_core::check::{CheckReport, Level, check_qr, check_text};
use korin_core::filter::MatchKind;

#[path = "support/check_oracle.rs"]
mod check_oracle;
use check_oracle::lists;

/// What fails in the text of `line`.
fn fault(line: &str) -> Option<String> {
    let [kind, cut, host, text] = line.split('\t').collect::<Vec<_>>()[..] else {
        panic!("not a line of disguised_links.py: {line}");
    };
    let text: String = serde_json::from_str(text).expect("a JSON string");
    let deadline = Instant::now() + Duration::from_secs(60);
    let limits = Default::default();
    let listed = lists([(host, MatchKind::Exact)]);
    let clean = lists([]);
    let qr = |lists| check_qr(lists, &text, deadline, &limits).expect("a QR content");
    let mut results: Vec<(&str, CheckReport, CheckReport)> = vec![("QR", qr(&listed), qr(&clean))];
    if kind == "text" {
        let pasted = |lists| check_text(lists, &text, deadline, &limits);
        results.push(("pasted", pasted(&listed), pasted(&clean)));
    }
    results.into_iter().find_map(|(way, listed, clean)| {
        let is_good = clean.complete() && matches!(clean.level, Level::NoMatch | Level::Empty);
        if listed.level != Level::Danger {
            let (level, complete) = (listed.level, listed.complete());
            Some(format!(
                "{way}, {host} listed: {level:?}, complete {complete}: {text:?}"
            ))
        } else if cut == "cut" && is_good {
            Some(format!(
                "{way}, {host} cut and nothing listed: {:?}, complete: {text:?}",
                clean.level
            ))
        } else {
            None
        }
    })
}

/// Reads the output of `scripts/disguised_links.py` from the file that `KORIN_GENERATED` names.
#[test]
#[ignore = "needs the output of scripts/disguised_links.py: run in release"]
fn no_generated_link_is_missed() {
    let path = std::env::var("KORIN_GENERATED").expect("KORIN_GENERATED names the file");
    let all = std::fs::read_to_string(path).expect("the file");
    let (head, rest) = all.split_once('\n').expect("a first line");
    let lines: Vec<&str> = rest.lines().collect();
    assert!(
        head.starts_with("# Unicode ") && !lines.is_empty(),
        "{head}"
    );
    let size = lines.len().div_ceil(4);
    let faults: Vec<String> = thread::scope(|scope| {
        let parts: Vec<_> = lines
            .chunks(size)
            .map(|part| scope.spawn(|| part.iter().filter_map(|l| fault(l)).collect::<Vec<_>>()))
            .collect();
        parts
            .into_iter()
            .flat_map(|part| part.join().expect("no panic"))
            .collect()
    });
    let shown: Vec<&str> = faults.iter().take(40).map(String::as_str).collect();
    assert!(
        faults.is_empty(),
        "{} of {} fail (made with: {head})\n{}",
        faults.len(),
        lines.len(),
        shown.join("\n")
    );
}
