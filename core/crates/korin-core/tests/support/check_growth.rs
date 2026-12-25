// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
//! Says whether the work of a check grows as its text does, on a machine that may have a lot to do.

use std::time::{Duration, Instant};

/// How many times a long text has the bytes of a short one.
pub const TIMES: u32 = 8;

/// The long text takes less than this many times as long as the short one. In proportion it is [`TIMES`], and with
/// the square of the size it is `TIMES * TIMES`.
const LIMIT: u32 = 24;

const ROUNDS: usize = 10;

/// Panics if `check` of a text of `size` bytes takes too long beside one of an eighth of it. `text` writes them.
///
/// Each round takes the short one as many times as it fits in the long one, so both run for about as long and what
/// else the machine does is the same for both. One round within the limit is enough: a cost that grows with the
/// square is far from it in all of them.
pub fn assert_grows_as_the_text(
    what: &str,
    size: usize,
    text: impl Fn(usize) -> String,
    check: impl Fn(&str),
) {
    let (short, long) = (text(size / TIMES as usize), text(size));
    let time = |text: &str, times: u32| {
        let begun = Instant::now();
        (0..times).for_each(|_| check(text));
        begun.elapsed()
    };
    let mut rounds: Vec<(Duration, Duration)> = Vec::new();
    while rounds.len() < ROUNDS {
        let (all_short, one_long) = (time(&short, TIMES), time(&long, 1));
        if one_long < all_short / TIMES * LIMIT {
            return;
        }
        rounds.push((all_short, one_long));
    }
    panic!("{what:?}: {TIMES} short ones, then a long one: {rounds:?}");
}
