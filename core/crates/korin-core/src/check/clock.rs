// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
//! The deadline of one check, shared by everything that reads its text: the search for links, the
//! gate and the lookups.

use std::time::Instant;

/// Steps between two looks at the clock. A short text is read whole even past the deadline, so its
/// links are shown as not checked, and so are the ones of every value of a short QR code.
const STEPS: u32 = 256;

/// When a check must end, and whether that time has passed. Once it has, it stays so.
#[derive(Debug)]
pub(crate) struct Clock {
    deadline: Option<Instant>,
    steps: u32,
    late: bool,
    /// A loop was told to stop: every other one must too.
    stopped: bool,
}

impl Clock {
    pub(crate) fn until(deadline: Instant) -> Clock {
        Clock {
            deadline: Some(deadline),
            ..Clock::endless()
        }
    }

    /// With no deadline, for a text that is short or read outside a check.
    pub(crate) fn endless() -> Clock {
        Clock {
            deadline: None,
            steps: 0,
            late: false,
            stopped: false,
        }
    }

    /// Looks at the clock: the time has passed.
    pub(crate) fn is_late(&mut self) -> bool {
        self.late = self.late || self.deadline.is_some_and(|end| Instant::now() >= end);
        self.late
    }

    /// One more step of a loop, which must stop if it says `true`: the clock is looked at once
    /// every [`STEPS`].
    pub(crate) fn step(&mut self) -> bool {
        self.steps = (self.steps + 1) % STEPS;
        self.stopped = self.stopped || (self.steps == 0 && self.is_late());
        self.stopped
    }
}
