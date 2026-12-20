// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
//! The level aggregator (spec 5c §7): the analyzers only return signals and problems; this alone
//! decides the level.
//!
//! **Invariant.** A problem (a missing list, a link that could not be read, the time limit…)
//! without a signal is [`Level::Unchecked`], never [`Level::NoMatch`]: nothing unknown,
//! incomplete or unverifiable becomes a positive safety result.

use super::signals::{IssueCode, Severity, Signal};

/// The level of a link, a domain or a whole check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Level {
    /// «Peligro»: a danger list matched.
    Danger,
    /// «Precaución»: a sign of deceit, never «it is phishing».
    Caution,
    /// «Sin coincidencias»: checked in full, nothing found. Never «safe».
    NoMatch,
    /// «No se pudo comprobar del todo»: a problem, and no signal.
    Unchecked,
    /// «No hay enlaces que comprobar»: nothing to check.
    Empty,
}

impl Level {
    /// The level's code in the report (`docs/formats.md`, «Comprobador: señales y niveles»).
    #[must_use]
    pub fn code(self) -> &'static str {
        match self {
            Level::Danger => "danger",
            Level::Caution => "caution",
            Level::NoMatch => "nomatch",
            Level::Unchecked => "unchecked",
            Level::Empty => "empty",
        }
    }
}

/// The level of `items` checked items with these `signals` and `issues`, first rule that applies:
/// any [`Severity::Danger`] signal is [`Level::Danger`]; any [`Severity::Caution`] signal is
/// [`Level::Caution`]; any issue is [`Level::Unchecked`]; no item is [`Level::Empty`]; else
/// [`Level::NoMatch`].
#[must_use]
pub fn level_of(signals: &[Signal], issues: &[IssueCode], items: usize) -> Level {
    let has = |severity| signals.iter().any(|s| s.code.severity() == severity);
    if has(Severity::Danger) {
        Level::Danger
    } else if has(Severity::Caution) {
        Level::Caution
    } else if !issues.is_empty() {
        Level::Unchecked
    } else if items == 0 {
        Level::Empty
    } else {
        Level::NoMatch
    }
}
