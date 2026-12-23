// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
//! What a check could not tell. A doubt is noted where it is found, and nothing takes it back:
//! hiding a card, or merging two, changes only what is shown. A check is complete when no doubt
//! was ever noted.

use super::signals::IssueCode;

/// The issues of a whole check, in the order of its report (`docs/formats.md`, «Informe»).
const ORDER: [IssueCode; 6] = [
    IssueCode::TextTooLong,
    IssueCode::BareDomainsNotSearched,
    IssueCode::TooManyItems,
    IssueCode::TimeLimit,
    IssueCode::WifiPasswordHoldsAddress,
    IssueCode::Unparsable,
];

/// The doubts of one check, each once. There is no way to remove one.
#[derive(Debug, Default)]
pub(crate) struct Doubts {
    /// Of the whole check: always in the report's own issues.
    whole: Vec<IssueCode>,
    /// Of an item: in the report's own issues only when no card shows it.
    of_items: Vec<IssueCode>,
}

impl Doubts {
    /// Notes a doubt about the whole check.
    pub(crate) fn note(&mut self, issue: IssueCode) {
        if !self.whole.contains(&issue) {
            self.whole.push(issue);
        }
    }

    /// Notes the doubts about one item.
    pub(crate) fn note_item(&mut self, issues: &[IssueCode]) {
        for issue in issues {
            if !self.of_items.contains(issue) {
                self.of_items.push(*issue);
            }
        }
    }

    /// Notes every doubt of `other` too.
    pub(crate) fn add(&mut self, other: Doubts) {
        for issue in other.whole {
            self.note(issue);
        }
        self.note_item(&other.of_items);
    }

    /// `issue` was noted about the whole check.
    pub(crate) fn has(&self, issue: IssueCode) -> bool {
        self.whole.contains(&issue)
    }

    /// No doubt was noted.
    pub(crate) fn is_empty(&self) -> bool {
        self.whole.is_empty() && self.of_items.is_empty()
    }

    /// The report's own issues, when its cards show `shown`: first the ones of the whole check, in
    /// one order whatever noted them first, then the ones of the items.
    pub(crate) fn issues(&self, shown: &[IssueCode]) -> Vec<IssueCode> {
        let mut out = self.whole.clone();
        out.sort_by_key(|issue| ORDER.iter().position(|i| i == issue).unwrap_or(ORDER.len()));
        let hidden = self.of_items.iter().filter(|i| !shown.contains(i));
        for issue in hidden {
            if !out.contains(issue) {
                out.push(*issue);
            }
        }
        out
    }
}
