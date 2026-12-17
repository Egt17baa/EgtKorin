// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
//! Block events and their bounded queue. Platform-neutral.

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::dns::Category;

/// One blocked query, as reported to the app.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockEvent {
    /// Wall-clock time of the block, milliseconds since the Unix epoch.
    pub unix_ms: i64,
    /// Normalised query name.
    pub domain: String,
    pub category: Category,
    /// The client's address and port (the app attributes the query to an app from it).
    pub src: SocketAddr,
    /// The virtual DNS address the query was sent to.
    pub dst: SocketAddr,
}

/// Malware and phishing: the blocks the app alerts on.
fn is_danger(c: Category) -> bool {
    matches!(c, Category::Malware | Category::Phishing)
}

/// Milliseconds since the Unix epoch; 0 if the clock is before it.
pub(crate) fn now_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

/// FIFO of at most `capacity` events. Pushing into a full queue drops one event and counts it:
/// the oldest ads or trackers event, so a flood of those never evicts a malware or phishing event
/// before the app reads it (review-andc M2); with none queued, a new ads or trackers event is the
/// one dropped, and a new danger event drops the oldest danger event.
#[derive(Debug)]
pub(crate) struct EventQueue {
    events: VecDeque<BlockEvent>,
    capacity: usize,
    dropped: u64,
}

impl EventQueue {
    pub(crate) fn new(capacity: usize) -> EventQueue {
        EventQueue {
            // Allocated on demand: most filters never hold the whole capacity.
            events: VecDeque::new(),
            capacity: capacity.max(1),
            dropped: 0,
        }
    }

    pub(crate) fn push(&mut self, e: BlockEvent) {
        if self.events.len() >= self.capacity {
            self.dropped = self.dropped.saturating_add(1);
            match self.events.iter().position(|q| !is_danger(q.category)) {
                Some(i) => {
                    self.events.remove(i);
                }
                None if !is_danger(e.category) => return,
                None => {
                    self.events.pop_front();
                }
            }
        }
        self.events.push_back(e);
    }

    /// Takes up to `max` events, oldest first, and the number dropped since the last drain.
    pub(crate) fn drain(&mut self, max: usize) -> (Vec<BlockEvent>, u64) {
        let n = max.min(self.events.len());
        let events = self.events.drain(..n).collect();
        (events, std::mem::take(&mut self.dropped))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(i: u16) -> BlockEvent {
        BlockEvent {
            unix_ms: i64::from(i),
            domain: format!("d{i}"),
            category: Category::Ads,
            src: SocketAddr::from(([10, 0, 0, 2], i)),
            dst: SocketAddr::from(([10, 0, 0, 1], 53)),
        }
    }

    #[test]
    fn full_queue_drops_oldest_and_counts() {
        let mut q = EventQueue::new(3);
        for i in 0..5 {
            q.push(ev(i));
        }
        let (e, dropped) = q.drain(2);
        assert_eq!(dropped, 2);
        assert_eq!(e, vec![ev(2), ev(3)]);
        assert_eq!(q.drain(10), (vec![ev(4)], 0));
    }

    fn danger(i: u16, category: Category) -> BlockEvent {
        BlockEvent { category, ..ev(i) }
    }

    /// review-andc M2: an ads or trackers flood never evicts a malware or
    /// phishing event: the oldest ads/trackers event goes first, and a new
    /// ads/trackers event is the one dropped when the queue holds only
    /// danger events. Order is kept; every drop is counted.
    #[test]
    fn flood_never_evicts_danger_events() {
        let mut q = EventQueue::new(3);
        q.push(danger(0, Category::Malware));
        q.push(ev(1));
        q.push(danger(2, Category::Phishing));
        for i in 3..100 {
            q.push(ev(i));
        }
        let (e, dropped) = q.drain(10);
        assert_eq!(
            e,
            vec![
                danger(0, Category::Malware),
                danger(2, Category::Phishing),
                ev(99)
            ]
        );
        assert_eq!(dropped, 97);
        // Full of danger events: a new ads event is dropped, not them.
        for i in 0..3 {
            q.push(danger(i, Category::Malware));
        }
        q.push(ev(9));
        q.push(danger(3, Category::Phishing));
        let (e, dropped) = q.drain(10);
        assert_eq!(
            e,
            vec![
                danger(1, Category::Malware),
                danger(2, Category::Malware),
                danger(3, Category::Phishing)
            ]
        );
        assert_eq!(dropped, 2);
    }

    #[test]
    fn zero_capacity_keeps_one() {
        let mut q = EventQueue::new(0);
        q.push(ev(1));
        q.push(ev(2));
        assert_eq!(q.drain(usize::MAX), (vec![ev(2)], 1));
    }
}
