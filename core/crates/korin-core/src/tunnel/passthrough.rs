// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
//! Fallback pass-through: forwards every DNS query to the resolver without filtering.
//!
//! Used when the filter thread keeps failing while the system blocks connections without VPN:
//! the tunnel must stay up and answer, or the device has no DNS at all. It is independent of the
//! failed filter: its own thread, descriptors, forwarder and (always empty) event queue, and no
//! `DnsEngine`. It shares the loop driver and the forwarder code with the filter, which are
//! covered by the same tests, property tests and fuzzing.

use std::net::SocketAddr;
use std::os::fd::OwnedFd;

use super::config::validate_upstream;
use super::loop_::{FilterHandle, Handler, spawn};
use super::upstream::Forwarder;
use super::{Action, EnabledCategories, Tuning, TunnelError, classify};
use crate::dns::DnsEngine;
use crate::tunnel::FilterConfig;

/// Categories are irrelevant without an engine; any value would do.
const NONE: EnabledCategories = EnabledCategories {
    ads: false,
    trackers: false,
    phishing: false,
    malware: false,
};

struct Passthrough;

impl Handler for Passthrough {
    fn on_packet(&mut self, packet: &[u8], fwd: &mut Forwarder, out: &mut Vec<Vec<u8>>) {
        match classify(None, &NONE, packet) {
            Action::Forward(q) => fwd.forward(&q, std::time::Instant::now(), out),
            // `classify` without an engine never replies by itself.
            Action::Reply { .. } | Action::Drop => {}
        }
    }

    /// Ignored, and handed back so the caller frees it (never dropped on the loop thread).
    fn apply(
        &mut self,
        update: (DnsEngine, FilterConfig),
        _fwd: &mut Forwarder,
        _out: &mut Vec<Vec<u8>>,
    ) -> Option<(DnsEngine, FilterConfig)> {
        Some(update)
    }
}

/// Starts the pass-through thread on `tun` (ownership passes to the thread). `upstream` follows
/// the same rules as [`FilterConfig::upstream`]. The handle reports no events and ignores a
/// valid [`FilterHandle::update`].
pub fn spawn_passthrough(
    tun: OwnedFd,
    upstream: Vec<SocketAddr>,
) -> Result<FilterHandle, TunnelError> {
    spawn_passthrough_with(tun, upstream, Tuning::default())
}

/// [`spawn_passthrough`] with test limits (`test-tuning` feature only).
#[cfg(feature = "test-tuning")]
pub fn spawn_passthrough_tuned(
    tun: OwnedFd,
    upstream: Vec<SocketAddr>,
    tuning: Tuning,
) -> Result<FilterHandle, TunnelError> {
    spawn_passthrough_with(tun, upstream, tuning)
}

fn spawn_passthrough_with(
    tun: OwnedFd,
    upstream: Vec<SocketAddr>,
    tuning: Tuning,
) -> Result<FilterHandle, TunnelError> {
    validate_upstream(&upstream, tuning.any_upstream_port)?;
    spawn(tun, &upstream, tuning, |_| Passthrough)
}
