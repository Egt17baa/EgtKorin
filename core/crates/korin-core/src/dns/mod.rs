// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
//! DNS packet handling.

pub mod engine;
pub mod packet;
pub mod response;

pub use engine::{AllowEntry, Category, Decision, DnsEngine, HandleResult, Outcome, Upstream};
pub use packet::{DnsQuery, IpAddrPair, ReplyCtx, parse_query};
pub use response::{
    BlockMode, block_response, ipv4_checksum, servfail_ctx, servfail_response, udp_checksum,
    wrap_upstream, wrap_upstream_ctx,
};
