// SPDX-License-Identifier: Apache-2.0
//! DNS packet handling.

pub mod engine;
pub mod packet;
pub mod response;

pub use engine::{Category, Decision, DnsEngine, HandleResult, Outcome, Upstream};
pub use packet::{DnsQuery, IpAddrPair, ReplyCtx, parse_query};
pub use response::{
    BlockMode, block_response, ipv4_checksum, servfail_ctx, servfail_response, udp_checksum,
    wrap_upstream, wrap_upstream_ctx,
};
