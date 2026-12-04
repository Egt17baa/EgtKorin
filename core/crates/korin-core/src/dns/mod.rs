// SPDX-License-Identifier: Apache-2.0
//! DNS packet handling.

pub mod packet;
pub mod response;

pub use packet::{DnsQuery, IpAddrPair, parse_query};
pub use response::{
    BlockMode, block_response, ipv4_checksum, servfail_response, udp_checksum, wrap_upstream,
};
