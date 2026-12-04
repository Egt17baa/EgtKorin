// SPDX-License-Identifier: Apache-2.0
//! DNS packet handling.

pub mod packet;

pub use packet::{DnsQuery, IpAddrPair, parse_query};
