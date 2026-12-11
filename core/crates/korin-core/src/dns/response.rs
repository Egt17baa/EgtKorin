// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
//! Builders for IP+UDP DNS replies written back into the TUN device.

use super::packet::{DnsQuery, Header, IpAddrPair, ReplyCtx};

const DNS_HEADER: usize = 12;
const UDP_HEADER: usize = 8;
const IPV4_HEADER: usize = 20;
const IPV6_HEADER: usize = 40;
const RCODE_SERVFAIL: u8 = 2;
const RCODE_NXDOMAIN: u8 = 3;
const RCODE_REFUSED: u8 = 5;
const TYPE_A: u16 = 1;
const TYPE_AAAA: u16 = 28;
const ANSWER_TTL: u32 = 300;

/// How blocked names are answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockMode {
    /// A/AAAA answered with the unspecified address; other types get NOERROR.
    NullIp,
    /// RCODE 3 (NXDOMAIN) with no answers.
    NxDomain,
}

fn sum_words(data: &[u8], mut sum: u64) -> u64 {
    let (words, rest) = data.as_chunks::<2>();
    for word in words {
        sum += u64::from(u16::from_be_bytes(*word));
    }
    if let [last] = rest {
        sum += u64::from(*last) << 8;
    }
    sum
}

fn fold(mut sum: u64) -> u16 {
    while sum > 0xFFFF {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

/// One's-complement checksum over `header` as given (odd length is padded
/// with a zero byte). A header with a filled-in checksum verifies to 0.
pub fn ipv4_checksum(header: &[u8]) -> u16 {
    fold(sum_words(header, 0))
}

/// One's-complement checksum over the UDP pseudo-header (`src`, `dst`, protocol 17, length) plus
/// `udp`. The IPv4 and IPv6 pseudo-headers sum to the same expression.
fn pseudo_checksum(src: &[u8], dst: &[u8], udp: &[u8]) -> u16 {
    let len = udp.len() as u64;
    let s = sum_words(dst, sum_words(src, 0)) + 17 + (len & 0xFFFF) + (len >> 16);
    fold(sum_words(udp, s))
}

/// UDP checksum: pseudo-header for `ip` plus `udp` as given (checksum field
/// included). Over a finished packet this yields 0.
pub fn udp_checksum(ip: &IpAddrPair, udp: &[u8]) -> u16 {
    match ip {
        IpAddrPair::V4 { src, dst } => pseudo_checksum(src, dst, udp),
        IpAddrPair::V6 { src, dst } => pseudo_checksum(src, dst, udp),
    }
}

/// Builds the full IP+UDP packet answering from the query's destination back to its source, in a
/// single allocation of the exact size: IP and UDP headers are written with zero checksums,
/// `write_dns` appends exactly `dns_len` payload bytes, then both checksums are patched in place.
/// `None` if the packet does not fit the IP/UDP length fields or `write_dns` broke its contract.
fn build_packet(
    hdr: &Header,
    dns_len: usize,
    write_dns: impl FnOnce(&mut Vec<u8>),
) -> Option<Vec<u8>> {
    let udp_len = u16::try_from(UDP_HEADER.checked_add(dns_len)?).ok()?;
    let ip_len = match hdr.ip {
        IpAddrPair::V4 { .. } => IPV4_HEADER,
        IpAddrPair::V6 { .. } => IPV6_HEADER,
    };
    let total = ip_len + usize::from(udp_len);
    let mut out = Vec::with_capacity(total);
    match &hdr.ip {
        IpAddrPair::V4 { src, dst } => {
            let total16 = u16::try_from(total).ok()?;
            out.extend_from_slice(&[0x45, 0]);
            out.extend_from_slice(&total16.to_be_bytes());
            // ID 0, DF, TTL 64, protocol UDP, checksum patched below.
            out.extend_from_slice(&[0, 0, 0x40, 0, 64, 17, 0, 0]);
            out.extend_from_slice(dst);
            out.extend_from_slice(src);
        }
        IpAddrPair::V6 { src, dst } => {
            out.extend_from_slice(&[0x60, 0, 0, 0]);
            out.extend_from_slice(&udp_len.to_be_bytes());
            out.extend_from_slice(&[17, 64]);
            out.extend_from_slice(dst);
            out.extend_from_slice(src);
        }
    }
    out.extend_from_slice(&hdr.dst_port.to_be_bytes());
    out.extend_from_slice(&hdr.src_port.to_be_bytes());
    out.extend_from_slice(&udp_len.to_be_bytes());
    out.extend_from_slice(&[0, 0]);
    write_dns(&mut out);
    if out.len() != total {
        return None;
    }
    let (reply_src, reply_dst): (&[u8], &[u8]) = match &hdr.ip {
        IpAddrPair::V4 { src, dst } => {
            let c = ipv4_checksum(out.get(..IPV4_HEADER)?);
            out.get_mut(10..12)?.copy_from_slice(&c.to_be_bytes());
            (dst, src)
        }
        IpAddrPair::V6 { src, dst } => (dst, src),
    };
    let c = match pseudo_checksum(reply_src, reply_dst, out.get(ip_len..)?) {
        0 => 0xFFFF,
        c => c,
    };
    out.get_mut(ip_len + 6..ip_len + 8)?
        .copy_from_slice(&c.to_be_bytes());
    Some(out)
}

/// Local DNS reply packet: header echoing ID, opcode, RD and CD, then `question` (QDCOUNT 1, or 0
/// when `question` is empty), optionally followed by one answer pointing at the question name.
fn local_reply(
    hdr: &Header,
    question: &[u8],
    rcode: u8,
    answer: Option<(u16, &[u8])>,
) -> Option<Vec<u8>> {
    let answer = match answer {
        Some((rtype, rdata)) => Some((rtype, u16::try_from(rdata.len()).ok()?, rdata)),
        None => None,
    };
    let dns_len = DNS_HEADER + question.len() + answer.map_or(0, |(_, _, r)| 12 + r.len());
    let [hi, lo] = hdr.flags.to_be_bytes();
    build_packet(hdr, dns_len, |d| {
        d.extend_from_slice(&hdr.id.to_be_bytes());
        d.push(0x80 | (hi & 0x78) | (hi & 0x01)); // QR=1, opcode echoed, AA=0, TC=0, RD
        d.push(0x80 | (lo & 0x10) | (rcode & 0x0F)); // RA=1, AD=0, CD, RCODE
        d.extend_from_slice(&u16::from(!question.is_empty()).to_be_bytes());
        d.extend_from_slice(&u16::from(answer.is_some()).to_be_bytes());
        d.extend_from_slice(&[0; 4]);
        d.extend_from_slice(question);
        if let Some((rtype, rdlen, rdata)) = answer {
            d.extend_from_slice(&0xC00Cu16.to_be_bytes());
            d.extend_from_slice(&rtype.to_be_bytes());
            d.extend_from_slice(&1u16.to_be_bytes());
            d.extend_from_slice(&ANSWER_TTL.to_be_bytes());
            d.extend_from_slice(&rdlen.to_be_bytes());
            d.extend_from_slice(rdata);
        }
    })
}

/// Answers a blocked query according to `mode`. `None` only if the reply cannot be packed, which
/// does not happen for a parsed query; callers fall back to SERVFAIL, then to dropping.
pub fn block_response(q: &DnsQuery, mode: BlockMode) -> Option<Vec<u8>> {
    let (hdr, question) = (q.header(), q.question());
    match mode {
        BlockMode::NxDomain => local_reply(hdr, question, RCODE_NXDOMAIN, None),
        BlockMode::NullIp => match q.qtype() {
            TYPE_A => local_reply(hdr, question, 0, Some((TYPE_A, &[0; 4]))),
            TYPE_AAAA => local_reply(hdr, question, 0, Some((TYPE_AAAA, &[0; 16]))),
            _ => local_reply(hdr, question, 0, None),
        },
    }
}

/// SERVFAIL reply (RCODE 2) for `q`. `None` only if the reply cannot be packed.
pub fn servfail_response(q: &DnsQuery) -> Option<Vec<u8>> {
    local_reply(q.header(), q.question(), RCODE_SERVFAIL, None)
}

/// [`servfail_response`] for an owned [`ReplyCtx`] (upstream timeout or error).
pub fn servfail_ctx(ctx: &ReplyCtx) -> Option<Vec<u8>> {
    local_reply(ctx.header(), ctx.question(), RCODE_SERVFAIL, None)
}

/// REFUSED reply (RCODE 5) for a query whose header parsed but whose question was rejected. The
/// question is echoed verbatim with QDCOUNT 1 when it could be delimited, otherwise the reply has
/// QDCOUNT 0 and no question section.
pub(crate) fn refused_response(hdr: &Header, question: Option<&[u8]>) -> Option<Vec<u8>> {
    local_reply(hdr, question.unwrap_or(&[]), RCODE_REFUSED, None)
}

/// Wraps an upstream DNS reply into an IP+UDP packet back to the client.
///
/// `None` (answer SERVFAIL instead) unless the reply is a response (QR=1) with the query's ID,
/// exactly one question (QDCOUNT 1) equal to the query's question, and it fits the IP/UDP length
/// fields. The name is compared ASCII case-insensitively, because resolvers may preserve or
/// randomise its case (DNS 0x20); QTYPE and QCLASS must match exactly. This is defence in depth
/// against spoofed or misrouted replies when the upstream transport is plain UDP.
///
/// Replies larger than the 1232-byte safe EDNS payload are passed through unchanged and never
/// truncated here: the TUN interface MTU must be at least 1280 (the IPv6 minimum), and IPv4
/// packets above the MTU are left to the network stack.
pub fn wrap_upstream(q: &DnsQuery, dns_reply: &[u8]) -> Option<Vec<u8>> {
    wrap(q.header(), q.question(), dns_reply)
}

/// [`wrap_upstream`] for an owned [`ReplyCtx`], with the same checks.
pub fn wrap_upstream_ctx(ctx: &ReplyCtx, dns_reply: &[u8]) -> Option<Vec<u8>> {
    wrap(ctx.header(), ctx.question(), dns_reply)
}

fn wrap(hdr: &Header, question: &[u8], dns_reply: &[u8]) -> Option<Vec<u8>> {
    let (header, rest) = dns_reply.split_first_chunk::<DNS_HEADER>()?;
    let id = u16::from_be_bytes([header[0], header[1]]);
    let qr = header[2] & 0x80 != 0;
    let qdcount = u16::from_be_bytes([header[4], header[5]]);
    if id != hdr.id || !qr || qdcount != 1 || !same_question(question, rest) {
        return None;
    }
    build_packet(hdr, dns_reply.len(), |d| d.extend_from_slice(dns_reply))
}

/// True when `reply` starts with `question`: the name (label lengths and bytes) compared ASCII
/// case-insensitively, the trailing QTYPE and QCLASS byte-exact. Label length bytes are at most 63
/// and so never change under ASCII case folding.
fn same_question(question: &[u8], reply: &[u8]) -> bool {
    let (Some((q_name, q_tail)), Some(echoed)) = (
        question.split_last_chunk::<4>(),
        reply.get(..question.len()),
    ) else {
        return false;
    };
    let Some((r_name, r_tail)) = echoed.split_last_chunk::<4>() else {
        return false;
    };
    q_tail == r_tail && q_name.eq_ignore_ascii_case(r_name)
}
