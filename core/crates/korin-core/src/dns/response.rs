// SPDX-License-Identifier: Apache-2.0
//! Builders for IP+UDP DNS replies written back into the TUN device.

use super::packet::{DnsQuery, IpAddrPair};

const DNS_HEADER: usize = 12;
const UDP_HEADER: usize = 8;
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
    let mut chunks = data.chunks_exact(2);
    for c in &mut chunks {
        sum += u64::from(u16::from_be_bytes([c[0], c[1]]));
    }
    if let [last] = chunks.remainder() {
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

/// UDP checksum: pseudo-header for `ip` plus `udp` as given (checksum field
/// included). Over a finished packet this yields 0.
pub fn udp_checksum(ip: &IpAddrPair, udp: &[u8]) -> u16 {
    let len = udp.len() as u64;
    let sum = match ip {
        IpAddrPair::V4 { src, dst } => {
            let s = sum_words(src, 0);
            let s = sum_words(dst, s);
            s + 17 + (len & 0xFFFF) + (len >> 16)
        }
        IpAddrPair::V6 { src, dst } => {
            let s = sum_words(src, 0);
            let s = sum_words(dst, s);
            s + (len >> 16) + (len & 0xFFFF) + 17
        }
    };
    fold(sum_words(udp, sum))
}

/// Builds the full IP+UDP packet for `dns`, answering from the query's
/// destination back to its source. `None` if it does not fit the length fields.
fn build_packet(q: &DnsQuery, dns: &[u8]) -> Option<Vec<u8>> {
    let udp_len = u16::try_from(UDP_HEADER + dns.len()).ok()?;
    let mut udp = Vec::with_capacity(usize::from(udp_len));
    udp.extend_from_slice(&q.dst_port.to_be_bytes());
    udp.extend_from_slice(&q.src_port.to_be_bytes());
    udp.extend_from_slice(&udp_len.to_be_bytes());
    udp.extend_from_slice(&[0, 0]);
    udp.extend_from_slice(dns);

    let (ip, mut out) = match &q.ip {
        IpAddrPair::V4 { src, dst } => {
            let total = u16::try_from(20 + udp.len()).ok()?;
            let mut h = vec![0x45, 0];
            h.extend_from_slice(&total.to_be_bytes());
            h.extend_from_slice(&[0, 0, 0x40, 0, 64, 17, 0, 0]);
            h.extend_from_slice(dst);
            h.extend_from_slice(src);
            let c = ipv4_checksum(&h);
            h[10..12].copy_from_slice(&c.to_be_bytes());
            (
                IpAddrPair::V4 {
                    src: *dst,
                    dst: *src,
                },
                h,
            )
        }
        IpAddrPair::V6 { src, dst } => {
            let mut h = vec![0x60, 0, 0, 0];
            h.extend_from_slice(&udp_len.to_be_bytes());
            h.extend_from_slice(&[17, 64]);
            h.extend_from_slice(dst);
            h.extend_from_slice(src);
            (
                IpAddrPair::V6 {
                    src: *dst,
                    dst: *src,
                },
                h,
            )
        }
    };
    let c = match udp_checksum(&ip, &udp) {
        0 => 0xFFFF,
        c => c,
    };
    udp[6..8].copy_from_slice(&c.to_be_bytes());
    out.extend_from_slice(&udp);
    Some(out)
}

/// DNS reply header + copied question, optionally followed by one answer.
fn local_reply(q: &DnsQuery, rcode: u16, answer: Option<(u16, &[u8])>) -> Vec<u8> {
    let question = q.dns.get(DNS_HEADER..q.question_end).unwrap_or(&[]);
    let rd = q.dns.get(2).map_or(0, |b| b & 0x01);
    let cd = q.dns.get(3).map_or(0, |b| b & 0x10);
    let mut d = Vec::with_capacity(DNS_HEADER + question.len() + 28);
    d.extend_from_slice(&q.id.to_be_bytes());
    d.push(0x80 | rd); // QR=1, opcode 0, AA=0, TC=0, RD
    d.push(0x80 | cd | (rcode & 0x0F) as u8); // RA=1, AD=0, CD, RCODE
    d.extend_from_slice(&1u16.to_be_bytes());
    d.extend_from_slice(&u16::from(answer.is_some()).to_be_bytes());
    d.extend_from_slice(&[0; 4]);
    d.extend_from_slice(question);
    if let Some((rtype, rdata)) = answer {
        d.extend_from_slice(&0xC00Cu16.to_be_bytes());
        d.extend_from_slice(&rtype.to_be_bytes());
        d.extend_from_slice(&1u16.to_be_bytes());
        d.extend_from_slice(&ANSWER_TTL.to_be_bytes());
        d.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        d.extend_from_slice(rdata);
    }
    d
}

/// Local replies are tiny (question <= 259 bytes), so packing cannot fail.
fn local_packet(q: &DnsQuery, dns: Vec<u8>) -> Vec<u8> {
    build_packet(q, &dns).unwrap_or_default()
}

/// Answers a blocked query according to `mode`.
pub fn block_response(q: &DnsQuery, mode: BlockMode) -> Vec<u8> {
    let dns = match mode {
        BlockMode::NxDomain => local_reply(q, 3, None),
        BlockMode::NullIp => match q.qtype {
            TYPE_A => local_reply(q, 0, Some((TYPE_A, &[0; 4]))),
            TYPE_AAAA => local_reply(q, 0, Some((TYPE_AAAA, &[0; 16]))),
            _ => local_reply(q, 0, None),
        },
    };
    local_packet(q, dns)
}

/// SERVFAIL reply (RCODE 2) for `q`.
pub fn servfail_response(q: &DnsQuery) -> Vec<u8> {
    local_packet(q, local_reply(q, 2, None))
}

/// Wraps an upstream DNS reply into an IP+UDP packet back to the client.
/// `None` if the reply is shorter than a DNS header, its ID differs from the
/// query's, or it does not fit the IP/UDP length fields.
pub fn wrap_upstream(q: &DnsQuery, dns_reply: &[u8]) -> Option<Vec<u8>> {
    if dns_reply.len() < DNS_HEADER || u16::from_be_bytes([dns_reply[0], dns_reply[1]]) != q.id {
        return None;
    }
    build_packet(q, dns_reply)
}
