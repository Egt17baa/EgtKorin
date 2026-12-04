// SPDX-License-Identifier: Apache-2.0
//! Strict parser for DNS queries carried in raw IP/UDP packets.
//!
//! Packets are attacker-influenced: every read is bounds-checked and anything
//! unusual yields `None`.

use crate::domain::normalize;

/// Source and destination addresses of a parsed packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IpAddrPair {
    V4 { src: [u8; 4], dst: [u8; 4] },
    V6 { src: [u8; 16], dst: [u8; 16] },
}

/// A validated DNS query.
#[derive(Debug)]
pub struct DnsQuery<'a> {
    pub ip: IpAddrPair,
    pub src_port: u16,
    pub dst_port: u16,
    /// Complete DNS payload.
    pub dns: &'a [u8],
    pub id: u16,
    /// Normalised query name.
    pub name: String,
    pub qtype: u16,
    pub qclass: u16,
    /// Offset in `dns` just after the question section.
    pub question_end: usize,
}

const UDP_HEADER: usize = 8;
const DNS_HEADER: usize = 12;
const PROTO_UDP: u8 = 17;

fn be16(b: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*b.get(off)?, *b.get(off + 1)?]))
}

/// Parses `packet` as an IPv4 or IPv6 UDP DNS query to port 53.
pub fn parse_query(packet: &[u8]) -> Option<DnsQuery<'_>> {
    let (ip, udp) = match packet.first()? >> 4 {
        4 => parse_v4(packet)?,
        6 => parse_v6(packet)?,
        _ => return None,
    };
    let src_port = be16(udp, 0)?;
    let dst_port = be16(udp, 2)?;
    if dst_port != 53 {
        return None;
    }
    let udp_len = usize::from(be16(udp, 4)?);
    if udp_len < UDP_HEADER + DNS_HEADER || udp_len > udp.len() {
        return None;
    }
    let dns = udp.get(UDP_HEADER..udp_len)?;

    let id = be16(dns, 0)?;
    let flags = be16(dns, 2)?;
    // QR (bit 15) and opcode (bits 14..11) must be zero.
    if flags & 0xF800 != 0 || be16(dns, 4)? != 1 {
        return None;
    }
    let (name, mut pos) = parse_name(dns, DNS_HEADER)?;
    let qtype = be16(dns, pos)?;
    pos += 2;
    let qclass = be16(dns, pos)?;
    pos += 2;
    Some(DnsQuery {
        ip,
        src_port,
        dst_port,
        dns,
        id,
        name,
        qtype,
        qclass,
        question_end: pos,
    })
}

fn parse_v4(p: &[u8]) -> Option<(IpAddrPair, &[u8])> {
    let ihl = usize::from(*p.first()? & 0x0F) * 4;
    if ihl < 20 {
        return None;
    }
    let total = usize::from(be16(p, 2)?);
    if total < ihl + UDP_HEADER || total > p.len() {
        return None;
    }
    // MF flag or non-zero fragment offset.
    if be16(p, 6)? & 0x3FFF != 0 || *p.get(9)? != PROTO_UDP {
        return None;
    }
    let src: [u8; 4] = p.get(12..16)?.try_into().ok()?;
    let dst: [u8; 4] = p.get(16..20)?.try_into().ok()?;
    Some((IpAddrPair::V4 { src, dst }, p.get(ihl..total)?))
}

fn parse_v6(p: &[u8]) -> Option<(IpAddrPair, &[u8])> {
    let payload = usize::from(be16(p, 4)?);
    if payload < UDP_HEADER || 40 + payload > p.len() || *p.get(6)? != PROTO_UDP {
        return None;
    }
    let src: [u8; 16] = p.get(8..24)?.try_into().ok()?;
    let dst: [u8; 16] = p.get(24..40)?.try_into().ok()?;
    Some((IpAddrPair::V6 { src, dst }, p.get(40..40 + payload)?))
}

/// Reads an uncompressed QNAME at `start`; returns the normalised name and
/// the offset just after the terminating zero byte.
fn parse_name(dns: &[u8], start: usize) -> Option<(String, usize)> {
    let mut pos = start;
    let mut name = String::new();
    loop {
        let len = usize::from(*dns.get(pos)?);
        pos += 1;
        if len == 0 {
            break;
        }
        if len > 63 {
            // Compression pointer (0xC0) or reserved label type (0x40/0x80).
            return None;
        }
        let label = dns.get(pos..pos + len)?;
        if !label.is_ascii() || label.contains(&b'.') {
            return None;
        }
        // Encoded size so far plus the final zero byte must stay <= 255.
        if pos + len + 1 - start > 255 {
            return None;
        }
        if !name.is_empty() {
            name.push('.');
        }
        name.push_str(std::str::from_utf8(label).ok()?);
        pos += len;
    }
    if name.is_empty() {
        return None;
    }
    Some((normalize(&name)?, pos))
}
