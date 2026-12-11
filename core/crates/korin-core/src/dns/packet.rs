// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
//! Strict parser for DNS queries carried in raw IP/UDP packets.
//!
//! Packets are attacker-influenced: every read is bounds-checked and anything
//! unusual yields `None`.

use crate::domain::normalize;

/// Source and destination addresses of a parsed packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IpAddrPair {
    V4 { src: [u8; 4], dst: [u8; 4] },
    V6 { src: [u8; 16], dst: [u8; 16] },
}

/// Addressing and DNS header fields shared by every reply to one query.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct Header {
    pub(crate) ip: IpAddrPair,
    pub(crate) src_port: u16,
    pub(crate) dst_port: u16,
    pub(crate) id: u16,
    /// DNS header flags of the query (opcode, RD and CD are echoed in replies).
    pub(crate) flags: u16,
}

/// A validated DNS query borrowing the packet it was parsed from.
///
/// Fields are private so that every value is internally consistent: `question` is always the
/// complete, validated question section of `dns`.
#[derive(Debug, Clone)]
pub struct DnsQuery<'a> {
    hdr: Header,
    dns: &'a [u8],
    question: &'a [u8],
    name: String,
    qtype: u16,
    qclass: u16,
}

impl<'a> DnsQuery<'a> {
    /// Source and destination addresses of the query packet.
    pub fn ip(&self) -> IpAddrPair {
        self.hdr.ip
    }

    /// UDP source port (the client's port).
    pub fn src_port(&self) -> u16 {
        self.hdr.src_port
    }

    /// UDP destination port (always 53).
    pub fn dst_port(&self) -> u16 {
        self.hdr.dst_port
    }

    /// DNS transaction ID.
    pub fn id(&self) -> u16 {
        self.hdr.id
    }

    /// Normalised query name (lowercase, no trailing dot).
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Consumes the query and returns its normalised name without copying it.
    pub fn into_name(self) -> String {
        self.name
    }

    /// QTYPE of the question.
    pub fn qtype(&self) -> u16 {
        self.qtype
    }

    /// QCLASS of the question.
    pub fn qclass(&self) -> u16 {
        self.qclass
    }

    /// Complete DNS payload (what is sent to the upstream resolver).
    pub fn dns(&self) -> &'a [u8] {
        self.dns
    }

    /// Raw question section, `dns()[12..question_end()]`, with the name in its original case.
    pub fn question(&self) -> &'a [u8] {
        self.question
    }

    /// Offset in [`DnsQuery::dns`] just after the question section.
    pub fn question_end(&self) -> usize {
        DNS_HEADER + self.question.len()
    }

    pub(crate) fn header(&self) -> &Header {
        &self.hdr
    }
}

const UDP_HEADER: usize = 8;
const DNS_HEADER: usize = 12;
const PROTO_UDP: u8 = 17;

fn be16(b: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*b.get(off)?, *b.get(off + 1)?]))
}

/// Owned reply context of a query, for answering it after the packet buffer is gone (for example
/// when the upstream reply arrives asynchronously). Holds the address pair, ports, DNS ID and
/// flags, and the raw question section (at most 259 bytes).
///
/// Build it with [`DnsQuery::reply_ctx`]; answer with
/// [`wrap_upstream_ctx`](super::response::wrap_upstream_ctx) or
/// [`servfail_ctx`](super::response::servfail_ctx). A pending-query map should key on
/// [`ReplyCtx::key`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ReplyCtx {
    hdr: Header,
    question: Box<[u8]>,
}

impl ReplyCtx {
    /// Source and destination addresses of the original query.
    pub fn ip(&self) -> IpAddrPair {
        self.hdr.ip
    }

    /// Pending-query key `(ip(), src_port(), id())`: what identifies the query a reply belongs to.
    ///
    /// Prefer this over hashing the whole `ReplyCtx`, whose `Hash`/`Eq` also cover the DNS flags
    /// and the raw question bytes (so a retransmission differing only in name case is a different
    /// value).
    pub fn key(&self) -> (IpAddrPair, u16, u16) {
        (self.hdr.ip, self.hdr.src_port, self.hdr.id)
    }

    /// UDP source port of the original query.
    pub fn src_port(&self) -> u16 {
        self.hdr.src_port
    }

    /// UDP destination port of the original query.
    pub fn dst_port(&self) -> u16 {
        self.hdr.dst_port
    }

    /// DNS transaction ID of the original query.
    pub fn id(&self) -> u16 {
        self.hdr.id
    }

    /// Raw question section of the original query.
    pub fn question(&self) -> &[u8] {
        &self.question
    }

    pub(crate) fn header(&self) -> &Header {
        &self.hdr
    }
}

impl DnsQuery<'_> {
    /// Copies what is needed to answer this query into an owned, `'static` context.
    pub fn reply_ctx(&self) -> ReplyCtx {
        ReplyCtx {
            hdr: self.hdr.clone(),
            question: self.question.into(),
        }
    }
}

/// Result of the staged parse of one packet.
pub(crate) enum Parsed<'a> {
    /// A valid query.
    Query(DnsQuery<'a>),
    /// IP/UDP and the DNS header parsed (a query to port 53), but the question was rejected: the
    /// client is answered with REFUSED instead of being left to time out. Carries the raw question
    /// section when it can still be delimited, so the reply can echo it.
    Rejected(Header, Option<&'a [u8]>),
    /// Not an IP/UDP DNS query that can be answered: dropped without a reply.
    Unparsable,
}

/// Parses `packet` as an IPv4 or IPv6 UDP DNS query to port 53.
pub fn parse_query(packet: &[u8]) -> Option<DnsQuery<'_>> {
    match parse_packet(packet) {
        Parsed::Query(q) => Some(q),
        Parsed::Rejected(..) | Parsed::Unparsable => None,
    }
}

/// Staged parse: IP/UDP and DNS header first, then the question.
pub(crate) fn parse_packet(packet: &[u8]) -> Parsed<'_> {
    let Some((hdr, dns)) = parse_header(packet) else {
        return Parsed::Unparsable;
    };
    match parse_question(dns, hdr.flags) {
        Some((name, qtype, qclass, question)) => Parsed::Query(DnsQuery {
            hdr,
            dns,
            question,
            name,
            qtype,
            qclass,
        }),
        None => Parsed::Rejected(hdr, delimit_question(dns)),
    }
}

/// Structural bounds of a single question whose name failed validation: QDCOUNT 1, a name that
/// [`walk_name`] can delimit, then QTYPE and QCLASS present. Label contents are not checked. Stub
/// resolvers (bionic, glibc) ignore a reply whose question does not match the query, so REFUSED
/// must echo it.
fn delimit_question(dns: &[u8]) -> Option<&[u8]> {
    if be16(dns, 4)? != 1 {
        return None;
    }
    let end = walk_name(dns, DNS_HEADER, |_| Some(()))?;
    dns.get(DNS_HEADER..end + 4)
}

/// IP and UDP headers to port 53 with room for a DNS header whose QR bit is 0. Returns the reply
/// header context and the DNS payload.
fn parse_header(packet: &[u8]) -> Option<(Header, &[u8])> {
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
    // QR (bit 15) set: a response, never answered.
    if flags & 0x8000 != 0 {
        return None;
    }
    let hdr = Header {
        ip,
        src_port,
        dst_port,
        id,
        flags,
    };
    Some((hdr, dns))
}

/// Opcode 0, exactly one question, a valid name, QTYPE and QCLASS. Returns the normalised name,
/// QTYPE, QCLASS and the raw question section.
fn parse_question(dns: &[u8], flags: u16) -> Option<(String, u16, u16, &[u8])> {
    // Opcode (bits 14..11) must be QUERY.
    if flags & 0x7800 != 0 || be16(dns, 4)? != 1 {
        return None;
    }
    let (name, pos) = parse_name(dns, DNS_HEADER)?;
    let qtype = be16(dns, pos)?;
    let qclass = be16(dns, pos + 2)?;
    Some((name, qtype, qclass, dns.get(DNS_HEADER..pos + 4)?))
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

/// Walks the uncompressed QNAME at `start`: plain labels of at most 63 bytes, at most 255 encoded
/// bytes including the terminating zero byte. Calls `on_label` with each label's bytes; a `None`
/// from it rejects the name. Returns the offset just after the terminating zero byte. The one
/// structural rule shared by [`parse_name`] and [`delimit_question`].
fn walk_name<'a>(
    dns: &'a [u8],
    start: usize,
    mut on_label: impl FnMut(&'a [u8]) -> Option<()>,
) -> Option<usize> {
    let mut pos = start;
    loop {
        let len = usize::from(*dns.get(pos)?);
        pos += 1;
        if len == 0 {
            return Some(pos);
        }
        if len > 63 {
            // Compression pointer (0xC0) or reserved label type (0x40/0x80).
            return None;
        }
        // Encoded size so far plus the final zero byte must stay <= 255.
        if pos + len + 1 - start > 255 {
            return None;
        }
        on_label(dns.get(pos..pos + len)?)?;
        pos += len;
    }
}

/// Reads an uncompressed QNAME at `start`; returns the normalised name and
/// the offset just after the terminating zero byte.
fn parse_name(dns: &[u8], start: usize) -> Option<(String, usize)> {
    let mut name = String::new();
    let end = walk_name(dns, start, |label| {
        if !label.is_ascii() || label.contains(&b'.') {
            return None;
        }
        if !name.is_empty() {
            name.push('.');
        }
        name.push_str(std::str::from_utf8(label).ok()?);
        Some(())
    })?;
    if name.is_empty() {
        return None;
    }
    Some((normalize(&name)?, end))
}
