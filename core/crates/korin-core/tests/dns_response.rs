// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
use korin_core::dns::{
    BlockMode, DnsEngine, DnsQuery, IpAddrPair, Outcome, block_response, ipv4_checksum,
    parse_query, servfail_response, udp_checksum, wrap_upstream, wrap_upstream_ctx,
};

#[path = "support/dns.rs"]
mod dns_support;
use dns_support::{build_query_v4, build_query_v6};

const V4_SRC: [u8; 4] = [10, 0, 0, 2];
const V4_DST: [u8; 4] = [10, 111, 222, 1];

struct Parsed {
    src: Vec<u8>,
    dst: Vec<u8>,
    src_port: u16,
    dst_port: u16,
    dns: Vec<u8>,
}

fn be16(b: &[u8], o: usize) -> u16 {
    u16::from_be_bytes([b[o], b[o + 1]])
}

/// Parses an IP+UDP packet by hand and verifies lengths and both checksums.
fn parse(p: &[u8]) -> Parsed {
    let (src, dst, udp, ip) = if p[0] >> 4 == 4 {
        assert_eq!(p[0], 0x45);
        assert_eq!(p[1], 0);
        assert_eq!(usize::from(be16(p, 2)), p.len());
        assert_eq!(be16(p, 4), 0);
        assert_eq!(be16(p, 6), 0x4000);
        assert_eq!(p[8], 64);
        assert_eq!(p[9], 17);
        assert_eq!(ipv4_checksum(&p[..20]), 0, "ip header checksum");
        (
            p[12..16].to_vec(),
            p[16..20].to_vec(),
            &p[20..],
            IpAddrPair::V4 {
                src: p[12..16].try_into().unwrap(),
                dst: p[16..20].try_into().unwrap(),
            },
        )
    } else {
        assert_eq!(p[0] >> 4, 6);
        assert_eq!(p[0] & 0x0F, 0);
        assert_eq!(&p[1..4], &[0, 0, 0]);
        assert_eq!(usize::from(be16(p, 4)), p.len() - 40);
        assert_eq!(p[6], 17);
        assert_eq!(p[7], 64);
        (
            p[8..24].to_vec(),
            p[24..40].to_vec(),
            &p[40..],
            IpAddrPair::V6 {
                src: p[8..24].try_into().unwrap(),
                dst: p[24..40].try_into().unwrap(),
            },
        )
    };
    assert_eq!(usize::from(be16(udp, 4)), udp.len());
    assert_ne!(be16(udp, 6), 0);
    assert_eq!(udp_checksum(&ip, udp), 0, "udp checksum");
    Parsed {
        src,
        dst,
        src_port: be16(udp, 0),
        dst_port: be16(udp, 2),
        dns: udp[8..].to_vec(),
    }
}

fn check_swapped(r: &Parsed, query: &[u8]) {
    let (qs, qd) = if query[0] >> 4 == 4 {
        (query[12..16].to_vec(), query[16..20].to_vec())
    } else {
        (query[8..24].to_vec(), query[24..40].to_vec())
    };
    assert_eq!(r.src, qd);
    assert_eq!(r.dst, qs);
    assert_eq!(r.src_port, 53);
    assert_eq!(r.dst_port, 40000);
}

fn flags(d: &[u8]) -> u16 {
    be16(d, 2)
}

/// Common header checks: ID, QR=1, RA=1, RD kept, AA=TC=AD=0, counts.
fn check_header(d: &[u8], rd: bool, an: u16, rc: u16) {
    assert_eq!(be16(d, 0), 0x1234);
    let f = flags(d);
    assert_eq!(f & 0x8000, 0x8000, "QR");
    assert_eq!(f & 0x7800, 0, "opcode");
    assert_eq!(f & 0x0400, 0, "AA");
    assert_eq!(f & 0x0200, 0, "TC");
    assert_eq!(f & 0x0100 != 0, rd, "RD");
    assert_eq!(f & 0x0080, 0x0080, "RA");
    assert_eq!(f & 0x0020, 0, "AD");
    assert_eq!(f & 0x000F, rc);
    assert_eq!(be16(d, 4), 1);
    assert_eq!(be16(d, 6), an);
    assert_eq!(be16(d, 8), 0);
    assert_eq!(be16(d, 10), 0);
}

fn check_answer(d: &[u8], qend: usize, rtype: u16, rdata: &[u8]) {
    let a = &d[qend..];
    assert_eq!(be16(a, 0), 0xC00C);
    assert_eq!(be16(a, 2), rtype);
    assert_eq!(be16(a, 4), 1);
    assert_eq!(u32::from_be_bytes(a[6..10].try_into().unwrap()), 300);
    assert_eq!(usize::from(be16(a, 10)), rdata.len());
    assert_eq!(&a[12..], rdata);
}

fn run_block(pkt: &[u8], mode: BlockMode, an: u16, rc: u16, rdata: Option<(u16, Vec<u8>)>) {
    let q = parse_query(pkt).expect("valid query");
    let resp = block_response(&q, mode).expect("local reply fits");
    let r = parse(&resp);
    check_swapped(&r, pkt);
    check_header(&r.dns, true, an, rc);
    // Question copied verbatim.
    assert_eq!(&r.dns[12..q.question_end()], &q.dns()[12..q.question_end()]);
    match rdata {
        Some((t, data)) => {
            assert_eq!(r.dns.len(), q.question_end() + 12 + data.len());
            check_answer(&r.dns, q.question_end(), t, &data);
        }
        None => assert_eq!(r.dns.len(), q.question_end()),
    }
}

#[test]
fn null_ip_a_and_aaaa_and_txt_v4_v6() {
    for build in [build_query_v4, build_query_v6] {
        run_block(
            &build("ads.example.com", 1),
            BlockMode::NullIp,
            1,
            0,
            Some((1, vec![0; 4])),
        );
        run_block(
            &build("ads.example.com", 28),
            BlockMode::NullIp,
            1,
            0,
            Some((28, vec![0; 16])),
        );
        run_block(&build("ads.example.com", 16), BlockMode::NullIp, 0, 0, None);
    }
}

#[test]
fn nxdomain_v4_v6() {
    for build in [build_query_v4, build_query_v6] {
        for qtype in [1, 28, 16] {
            run_block(
                &build("ads.example.com", qtype),
                BlockMode::NxDomain,
                0,
                3,
                None,
            );
        }
    }
}

#[test]
fn servfail_v4_v6() {
    for build in [build_query_v4, build_query_v6] {
        let pkt = build("ads.example.com", 1);
        let q = parse_query(&pkt).unwrap();
        let r = parse(&servfail_response(&q).unwrap());
        check_swapped(&r, &pkt);
        check_header(&r.dns, true, 0, 2);
        assert_eq!(r.dns.len(), q.question_end());
    }
}

#[test]
fn rd_copying_is_honoured() {
    for build in [build_query_v4, build_query_v6] {
        let mut pkt = build("ads.example.com", 1);
        let off = if pkt[0] >> 4 == 4 { 28 } else { 48 };
        pkt[off + 2] &= !0x01; // clear RD
        let q = parse_query(&pkt).unwrap();
        let r = parse(&block_response(&q, BlockMode::NullIp).unwrap());
        check_header(&r.dns, false, 1, 0);
        let r = parse(&servfail_response(&q).unwrap());
        check_header(&r.dns, false, 0, 2);
    }
}

/// A NOERROR reply to `q` with ID `id`: QR=1, QDCOUNT 1, the query's question echoed, then
/// `extra` filler bytes.
fn upstream_reply(q: &DnsQuery, id: u16, extra: usize) -> Vec<u8> {
    let mut d = vec![0u8; 12];
    d[0..2].copy_from_slice(&id.to_be_bytes());
    d[2] = 0x81;
    d[3] = 0x80;
    d[5] = 1;
    d.extend_from_slice(q.question());
    d.extend((0..extra).map(|i| (i as u8).wrapping_mul(31).wrapping_add(7)));
    d
}

/// Both the borrowed and the owned wrapper, which must always agree.
fn wrap_both(q: &DnsQuery, reply: &[u8]) -> Option<Vec<u8>> {
    let borrowed = wrap_upstream(q, reply);
    assert_eq!(wrap_upstream_ctx(&q.reply_ctx(), reply), borrowed);
    borrowed
}

#[test]
fn wrap_upstream_success_v4_v6() {
    for build in [build_query_v4, build_query_v6] {
        let pkt = build("example.com", 1);
        let q = parse_query(&pkt).unwrap();
        let reply = upstream_reply(&q, 0x1234, 21);
        let out = wrap_both(&q, &reply).expect("wrapped");
        let r = parse(&out);
        check_swapped(&r, &pkt);
        assert_eq!(r.dns, reply);
    }
}

#[test]
fn wrap_upstream_even_and_odd_lengths_have_valid_checksums() {
    for build in [build_query_v4, build_query_v6] {
        let pkt = build("example.com", 1);
        let q = parse_query(&pkt).unwrap();
        for extra in [20, 21] {
            let out = wrap_both(&q, &upstream_reply(&q, 0x1234, extra)).unwrap();
            parse(&out); // verifies checksums
        }
    }
}

#[test]
fn wrap_upstream_rejects_bad_input() {
    for build in [build_query_v4, build_query_v6] {
        let pkt = build("example.com", 1);
        let q = parse_query(&pkt).unwrap();
        assert!(wrap_both(&q, &upstream_reply(&q, 0x4321, 5)).is_none());
        assert!(wrap_both(&q, &upstream_reply(&q, 0x1234, 0)[..11]).is_none());
        assert!(wrap_both(&q, &[]).is_none());
        // Too large for the IP/UDP length fields.
        assert!(wrap_both(&q, &upstream_reply(&q, 0x1234, 65535)).is_none());
    }
}

#[test]
fn wrap_upstream_requires_qr() {
    for build in [build_query_v4, build_query_v6] {
        let pkt = build("example.com", 1);
        let q = parse_query(&pkt).unwrap();
        let mut reply = upstream_reply(&q, 0x1234, 4);
        reply[2] &= 0x7F;
        assert!(wrap_both(&q, &reply).is_none());
    }
}

#[test]
fn wrap_upstream_requires_exactly_one_question() {
    let pkt = build_query_v4("example.com", 1);
    let q = parse_query(&pkt).unwrap();
    for qd in [0u8, 2] {
        let mut reply = upstream_reply(&q, 0x1234, 4);
        reply[5] = qd;
        assert!(wrap_both(&q, &reply).is_none(), "QDCOUNT {qd}");
    }
}

#[test]
fn wrap_upstream_requires_the_same_question() {
    let pkt = build_query_v4("example.com", 1);
    let q = parse_query(&pkt).unwrap();
    // Different name, same length.
    let other = build_query_v4("exampla.com", 1);
    let oq = parse_query(&other).unwrap();
    assert!(wrap_both(&q, &upstream_reply(&oq, 0x1234, 4)).is_none());
    // Different QTYPE and QCLASS.
    for (t, c) in [(28, 1), (1, 3)] {
        let mut reply = upstream_reply(&q, 0x1234, 0);
        let n = reply.len();
        reply[n - 4..n - 2].copy_from_slice(&(t as u16).to_be_bytes());
        reply[n - 2..].copy_from_slice(&(c as u16).to_be_bytes());
        assert!(wrap_both(&q, &reply).is_none(), "type {t} class {c}");
    }
    // Question cut short.
    let reply = upstream_reply(&q, 0x1234, 0);
    assert!(wrap_both(&q, &reply[..reply.len() - 1]).is_none());
}

#[test]
fn wrap_upstream_accepts_0x20_case_in_the_name_only() {
    // The query is sent in mixed case; the resolver may echo it in another case.
    let pkt = build_query_v4("ExAmple.com", 65);
    let q = parse_query(&pkt).unwrap();
    let mut reply = upstream_reply(&q, 0x1234, 4);
    let name_end = 12 + q.question().len() - 4;
    reply[12..name_end].make_ascii_uppercase();
    assert!(wrap_both(&q, &reply).is_some());
    // QTYPE 65 (0x0041) must not be confused with QTYPE 97 (0x0061) by case folding.
    let mut reply = upstream_reply(&q, 0x1234, 4);
    reply[name_end + 1] = 0x61;
    assert!(wrap_both(&q, &reply).is_none());
}

#[test]
fn wrap_upstream_passes_large_replies_through() {
    // Larger than the 1232-byte safe EDNS payload: passed through unchanged (TUN MTU >= 1280 is
    // the caller's job; IPv4 fragmentation is left to the stack).
    let pkt = build_query_v6("example.com", 1);
    let q = parse_query(&pkt).unwrap();
    let reply = upstream_reply(&q, 0x1234, 4000);
    assert_eq!(parse(&wrap_both(&q, &reply).unwrap()).dns, reply);
}

#[test]
fn wrap_upstream_largest_fitting_reply() {
    let v6 = build_query_v6("example.com", 1);
    let q = parse_query(&v6).unwrap();
    let fixed = 12 + q.question().len();
    // IPv6 payload = 8 + dns <= 65535.
    let max = 65535 - 8;
    assert!(wrap_both(&q, &upstream_reply(&q, 0x1234, max - fixed)).is_some());
    assert!(wrap_both(&q, &upstream_reply(&q, 0x1234, max - fixed + 1)).is_none());
    let v4 = build_query_v4("example.com", 1);
    let q = parse_query(&v4).unwrap();
    // IPv4 total = 20 + 8 + dns <= 65535.
    let max = 65535 - 28;
    assert!(wrap_both(&q, &upstream_reply(&q, 0x1234, max - fixed)).is_some());
    assert!(wrap_both(&q, &upstream_reply(&q, 0x1234, max - fixed + 1)).is_none());
}

#[test]
fn checksum_primitives() {
    // RFC 1071 example words: sum is 0xddf2, checksum is its complement.
    let data = [0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7];
    assert_eq!(ipv4_checksum(&data), !0xddf2u16);
    // Odd length pads with a zero byte.
    assert_eq!(
        ipv4_checksum(&[0x12, 0x34, 0x56]),
        ipv4_checksum(&[0x12, 0x34, 0x56, 0x00])
    );
    let ip = IpAddrPair::V4 {
        src: V4_SRC,
        dst: V4_DST,
    };
    assert_ne!(udp_checksum(&ip, &[0, 53, 0, 8, 0, 0, 0, 0]), 0);
}

#[test]
fn udp_checksum_does_not_overflow_on_huge_input() {
    // 200 KiB of 0xFF words would overflow a u32 accumulator.
    let udp = vec![0xFFu8; 200 * 1024];
    let v4 = IpAddrPair::V4 {
        src: [255; 4],
        dst: [255; 4],
    };
    let v6 = IpAddrPair::V6 {
        src: [255; 16],
        dst: [255; 16],
    };
    let _ = udp_checksum(&v4, &udp);
    let _ = udp_checksum(&v6, &udp);
}

#[test]
fn replies_are_built_in_one_exact_allocation() {
    for build in [build_query_v4, build_query_v6] {
        let pkt = build("example.com", 1);
        let q = parse_query(&pkt).unwrap();
        for out in [
            block_response(&q, BlockMode::NullIp).unwrap(),
            block_response(&q, BlockMode::NxDomain).unwrap(),
            servfail_response(&q).unwrap(),
            wrap_upstream(&q, &upstream_reply(&q, 0x1234, 21)).unwrap(),
        ] {
            assert_eq!(out.capacity(), out.len());
        }
    }
}

/// REFUSED reply to `pkt` from the engine, parsed with lengths and checksums verified and the
/// common header fields checked (ID, QR, RA, RD echoed, AN/NS/AR zero, RCODE 5).
fn refused(pkt: &[u8]) -> Parsed {
    let e = DnsEngine::new(BlockMode::NullIp);
    let Outcome::Reply { packet, .. } = e.decide_packet(pkt) else {
        panic!("expected a reply");
    };
    let r = parse(&packet);
    check_swapped(&r, pkt);
    assert_eq!(be16(&r.dns, 0), 0x1234);
    let f = flags(&r.dns);
    assert_eq!(f & 0x8000, 0x8000, "QR");
    assert_eq!(f & 0x0080, 0x0080, "RA");
    assert_eq!(f & 0x0100, 0x0100, "RD echoed");
    assert_eq!(f & 0x000F, 5, "REFUSED");
    for count in [6, 8, 10] {
        assert_eq!(be16(&r.dns, count), 0);
    }
    r
}

fn dns_offset(pkt: &[u8]) -> usize {
    if pkt[0] >> 4 == 4 { 28 } else { 48 }
}

/// Removes the last `n` bytes of a test query and fixes the IP and UDP length fields.
fn shrink(mut p: Vec<u8>, n: usize) -> Vec<u8> {
    p.truncate(p.len() - n);
    let v4 = p[0] >> 4 == 4;
    let ip = if v4 { 20 } else { 40 };
    let udp_len = (p.len() - ip) as u16;
    p[ip + 4..ip + 6].copy_from_slice(&udp_len.to_be_bytes());
    if v4 {
        let total = p.len() as u16;
        p[2..4].copy_from_slice(&total.to_be_bytes());
    } else {
        p[4..6].copy_from_slice(&udp_len.to_be_bytes());
    }
    p
}

#[test]
fn refused_reply_format_v4_v6() {
    for build in [build_query_v4, build_query_v6] {
        let mut pkt = build("a.example.com", 1);
        let off = dns_offset(&pkt);
        pkt[off + 2] |= 0x08; // opcode 1 (IQUERY), RD stays set
        pkt[off + 3] |= 0x10; // CD
        let r = refused(&pkt);
        let f = flags(&r.dns);
        assert_eq!(f & 0x7800, 0x0800, "opcode echoed");
        assert_eq!(f & 0x0010, 0x0010, "CD echoed");
        // The question is echoed so stub resolvers (bionic, glibc) accept the reply.
        assert_eq!(be16(&r.dns, 4), 1, "QDCOUNT");
        assert_eq!(&r.dns[12..], &pkt[off + 12..], "question echoed verbatim");
    }
}

#[test]
fn refused_echoes_a_delimitable_rejected_question() {
    for build in [build_query_v4, build_query_v6] {
        let mut bad_char = build("Bad.example.com", 1);
        let off = dns_offset(&bad_char);
        bad_char[off + 14] = b'*';
        let mut non_ascii = build("a.example.com", 1);
        non_ascii[off + 13] = 0xE9;
        let mut dotted = build("abc.example.com", 1);
        dotted[off + 14] = b'.';
        for pkt in [build("", 1), bad_char, non_ascii, dotted] {
            let r = refused(&pkt);
            assert_eq!(be16(&r.dns, 4), 1, "QDCOUNT");
            assert_eq!(&r.dns[12..], &pkt[off + 12..], "question echoed verbatim");
        }
    }
}

#[test]
fn refused_without_question_when_it_cannot_be_delimited() {
    for build in [build_query_v4, build_query_v6] {
        let base = build("a.example.com", 1);
        let off = dns_offset(&base);
        let mut qd2 = base.clone();
        qd2[off + 5] = 2;
        let mut qd0 = base.clone();
        qd0[off + 5] = 0;
        let mut pointer = base.clone();
        pointer[off + 12] = 0xC0;
        let mut reserved = base.clone();
        reserved[off + 12] = 0x40;
        let overlong = build(&vec!["a".repeat(60); 5].join("."), 1);
        let no_qclass = shrink(base.clone(), 2);
        let no_terminator = shrink(base.clone(), 5);
        for pkt in [
            qd2,
            qd0,
            pointer,
            reserved,
            overlong,
            no_qclass,
            no_terminator,
        ] {
            let r = refused(&pkt);
            assert_eq!(be16(&r.dns, 4), 0, "QDCOUNT");
            assert_eq!(r.dns.len(), 12, "no question section");
        }
    }
}

/// C2b boundary: a name of exactly 255 encoded bytes (the limit, terminator included) is valid;
/// with an invalid character it is still delimitable and echoed. One byte more is neither.
#[test]
fn refused_echo_at_the_255_byte_name_limit() {
    let name_of = |last: usize| {
        let mut labels = vec!["a".repeat(63); 3];
        labels.push("a".repeat(last));
        labels.join(".")
    };
    for build in [build_query_v4, build_query_v6] {
        // 3 x (1 + 63) + (1 + 61) + 1 = 255 encoded bytes, 253 characters.
        let max = build(&name_of(61), 1);
        let off = dns_offset(&max);
        assert_eq!(max.len() - off - 12 - 4, 255);
        let q = parse_query(&max).expect("255-byte name is valid");
        assert_eq!(q.name().len(), 253);

        let mut bad = max.clone();
        let last = bad.len() - 4 - 2; // last character of the last label
        bad[last] = b'*';
        assert!(parse_query(&bad).is_none());
        let r = refused(&bad);
        assert_eq!(be16(&r.dns, 4), 1, "QDCOUNT");
        assert_eq!(&r.dns[12..], &bad[off + 12..], "question echoed verbatim");

        let over = build(&name_of(62), 1);
        assert_eq!(over.len() - off - 12 - 4, 256);
        assert!(parse_query(&over).is_none());
        let mut bad = over.clone();
        let last = bad.len() - 4 - 2;
        bad[last] = b'*';
        for pkt in [over, bad] {
            let r = refused(&pkt);
            assert_eq!(be16(&r.dns, 4), 0, "QDCOUNT");
            assert_eq!(r.dns.len(), 12, "no question section");
        }
    }
}
