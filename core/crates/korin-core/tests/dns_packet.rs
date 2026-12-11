// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
use korin_core::dns::{IpAddrPair, parse_query};

#[path = "support/dns.rs"]
mod dns_support;
use dns_support::{build_query_v4, build_query_v6};

const V4_DNS: usize = 28; // 20 IP + 8 UDP
const V6_DNS: usize = 48; // 40 IP + 8 UDP

#[test]
fn parses_a_query_v4() {
    let p = build_query_v4("Ads.Example.com", 1);
    let q = parse_query(&p).expect("valid");
    assert_eq!(q.name(), "ads.example.com");
    assert_eq!(q.qtype(), 1);
    assert_eq!(q.qclass(), 1);
    assert_eq!(q.dst_port(), 53);
    assert_eq!(q.src_port(), 40000);
    assert_eq!(q.id(), 0x1234);
    assert_eq!(
        q.ip(),
        IpAddrPair::V4 {
            src: [10, 0, 0, 2],
            dst: [10, 111, 222, 1]
        }
    );
    assert_eq!(q.dns(), &p[V4_DNS..]);
    assert_eq!(q.question_end(), q.dns().len());
    assert_eq!(q.question(), &q.dns()[12..]);
}

#[test]
fn parses_aaaa_query_v6() {
    let p = build_query_v6("example.org", 28);
    let q = parse_query(&p).expect("valid");
    assert_eq!(q.qtype(), 28);
    assert_eq!(q.name(), "example.org");
    assert!(matches!(q.ip(), IpAddrPair::V6 { .. }));
}

#[test]
fn every_truncated_prefix_is_rejected() {
    for p in [
        build_query_v4("a.example.com", 1),
        build_query_v6("a.example.com", 28),
    ] {
        for n in 0..p.len() {
            assert!(parse_query(&p[..n]).is_none(), "prefix {n} accepted");
        }
    }
}

#[test]
fn trailing_padding_is_ignored_v4() {
    let mut p = build_query_v4("a.example.com", 1);
    let len = p.len();
    p.extend_from_slice(&[0xAA; 7]);
    let q = parse_query(&p).expect("valid");
    assert_eq!(q.dns().len(), len - V4_DNS);
}

#[test]
fn edns_arcount_still_parses() {
    let mut p = build_query_v4("a.example.com", 1);
    let q_end = p.len() - V4_DNS;
    // ARCOUNT = 1 and append an OPT record.
    p[V4_DNS + 11] = 1;
    p.extend_from_slice(&[0, 0, 41, 0x10, 0, 0, 0, 0, 0, 0, 0]);
    let total = p.len() as u16;
    p[2..4].copy_from_slice(&total.to_be_bytes());
    let udp_len = (p.len() - 20) as u16;
    p[24..26].copy_from_slice(&udp_len.to_be_bytes());
    let q = parse_query(&p).expect("valid");
    assert_eq!(q.question_end(), q_end);
    assert!(q.dns().len() > q.question_end());
}

#[test]
fn rejects_wrong_dst_port() {
    let mut p = build_query_v4("a.example.com", 1);
    p[22..24].copy_from_slice(&80u16.to_be_bytes());
    assert!(parse_query(&p).is_none());
}

#[test]
fn rejects_response() {
    let mut p = build_query_v4("a.example.com", 1);
    p[V4_DNS + 2] |= 0x80;
    assert!(parse_query(&p).is_none());
}

#[test]
fn rejects_nonzero_opcode() {
    let mut p = build_query_v4("a.example.com", 1);
    p[V4_DNS + 2] |= 0x08;
    assert!(parse_query(&p).is_none());
}

#[test]
fn rejects_qdcount_two() {
    let mut p = build_query_v4("a.example.com", 1);
    p[V4_DNS + 5] = 2;
    assert!(parse_query(&p).is_none());
}

#[test]
fn rejects_compression_pointer() {
    let mut p = build_query_v4("a.example.com", 1);
    p[V4_DNS + 12] = 0xC0;
    assert!(parse_query(&p).is_none());
}

#[test]
fn rejects_reserved_label_type_0x40() {
    let mut p = build_query_v4("a.example.com", 1);
    p[V4_DNS + 12] = 0x40;
    assert!(parse_query(&p).is_none());
}

#[test]
fn rejects_root_name() {
    let p = build_query_v4("", 1);
    assert!(parse_query(&p).is_none());
}

#[test]
fn rejects_non_ascii_label_byte() {
    let mut p = build_query_v4("a.example.com", 1);
    p[V4_DNS + 13] = 0xE9;
    assert!(parse_query(&p).is_none());
}

#[test]
fn rejects_ipv4_more_fragments() {
    let mut p = build_query_v4("a.example.com", 1);
    p[6] = 0x20;
    assert!(parse_query(&p).is_none());
}

#[test]
fn rejects_ipv4_fragment_offset() {
    let mut p = build_query_v4("a.example.com", 1);
    p[7] = 1;
    assert!(parse_query(&p).is_none());
}

#[test]
fn rejects_ipv4_total_length_beyond_buffer() {
    let mut p = build_query_v4("a.example.com", 1);
    let l = (p.len() as u16 + 1).to_be_bytes();
    p[2..4].copy_from_slice(&l);
    assert!(parse_query(&p).is_none());
}

#[test]
fn rejects_ipv6_hop_by_hop() {
    let mut p = build_query_v6("a.example.com", 28);
    p[6] = 0;
    assert!(parse_query(&p).is_none());
}

#[test]
fn rejects_ipv6_payload_length_beyond_buffer() {
    let mut p = build_query_v6("a.example.com", 28);
    let l = ((p.len() - 40) as u16 + 1).to_be_bytes();
    p[4..6].copy_from_slice(&l);
    assert!(parse_query(&p).is_none());
}

#[test]
fn rejects_non_udp_protocol() {
    let mut p = build_query_v4("a.example.com", 1);
    p[9] = 6;
    assert!(parse_query(&p).is_none());
    let mut p6 = build_query_v6("a.example.com", 28);
    p6[6] = 6;
    assert!(parse_query(&p6).is_none());
}

#[test]
fn rejects_overlong_label_and_name() {
    // 63 'a' label, then patch the length byte to 64 and insert one more byte.
    let mut p = build_query_v4(&"a".repeat(63), 1);
    p[V4_DNS + 12] = 64;
    p.insert(V4_DNS + 13, b'a');
    let total = p.len() as u16;
    p[2..4].copy_from_slice(&total.to_be_bytes());
    let udp_len = (p.len() - 20) as u16;
    p[24..26].copy_from_slice(&udp_len.to_be_bytes());
    assert!(parse_query(&p).is_none());
    let long = vec!["a".repeat(60); 5].join(".");
    let p = build_query_v4(&long, 1);
    assert!(parse_query(&p).is_none());
}

#[test]
fn label_containing_dot_is_rejected() {
    let mut p = build_query_v4("abc.example.com", 1);
    p[V4_DNS + 14] = b'.';
    assert!(parse_query(&p).is_none());
}

#[test]
fn rejects_ipv4_ihl_below_5() {
    let mut p = build_query_v4("a.example.com", 1);
    p[0] = 0x44;
    assert!(parse_query(&p).is_none());
}

#[test]
fn accepts_ipv4_ihl_6_with_option() {
    let mut p = build_query_v4("a.example.com", 1);
    p[0] = 0x46;
    for _ in 0..4 {
        p.insert(20, 1); // NOP options
    }
    let total = p.len() as u16;
    p[2..4].copy_from_slice(&total.to_be_bytes());
    let q = parse_query(&p).expect("valid");
    assert_eq!(q.name(), "a.example.com");
    assert_eq!(q.dns(), &p[V4_DNS + 4..]);
}

#[test]
fn rejects_udp_length_too_small() {
    let mut p = build_query_v4("a.example.com", 1);
    p[24..26].copy_from_slice(&19u16.to_be_bytes());
    assert!(parse_query(&p).is_none());
}

#[test]
fn rejects_udp_length_beyond_payload() {
    let mut p = build_query_v4("a.example.com", 1);
    let l = ((p.len() - 20) as u16 + 1).to_be_bytes();
    p[24..26].copy_from_slice(&l);
    assert!(parse_query(&p).is_none());
}

#[test]
fn ipv6_trailing_padding_is_ignored() {
    let mut p = build_query_v6("a.example.com", 28);
    let n = p.len() - V6_DNS;
    p.extend_from_slice(&[0xAA; 5]);
    let q = parse_query(&p).expect("valid");
    assert_eq!(q.dns().len(), n);
}

#[test]
fn rejects_qdcount_zero() {
    let mut p = build_query_v4("a.example.com", 1);
    p[V4_DNS + 5] = 0;
    assert!(parse_query(&p).is_none());
}

#[test]
fn rejects_ipv6_fragment_header() {
    let mut p = build_query_v6("a.example.com", 28);
    p[6] = 44;
    assert!(parse_query(&p).is_none());
}
