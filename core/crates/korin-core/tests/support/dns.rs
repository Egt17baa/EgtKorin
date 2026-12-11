// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
//! Shared DNS packet builders for integration tests (checksums are zero).

fn dns_payload(name: &str, qtype: u16) -> Vec<u8> {
    let mut d = Vec::new();
    d.extend_from_slice(&0x1234u16.to_be_bytes()); // id
    d.extend_from_slice(&0x0100u16.to_be_bytes()); // RD=1
    d.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    d.extend_from_slice(&[0; 6]); // AN, NS, AR
    for label in name.split('.').filter(|l| !l.is_empty()) {
        assert!(label.len() <= 63, "label too long for builder");
        d.push(label.len() as u8);
        d.extend_from_slice(label.as_bytes());
    }
    d.push(0);
    d.extend_from_slice(&qtype.to_be_bytes());
    d.extend_from_slice(&1u16.to_be_bytes()); // IN
    d
}

fn udp_segment(dns: &[u8]) -> Vec<u8> {
    let mut u = Vec::new();
    u.extend_from_slice(&40000u16.to_be_bytes());
    u.extend_from_slice(&53u16.to_be_bytes());
    u.extend_from_slice(&((8 + dns.len()) as u16).to_be_bytes());
    u.extend_from_slice(&0u16.to_be_bytes());
    u.extend_from_slice(dns);
    u
}

/// IPv4/UDP DNS query 10.0.0.2:40000 -> 10.111.222.1:53.
pub fn build_query_v4(name: &str, qtype: u16) -> Vec<u8> {
    let udp = udp_segment(&dns_payload(name, qtype));
    let mut p = vec![0x45, 0];
    p.extend_from_slice(&((20 + udp.len()) as u16).to_be_bytes());
    p.extend_from_slice(&[0, 0, 0, 0, 64, 17, 0, 0]);
    p.extend_from_slice(&[10, 0, 0, 2]);
    p.extend_from_slice(&[10, 111, 222, 1]);
    p.extend_from_slice(&udp);
    p
}

/// IPv6/UDP DNS query fd00::2 -> fd00::1, port 40000 -> 53.
pub fn build_query_v6(name: &str, qtype: u16) -> Vec<u8> {
    let udp = udp_segment(&dns_payload(name, qtype));
    let mut p = vec![0x60, 0, 0, 0];
    p.extend_from_slice(&(udp.len() as u16).to_be_bytes());
    p.extend_from_slice(&[17, 64]);
    let mut src = [0u8; 16];
    src[0] = 0xfd;
    src[15] = 2;
    let mut dst = src;
    dst[15] = 1;
    p.extend_from_slice(&src);
    p.extend_from_slice(&dst);
    p.extend_from_slice(&udp);
    p
}
