// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
//! EDNS0 on the forwarding path (spec §6.3). Platform-neutral.
//!
//! A client query without an OPT record is forwarded with one added (UDP payload 1232, DO=0, no
//! options), so the resolver can answer up to 1232 bytes instead of truncating at 512: DNS over
//! TCP to the virtual address is not served, so a truncated answer would be lost. The OPT the
//! resolver puts in its reply is then removed, because a client that sent no OPT must not get one
//! back (RFC 6891 §7). A query that already carries additional records (its own OPT, or anything
//! else) is forwarded and answered untouched.
//!
//! Replies are hostile input: every read is bounds-checked, and a reply whose OPT is malformed,
//! repeated, outside the additional section, not owned by the root, or carries an extended RCODE
//! (which cannot be expressed once the OPT is gone) is rejected, so the client gets SERVFAIL.

const DNS_HEADER: usize = 12;
const TYPE_OPT: u16 = 41;
/// UDP payload size advertised upstream: the DNS Flag Day 2020 value, safe without
/// fragmentation on IPv4 and IPv6.
pub(crate) const EDNS_PAYLOAD: u16 = 1232;
/// The OPT record added to queries: root name, TYPE 41, CLASS = payload size, TTL 0 (extended
/// RCODE 0, version 0, DO=0), RDLENGTH 0.
const OPT_RR: [u8; 11] = [
    0,
    0,
    41,
    EDNS_PAYLOAD.to_be_bytes()[0],
    EDNS_PAYLOAD.to_be_bytes()[1],
    0,
    0,
    0,
    0,
    0,
    0,
];
/// Most labels or pointers walked in one name (a 255-byte name has at most 127 labels).
const MAX_NAME_STEPS: usize = 128;

fn be16(b: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_be_bytes([
        *b.get(off)?,
        *b.get(off.checked_add(1)?)?,
    ]))
}

/// `dns[..question_end]` with an OPT record appended and ARCOUNT 1, when the query has no
/// answer, authority or additional records; `None` otherwise (forward the query as it is).
pub(crate) fn with_opt(dns: &[u8], question_end: usize) -> Option<Vec<u8>> {
    if dns.get(6..DNS_HEADER)? != [0; 6] {
        return None;
    }
    let mut out = Vec::with_capacity(question_end + OPT_RR.len());
    out.extend_from_slice(dns.get(..question_end)?);
    out.extend_from_slice(&OPT_RR);
    out.get_mut(10..12)?.copy_from_slice(&1u16.to_be_bytes());
    Some(out)
}

/// The exact inverse of [`with_opt`]: `payload` without the OPT record the filter added, with
/// ARCOUNT 0. `None` unless ANCOUNT and NSCOUNT are 0, ARCOUNT is 1 and the payload ends with
/// exactly that record (so a client's own OPT, or any other additional record, is never touched).
pub(crate) fn without_opt(payload: &[u8]) -> Option<Vec<u8>> {
    let end = payload.len().checked_sub(OPT_RR.len())?;
    if end < DNS_HEADER
        || payload.get(6..DNS_HEADER)? != [0, 0, 0, 0, 0, 1]
        || payload.get(end..)? != OPT_RR
    {
        return None;
    }
    let mut out = payload.get(..end)?.to_vec();
    out.get_mut(10..12)?.copy_from_slice(&[0, 0]);
    Some(out)
}

/// RCODE FORMERR: the resolver did not understand the query (an old one, about the OPT record).
const RCODE_FORMERR: u8 = 1;
/// RCODE NOTIMP: the resolver does not implement what was asked (some answer this to EDNS0).
const RCODE_NOTIMP: u8 = 4;

/// Whether `reply` is a response (QR set) with RCODE FORMERR or NOTIMP, the two answers of a
/// resolver that rejects EDNS0 (RFC 6891 §7). Only the header is read: old servers answer
/// FORMERR without a question section.
pub(crate) fn rejects_edns(reply: &[u8]) -> bool {
    let Some(&[_, _, flags_hi, flags_lo]) = reply.first_chunk::<4>() else {
        return false;
    };
    reply.len() >= DNS_HEADER
        && flags_hi & 0x80 != 0
        && matches!(flags_lo & 0x0f, RCODE_FORMERR | RCODE_NOTIMP)
}

/// Offset just after the (possibly compressed) name at `pos`. Pointers are not followed: a name
/// ends at its first pointer.
fn skip_name(m: &[u8], mut pos: usize) -> Option<usize> {
    for _ in 0..MAX_NAME_STEPS {
        let len = *m.get(pos)?;
        match len {
            0 => return pos.checked_add(1),
            1..=63 => pos = pos.checked_add(1 + usize::from(len))?,
            0xC0..=0xFF => {
                m.get(pos + 1)?;
                return pos.checked_add(2);
            }
            // 0x40 and 0x80: reserved label types.
            _ => return None,
        }
    }
    None
}

/// One resource record at `pos`: `(type, end)`, plus whether its owner is the root name.
fn read_rr(m: &[u8], pos: usize) -> Option<(u16, usize, bool)> {
    let name_end = skip_name(m, pos)?;
    let rtype = be16(m, name_end)?;
    let rdlen = usize::from(be16(m, name_end.checked_add(8)?)?);
    let end = name_end.checked_add(10)?.checked_add(rdlen)?;
    if end > m.len() {
        return None;
    }
    Some((rtype, end, name_end == pos + 1))
}

/// Removes the OPT record from an upstream reply to a query that had one added. A reply without
/// OPT is returned as is. `None` (answer SERVFAIL) if the reply is malformed, has an OPT outside
/// the additional section, more than one OPT, an OPT whose owner is not the root, or a non-zero
/// extended RCODE.
pub(crate) fn strip_opt(reply: &[u8]) -> Option<Vec<u8>> {
    let qd = be16(reply, 4)?;
    let an = be16(reply, 6)?;
    let ns = be16(reply, 8)?;
    let ar = be16(reply, 10)?;
    let mut pos = DNS_HEADER;
    for _ in 0..qd {
        pos = skip_name(reply, pos)?.checked_add(4)?;
        if pos > reply.len() {
            return None;
        }
    }
    for _ in 0..u32::from(an) + u32::from(ns) {
        let (rtype, end, _) = read_rr(reply, pos)?;
        if rtype == TYPE_OPT {
            return None;
        }
        pos = end;
    }
    let mut opt: Option<(usize, usize)> = None;
    for _ in 0..ar {
        let (rtype, end, root) = read_rr(reply, pos)?;
        if rtype == TYPE_OPT {
            // TTL byte 0 is the upper 8 bits of the extended RCODE.
            if opt.is_some() || !root || *reply.get(pos + 5)? != 0 {
                return None;
            }
            opt = Some((pos, end));
        }
        pos = end;
    }
    let Some((start, end)) = opt else {
        return Some(reply.to_vec());
    };
    let mut out = Vec::with_capacity(reply.len() - (end - start));
    out.extend_from_slice(reply.get(..start)?);
    out.extend_from_slice(reply.get(end..)?);
    out.get_mut(10..12)?
        .copy_from_slice(&(ar - 1).to_be_bytes());
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Header with the given counts, question `a.example IN A`.
    fn msg(an: u16, ns: u16, ar: u16) -> Vec<u8> {
        let mut m = vec![0x12, 0x34, 0x81, 0x80, 0, 1];
        m.extend_from_slice(&an.to_be_bytes());
        m.extend_from_slice(&ns.to_be_bytes());
        m.extend_from_slice(&ar.to_be_bytes());
        m.extend_from_slice(b"\x01a\x07example\x00\x00\x01\x00\x01");
        m
    }

    const A_RR: [u8; 16] = [0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1, 2, 3, 4];

    #[test]
    fn with_opt_appends_after_the_question() {
        let mut q = msg(0, 0, 0);
        q[2] = 1; // a query
        let end = q.len();
        q.extend_from_slice(b"trailing junk");
        let out = with_opt(&q, end).unwrap();
        assert_eq!(&out[..10], &q[..10]);
        assert_eq!(&out[10..12], &[0, 1]);
        assert_eq!(&out[12..end], &q[12..end]);
        assert_eq!(&out[end..], &OPT_RR);
        assert_eq!(&OPT_RR[3..5], &[0x04, 0xD0], "payload 1232");
        assert_eq!(
            with_opt(&msg(0, 0, 1), end),
            None,
            "existing records: unchanged"
        );
        assert_eq!(with_opt(&msg(1, 0, 0), end), None);
        assert_eq!(with_opt(&[0; 11], 11), None);
    }

    #[test]
    fn strip_removes_the_single_opt() {
        let mut r = msg(1, 0, 1);
        r.extend_from_slice(&A_RR);
        let base = r.clone();
        r.extend_from_slice(&OPT_RR);
        let out = strip_opt(&r).unwrap();
        let mut want = base;
        want[11] = 0;
        assert_eq!(out, want);
        // No OPT: unchanged.
        let mut plain = msg(1, 0, 0);
        plain.extend_from_slice(&A_RR);
        assert_eq!(strip_opt(&plain).unwrap(), plain);
    }

    #[test]
    fn strip_keeps_other_additional_records() {
        let mut r = msg(0, 0, 3);
        r.extend_from_slice(&A_RR);
        r.extend_from_slice(&OPT_RR);
        r.extend_from_slice(&A_RR);
        let out = strip_opt(&r).unwrap();
        let mut want = msg(0, 0, 2);
        want.extend_from_slice(&A_RR);
        want.extend_from_slice(&A_RR);
        assert_eq!(out, want);
    }

    #[test]
    fn strip_rejects_malformed_opt() {
        let bad: Vec<Vec<u8>> = vec![
            // OPT in the answer section.
            [msg(1, 0, 0), OPT_RR.to_vec()].concat(),
            // OPT in the authority section.
            [msg(0, 1, 0), OPT_RR.to_vec()].concat(),
            // Two OPTs.
            [msg(0, 0, 2), OPT_RR.to_vec(), OPT_RR.to_vec()].concat(),
            // Truncated OPT.
            [msg(0, 0, 1), OPT_RR[..9].to_vec()].concat(),
            // RDLENGTH beyond the end.
            [msg(0, 0, 1), {
                let mut o = OPT_RR.to_vec();
                o[10] = 9;
                o
            }]
            .concat(),
            // Owner not the root.
            [msg(0, 0, 1), b"\x01x".to_vec(), OPT_RR.to_vec()].concat(),
            // Extended RCODE set (BADVERS).
            [msg(0, 0, 1), {
                let mut o = OPT_RR.to_vec();
                o[5] = 1;
                o
            }]
            .concat(),
            // ARCOUNT larger than the records present.
            [msg(0, 0, 2), OPT_RR.to_vec()].concat(),
            // Header only, question missing.
            msg(0, 0, 0)[..14].to_vec(),
            // Reserved label type in a record name.
            [msg(0, 0, 1), vec![0x40], OPT_RR.to_vec()].concat(),
        ];
        for (i, r) in bad.iter().enumerate() {
            assert_eq!(strip_opt(r), None, "case {i}");
        }
    }

    #[test]
    fn skip_name_is_bounded() {
        // 200 one-byte labels without a terminator: rejected, not walked forever.
        let m: Vec<u8> = std::iter::repeat_n([1u8, b'a'], 200).flatten().collect();
        assert_eq!(skip_name(&m, 0), None);
        assert_eq!(skip_name(&[0xC0], 0), None, "truncated pointer");
        assert_eq!(skip_name(&[0xC0, 0x0C], 0), Some(2));
    }

    #[test]
    fn without_opt_inverts_with_opt() {
        let mut q = msg(0, 0, 0);
        q[2] = 1;
        let end = q.len();
        let with = with_opt(&q, end).unwrap();
        assert_eq!(without_opt(&with), Some(q.clone()));
        // The trailing junk `with_opt` drops is not restored: the inverse is of its output.
        let mut junk = q.clone();
        junk.extend_from_slice(b"xx");
        assert_eq!(without_opt(&with_opt(&junk, end).unwrap()), Some(q));
    }

    #[test]
    fn without_opt_rejects_foreign_payloads() {
        let mut q = msg(0, 0, 0);
        q[2] = 1;
        let end = q.len();
        let ours = with_opt(&q, end).unwrap();
        // The client's own OPT, with an option (RDLENGTH 4).
        let mut client = msg(0, 0, 1);
        client.extend_from_slice(&[0, 0, 41, 0x10, 0, 0, 0, 0x80, 0, 0, 4, 0, 10, 0, 0]);
        // The client's OPT without options but another payload size / DO bit.
        let mut client_plain = msg(0, 0, 1);
        client_plain.extend_from_slice(&[0, 0, 41, 0x10, 0, 0, 0, 0x80, 0, 0, 0]);
        // ARCOUNT 2: another record before ours.
        let mut two = ours.clone();
        two[11] = 2;
        // Bytes after the OPT.
        let mut extra = ours.clone();
        extra.push(0);
        // ANCOUNT or NSCOUNT set.
        let mut an = ours.clone();
        an[7] = 1;
        let mut ns = ours.clone();
        ns[9] = 1;
        let cases: [&[u8]; 9] = [
            &client,
            &client_plain,
            &two,
            &extra,
            &an,
            &ns,
            &ours[..11],
            &OPT_RR,
            &[],
        ];
        for (i, c) in cases.iter().enumerate() {
            assert_eq!(without_opt(c), None, "case {i}");
        }
        // Header only plus our OPT (no question): still the exact inverse.
        let mut bare = vec![0u8; 12];
        bare[11] = 1;
        bare.extend_from_slice(&OPT_RR);
        assert_eq!(without_opt(&bare), Some(vec![0u8; 12]));
    }

    #[test]
    fn edns_rejection_is_read_from_the_header() {
        let mut r = vec![0x12, 0x34, 0x80, 0x01, 0, 0, 0, 0, 0, 0, 0, 0];
        assert!(rejects_edns(&r), "FORMERR, header only");
        r[3] = 0x04;
        assert!(rejects_edns(&r), "NOTIMP");
        r[3] = 0x84; // RA + NOTIMP
        assert!(rejects_edns(&r));
        for rcode in [0u8, 2, 3, 5, 9, 15] {
            r[3] = rcode;
            assert!(!rejects_edns(&r), "RCODE {rcode}");
        }
        r[3] = 1;
        r[2] = 0x00;
        assert!(!rejects_edns(&r), "QR clear: not a reply");
        r[2] = 0x80;
        assert!(!rejects_edns(&r[..11]), "shorter than a header");
    }
}
