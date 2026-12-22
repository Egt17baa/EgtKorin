#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""Fixed-answer DNS resolver over UDP for the emulator end-to-end tests (docs/android.md, "Pruebas en
el emulador").

The engine accepts upstream resolvers on port 53 only, so CI runs this on the runner as
127.0.0.1:53, which the emulator reaches as 10.0.2.2:53. Its answers never depend on the network:
- ok.e2e.test: A 192.0.2.1, AAAA 2001:db8::1 (documentation addresses);
- big.e2e.test: BIG A records (an answer of about 990 bytes: over 512, under the engine's 1232);
- huge.e2e.test: HUGE A records (about 1630 bytes: over 1232);
- any other name under e2e.test: NXDOMAIN; anything else: REFUSED.
- seen-<32 hex>.e2e.test: whether an earlier query asked for the name whose SHA-256 (lower case, no final dot) starts
  with those digits: A 192.0.2.2 if so, NXDOMAIN if not (Plan 5c Task 24, `checker_makes_no_dns_query`). The names
  asked are kept in memory only, as those digits, and never printed.
Like a real resolver it never sends more than the client can take: 512 bytes without EDNS0, the
advertised UDP payload size with it (never less than 512). A larger answer is sent truncated: TC set
and no records but the OPT. A query with EDNS0 gets an OPT (payload 1232) back. Malformed queries
get no answer.

`--probe` sends one query for ok.e2e.test and exits 0 only if 192.0.2.1 comes back (CI readiness).
Standard library only.
"""
import argparse
import hashlib
import re
import socket
import struct
import sys

ZONE = ("e2e", "test")
OK_V4 = bytes([192, 0, 2, 1])
OK_V6 = bytes.fromhex("20010db8000000000000000000000001")
SEEN_V4 = bytes([192, 0, 2, 2])
SEEN = re.compile(r"seen-([0-9a-f]{32})")
SEEN_MAX = 100_000  # the names kept (a soak asks for a dozen): past it no new one is, and seen- answers REFUSED
BIG = 60
HUGE = 100
TTL = 60
PAYLOAD = 1232
TYPE_A, TYPE_AAAA, TYPE_OPT, CLASS_IN = 1, 28, 41, 1
NOERROR, NXDOMAIN, REFUSED = 0, 3, 5
HEADER = 12


def parse_question(msg):
    """(labels, qtype, qclass, end) of the single question, or None if the query is malformed."""
    if len(msg) < HEADER:
        return None
    flags, qd = struct.unpack("!HH", msg[2:6])
    if flags & 0x8000 or (flags >> 11) & 0xF or qd != 1:
        return None
    pos, labels = HEADER, []
    while True:
        if pos >= len(msg):
            return None
        n = msg[pos]
        pos += 1
        if n == 0:
            break
        if n > 63 or pos + n > len(msg):
            return None
        labels.append(msg[pos:pos + n].decode("ascii", "replace").lower())
        pos += n
    if pos + 4 > len(msg):
        return None
    qtype, qclass = struct.unpack("!HH", msg[pos:pos + 4])
    return labels, qtype, qclass, pos + 4


def client_payload(msg, end):
    """The UDP payload size the query advertises in its OPT record, or None without EDNS0."""
    _, _, an, ns, ar = struct.unpack("!HHHHH", msg[2:12])
    if an or ns or ar != 1 or len(msg) < end + 11:
        return None
    rr = msg[end:end + 11]
    if rr[0] != 0 or struct.unpack("!H", rr[1:3])[0] != TYPE_OPT:
        return None
    return struct.unpack("!H", rr[3:5])[0]


def name_hash(name):
    """How a name asked is kept: the first 32 hex digits of its SHA-256 (lower case, no final dot)."""
    return hashlib.sha256(name.rstrip(".").lower().encode("utf-8")).hexdigest()[:32]


def answers(labels, qtype, seen=frozenset()):
    """(rcode, rdata list) for a question; `seen` holds the name_hash of every name asked before it."""
    if tuple(labels[-2:]) != ZONE:
        return REFUSED, []
    host = ".".join(labels[:-2])
    asked = SEEN.fullmatch(host)
    if asked:
        if len(seen) >= SEEN_MAX:
            return REFUSED, []  # not every name was kept: «not seen» would not be true
        if asked.group(1) not in seen:
            return NXDOMAIN, []
        return NOERROR, [SEEN_V4] if qtype == TYPE_A else []
    v4 = {"ok": [OK_V4], "big": [bytes([192, 0, 2, i]) for i in range(1, BIG + 1)],
          "huge": [bytes([198, 51, 100, i]) for i in range(1, HUGE + 1)]}
    if host not in v4:
        return NXDOMAIN, []
    if qtype == TYPE_A:
        return NOERROR, v4[host]
    if qtype == TYPE_AAAA and host == "ok":
        return NOERROR, [OK_V6]
    return NOERROR, []


def build_reply(msg, seen=None):
    """The reply to the query `msg`, or None for a malformed query. With `seen` (a set), it answers seen- from it and
    adds the name asked."""
    q = parse_question(msg)
    if q is None:
        return None
    labels, qtype, qclass, end = q
    payload = client_payload(msg, end)
    limit = 512 if payload is None else max(512, payload)
    rcode, rdatas = answers(labels, qtype, seen or ()) if qclass == CLASS_IN else (REFUSED, [])
    if seen is not None and len(seen) < SEEN_MAX:
        seen.add(name_hash(".".join(labels)))
    rtype = TYPE_AAAA if qtype == TYPE_AAAA else TYPE_A
    records = b"".join(struct.pack("!HHHIH", 0xC00C, rtype, CLASS_IN, TTL, len(r)) + r for r in rdatas)
    opt = struct.pack("!BHHIH", 0, TYPE_OPT, PAYLOAD, 0, 0) if payload is not None else b""
    question = msg[HEADER:end]
    # QR, opcode 0, AA, RD copied from the query, RA.
    flags = 0x8000 | 0x0400 | (struct.unpack("!H", msg[2:4])[0] & 0x0100) | 0x0080 | rcode
    ancount = len(rdatas)
    if HEADER + len(question) + len(records) + len(opt) > limit:
        flags |= 0x0200  # TC: the answer does not fit, the client must retry another way
        records, ancount = b"", 0
    head = msg[:2] + struct.pack("!HHHHH", flags, 1, ancount, 0, 1 if opt else 0)
    return head + question + records + opt


def query(name, qtype=TYPE_A, qid=0x1234, payload=None):
    """A query for `name`, with an OPT advertising `payload` if given."""
    q = struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 1 if payload else 0)
    for label in name.rstrip(".").split("."):
        q += bytes([len(label)]) + label.encode("ascii")
    q += b"\x00" + struct.pack("!HH", qtype, CLASS_IN)
    if payload:
        q += struct.pack("!BHHIH", 0, TYPE_OPT, payload, 0, 0)
    return q


def serve(host, port):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((host, port))
    print("e2e DNS stub on %s:%d" % (host, port), flush=True)
    seen = set()
    while True:
        serve_one(sock, seen)


def serve_one(sock, seen=None):
    """Answers one datagram. A socket error (ENOBUFS or EAGAIN under the soak's flood, an ICMP error
    reported on the socket) loses that one reply, never the stub: every later test depends on it."""
    try:
        msg, addr = sock.recvfrom(65535)
    except OSError as e:
        print("recvfrom failed: %s" % e, file=sys.stderr, flush=True)
        return
    try:
        reply = build_reply(msg, seen)
    except (struct.error, IndexError, ValueError):
        reply = None
    if reply is None:
        return
    try:
        sock.sendto(reply, addr)
    except OSError as e:
        print("sendto %s failed: %s" % (addr, e), file=sys.stderr, flush=True)


def probe(host, port, timeout):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        try:
            sock.sendto(query("ok.e2e.test"), (host, port))
            reply, _ = sock.recvfrom(65535)
        except OSError as e:
            print("probe failed: %s" % e, file=sys.stderr)
            return 1
    if reply[:2] == b"\x12\x34" and reply.endswith(OK_V4):
        print("probe ok: %s:%d answers ok.e2e.test" % (host, port))
        return 0
    print("probe failed: unexpected reply %s" % reply.hex(), file=sys.stderr)
    return 1


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=53)
    ap.add_argument("--probe", action="store_true", help="query the running stub once and exit")
    ap.add_argument("--timeout", type=float, default=2.0, help="probe timeout in seconds")
    args = ap.parse_args(argv)
    if args.probe:
        return probe(args.host, args.port, args.timeout)
    serve(args.host, args.port)
    return 0


if __name__ == "__main__":
    sys.exit(main())
