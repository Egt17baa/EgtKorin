#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""Tests for e2e_dns_stub.py: the fixed answers, the 512-byte / EDNS0 size limits and the probe, over a
real UDP socket on an ephemeral loopback port."""
import contextlib
import io
import struct
import subprocess
import sys
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import e2e_dns_stub as st  # noqa: E402

SCRIPT = Path(__file__).resolve().parent / "e2e_dns_stub.py"


def header(reply):
    return struct.unpack("!HHHHHH", reply[:12])


class ReplyTest(unittest.TestCase):
    def test_ok_answers_a_and_aaaa(self):
        r = st.build_reply(st.query("OK.e2e.test"))
        qid, flags, qd, an, ns, ar = header(r)
        self.assertEqual((qid, flags & 0x820F, qd, an, ns, ar), (0x1234, 0x8000, 1, 1, 0, 0))
        self.assertTrue(r.endswith(st.OK_V4))
        self.assertIn(b"\x02OK\x03e2e\x04test\x00", r, "question echoed as asked")
        r6 = st.build_reply(st.query("ok.e2e.test", qtype=st.TYPE_AAAA))
        self.assertTrue(r6.endswith(st.OK_V6))

    def test_unknown_names(self):
        self.assertEqual(header(st.build_reply(st.query("nope.e2e.test")))[1] & 0xF, st.NXDOMAIN)
        self.assertEqual(header(st.build_reply(st.query("example.com")))[1] & 0xF, st.REFUSED)

    def test_big_is_truncated_without_edns_and_whole_with_it(self):
        plain = st.build_reply(st.query("big.e2e.test"))
        self.assertLessEqual(len(plain), 512)
        self.assertTrue(header(plain)[1] & 0x0200, "TC")
        self.assertEqual(header(plain)[3], 0)
        edns = st.build_reply(st.query("big.e2e.test", payload=1232))
        _, flags, _, an, _, ar = header(edns)
        self.assertFalse(flags & 0x0200)
        self.assertEqual((an, ar), (st.BIG, 1))
        self.assertGreater(len(edns), 512)
        self.assertLessEqual(len(edns), 1232)

    def test_huge_needs_more_than_1232(self):
        small = st.build_reply(st.query("huge.e2e.test", payload=1232))
        self.assertTrue(header(small)[1] & 0x0200)
        self.assertLessEqual(len(small), 1232)
        whole = st.build_reply(st.query("huge.e2e.test", payload=4096))
        self.assertEqual(header(whole)[3], st.HUGE)
        self.assertGreater(len(whole), 1232)

    def test_tiny_advertised_payload_counts_as_512(self):
        r = st.build_reply(st.query("ok.e2e.test", payload=100))
        self.assertEqual(header(r)[3], 1)

    def test_malformed_queries_get_nothing(self):
        q = st.query("ok.e2e.test")
        for bad in (b"", q[:11], q[:20], bytes([q[0], q[1], 0x81]) + q[3:], q[:4] + b"\x00\x02" + q[6:],
                    q[:12] + b"\x40" + q[13:]):
            self.assertIsNone(st.build_reply(bad), bad.hex())


class FakeSocket:
    """recvfrom gives the queued datagrams (or raises the queued errors); sendto raises send_error."""

    def __init__(self, incoming, send_error=None):
        self.incoming = list(incoming)
        self.send_error = send_error
        self.sent = []

    def recvfrom(self, _size):
        item = self.incoming.pop(0)
        if isinstance(item, Exception):
            raise item
        return item, ("10.0.2.15", 40000)

    def sendto(self, data, addr):
        if self.send_error is not None:
            raise self.send_error
        self.sent.append((data, addr))


class ServeOneTest(unittest.TestCase):
    def test_socket_errors_lose_one_reply_not_the_stub(self):
        q = st.query("ok.e2e.test")
        failing = FakeSocket([q], send_error=OSError(105, "No buffer space available"))
        with contextlib.redirect_stderr(io.StringIO()) as err:
            st.serve_one(failing)  # must not raise
            st.serve_one(FakeSocket([OSError(111, "Connection refused")]))
        self.assertIn("sendto", err.getvalue())
        self.assertIn("recvfrom", err.getvalue())
        ok = FakeSocket([q, b"junk"])
        st.serve_one(ok)
        st.serve_one(ok)
        self.assertEqual(len(ok.sent), 1)  # the junk gets no reply
        self.assertEqual(ok.sent[0][0], st.build_reply(q))


class SeenTest(unittest.TestCase):
    """`checker_makes_no_dns_query` (Plan 5c Task 24) rests on this: a name asked is seen, one not asked is not."""

    def ask(self, seen, name, qtype=st.TYPE_A):
        reply = st.build_reply(st.query(name, qtype), seen)
        return reply[3] & 0xF, struct.unpack("!H", reply[6:8])[0], reply

    def test_only_a_name_asked_before_is_seen(self):
        seen = set()
        probe = "seen-%s.e2e.test" % st.name_hash("unico-1.example")
        self.assertEqual((st.NXDOMAIN, 0), self.ask(seen, probe)[:2])
        self.assertEqual(st.REFUSED, self.ask(seen, "Unico-1.example")[0])
        rcode, count, reply = self.ask(seen, probe)
        self.assertEqual((st.NOERROR, 1), (rcode, count))
        self.assertTrue(reply.endswith(st.SEEN_V4))
        other = "seen-%s.e2e.test" % st.name_hash("unico-2.example")
        self.assertEqual(st.NXDOMAIN, self.ask(seen, other)[0])

    def test_names_are_kept_only_as_digits_of_their_hash(self):
        seen = set()
        self.ask(seen, "unico-1.example")
        self.assertEqual({st.name_hash("unico-1.example")}, seen)
        self.assertRegex(next(iter(seen)), "^[0-9a-f]{32}$")

    def test_a_full_memory_never_says_not_seen(self):
        full = {str(i) for i in range(st.SEEN_MAX)}
        self.assertEqual(st.REFUSED, self.ask(full, "seen-%s.e2e.test" % st.name_hash("x.example"))[0])


class ServeTest(unittest.TestCase):
    def test_probe_against_a_running_stub(self):
        port = 20000 + (int(time.time() * 1000) % 20000)
        server = subprocess.Popen([sys.executable, str(SCRIPT), "--port", str(port)],
                                  stdout=subprocess.PIPE, text=True)
        try:
            self.assertIn("e2e DNS stub", server.stdout.readline())
            r = subprocess.run([sys.executable, str(SCRIPT), "--probe", "--port", str(port)],
                               capture_output=True, text=True, timeout=10)
            self.assertEqual(r.returncode, 0, r.stderr)
        finally:
            server.kill()
            server.wait()
            server.stdout.close()
        r = subprocess.run([sys.executable, str(SCRIPT), "--probe", "--port", str(port), "--timeout", "0.3"],
                           capture_output=True, text=True, timeout=10)
        self.assertEqual(r.returncode, 1)


if __name__ == "__main__":
    unittest.main()
