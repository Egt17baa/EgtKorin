#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Tests for e2e_dns_stub.py: the fixed answers, the 512-byte / EDNS0 size limits and the probe, over a
real UDP socket on an ephemeral loopback port."""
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
