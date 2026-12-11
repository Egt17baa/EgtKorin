#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Tests for check_no_listeners.py."""
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_no_listeners as cl  # noqa: E402

SCRIPT = Path(__file__).resolve().parent / "check_no_listeners.py"


def kt(text):
    return cl.scan_text(text, False)


def rs(text):
    return cl.scan_text(text, True)


class KotlinTest(unittest.TestCase):
    def test_server_classes_fail(self):
        for name in ("ServerSocket(0)", "LocalServerSocket(\"x\")", "ServerSocketChannel.open()",
                     "AsynchronousServerSocketChannel.open()", "object : NanoHTTPD(8080) {}",
                     "embeddedServer(Netty, 8080)", "HttpServer.create()"):
            self.assertEqual(len(kt("val s = %s\n" % name)), 1, name)

    def test_datagram_socket_on_a_fixed_port_fails(self):
        self.assertEqual(len(kt("val s = DatagramSocket(5353)\n")), 1)
        self.assertEqual(kt("val s = DatagramSocket()\n"), [])
        self.assertEqual(kt("val s = DatagramSocket(0)\n"), [])

    def test_comments_are_ignored(self):
        self.assertEqual(kt("// no ServerSocket here\n/* TcpListener\n ServerSocket */\nval a = 1\n"), [])

    def test_names_that_only_contain_the_word_pass(self):
        self.assertEqual(kt("val MyServerSocketFactory = 1\nclass ServerSocketsDoc\n"), [])

    def test_marker_needs_a_reason(self):
        self.assertEqual(kt("val s = ServerSocket(0) // no-listener-ok: loopback test double\n"), [])
        self.assertEqual(len(kt("val s = ServerSocket(0) // no-listener-ok:\n")), 1)


class RustTest(unittest.TestCase):
    def test_listeners_fail(self):
        self.assertEqual(len(rs("let l = TcpListener::bind(a)?;\n")), 1)
        self.assertEqual(len(rs("let l = std::os::unix::net::UnixListener::bind(p)?;\n")), 1)

    def test_udp_bind_to_a_fixed_port_fails(self):
        self.assertEqual(len(rs('fn f() {\n let s = UdpSocket::bind("0.0.0.0:5353")?;\n s.connect(a)?;\n}\n')), 1)
        self.assertEqual(len(rs("fn f() {\n let s = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 5353))?;\n s.connect(a)?;\n}\n")), 1)

    def test_udp_bind_port_zero_then_connect_passes(self):
        text = "fn connect(a: A) {\n    let s = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))?;\n    s.connect(a)?;\n}\n"
        self.assertEqual(rs(text), [])
        self.assertEqual(rs('fn f() {\n let s = UdpSocket::bind("0.0.0.0:0")?;\n s.connect(a)?;\n}\n'), [])

    def test_udp_bind_without_connect_fails(self):
        out = rs("fn f() {\n    let s = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))?;\n    s.recv_from(&mut b)?;\n}\n")
        self.assertEqual(len(out), 1)
        self.assertIn("without .connect(", out[0])

    def test_cfg_test_module_and_fn_are_skipped(self):
        text = ("fn ok() {}\n#[cfg(test)]\nmod tests {\n    fn t() {\n        let l = TcpListener::bind(a);\n"
                "        let s = \"}\";\n    }\n}\nfn after() { let x = TcpListener::bind(a); }\n")
        out = rs(text)
        self.assertEqual(len(out), 1)
        self.assertIn(":9:", out[0])
        self.assertEqual(rs("#[cfg(test)]\npub(crate) fn f() {\n    UdpSocket::bind(a);\n}\n"), [])

    def test_marker_allows_one_line(self):
        self.assertEqual(rs("let l = TcpListener::bind(a); // no-listener-ok: loopback fixture\n"), [])


class MainTest(unittest.TestCase):
    def tree(self, root, kotlin="val a = 1\n", rust="fn main() {}\n", test_rust=None):
        for rel, text in (("android/app/src/main/java/A.kt", kotlin), ("core/crates/x/src/lib.rs", rust),
                          ("core/crates/x/tests/t.rs", test_rust)):
            if text is not None:
                p = Path(root, rel)
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(text, encoding="utf-8")

    def run_main(self, **kw):
        with tempfile.TemporaryDirectory() as t:
            self.tree(t, **kw)
            return subprocess.run([sys.executable, str(SCRIPT), "--root", t], capture_output=True, text=True)

    def test_clean_tree_passes(self):
        r = self.run_main()
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_rust_tests_dir_is_not_scanned(self):
        self.assertEqual(self.run_main(test_rust="fn t() { TcpListener::bind(a); }\n").returncode, 0)

    def test_a_listener_fails_with_file_and_line(self):
        r = self.run_main(kotlin="val a = 1\nval s = ServerSocket(0)\n")
        self.assertEqual(r.returncode, 1)
        self.assertIn("A.kt:2:", r.stderr)

    def test_empty_tree_fails(self):
        with tempfile.TemporaryDirectory() as t:
            r = subprocess.run([sys.executable, str(SCRIPT), "--root", t], capture_output=True, text=True)
        self.assertEqual(r.returncode, 1)

    def test_the_current_repository_is_clean(self):
        r = subprocess.run([sys.executable, str(SCRIPT)], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)


if __name__ == "__main__":
    unittest.main()
