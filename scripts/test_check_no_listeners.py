#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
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

    def test_more_server_forms_fail(self):
        for code in ("f.createServerSocket(0)", "SSLServerSocketFactory.getDefault()", "val s = SSLServerSocket()",
                     "adapter.listenUsingRfcommWithServiceRecord(n, u)", "nsd.registerService(info, 1, l)",
                     "DatagramChannel.open().bind(a)", "DatagramSocket(null).bind(a)", "DatagramSocket(port)",
                     "DatagramSocket(p + 1)", "WebSocketServer(a)", "val e = CIOApplicationEngine()",
                     "chan.socket().listen(5)"):
            self.assertEqual(len(kt("fun f() { %s }\n" % code)), 1, code)

    def test_a_listener_after_a_string_with_slashes_is_not_hidden(self):
        self.assertEqual(len(kt('val u = "http://x"; val s = ServerSocket(0)\n')), 1)
        self.assertEqual(len(rs('let u = "http://x"; let l = TcpListener::bind(a);\n')), 1)
        self.assertEqual(len(kt('val a = "/*"\nval s = ServerSocket(0)\nval b = "*/"\n')), 1)

    def test_words_inside_strings_are_not_findings(self):
        self.assertEqual(kt('val m = "ServerSocket is forbidden"\nval c = \'"\'\n'), [])
        self.assertEqual(kt('val m = """\nTcpListener "quoted" ServerSocket\n"""\nval x = 1\n'), [])

    def test_register_receiver_needs_not_exported(self):
        bad = "ContextCompat.registerReceiver(context, receiver, filter, ContextCompat.RECEIVER_EXPORTED)\n"
        self.assertEqual(len(kt(bad)), 1)
        self.assertEqual(len(kt("context.registerReceiver(receiver, filter)\n")), 1)
        good = "ContextCompat.registerReceiver(\n    context, receiver, filter(),\n    ContextCompat.RECEIVER_NOT_EXPORTED)\n"
        self.assertEqual(kt(good), [])
        self.assertEqual(kt("unregisterReceiver(old)\n"), [])

    def test_datagram_socket_alias_fails(self):
        # Audit M6: an import alias or type alias must not hide DatagramSocket(port).
        self.assertTrue(kt("import java.net.DatagramSocket as DS\nval s = DS(5353)\n"))
        self.assertTrue(kt("typealias DS = java.net.DatagramSocket\nval s = DS(5353)\n"))
        self.assertTrue(kt("val make = ::DatagramSocket\n"))
        self.assertEqual(kt("import java.net.DatagramSocket\nval s = DatagramSocket()\n"), [])

    def test_marker_needs_a_reason(self):
        self.assertEqual(kt("val s = ServerSocket(0) // no-listener-ok: loopback test double\n"), [])
        self.assertEqual(len(kt("val s = ServerSocket(0) // no-listener-ok:\n")), 1)


class RustTest(unittest.TestCase):
    def test_listeners_fail(self):
        self.assertEqual(len(rs("let l = TcpListener::bind(a)?;\n")), 1)
        self.assertEqual(len(rs("let l = std::os::unix::net::UnixListener::bind(p)?;\n")), 1)

    def test_udp_socket_alias_fails(self):
        # Audit M6: `use ... UdpSocket as X` then X::bind(...) bypassed the bind checks.
        self.assertTrue(rs('use std::net::UdpSocket as Sock;\nfn f() {\n let s = Sock::bind("0.0.0.0:5353");\n}\n'))
        self.assertTrue(rs("use std::net::{Ipv4Addr, UdpSocket as U};\n"))
        self.assertTrue(rs("type Sock = std::net::UdpSocket;\n"))
        self.assertEqual(rs("use std::net::UdpSocket;\n"), [])

    def test_udp_bind_to_a_fixed_port_fails(self):
        self.assertEqual(len(rs('fn f() {\n let s = UdpSocket::bind("0.0.0.0:5353")?;\n s.connect(a)?;\n}\n')), 1)
        self.assertEqual(len(rs("fn f() {\n let s = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 5353))?;\n s.connect(a)?;\n}\n")), 1)

    def test_more_rust_forms_fail(self):
        for code in ("libc::listen(fd, 5)", "sock.listen(128)?", "let s = UnixDatagram::bind(p)?"):
            self.assertEqual(len(rs("fn f() {\n %s;\n}\n" % code)), 1, code)

    def test_udp_bind_variable_port_needs_connect_on_that_socket(self):
        ok = "fn f() {\n let s = UdpSocket::bind(local)?;\n s.connect(a)?;\n}\n"
        self.assertEqual(rs(ok), [])
        other = "fn f() {\n let s = UdpSocket::bind(local)?;\n other.connect(a)?;\n}\n"
        self.assertEqual(len(rs(other)), 1)
        chained = "fn f() {\n (0..3).filter_map(|_| UdpSocket::bind((a, 0)).ok());\n x.connect(b);\n}\n"
        self.assertEqual(len(rs(chained)), 1)

    def test_rust_raw_string_braces_do_not_break_cfg_test_skipping(self):
        text = '#[cfg(test)]\nmod t {\n    const S: &str = r#"{ "#;\n    fn x() { TcpListener::bind(a); }\n}\nfn p() { TcpListener::bind(a); }\n'
        out = rs(text)
        self.assertEqual(len(out), 1)
        self.assertIn(":6:", out[0])

    def test_udp_bind_port_zero_then_connect_passes(self):
        text = "fn connect(a: A) {\n    let s = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))?;\n    s.connect(a)?;\n}\n"
        self.assertEqual(rs(text), [])
        self.assertEqual(rs('fn f() {\n let s = UdpSocket::bind("0.0.0.0:0")?;\n s.connect(a)?;\n}\n'), [])

    def test_udp_bind_without_connect_fails(self):
        out = rs("fn f() {\n    let s = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))?;\n    s.recv_from(&mut b)?;\n}\n")
        self.assertEqual(len(out), 1)
        self.assertIn("unconnected", out[0])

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
