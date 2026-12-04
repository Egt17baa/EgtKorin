#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Tests for fetch_sources.py. Network: only a local http.server on 127.0.0.1."""
import contextlib
import io
import json
import os
import sys
import tempfile
import threading
import unittest
import zipfile
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import fetch_sources as fs  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
SECRET = "S3CR3T-VALUE-123"


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        srv = self.server
        srv.hits[self.path] = srv.hits.get(self.path, 0) + 1
        route = srv.routes.get(self.path.split("?")[0])
        if route is None:
            self.send_response(404)
            self.end_headers()
            return
        status, body, headers = route
        self.send_response(status)
        for k, v in headers.items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def make_zip(files):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in files.items():
            z.writestr(name, data)
    return buf.getvalue()


def src(base, sid="a", path="/a", **kw):
    d = {"id": sid, "kind": "ads", "format": "domains", "url": base + path, "archive": None,
         "auth": None, "max_bytes": 1000, "name": "N", "license": "MIT",
         "legal": "docs/legal/fuentes-de-datos.md#x"}
    d.update(kw)
    return d


class Base(unittest.TestCase):
    def setUp(self):
        self.server = HTTPServer(("127.0.0.1", 0), Handler)
        self.server.routes = {}
        self.server.hits = {}
        threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.base = "http://127.0.0.1:%d" % self.server.server_address[1]
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.tmpdir = Path(self.tmp.name)
        env = mock.patch.dict(os.environ, {"no_proxy": "127.0.0.1", "NO_PROXY": "127.0.0.1",
                                           "ABUSECH_AUTH_KEY": SECRET})
        env.start()
        self.addCleanup(env.stop)
        self.sleeps = []

    def route(self, path, body=b"", status=200, headers=None):
        self.server.routes[path] = (status, body, headers or {})

    def write_sources(self, sources):
        p = self.tmpdir / "sources.json"
        p.write_text(json.dumps({"version": 1, "sources": sources}))
        return p

    def one(self, **kw):
        sources = fs.load_sources(self.write_sources([src(self.base, **kw)]), allow_insecure_localhost=True)
        return sources[0]

    def opener(self):
        return fs.build_opener(allow_insecure_localhost=True)

    def fetch(self, source):
        out = self.tmpdir / "out"
        out.mkdir(exist_ok=True)
        return fs.fetch(source, out, self.opener(), sleep=self.sleeps.append)

    def run_main(self, sources, extra=("--allow-insecure-localhost",)):
        out = self.tmpdir / "out"
        argv = ["--sources", str(self.write_sources(sources)), "--out", str(out), *extra]
        o, e = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(o), contextlib.redirect_stderr(e):
            code = fs.main(argv, sleep=self.sleeps.append)
        return code, o.getvalue(), e.getvalue(), out


class FetchPlain(Base):
    def test_download_ok(self):
        self.route("/a", b"x.example\ny.example\n")
        p = self.fetch(self.one())
        self.assertEqual(p.name, "a")
        self.assertEqual(p.read_bytes(), b"x.example\ny.example\n")
        self.assertEqual(sorted(q.name for q in p.parent.iterdir()), ["a"])

    def test_too_big_fails_without_file(self):
        self.route("/a", b"x" * 1001)
        out = self.tmpdir / "out"
        with self.assertRaises(fs.FetchError):
            self.fetch(self.one())
        self.assertEqual(list(out.iterdir()), [])
        self.assertEqual(self.sleeps, [])

    def test_exactly_max_ok(self):
        self.route("/a", b"x" * 1000)
        self.assertEqual(len(self.fetch(self.one()).read_bytes()), 1000)

    def test_404_fails_immediately(self):
        with self.assertRaises(fs.FetchError):
            self.fetch(self.one())
        self.assertEqual(self.server.hits["/a"], 1)
        self.assertEqual(self.sleeps, [])

    def test_500_retries_three_times(self):
        self.route("/a", b"boom", status=500)
        with self.assertRaises(fs.FetchError):
            self.fetch(self.one())
        self.assertEqual(self.server.hits["/a"], 3)
        self.assertEqual(len(self.sleeps), 2)
        self.assertEqual(list((self.tmpdir / "out").iterdir()), [])

    def test_network_error_retries(self):
        s = self.one()
        self.server.shutdown()
        self.server.server_close()
        with self.assertRaises(fs.FetchError):
            self.fetch(s)
        self.assertEqual(len(self.sleeps), 2)

    def test_recovers_after_5xx(self):
        calls = {"n": 0}
        real = self.server.routes

        class R(dict):
            def get(_, k, d=None):
                calls["n"] += 1
                return (503, b"", {}) if calls["n"] == 1 else (200, b"ok.example\n", {})

        self.server.routes = R()
        self.assertEqual(self.fetch(self.one()).read_bytes(), b"ok.example\n")
        self.assertEqual(len(self.sleeps), 1)
        self.server.routes = real


class Redirects(Base):
    def test_follows_redirect(self):
        self.route("/a", status=302, headers={"Location": self.base + "/b"})
        self.route("/b", b"z.example\n")
        self.assertEqual(self.fetch(self.one()).read_bytes(), b"z.example\n")

    def test_redirect_to_remote_http_rejected(self):
        self.route("/a", status=302, headers={"Location": "http://example.invalid/b?token=" + SECRET})
        with self.assertRaises(fs.FetchError) as cm:
            self.fetch(self.one())
        self.assertNotIn(SECRET, str(cm.exception))
        self.assertEqual(self.server.hits["/a"], 1)

    def test_redirect_to_localhost_http_rejected_without_flag(self):
        self.route("/a", status=302, headers={"Location": self.base + "/b"})
        self.route("/b", b"z\n")
        s = self.one()
        out = self.tmpdir / "out"
        out.mkdir()
        with self.assertRaises(fs.FetchError):
            fs.fetch(s, out, fs.build_opener(allow_insecure_localhost=False), sleep=self.sleeps.append)
        self.assertNotIn("/b", self.server.hits)


class FetchZip(Base):
    def test_single_member(self):
        self.route("/a", make_zip({"list.txt": b"a.example\n"}))
        self.assertEqual(self.fetch(self.one(archive="zip")).read_bytes(), b"a.example\n")

    def test_no_members_zero_or_many_fails(self):
        self.route("/a", make_zip({}))
        with self.assertRaises(fs.FetchError):
            self.fetch(self.one(archive="zip"))
        self.route("/a", make_zip({"1": b"a", "2": b"b"}))
        with self.assertRaises(fs.FetchError):
            self.fetch(self.one(archive="zip"))

    def test_members_glob_joined_in_name_order(self):
        self.route("/a", make_zip({
            "pre/z/samples.sha256": b"zz",
            "pre/a/samples.sha256": b"aa",
            "pre/a/other.txt": b"nope",
            "pre/m/samples.sha256": b"mm\n",
            "pre/dir/": b"",
        }))
        p = self.fetch(self.one(archive="zip", members="*/samples.sha256"))
        self.assertEqual(p.read_bytes(), b"aa\nmm\n\nzz")

    def test_members_none_match_fails(self):
        self.route("/a", make_zip({"pre/x.txt": b"x"}))
        with self.assertRaises(fs.FetchError):
            self.fetch(self.one(archive="zip", members="*/samples.sha256"))

    def test_unsafe_names_rejected(self):
        for bad in ("../evil/samples.sha256", "/abs/samples.sha256", "a/../b/samples.sha256"):
            self.route("/a", make_zip({bad: b"x"}))
            with self.assertRaises(fs.FetchError, msg=bad):
                self.fetch(self.one(archive="zip", members="*samples.sha256"))

    def test_decompressed_cap_enforced_while_reading(self):
        self.route("/a", make_zip({"l.txt": b"0" * 5000}))
        s = self.one(archive="zip")
        self.assertLess(len(self.server.routes["/a"][1]), 1000)
        with self.assertRaises(fs.FetchError):
            self.fetch(s)
        self.assertEqual(list((self.tmpdir / "out").iterdir()), [])

    def test_decompressed_total_across_members(self):
        self.route("/a", make_zip({"p/1.t": b"1" * 600, "p/2.t": b"2" * 600}))
        with self.assertRaises(fs.FetchError):
            self.fetch(self.one(archive="zip", members="p/*"))

    def test_not_a_zip_fails(self):
        self.route("/a", b"<html>error</html>")
        with self.assertRaises(fs.FetchError):
            self.fetch(self.one(archive="zip"))


class LoadSources(Base):
    def load(self, sources, **kw):
        return fs.load_sources(self.write_sources(sources), **kw)

    def test_real_data_file(self):
        sources = fs.load_sources(ROOT / "data" / "sources.json")
        self.assertEqual(len(sources), 8)
        eset = [s for s in sources if s.id == "eset-malware-ioc"][0]
        self.assertEqual((eset.archive, eset.members), ("zip", "*/samples.sha256"))

    def test_http_remote_rejected(self):
        with self.assertRaises(fs.FetchError):
            self.load([src("http://example.com")], allow_insecure_localhost=True)

    def test_http_localhost_needs_flag(self):
        with self.assertRaises(fs.FetchError):
            self.load([src(self.base)])
        self.assertEqual(len(self.load([src(self.base)], allow_insecure_localhost=True)), 1)

    def test_auth_must_be_null(self):
        with self.assertRaises(fs.FetchError):
            self.load([src(self.base, auth="ABUSECH_AUTH_KEY")], allow_insecure_localhost=True)

    def test_unknown_missing_fields_and_members_without_zip(self):
        bad = [src(self.base, extra=1), src(self.base, members="*"), src(self.base, max_bytes=0),
               src(self.base, sid="Bad Id")]
        missing = src(self.base)
        del missing["name"]
        bad.append(missing)
        for b in bad:
            with self.assertRaises(fs.FetchError, msg=b):
                self.load([b], allow_insecure_localhost=True)

    def test_duplicate_id(self):
        with self.assertRaises(fs.FetchError):
            self.load([src(self.base), src(self.base)], allow_insecure_localhost=True)


class Cli(Base):
    def test_success_writes_all(self):
        self.route("/a", b"a.example\n")
        self.route("/b", make_zip({"p/s.sha256": b"h"}))
        code, o, e, out = self.run_main([src(self.base), src(self.base, sid="b", path="/b", archive="zip")])
        self.assertEqual(code, 0, e)
        self.assertEqual(sorted(p.name for p in out.iterdir()), ["a", "b"])
        self.assertEqual((out / "b").read_bytes(), b"h")

    def test_failure_leaves_no_files_and_removes_created_dir(self):
        self.route("/a", b"a.example\n")
        code, o, e, out = self.run_main([src(self.base), src(self.base, sid="b", path="/missing")])
        self.assertEqual(code, 1)
        self.assertFalse(out.exists())

    def test_failure_keeps_preexisting_empty_dir(self):
        self.route("/a", b"a.example\n")
        (self.tmpdir / "out").mkdir()
        code, *_ = self.run_main([src(self.base), src(self.base, sid="b", path="/missing")])
        self.assertEqual(code, 1)
        self.assertEqual(list((self.tmpdir / "out").iterdir()), [])

    def test_non_empty_out_refused(self):
        (self.tmpdir / "out").mkdir()
        (self.tmpdir / "out" / "old").write_text("x")
        code, *_ = self.run_main([src(self.base)])
        self.assertEqual(code, 1)
        self.assertEqual([p.name for p in (self.tmpdir / "out").iterdir()], ["old"])

    def test_remote_http_url_rejected_by_cli(self):
        code, o, e, out = self.run_main([src("http://example.com")])
        self.assertEqual(code, 1)

    def test_localhost_rejected_without_flag(self):
        code, o, e, out = self.run_main([src(self.base)], extra=())
        self.assertEqual(code, 1)

    def test_secrets_and_query_never_printed(self):
        self.route("/ok", b"a.example\n")
        for sources in (
            [src(self.base, path="/ok?key=" + SECRET)],
            [src(self.base, path="/nope?key=" + SECRET)],
            [src(self.base, path="/ok?key=" + SECRET, auth="X")],
        ):
            code, o, e, out = self.run_main(sources)
            self.assertNotIn(SECRET, o + e)
            if out.exists():
                for p in out.iterdir():
                    p.unlink()
                out.rmdir()


if __name__ == "__main__":
    unittest.main()
