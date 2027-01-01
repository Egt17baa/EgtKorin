#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""Tests for fetch_sources.py. Network: only a local http.server on 127.0.0.1."""
import contextlib
import datetime
import http.client
import io
import json
import os
import re
import sys
import stat
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
import zipfile
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import fetch_sources as fs  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
SECRET = "S3CR3T-VALUE-123"


class SharedFixtures(unittest.TestCase):
    def test_sources_shared_fixtures_agree(self):
        # fixtures/json/sources/ is shared with `korin lists build` (build.rs
        # shared_fixtures_agree): accept-*.json accepted, reject-*.json rejected, by both readers.
        wrong = []
        files = sorted((ROOT / "fixtures" / "json" / "sources").iterdir())
        self.assertGreaterEqual(len(files), 60)
        for f in files:
            self.assertRegex(f.name, r"^(accept|reject)-.*\.json$")
            try:
                fs.load_sources(f)
                accepted = True
            except fs.FetchError:
                accepted = False
            if accepted != f.name.startswith("accept-"):
                wrong.append(f.name)
        self.assertEqual(wrong, [], "disagree with the file name:\n" + "\n".join(wrong))


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        srv = self.server
        if self.path == "/drip":
            self.send_response(200)
            self.send_header("Content-Length", "1000")
            self.end_headers()
            try:
                for _ in range(1000):
                    self.wfile.write(b"x")
                    self.wfile.flush()
                    time.sleep(0.05)
            except OSError:
                pass
            return
        srv.hits[self.path] = srv.hits.get(self.path, 0) + 1
        getattr(srv, "auth", {}).setdefault(self.path.split("?")[0], []).append(self.headers.get("Authorization"))
        route = srv.routes.get(self.path.split("?")[0])
        if route is None:
            self.send_response(404)
            self.end_headers()
            return
        status, body, headers = route
        if status == 0:
            # A dropped connection: no answer at all.
            self.close_connection = True
            return
        self.send_response(status)
        headers = dict(headers)
        cut = headers.pop("cut", None)
        for k, v in headers.items():
            self.send_header(k, v)
        if cut:
            # Half of the body, and the connection is closed.
            self.close_connection = True
            half = body[:len(body) // 2]
            if cut == "chunked":
                self.send_header("Transfer-Encoding", "chunked")
                self.end_headers()
                self.wfile.write(b"%x\r\n%s\r\n" % (len(half), half))
            else:
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(half)
            return
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


# The two ways a server says how long a body is, for one it cuts half way.
CUTS = ("length", "chunked")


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
        self.server.auth = {}
        self.base = "http://127.0.0.1:%d" % self.server.server_address[1]
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.tmpdir = Path(self.tmp.name)
        env = mock.patch.dict(os.environ, {"no_proxy": "127.0.0.1", "NO_PROXY": "127.0.0.1"})
        env.start()
        self.addCleanup(env.stop)
        self.sleeps = []

    def route(self, path, body=b"", status=200, headers=None):
        """status 0: the connection is dropped without an answer."""
        self.server.routes[path] = (status, body, headers or {})

    def other_host(self):
        """A second local server (another port, so another host:port for a redirect), recording the Authorization
        header of every request."""
        other = HTTPServer(("127.0.0.1", 0), Handler)
        other.routes, other.hits, other.auth = {}, {}, {}
        threading.Thread(target=other.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True).start()
        self.addCleanup(other.server_close)
        self.addCleanup(other.shutdown)
        return other, "http://127.0.0.1:%d" % other.server_address[1]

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

    def test_a_body_cut_half_way_is_a_failed_download(self):
        for n, cut in enumerate(CUTS, 1):
            self.route("/a", b"uno.example\ndos.example\n", headers={"cut": cut})
            with self.assertRaises(fs.FetchError, msg=cut):
                self.fetch(self.one())
            self.assertEqual((self.server.hits["/a"], len(self.sleeps)), (3 * n, 2 * n), cut)
            self.assertEqual(list((self.tmpdir / "out").iterdir()), [])
            # Whole the next time, it is that one that is kept.
            whole = iter([{"cut": cut}, {}])
            routes = self.server.routes
            self.server.routes = mock.Mock(get=lambda path: (200, b"uno.example\n", next(whole)))
            self.assertEqual(self.fetch(self.one(id="b")).read_bytes(), b"uno.example\n")
            self.server.routes = routes
            (self.tmpdir / "out" / "b").unlink()
            self.server.hits["/a"], self.sleeps[:] = 3 * n, self.sleeps[:2 * n]

    def test_a_date_cut_half_way_is_a_failed_lookup(self):
        for cut in CUTS:
            self.route("/a", b"[]  ", headers={"cut": cut})
            with self.assertRaises(http.client.IncompleteRead, msg=cut):
                fs.api_fetcher(self.opener())(self.base + "/a", False)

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

    def test_members_star_txt_takes_nested_txt_only(self):
        # Talos layout: <repo>-main/<year>/<month>/<report>.txt next to .json and README.md.
        self.route("/a", make_zip({
            "IOCs-main/2024/01/b.txt": b"bb\n",
            "IOCs-main/2023/12/a report, x.txt": b"aa\n",
            "IOCs-main/2023/12/a.json": b"{}",
            "IOCs-main/README.md": b"readme",
            "IOCs-main/LICENSE": b"cc0",
        }))
        p = self.fetch(self.one(archive="zip", members="*.txt"))
        self.assertEqual(p.read_bytes(), b"aa\n\nbb\n")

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


class Extra(Base):
    def test_symlink_entry_ignored(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            zi = zipfile.ZipInfo("p/link.txt")
            zi.external_attr = (stat.S_IFLNK | 0o777) << 16
            z.writestr(zi, "/etc/passwd")
            z.writestr("p/real.txt", b"real.example\n")
        self.route("/a", buf.getvalue())
        p = self.fetch(self.one(archive="zip"))
        self.assertEqual(p.read_bytes(), b"real.example\n")
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            zi = zipfile.ZipInfo("p/link.txt")
            zi.external_attr = (stat.S_IFLNK | 0o777) << 16
            z.writestr(zi, "/etc/passwd")
        self.route("/a", buf.getvalue())
        with self.assertRaises(fs.FetchError):
            self.fetch(self.one(archive="zip"))

    def test_slow_drip_hits_deadline(self):
        s = self.one(path="/drip", max_bytes=100000)
        out = self.tmpdir / "out"
        out.mkdir()
        t0 = time.monotonic()
        with self.assertRaises(fs.FetchError) as cm:
            fs.fetch(s, out, self.opener(), sleep=self.sleeps.append, deadline=0.3)
        self.assertLess(time.monotonic() - t0, 5)
        self.assertIn("deadline", str(cm.exception))
        self.assertEqual(list(out.iterdir()), [])

    def test_redirect_loop_fails(self):
        self.route("/a", status=302, headers={"Location": self.base + "/b"})
        self.route("/b", status=302, headers={"Location": self.base + "/a"})
        with self.assertRaises(fs.FetchError):
            self.fetch(self.one())


class LoadSources(Base):
    def load(self, sources, **kw):
        return fs.load_sources(self.write_sources(sources), **kw)

    def test_real_data_file(self):
        sources = fs.load_sources(ROOT / "data" / "sources.json")
        # Plan 5c Task 15: +4 shortener and hosting sources; Task 17: +8 ads and trackers sources.
        self.assertEqual(len(sources), 24)
        by_id = {s.id: s for s in sources}
        # Plan 5c FP-1: the PSL of the false-positive control, from publicsuffix.org only.
        self.assertEqual(by_id["publicsuffix-list"].url, fs.PSL_URL)
        eset = by_id["eset-malware-ioc"]
        self.assertEqual((eset.archive, eset.members), ("zip", "*/samples.sha256"))
        talos = by_id["talos-iocs"]
        self.assertEqual((talos.archive, talos.members), ("zip", "*.txt"))
        # The list "stalkerware": the names and the packages of its file of apps to leave out are read too.
        echap = by_id["echap-stalkerware-hashes"]
        self.assertTrue(echap.names_from.endswith("/master/watchware.yaml"))
        self.assertEqual((echap.min_names, echap.min_packages), (18, 20))
        self.assertEqual([s.id for s in sources if s.packages], ["echap-stalkerware-hashes"])
        # Plan 5c FP-2 Step 6: rule 5's list, fetched by month from its GitHub directory.
        crux = by_id["crux-top-1m"]
        self.assertTrue(crux.popularity)
        self.assertEqual(crux.url, "https://raw.githubusercontent.com/zakird/crux-top-lists/main/data/global/")
        self.assertEqual(fs._listing_api(crux.url),
                         "https://api.github.com/repos/zakird/crux-top-lists/contents/data/global?ref=main")
        self.assertEqual([s.id for s in sources if s.popularity], ["crux-top-1m"])
        # Plan 5c FP-R: the Echap domains and norwegianlist (subtracted only from durablenapkin-scam) are gone.
        self.assertNotIn("echap-stalkerware-domains", by_id)
        self.assertNotIn("norwegianlist", by_id)

    def test_exclude_field(self):
        ok = self.load([src(self.base, exclude=["b"]), src(self.base, sid="b", path="/b", kind="exclude")],
                       allow_insecure_localhost=True)
        self.assertEqual([s.id for s in ok], ["a", "b"])
        bad = [
            [src(self.base, exclude=["nope"])],
            [src(self.base, exclude=["a"])],
            [src(self.base, exclude=[]), src(self.base, sid="b", path="/b")],
            [src(self.base, exclude="b"), src(self.base, sid="b", path="/b")],
            [src(self.base, exclude=["b", "b"]), src(self.base, sid="b", path="/b")],
            [src(self.base, exclude=[1]), src(self.base, sid="b", path="/b")],
        ]
        for b in bad:
            with self.assertRaises(fs.FetchError, msg=b):
                self.load(b, allow_insecure_localhost=True)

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

    # Plan 5b Task 7c: `column` names the CSV column of a "hashes-csv" source. The fetcher checks only
    # `column` (present exactly when format is "hashes-csv", and its string rules); kind <-> format is
    # checked by korin lists build and test_data_files.
    def csv(self, **kw):
        d = {"kind": "hashes", "format": "hashes-csv", "column": "SHA256"}
        d.update(kw)
        return src(self.base, **d)

    def test_column_requires_hashes_csv(self):
        self.assertEqual([s.id for s in self.load([self.csv()], allow_insecure_localhost=True)], ["a"])
        for fmt in ("hashes", "domains", "hosts", "adblock"):
            with self.assertRaises(fs.FetchError, msg=fmt):
                self.load([self.csv(format=fmt)], allow_insecure_localhost=True)

    # Plan 5c Task 12: the formats the build reads, the three new ones among them; json-array (ScamSniffer, out of
    # the V1) and any other name are refused before anything is downloaded.
    def test_formats_admitted(self):
        for fmt in ("echap-websites", "suricata-et", "hashes-text", "hosts", "domains", "adblock", "hashes", "psl"):
            self.assertEqual([s.id for s in self.load([src(self.base, format=fmt)], allow_insecure_localhost=True)],
                             ["a"], fmt)
        for fmt in ("json-array", "yaml", "Suricata-ET", "hashes_text"):
            with self.assertRaises(fs.FetchError, msg=fmt) as cm:
                self.load([src(self.base, format=fmt)], allow_insecure_localhost=True)
            self.assertIn("unknown format", str(cm.exception))

    def test_hashes_csv_requires_column(self):
        missing = self.csv()
        del missing["column"]
        with self.assertRaises(fs.FetchError) as cm:
            self.load([missing], allow_insecure_localhost=True)
        self.assertIn("column", str(cm.exception))

    def test_column_too_long_or_control_rejected(self):
        self.load([self.csv(column="x" * 64)], allow_insecure_localhost=True)
        for bad in ("", "x" * 65, "SHA\n256", "SHA\x7f256", "\ud800", 5, None, ["SHA256"]):
            with self.assertRaises(fs.FetchError, msg=repr(bad)):
                self.load([self.csv(column=bad)], allow_insecure_localhost=True)
        # 64 bytes, not 64 characters.
        with self.assertRaises(fs.FetchError):
            self.load([self.csv(column="\u00e9" * 33)], allow_insecure_localhost=True)


    # Plan 5c Task 13: `attribution_url` (optional, https) names the page NOTICE cites for a source whose download
    # host is not GitHub; test_data_files requires it for every such source of data/sources.json.
    def test_attribution_url_is_an_optional_https_string(self):
        ok = self.load([src(self.base, attribution_url="https://publicsuffix.org/")], allow_insecure_localhost=True)
        self.assertEqual([s.id for s in ok], ["a"])
        for bad in ("http://publicsuffix.org/", "", None, 5, "https://", "https://u@x.example/", "https://x y/",
                    "http://127.0.0.1/"):
            with self.assertRaises(fs.FetchError, msg=repr(bad)):
                self.load([src(self.base, attribution_url=bad)], allow_insecure_localhost=True)

    def test_psl_source_url_is_exactly_publicsuffix_org(self):
        # docs/legal/fuentes-de-datos.md §11, `publicsuffix-list` (1) and (5): the PSL is downloaded only
        # from this URL, never through a crate or a mirror.
        psl = "https://publicsuffix.org/list/public_suffix_list.dat"
        ok = self.load([src(psl, path="", kind="psl", format="psl", attribution_url="https://publicsuffix.org/")])
        self.assertEqual([s.url for s in ok], [psl])
        for bad in (psl + "?x=1", "https://publicsuffix.org/list/effective_tld_names.dat",
                    "https://raw.githubusercontent.com/publicsuffix/list/main/public_suffix_list.dat",
                    "https://PUBLICSUFFIX.org/list/public_suffix_list.dat", self.base + "/psl"):
            with self.assertRaises(fs.FetchError, msg=bad):
                self.load([src(bad, path="", kind="psl", format="psl")], allow_insecure_localhost=True)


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

    def test_bad_crc_second_source_leaves_nothing(self):
        good = make_zip({"p/s.sha256": b"hello world hello world"})
        raw = bytearray(good)
        pos = raw.index(b"p/s.sha256") + len(b"p/s.sha256")
        raw[pos + 3] ^= 0xFF  # corrupt the stored/deflated payload
        self.route("/a", b"a.example\n")
        self.route("/b", bytes(raw))
        code, o, e, out = self.run_main([src(self.base), src(self.base, sid="b", path="/b", archive="zip")])
        self.assertEqual(code, 1)
        self.assertNotIn("Traceback", e)
        self.assertIn("b", e)
        self.assertFalse(out.exists())

    def test_encrypted_member_fails_cleanly(self):
        data = bytearray(make_zip({"p/s.sha256": b"secret list"}))
        # set the encryption flag (bit 0) in local and central headers
        for sig in (b"PK\x03\x04", b"PK\x01\x02"):
            off = data.index(sig) + (6 if sig == b"PK\x03\x04" else 8)
            data[off] |= 1
        self.route("/a", b"a.example\n")
        self.route("/b", bytes(data))
        code, o, e, out = self.run_main([src(self.base), src(self.base, sid="b", path="/b", archive="zip")])
        self.assertEqual(code, 1)
        self.assertNotIn("Traceback", e)
        self.assertFalse(out.exists())

    def test_unexpected_exception_cleans_up(self):
        self.route("/a", b"a.example\n")
        self.route("/b", b"b.example\n")
        real = fs.fetch

        def boom(s, *a, **k):
            if s.id == "b":
                raise MemoryError("x")
            return real(s, *a, **k)

        with mock.patch.object(fs, "fetch", boom):
            code, o, e, out = self.run_main([src(self.base), src(self.base, sid="b", path="/b")])
        self.assertEqual(code, 1)
        self.assertNotIn("Traceback", e)
        self.assertIn("b:", e)
        self.assertFalse(out.exists())

    def test_leftover_part_files_removed_when_otherwise_empty(self):
        self.route("/a", b"a.example\n")
        (self.tmpdir / "out").mkdir()
        (self.tmpdir / "out" / ".a.old.part").write_text("junk")
        code, *_ = self.run_main([src(self.base)])
        self.assertEqual(code, 0)
        self.assertEqual([p.name for p in (self.tmpdir / "out").iterdir()], ["a"])

    def test_leftover_part_with_other_file_refused(self):
        (self.tmpdir / "out").mkdir()
        (self.tmpdir / "out" / ".a.old.part").write_text("junk")
        (self.tmpdir / "out" / "keep").write_text("x")
        code, *_ = self.run_main([src(self.base)])
        self.assertEqual(code, 1)
        self.assertTrue((self.tmpdir / "out" / ".a.old.part").exists())

    def test_secrets_and_query_never_printed(self):
        self.route("/ok", b"a.example\n")
        for sources in (
            [src(self.base, path="/ok?key=" + SECRET)],
            [src(self.base, path="/nope?key=" + SECRET)],
        ):
            code, o, e, out = self.run_main(sources)
            self.assertNotIn(SECRET, o + e)
            if out.exists():
                for p in out.iterdir():
                    p.unlink()
                out.rmdir()


def danger(**edits):
    """A danger source as Plan 5c Task FP-2 wants it, with `edits` applied (None removes a field)."""
    entry = {"id": "p", "kind": "phishing", "format": "domains", "url": "https://lists.example/p.txt",
             "archive": None, "auth": None, "max_bytes": 1024, "name": "P", "license": "MIT",
             "legal": "docs/legal/fuentes-de-datos.md#p", "confidence": "confirmed", "copies": [],
             "c02b_basis": {"via": "channel", "date": "2026-12-20", "ref": "FP-0",
                            "definition_sha256": "0" * 64, "measured": "fp0-medicion.md"}}
    for k, v in edits.items():
        if v is None:
            entry.pop(k, None)
        else:
            entry[k] = v
    return entry


class FalsePositiveFields(unittest.TestCase):
    """validate_source (Plan 5c Task FP-2), the same checks as `korin lists build` (shared fixtures above)."""

    def test_valid_danger_source(self):
        self.assertEqual(fs.validate_source(danger()), [])
        self.assertEqual(fs.validate_source(danger(confidence="community", copies=["q"])), [])

    def test_danger_source_without_confidence_is_refused(self):
        self.assertTrue(fs.validate_source(danger(confidence=None)))
        self.assertTrue(fs.validate_source(danger(confidence="seguro")))

    def test_danger_source_without_c02b_basis_is_refused(self):
        self.assertTrue(fs.validate_source(danger(c02b_basis=None)))
        self.assertTrue(fs.validate_source(danger(copies=None)))
        base = danger()["c02b_basis"]
        for field, value in (("date", "2026-02-30"), ("definition_sha256", "ABC"), ("ref", ""),
                             ("measured", None), ("count", 3)):
            basis = dict(base, **{field: value})
            self.assertTrue(fs.validate_source(danger(c02b_basis=basis)), field)

    def test_one_by_one_basis_is_refused(self):
        basis = dict(danger()["c02b_basis"], via="one-by-one")
        self.assertIn("one-by-one", fs.validate_source(danger(c02b_basis=basis))[0])

    def test_heuristic_source_never_in_a_dns_kind(self):
        self.assertIn("heuristic", fs.validate_source(danger(confidence="heuristic"))[0])
        ads = {k: v for k, v in danger(kind="ads").items()}
        self.assertIn("danger kinds", fs.validate_source(ads)[0])

    def test_max_entry_age_needs_a_dated_format(self):
        self.assertTrue(fs.validate_source(danger(max_entry_age_days=540)))
        # I-2: only suricata-et, and only shortening its 18 months (at most 546 days).
        for days in (1, 30, 546):
            self.assertEqual(fs.validate_source(danger(format="suricata-et", max_entry_age_days=days)), [], days)
        for days in (0, 547, 30.0, True, "30", None):
            if days is None:
                continue
            self.assertTrue(fs.validate_source(danger(format="suricata-et", max_entry_age_days=days)), days)
        for fmt in ("hosts", "adblock", "echap-websites", "hashes-text"):
            self.assertTrue(fs.validate_source(danger(format=fmt, max_entry_age_days=30)), fmt)

    def test_copies_of_itself_or_repeated(self):
        self.assertTrue(fs.validate_source(danger(copies=["p"])))
        self.assertTrue(fs.validate_source(danger(copies=["q", "q"])))
        self.assertTrue(fs.validate_source(danger(copies="q")))

    def test_definition_sha256_ignores_the_basis_only(self):
        a = danger()
        b = danger(c02b_basis=dict(a["c02b_basis"], measured="otra"))
        self.assertEqual(fs.definition_sha256(a), fs.definition_sha256(b))
        self.assertNotEqual(fs.definition_sha256(a), fs.definition_sha256(danger(url="https://lists.example/q")))


class UpstreamDates(unittest.TestCase):
    """upstream_changed_at and holds (Plan 5c Task FP-2)."""

    TODAY = __import__("datetime").date(2026, 12, 20)

    @staticmethod
    def answering(table):
        calls = []

        def fetch(url, head):
            calls.append((url, head))
            answer = table.get(url)
            if answer is None or isinstance(answer, Exception):
                raise answer or OSError("no answer")
            return answer
        fetch.calls = calls
        return fetch

    def test_commits_api_for_github_and_codeberg(self):
        raw = "https://raw.githubusercontent.com/Owner/Repo/master/Lists/Ads"
        self.assertEqual(fs._commits_api(raw),
                         "https://api.github.com/repos/Owner/Repo/commits?sha=master&path=Lists/Ads&per_page=1")
        self.assertEqual(fs._commits_api("https://github.com/o/r/archive/refs/heads/main.zip"),
                         "https://api.github.com/repos/o/r/commits?sha=main&per_page=1")
        self.assertEqual(fs._commits_api("https://codeberg.org/o/r/raw/branch/main/list.txt"),
                         "https://codeberg.org/api/v1/repos/o/r/commits?sha=main&path=list.txt&limit=1")
        self.assertIsNone(fs._commits_api("https://hole.cert.pl/domains/v2/domains.txt"))

    def test_dates_from_the_commits_api_and_last_modified(self):
        import datetime
        gh = danger(url="https://raw.githubusercontent.com/o/r/main/list.txt")
        body = json.dumps([{"commit": {"committer": {"date": "2026-12-01T23:30:00-02:00"}}}]).encode()
        fetch = self.answering({fs._commits_api(gh["url"]): ({}, body)})
        self.assertEqual(fs.upstream_changed_at(gh, fetch, {}, self.TODAY), datetime.date(2026, 12, 2))
        plain = danger()
        fetch = self.answering({plain["url"]: ({"Last-Modified": "Sun, 20 Dec 2026 14:50:07 GMT"}, b"")})
        self.assertEqual(fs.upstream_changed_at(plain, fetch, {}, self.TODAY), datetime.date(2026, 12, 20))
        self.assertEqual(fetch.calls, [(plain["url"], True)])

    def test_stale_source_is_held(self):
        import datetime
        fetched = {"p": datetime.date(2026, 6, 22), "q": datetime.date(2026, 6, 23), "a": datetime.date(2020, 1, 1)}
        sources = [danger(), danger(id="q"), dict(danger(), id="a", kind="ads")]
        # 181 days before 2026-12-20 is held, 180 is not; an ads source is never held for its age.
        self.assertEqual(fs.holds(sources, fetched, self.TODAY), {"p": "stale"})

    def test_failed_date_lookup_uses_previous_release_date(self):
        import datetime
        plain = danger()
        fetch = self.answering({plain["url"]: OSError("timeout")})
        self.assertEqual(fs.upstream_changed_at(plain, fetch, {"p": datetime.date(2026, 12, 1)}, self.TODAY),
                         datetime.date(2026, 12, 1))
        gh = danger(url="https://raw.githubusercontent.com/o/r/main/list.txt")
        fetch = self.answering({fs._commits_api(gh["url"]): ({}, b"<html>rate limited</html>")})
        self.assertEqual(fs.upstream_changed_at(gh, fetch, {"p": datetime.date(2026, 11, 2)}, self.TODAY),
                         datetime.date(2026, 11, 2))
        with tempfile.TemporaryDirectory() as d:
            counts = Path(d) / "source-counts.json"
            counts.write_text(json.dumps({"version": 1, "sources": {"p": {"upstream_changed_at": "2026-12-01"},
                                                                     "q": {"upstream_changed_at": "no_date"}}}))
            self.assertEqual(fs.read_previous_counts(counts, self.TODAY), {"p": datetime.date(2026, 12, 1)})
            self.assertEqual(fs.read_previous_counts(Path(d) / "absent.json", self.TODAY), {})

    def test_failed_date_lookup_without_previous_date_fails_the_build(self):
        plain = danger()
        fetch = self.answering({plain["url"]: OSError("timeout")})
        self.assertIsNone(fs.upstream_changed_at(plain, fetch, {}, self.TODAY))
        with tempfile.TemporaryDirectory() as d:
            src = Path(d) / "sources.json"
            src.write_text(json.dumps({"version": 1, "sources": [plain]}))
            with self.assertRaises(fs.FetchError) as cm:
                fs.write_upstream(src, Path(d) / "upstream.json", None, fetch, self.TODAY)
            self.assertIn("nothing is built", str(cm.exception))

    def test_source_without_any_date_is_held(self):
        plain = danger()
        fetch = self.answering({plain["url"]: ({"Content-Type": "text/plain"}, b"")})
        self.assertEqual(fs.upstream_changed_at(plain, fetch, {}, self.TODAY), "no_date")
        # Review of FP-3, m-1: the hold's reason is the plan's `stale_unknown` (the date stays "no_date").
        self.assertEqual(fs.holds([plain], {"p": "no_date"}, self.TODAY), {"p": "stale_unknown"})
        with tempfile.TemporaryDirectory() as d:
            src = Path(d) / "sources.json"
            src.write_text(json.dumps({"version": 1, "sources": [plain]}))
            out = Path(d) / "upstream.json"
            with self.assertRaises(fs.FetchError) as cm:
                fs.write_upstream(src, out, None, fetch, self.TODAY)
            self.assertIn("held: p stale_unknown", str(cm.exception))
            # Plan 5c Task FP-3: with --holds-out the hold goes to the build (--hold p:stale_unknown).
            self.assertEqual(fs.write_upstream(src, out, None, fetch, self.TODAY, held_ok=True),
                             ({"p": "no_date"}, {"p": "stale_unknown"}))
            self.assertEqual(json.loads(out.read_text()), {"version": 1, "upstream_changed_at": {"p": "no_date"},
                                                             "url": {"p": plain["url"]}})

    def test_future_upstream_date_is_not_trusted(self):
        """Review of FP-2, I-1: a date after today plus one day (a wrong server clock, an invented committer date,
        or a previous release that recorded one) never counts: it is a failed lookup, the previous release's
        date holds, without one the build fails; a future previous date is dropped; holds() holds a future date."""
        import datetime
        plain = danger()
        tomorrow, later = "Mon, 21 Dec 2026 10:00:00 GMT", "Tue, 22 Dec 2026 00:00:00 GMT"
        fetch = self.answering({plain["url"]: ({"Last-Modified": tomorrow}, b"")})
        self.assertEqual(fs.upstream_changed_at(plain, fetch, {}, self.TODAY), datetime.date(2026, 12, 21))
        fetch = self.answering({plain["url"]: ({"Last-Modified": later}, b"")})
        self.assertEqual(fs.upstream_changed_at(plain, fetch, {"p": datetime.date(2026, 12, 1)}, self.TODAY),
                         datetime.date(2026, 12, 1))
        self.assertIsNone(fs.upstream_changed_at(plain, fetch, {}, self.TODAY))
        self.assertIsNone(fs.upstream_changed_at(plain, fetch, {"p": datetime.date(2027, 6, 1)}, self.TODAY))
        gh = danger(url="https://raw.githubusercontent.com/o/r/main/list.txt")
        body = json.dumps([{"commit": {"committer": {"date": "2099-01-01T00:00:00Z"}}}]).encode()
        fetch = self.answering({fs._commits_api(gh["url"]): ({}, body)})
        self.assertIsNone(fs.upstream_changed_at(gh, fetch, {}, self.TODAY))
        self.assertEqual(fs.holds([plain], {"p": datetime.date(2026, 12, 22)}, self.TODAY), {"p": "stale"})
        self.assertEqual(fs.holds([plain], {"p": datetime.date(2026, 12, 21)}, self.TODAY), {})
        with tempfile.TemporaryDirectory() as d:
            counts = Path(d) / "source-counts.json"
            counts.write_text(json.dumps({"version": 1, "sources": {"p": {"upstream_changed_at": "2099-01-01"},
                                                                     "q": {"upstream_changed_at": "2026-12-21"}}}))
            self.assertEqual(fs.read_previous_counts(counts, self.TODAY), {"q": datetime.date(2026, 12, 21)})
            src = Path(d) / "sources.json"
            src.write_text(json.dumps({"version": 1, "sources": [plain]}))
            fetch = self.answering({plain["url"]: ({"Last-Modified": later}, b"")})
            with self.assertRaises(fs.FetchError) as cm:
                fs.write_upstream(src, Path(d) / "upstream.json", counts, fetch, self.TODAY)
            self.assertIn("nothing is built", str(cm.exception))

    def test_write_upstream_dates_danger_sources_only(self):
        plain = danger()
        ads = dict(danger(), id="a", kind="ads", url="https://lists.example/a.txt")
        for k in ("confidence", "copies", "c02b_basis"):
            ads.pop(k)
        fetch = self.answering({plain["url"]: ({"Last-Modified": "Fri, 18 Dec 2026 10:00:00 GMT"}, b"")})
        with tempfile.TemporaryDirectory() as d:
            src = Path(d) / "sources.json"
            src.write_text(json.dumps({"version": 1, "sources": [ads, plain]}))
            out = Path(d) / "upstream.json"
            self.assertEqual(fs.write_upstream(src, out, None, fetch, self.TODAY)[1], {})
            self.assertEqual(json.loads(out.read_text())["upstream_changed_at"], {"p": "2026-12-18"})
        self.assertEqual(fetch.calls, [(plain["url"], True)])


WATCHWARE = """\
# A fabricated file in the shape of Echap's watchware.yaml (plan 5c Task FP-3).
- name: AppUno
  names:
  - AppUno
  - "App Uno Plus"
  type: watchware
  packages:
  - com.uno.example
  c2:
    domains:
    - uno.test

- name: 'AppDos'
  type: watchware
  websites:
  - dos.test
- name: AppUno
"""


class AppNames(Base):
    """exclude_apps (plan 5c Task FP-3): the names file of a hashes-csv source."""

    def test_watchware_reader_reads_names_of_fabricated_file(self):
        self.assertEqual(fs.read_watchware_names(WATCHWARE), ["AppUno", "App Uno Plus", "AppDos"])
        self.assertEqual(fs.read_watchware_names(""), [])

    def test_watchware_packages_are_read(self):
        text = ("# com.comentario.example\n"
                "- name: AppUno\n  names:\n  - com.nombre.example\n  packages:\n  - com.uno.example\n"
                "  - 'com.Uno.dos'  # nota\n  - com.nota.example # nota\n  certificates:\n  - com.certificado.example\n"
                "- name: AppDos\n  packages:   \n  - \"com.dos.example\"\n  # com.otro.example\n  - com.suelto.example\n"
                "  websites:\n  - dos.test\n  c2:\n    domains:\n    - com.dentro.example\n"
                "- name: AppTres\n  packages:\n  - com.uno.example\n  - com.tres.example\n")
        self.assertEqual(fs.read_watchware_packages(text), ["com.uno.example", "com.Uno.dos", "com.nota.example",
                                                            "com.dos.example", "com.suelto.example", "com.tres.example"])
        self.assertEqual(fs.read_watchware_packages(WATCHWARE), ["com.uno.example"])
        self.assertEqual(fs.read_watchware_packages(""), [])
        # The reader of names is not moved by them.
        self.assertEqual(fs.read_watchware_names(text), ["AppUno", "com.nombre.example", "AppDos", "AppTres"])

    def test_items_deeper_than_their_key_are_read(self):
        for sep in ("\n", "\r\n"):
            for spaces in (2, 3, 4, 8):
                item = " " * spaces + "- "
                text = sep.join(["- type: watchware", "  names:", "  - AppUno", item + "App Dos", "  packages:",
                                 item + "com.uno.example", "", "  # nota", item + "com.dos.example", "  name: AppTres",
                                 "-   name: AppCuatro", "    packages:", "    " + item + "com.tres.example", ""])
                self.assertEqual(fs.read_watchware_names(text), ["AppUno", "App Dos", "AppTres", "AppCuatro"], spaces)
                self.assertEqual(fs.read_watchware_packages(text),
                                 ["com.uno.example", "com.dos.example", "com.tres.example"], spaces)

    def test_a_form_that_is_not_known_is_an_error_and_never_a_shorter_list(self):
        good = "- name: AppUno\n  names:\n  - AppDos\n  packages:\n  - com.uno.example\n"
        self.assertEqual((fs.read_watchware_names(good), fs.read_watchware_packages(good)),
                         (["AppUno", "AppDos"], ["com.uno.example"]))
        lists = ("%s: [a.b]", "%s: []", "%s: # nota\n  - a.b", "%s:", "%s:\n  # nota", "%s: &x\n  - a.b", "%s: *x",
                 "%s:\n   a.b", "%s :\n  - a.b", '"%s":\n  - a.b', "%s:\n\t- a.b", "%s:\n - a.b", "%s:\n  - a.b\n    c",
                 "%s:\n  - a.b\n c", "%s: a.b", "c2:\n    %s:\n    - a.b", "c2: {%s: [a.b]}")
        items = ("", "[a.b]", "{a: b}", "&x a.b", "*x", "|", ">", "- a.b", "a: b", "a.b:", '"a.b', '"a\\tb"', "'a''b'",
                 "? a.b", "@a.b", "a.b\x01", "a.b\u2028", "# nota", "! a.b", '"a.b" c')
        for key, read in (("names", fs.read_watchware_names), ("packages", fs.read_watchware_packages)):
            bad = [good + "- type: x\n  " + form % key for form in lists]
            bad += [good + "- type: x\n  %s:\n  - a.c\n  - %s\n  - a.d" % (key, i) for i in items]
            bad += [good + "%s:\n  - a.b" % key, "{%s: [a.b]}" % key]
            for text in bad:
                for end in ("", "\n", "\n  type: y\n", "\n- type: y\n"):
                    with self.assertRaises(fs.FetchError, msg=repr(text + end)):
                        read(text + end)
        for value in ("", *items[1:], "App  Dos", "App\u200bDos", "App\xa0Dos", "App\n    Dos"):
            with self.assertRaises(fs.FetchError, msg=repr(value)):
                fs.read_watchware_names(good + "- name: %s\n" % value)
        # A package that is not one takes out nothing: what it stood for is not known.
        for value in ("com.uno.*", "uno", "com uno", "com.uno,com.dos"):
            with self.assertRaises(fs.FetchError, msg=value):
                fs.read_watchware_packages(good + "- packages:\n  - %s\n" % value)
        # The names do not depend on the packages.
        self.assertEqual(fs.read_watchware_names(good + "- packages: []\n"), ["AppUno", "AppDos"])

    def test_a_name_is_read_as_it_is_seen(self):
        text = ("- name: \"It's Uno\"\n- name: It's Dos\n- name: ' Tres (v1.0), + '\n- name: Vigi\u0301a #4 # nota\n"
                "- name: Cinco#5\n- name: Seis\u2122\n")
        self.assertEqual(fs.read_watchware_names(text), ["It's Uno", "It's Dos", "Tres (v1.0), +", "Vig\xeda",
                                                         "Cinco#5", "Seis\u2122"])

    def test_the_two_counts_of_the_names_file_must_agree(self):
        real = fs._count_watchware
        for more in ((1, 0), (0, 1), (-1, 0), (0, -1)):
            with mock.patch.object(fs, "_count_watchware",
                                   lambda *a: tuple(n + m for n, m in zip(real(*a), more))):
                for read in (fs.read_watchware_names, fs.read_watchware_packages):
                    with self.assertRaises(fs.FetchError):
                        read(WATCHWARE)

    def test_fewer_names_or_packages_than_the_source_needs_hold_it(self):
        for entry, field, enough in ((self.spy, "min_names", 3), (self.spy, "min_packages", 1), (self.echap, "min_names", 3)):
            for n, held in ((enough, False), (enough + 1, True)):
                for f in (self.tmpdir / "out").glob("*"):
                    f.unlink()
                source = entry()
                source["exclude_apps"][field] = n
                code, _, err, d = self.run_echap(200, WATCHWARE.encode(), holds_out=True, entry=source)
                self.assertEqual(code, 0, err)
                want = "%s:exclude_unreadable\n" % source["id"] if held else ""
                self.assertEqual((self.tmpdir / "holds.txt").read_text(), want, (field, n))
                self.assertEqual((d / (source["id"] + ".apps")).exists(), not held)
        # Without pairs there are no packages to read.
        source = self.echap()
        source["exclude_apps"]["min_packages"] = 99
        for f in (self.tmpdir / "out").glob("*"):
            f.unlink()
        self.assertEqual(self.run_echap(200, WATCHWARE.encode(), holds_out=False, entry=source)[0], 0)

    def spy(self):
        return dict(self.echap(), id="spy", kind="stalkerware",
                    pair_columns={"package": "Package Name", "certificate": "Certificate"},
                    reviewed_names=[fs.app_name_hash("Una app")])

    def test_packages_file_is_written_for_a_source_with_pair_columns(self):
        code, _, err, d = self.run_echap(200, WATCHWARE.encode(), holds_out=True, entry=self.spy())
        self.assertEqual(code, 0, err)
        self.assertEqual((d / "spy.apps").read_text(), "AppUno\nApp Uno Plus\nAppDos\n")
        self.assertEqual((d / "spy.packages").read_text(), "com.uno.example\n")
        self.assertEqual((self.tmpdir / "holds.txt").read_text(), "")

    def test_a_filter_without_names_or_without_packages_holds_the_source_with_pairs(self):
        for body in (b"- name: AppUno\n", WATCHWARE.encode() + b"- packages: [com.dos.example]\n",
                     b"- names:\n  packages:\n  - com.uno.example\n", b"\xff"):
            for f in (self.tmpdir / "out").glob("*"):
                f.unlink()
            code, out, err, d = self.run_echap(200, body, holds_out=True, entry=self.spy())
            self.assertEqual(code, 0, err)
            self.assertEqual((self.tmpdir / "holds.txt").read_text(), "spy:exclude_unreadable\n", body)
            self.assertEqual([p.name for p in d.iterdir()], ["spy"], body)

    def echap(self):
        return src(self.base, sid="e", path="/e.csv", kind="hashes", format="hashes-csv", column="SHA256",
                   exclude_apps={"column": "App", "names_from": "https://lists.example/w.yaml",
                                 "names_also": sorted(map(fs.app_name_hash, ("Familia Uno", "Familia Dos"))),
                                 "min_names": 1, "min_packages": 1})

    def run_echap(self, names_status, names_body, holds_out, entry=None):
        self.route("/e.csv", b"SHA256,App\n")
        self.route("/w.yaml", names_body, status=names_status)
        entry = entry or self.echap()
        entry["exclude_apps"]["names_from"] = self.base + "/w.yaml"
        # names_from is https in sources.json; the test server is local http.
        with mock.patch.object(fs, "url_allowed", lambda url, insecure: True):
            extra = ["--allow-insecure-localhost"]
            if holds_out:
                extra += ["--holds-out", str(self.tmpdir / "holds.txt")]
            return self.run_main([entry], extra=extra)

    def test_names_file_is_written_next_to_the_download(self):
        code, out, err, d = self.run_echap(200, WATCHWARE.encode(), holds_out=True)
        self.assertEqual(code, 0, err)
        self.assertEqual((d / "e.apps").read_text(), "AppUno\nApp Uno Plus\nAppDos\n")
        self.assertFalse((d / "e.packages").exists())
        self.assertEqual((self.tmpdir / "holds.txt").read_text(), "")
        # The log says the same whether the names file was read or the source is held.
        self.assertNotIn("app names", out + err)

    def test_a_names_file_cut_half_way_holds_the_source(self):
        body = b"- name: AppUno\n  packages:\n  - com.uno.example\n" * 2
        real = self.route
        for cut in CUTS:
            for f in (self.tmpdir / "out").glob("*"):
                f.unlink()
            with mock.patch.object(self, "route", lambda path, *a, **kw: real(
                    path, *a, **dict(kw, headers={"cut": cut} if path == "/w.yaml" else {}))):
                code, _, err, d = self.run_echap(200, body, holds_out=True, entry=self.spy())
            self.assertEqual(code, 0, err)
            self.assertEqual((self.tmpdir / "holds.txt").read_text(), "spy:exclude_unreadable\n", cut)
            self.assertEqual([p.name for p in d.iterdir()], ["spy"], cut)

    def test_unreadable_or_empty_names_file_holds_the_source(self):
        for status, body in ((404, b""), (200, b"# nada\n"), (200, b"\xff\xfe")):
            for f in (self.tmpdir / "out").glob("*"):
                f.unlink()
            code, out, err, d = self.run_echap(status, body, holds_out=True)
            self.assertEqual(code, 0, err)
            self.assertEqual((self.tmpdir / "holds.txt").read_text(), "e:exclude_unreadable\n", body)
            self.assertFalse((d / "e.apps").exists())
            self.assertNotIn("w.yaml", out + err)
            # The fetch prints no hold at all (only the build names each held source, with
            # counsel's T-HOLD-LOG, the same whatever the reason); never why either.
            self.assertNotIn("source e:", out + err)
            self.assertNotIn("not used in this publication", out + err)
            for word in ("exclude_unreadable", "unreadable", "app names", "404"):
                self.assertNotIn(word, out + err)
        # Without --holds-out the run fails: nothing is built with a source it cannot filter.
        for f in (self.tmpdir / "out").glob("*"):
            f.unlink()
        code, out, err, d = self.run_echap(404, b"", holds_out=False)
        self.assertEqual(code, 1)
        self.assertFalse(d.exists() and any(d.iterdir()))


class DownloadHolds(Base):
    """What a source that cannot be downloaded does to the day, by its kind and by the previous publication."""

    def setUp(self):
        super().setUp()
        self.route("/list", b"nombre.test\n")
        self.holds = self.tmpdir / "holds.txt"

    def previous(self, days, *lines, kinds=("ads", "hashes")):
        """The two files of a publication made `days` days ago."""
        at = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=days)
        manifest, build = self.tmpdir / "manifest.json", self.tmpdir / "sources.txt"
        manifest.write_text(json.dumps({"format": 1, "generated_at": at.strftime("%Y-%m-%dT%H:%M:%SZ"),
                                        "lists": [{"id": k, "kind": k} for k in kinds]}))
        build.write_text("".join(l + "\n" for l in ("manifest-sha256 " + "0" * 64,) + lines))
        return ["--previous-manifest", str(manifest), "--previous-sources", str(build)]

    def day(self, sources, previous=(), holds=True):
        for f in (self.tmpdir / "out").glob("*"):
            f.unlink()
        self.holds.unlink(missing_ok=True)
        extra = ["--allow-insecure-localhost", *previous] + (["--holds-out", str(self.holds)] if holds else [])
        with mock.patch.object(fs, "url_allowed", lambda url, insecure: True):
            code, out, err, d = self.run_main(sources, extra=extra)
        return code, out + err, self.holds.read_text() if self.holds.exists() else None, d

    def good(self, sid="b", **kw):
        return src(self.base, sid=sid, path="/list", **kw)

    def dead(self, sid="a", **kw):
        return src(self.base, sid=sid, path="/dead", **kw)

    def spy(self, path):
        return src(self.base, sid="spy", path=path, kind="stalkerware", format="hashes-csv", column="SHA256",
                   exclude_apps={"column": "App", "names_from": self.base + "/w.yaml", "names_also": [],
                                 "min_names": 1, "min_packages": 1},
                   pair_columns={"package": "P", "certificate": "C"}, reviewed_names=[fs.app_name_hash("Una app")])

    IN = ("source a entries=3 skipped=0", "source b entries=3 skipped=0")

    def test_failed_download_of_a_kind_apart_is_a_hold(self):
        # New today or not, and with no publication before.
        for lines in ((), self.IN, ("source spy entries=3 skipped=0", *self.IN)):
            previous = self.previous(1, *lines) if lines else ()
            code, log, holds, d = self.day([self.spy("/dead"), self.good()], previous)
            self.assertEqual((code, holds), (0, "spy:unreachable\n"), log)
            self.assertEqual([p.name for p in d.iterdir()], ["b"])
        # Without a place for the hold it is no hold.
        self.assertEqual(self.day([self.spy("/dead"), self.good()], holds=False)[0], 1)

    def test_failed_download_of_another_kind_stops_everything(self):
        for days in (None, 1, 2.99):
            previous = self.previous(days, *self.IN) if days else ()
            code, log, holds, d = self.day([self.dead(), self.good()], previous)
            self.assertEqual((code, holds), (1, None), log)
            self.assertFalse(d.exists() and any(d.iterdir()))

    def test_after_three_days_without_publishing_it_is_a_hold(self):
        for days in (3, 3.5, 40):
            code, log, holds, d = self.day([self.dead(), self.good()], self.previous(days, *self.IN))
            self.assertEqual((code, holds), (0, "a:unreachable\n"), log)
            self.assertEqual([p.name for p in d.iterdir()], ["b"])

    def test_out_of_the_previous_publication_it_is_a_hold_at_once(self):
        # Each publication is written just before its day: they are the same two files.
        for lines, kinds in (((*self.IN, "held a", "held-baseline a entries=3"), ("ads", "hashes")),
                             ((self.IN[1], "held a"), ("ads", "hashes")), (self.IN, ("hashes",))):
            code, log, holds, _ = self.day([self.dead(), self.good()], self.previous(1, *lines, kinds=kinds))
            self.assertEqual((code, holds), (0, "a:unreachable\n"), (log, lines, kinds))

    def test_new_today_it_stops_everything(self):
        # No line of the previous build names it: a mistake in this repository, and it is seen.
        code, log, _, _ = self.day([self.dead(), self.good()], self.previous(1, self.IN[1]))
        self.assertEqual(code, 1, log)

    def test_a_publication_from_the_future_gives_no_days(self):
        self.assertEqual(self.day([self.dead(), self.good()], self.previous(-5, *self.IN))[0], 1)

    def test_an_unreadable_previous_publication_stops_everything(self):
        for name, text in (("manifest.json", "{"), ("manifest.json", '{"generated_at": "ayer", "lists": []}'),
                           ("manifest.json", "[]"), ("sources.txt", None)):
            previous = self.previous(9, *self.IN)
            if text is None:
                (self.tmpdir / name).unlink()
            else:
                (self.tmpdir / name).write_text(text)
            self.assertEqual(self.day([self.dead(), self.good()], previous)[0], 1, (name, text))

    def test_the_controls_must_have_been_downloaded_that_day(self):
        old = self.previous(40, *self.IN, "source p entries=3 skipped=0", "held p", kinds=("ads", "psl"))
        psl = self.dead(sid="p", kind="psl", format="psl")
        with mock.patch.object(fs, "PSL_URL", psl["url"]):
            self.assertEqual(self.day([self.good(), psl], old)[0], 1)
        crux = src(self.base, sid="p", kind="popularity", format="crux-csv")
        crux["url"] = "https://raw.githubusercontent.com/o/top/main/data/"
        with mock.patch.object(fs, "fetch_popularity", side_effect=fs.FetchError("HTTP status 404")):
            self.assertEqual(self.day([self.good(), crux], old)[0], 1)

    def test_a_source_that_others_subtract_must_have_been_downloaded(self):
        # Without it the others would go out with what it takes from them.
        old = self.previous(40, *self.IN)
        self.assertEqual(self.day([self.dead(), self.good(exclude=["a"])], old)[0], 1)
        self.assertEqual(self.day([self.dead(kind="exclude"), self.good(exclude=["a"])], old)[0], 1)

    def test_the_log_never_tells_which_hold_is_of_this_run(self):
        code, log, _, _ = self.day([self.dead(), self.good()], self.previous(4, *self.IN))
        self.assertEqual(code, 0, log)
        self.assertEqual(log, "")
        self.assertEqual(self.day([self.good()])[1], "")

    def test_a_held_danger_source_needs_no_date(self):
        lost = self.dead(kind="phishing", confidence="confirmed", copies=[], c02b_basis={
            "via": "channel", "date": "2026-01-01", "ref": "x", "definition_sha256": "0" * 64, "measured": "x"})
        up = self.tmpdir / "upstream.json"
        old = self.previous(4, *self.IN, kinds=("ads", "phishing")) + ["--upstream-out", str(up)]
        code, log, holds, _ = self.day([lost, self.good()], old)
        self.assertEqual((code, holds), (0, "a:unreachable\n"), log)
        self.assertEqual(json.loads(up.read_text())["upstream_changed_at"], {})
        # Its last known date is kept for the day it comes back.
        counts = self.tmpdir / "counts.json"
        counts.write_text(json.dumps({"version": 1, "sources": {"a": {"upstream_changed_at": "2020-01-01"}}}))
        code, log, holds, _ = self.day([lost, self.good()], old + ["--previous-counts", str(counts)])
        self.assertEqual((code, holds), (0, "a:unreachable\n"), log)
        self.assertEqual(json.loads(up.read_text())["upstream_changed_at"], {"a": "2020-01-01"})

    def test_kinds_apart_are_those_of_the_builder(self):
        text = (ROOT / "core/crates/korin-cli/src/build.rs").read_text(encoding="utf-8")
        body = text.split("fn stands_apart(kind: ListKind) -> bool {", 1)[1].split("\n}\n", 1)[0]
        apart = body.split("=> true", 1)[0]
        self.assertEqual([k.lower() for k in re.findall(r"ListKind::(\w+)", apart)], list(fs.KINDS_APART))
        self.assertNotIn("_ =>", body)


CRUX_DIR = "https://raw.githubusercontent.com/o/top/main/data/global/"
BUILD_OPENER = fs.build_opener


def crux_listing(*names, kind="file"):
    return json.dumps([{"name": n, "type": kind, "path": "data/global/" + n} for n in names]).encode()


def gz(data):
    import gzip
    return gzip.compress(data)


class Popularity(Base):
    """Plan 5c Task FP-2 Step 6 (fuentes-de-datos.md §10.2, conditions 1 and 2; decision (i)): the popularity
    source's newest AAAAMM.csv.gz, written decompressed as <id>-<AAAAMM>.csv, never anywhere else."""

    def opener(self):
        """api.github.com and raw.githubusercontent.com, served by the local server (paths kept)."""
        real, base = BUILD_OPENER(allow_insecure_localhost=True), self.base
        seen = self.seen = []

        class Local:
            def open(self, req, timeout=None):
                url = req.full_url if isinstance(req, urllib.request.Request) else req
                seen.append((url, dict(req.header_items()) if isinstance(req, urllib.request.Request) else {}))
                for host in ("https://api.github.com", "https://raw.githubusercontent.com"):
                    if url.startswith(host):
                        url = base + url[len(host):]
                if isinstance(req, urllib.request.Request):
                    return real.open(urllib.request.Request(url, headers=dict(req.header_items())), timeout=timeout)
                return real.open(url, timeout=timeout)
        return Local()

    def entry(self, **kw):
        d = {"id": "crux", "kind": "popularity", "format": "crux-csv", "url": CRUX_DIR, "archive": None,
             "auth": None, "max_bytes": 4096, "name": "Popularity", "license": "CC-BY-4.0",
             "legal": "docs/legal/fuentes-de-datos.md#crux"}
        d.update(kw)
        return d

    def serve(self, names, files):
        self.route("/repos/o/top/contents/data/global", crux_listing(*names))
        for name, body in files.items():
            self.route("/o/top/main/data/global/" + name, body)

    def run_popularity(self, sources, token=None):
        env = self.tmpdir / "github.env"
        with mock.patch.object(fs, "build_opener", lambda insecure=False: self.opener()), \
                mock.patch.dict(os.environ, {"GITHUB_TOKEN": token} if token else {}):
            code, o, e, out = self.run_main(sources, extra=["--allow-insecure-localhost", "--popularity-env", str(env)])
        return code, o, e, out, env.read_text() if env.exists() else None

    def test_newest_month_is_downloaded_and_written_decompressed(self):
        csv = b"origin,rank\nhttps://www.ejemplo.test,1000\n"
        self.serve(["202609.csv.gz", "202611.csv.gz", "202610.csv.gz", "current.csv.gz", "README.md"],
                   {"202611.csv.gz": gz(csv)})
        code, o, e, out, env = self.run_popularity([self.entry()], token=SECRET)
        self.assertEqual(code, 0, e)
        self.assertEqual(sorted(p.name for p in out.iterdir()), ["crux-202611.csv"])
        self.assertEqual((out / "crux-202611.csv").read_bytes(), csv)
        self.assertEqual(env, "POPULARITY=%s\nPOPULARITY_MONTH=2026-11\n" % (out / "crux-202611.csv").resolve())
        self.assertIn("crux ok bytes=%d month=2026-11" % len(csv), o)
        # Totals only: no row of the file, no URL, no token.
        for word in ("ejemplo", "https://", SECRET):
            self.assertNotIn(word, o + e)
        # The token goes only to the listing on api.github.com, never to the download.
        auth = [(u, h.get("Authorization")) for u, h in self.seen]
        self.assertEqual(auth[0], ("https://api.github.com/repos/o/top/contents/data/global?ref=main",
                                   "Bearer " + SECRET))
        self.assertEqual(auth[1], (CRUX_DIR + "202611.csv.gz", None))

    def test_listing_without_a_month_file_fails_closed(self):
        for names in ([], ["current.csv.gz"], ["2026-11.csv.gz", "202613.csv.gz", "20261.csv.gz", "202611.csv"]):
            self.serve(names, {})
            code, o, e, out, env = self.run_popularity([self.entry()])
            self.assertEqual(code, 1, names)
            self.assertIn("no AAAAMM.csv.gz", e)
            self.assertFalse(out.exists() and any(out.iterdir()))
            self.assertIsNone(env)
        # A directory entry named like a month file is not a file.
        self.route("/repos/o/top/contents/data/global", crux_listing("202611.csv.gz", kind="dir"))
        self.assertEqual(self.run_popularity([self.entry()])[0], 1)
        self.route("/repos/o/top/contents/data/global", b"{}")
        self.assertEqual(self.run_popularity([self.entry()])[0], 1)

    def test_bad_or_large_gzip_fails_closed(self):
        for body in (b"origin,rank\n", gz(b"x" * 5000), gz(b"origin,rank\n")[:-6]):
            self.serve(["202611.csv.gz"], {"202611.csv.gz": body})
            code, o, e, out, env = self.run_popularity([self.entry()])
            self.assertEqual(code, 1, body[:8])
            self.assertFalse(out.exists() and any(out.iterdir()))
            self.assertIsNone(env)

    def test_popularity_source_shape(self):
        load = lambda *e: fs.load_sources(self.write_sources(list(e)))  # noqa: E731
        self.assertEqual([s.popularity for s in load(self.entry())], [True])
        for bad in (self.entry(format="domains"), self.entry(kind="ads"),
                    self.entry(url="https://raw.githubusercontent.com/o/top/main/data/global/202611.csv.gz"),
                    self.entry(url="https://github.com/o/top/tree/main/data/global/"),
                    self.entry(url="https://raw.githubusercontent.com/o/top/main/"),
                    self.entry(archive="zip", members="*")):
            with self.assertRaises(fs.FetchError, msg=bad):
                load(bad)
        with self.assertRaises(fs.FetchError):
            load(self.entry(), self.entry(id="crux-2", url=CRUX_DIR + "otro/"))

    def test_token_never_follows_a_redirect_to_another_host(self):
        # Review of FP-2 Step 6, m-1: the listing and the dates of api_fetcher carry the GitHub token; a redirect
        # out of api.github.com never takes it along (publish_lists.py _Redirects). Within the host it stays.
        other, other_base = self.other_host()
        other.routes["/listing"] = (200, crux_listing("202611.csv.gz"), {})
        other.routes["/commits"] = (200, b"[]", {})
        self.route("/repos/o/top/contents/data/global", b"", status=302, headers={"Location": other_base + "/listing"})
        self.route("/o/top/main/data/global/202611.csv.gz", gz(b"origin,rank\n"))
        code, o, e, out, env = self.run_popularity([self.entry()], token=SECRET)
        self.assertEqual(code, 0, e)
        self.assertEqual(self.server.auth["/repos/o/top/contents/data/global"], ["Bearer " + SECRET])
        self.assertEqual(other.auth["/listing"], [None])
        self.assertNotIn(SECRET, o + e)
        # api_fetcher (upstream_changed_at), through the same opener.
        self.route("/repos/o/top/commits", b"", status=301, headers={"Location": other_base + "/commits"})
        fetch = fs.api_fetcher(self.opener(), SECRET)
        self.assertEqual(fetch("https://api.github.com/repos/o/top/commits", False)[1], b"[]")
        self.assertEqual(self.server.auth["/repos/o/top/commits"], ["Bearer " + SECRET])
        self.assertEqual(other.auth["/commits"], [None])
        # A redirect within the same host keeps it.
        self.route("/repos/o/top/same", b"", status=302, headers={"Location": self.base + "/repos/o/top/here"})
        self.route("/repos/o/top/here", b"[]")
        fetch("https://api.github.com/repos/o/top/same", False)
        self.assertEqual(self.server.auth["/repos/o/top/here"], ["Bearer " + SECRET])

    def test_listing_or_gzip_unreachable_fails_closed(self):
        # Review of FP-2 Step 6, m-4: a dropped connection, a 5xx (both retried ATTEMPTS times) or a 403/404 (at
        # once), for the listing or for the .gz: exit 1, no file left, nothing for the build, no name printed.
        listing, month = "/repos/o/top/contents/data/global", "/o/top/main/data/global/202611.csv.gz"
        for broken in (listing, month):
            for status, tries in ((0, fs.ATTEMPTS), (500, fs.ATTEMPTS), (503, fs.ATTEMPTS), (403, 1), (404, 1)):
                with self.subTest(path=broken, status=status):
                    self.server.hits.clear()
                    self.serve(["202611.csv.gz"], {"202611.csv.gz": gz(b"origin,rank\nhttps://www.ejemplo.test,1\n")})
                    self.route(broken, b"no", status=status)
                    code, o, e, out, env = self.run_popularity([self.entry()], token=SECRET)
                    self.assertEqual(code, 1)
                    self.assertEqual(sum(n for p, n in self.server.hits.items() if p.split("?")[0] == broken), tries)
                    self.assertFalse(out.exists() and any(out.iterdir()))
                    self.assertIsNone(env)
                    self.assertEqual(o, "")
                    for word in ("ejemplo", "https://", SECRET, "202611"):
                        self.assertNotIn(word, e)

    def test_popularity_file_is_never_an_artifact_or_asset(self):
        # The file is written in --out of the fetch (the downloads, outside every uploaded folder; the workflow
        # tests check the folders), only as <id>-<AAAAMM>.csv, and is removed with every other file on a failure.
        self.serve(["202611.csv.gz"], {"202611.csv.gz": gz(b"origin,rank\n")})
        self.route("/a", b"", status=404)
        code, o, e, out, env = self.run_popularity([self.entry(), src(self.base)])
        self.assertEqual(code, 1)
        self.assertFalse(out.exists() and any(out.iterdir()))
        self.assertIsNone(env)



class ErrorBodiesClosed(unittest.TestCase):
    """An HTTP error response is closed where it is caught, on a 4xx and on every retried 5xx: left to the
    collector, Python warns about it on stderr, with its status in the text."""

    def download_with(self, code):
        bodies, errors = [], []

        class Opener:
            def open(self, url, timeout=None):
                bodies.append(io.BytesIO(b"error page"))
                # Held here, so the collector cannot close the body for the code under test.
                errors.append(urllib.error.HTTPError(url, code, "x", {}, bodies[-1]))
                raise errors[-1]

        with tempfile.TemporaryDirectory() as tmp:
            source = fs.Source("s", "https://example.org/list", None, None, 100)
            with self.assertRaises(fs.FetchError):
                fs._download(source, Opener(), Path(tmp) / "out", lambda s: None, time.monotonic() + 60,
                             time.monotonic)
        return bodies

    def test_4xx_closes_the_body(self):
        bodies = self.download_with(404)
        self.assertEqual(len(bodies), 1)
        self.assertTrue(bodies[0].closed)

    def test_every_retried_5xx_body_is_closed(self):
        bodies = self.download_with(503)
        self.assertEqual(len(bodies), fs.ATTEMPTS)
        self.assertTrue(all(b.closed for b in bodies))


if __name__ == "__main__":
    unittest.main()
