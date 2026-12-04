#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Tests for publish_lists.py. Network: only a local http.server on 127.0.0.1."""
import contextlib
import hashlib
import io
import json
import sys
import tempfile
import threading
import unittest
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import publish_lists as pl  # noqa: E402

TOKEN = "ghp_SENTINEL-TOKEN-9876"


def manifest_for(files):
    lists = [{"id": n.split("-")[0], "kind": n.split("-")[0], "file": n,
              "sha256": hashlib.sha256(d).hexdigest(), "size": len(d), "sources": []}
             for n, d in files.items()]
    return json.dumps({"format": 1, "generated_at": "2026-12-04T00:00:00Z", "lists": lists}).encode()


def make_dir(root, files, sig=b"s" * 64):
    d = Path(root)
    for n, data in files.items():
        (d / n).write_bytes(data)
    (d / "manifest.json").write_bytes(manifest_for(files))
    (d / "manifest.sig").write_bytes(sig)
    return d


class FakeApi:
    """Records every call. `store` maps asset name -> bytes; None release = not created yet."""

    def __init__(self, store=None, release=True, fail_upload=None):
        self.calls = []
        self.store = dict(store or {})
        self.release = release
        self.fail_upload = fail_upload
        self.ids = {n: i for i, n in enumerate(self.store, 100)}  # ids stay stable, like GitHub's
        self.next_id = 1000

    def get_release_by_tag(self, tag):
        self.calls.append(("get_release", tag))
        return {"id": 5} if self.release else None

    def create_release(self, tag):
        self.calls.append(("create_release", tag))
        self.release = True
        return {"id": 5}

    def list_assets(self, rid):
        self.calls.append(("list_assets", rid))
        return [{"id": self.ids[n], "name": n} for n in self.store]

    def download_asset(self, aid):
        self.calls.append(("download", aid))
        return next(self.store[n] for n in self.store if self.ids[n] == aid)

    def upload_asset(self, rid, name, data):
        if name == self.fail_upload:
            raise pl.ApiError("boom")
        self.calls.append(("upload", name))
        self.store[name] = data
        self.ids[name] = self.next_id
        self.next_id += 1

    def delete_asset(self, aid):
        name = next(n for n in self.store if self.ids[n] == aid)
        self.calls.append(("delete", name))
        del self.store[name]

    def ops(self):
        return [c for c in self.calls if c[0] in ("create_release", "upload", "delete")]


def run(argv, **kw):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = pl.main(argv, **kw)
    return code, out.getvalue(), err.getvalue()


class PublishTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.files = {"ads-aaaaaaaaaaaaaaaa.kfl": b"AAA", "malware-bbbbbbbbbbbbbbbb.khs": b"BBBB"}
        self.dir = make_dir(self.tmp.name, self.files)

    def go(self, api, *extra, env=None):
        return run(["--repo", "o/r", "--dir", str(self.dir), *extra], api=api, environ=env or {})

    def test_missing_release_is_created_then_exact_order(self):
        api = FakeApi(release=False)
        code, out, _ = self.go(api)
        self.assertEqual(code, 0)
        self.assertEqual(api.ops(), [
            ("create_release", "lists-current"),
            ("upload", "ads-aaaaaaaaaaaaaaaa.kfl"), ("upload", "malware-bbbbbbbbbbbbbbbb.khs"),
            ("upload", "manifest.sig"), ("upload", "manifest.json")])

    def test_release_is_prerelease_not_latest(self):
        seen = {}

        class H(BaseHTTPRequestHandler):
            def do_POST(self):
                seen["body"] = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                self.send_response(201)
                self.end_headers()
                self.wfile.write(b'{"id": 1}')

            def log_message(self, *a):
                pass

        srv = HTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        api = pl.GitHubApi("o/r", TOKEN, api_base="http://127.0.0.1:%d" % srv.server_port)
        self.assertEqual(api.create_release("lists-current"), {"id": 1})
        self.assertIs(seen["body"]["prerelease"], True)
        self.assertEqual(seen["body"]["tag_name"], "lists-current")
        self.assertEqual(seen["body"]["make_latest"], "false")

    def test_existing_file_not_reuploaded_and_old_manifest_files_kept(self):
        old = {"old-1111111111111111.kfl": b"o"}
        store = {"manifest.json": manifest_for(old), "manifest.sig": b"x" * 64,
                 "old-1111111111111111.kfl": b"o", "ancient-2222222222222222.kfl": b"z",
                 "ads-aaaaaaaaaaaaaaaa.kfl": b"AAA"}
        api = FakeApi(store)
        self.assertEqual(self.go(api)[0], 0)
        self.assertEqual(api.ops(), [
            ("upload", "malware-bbbbbbbbbbbbbbbb.khs"),
            ("delete", "manifest.sig"), ("upload", "manifest.sig"),
            ("delete", "manifest.json"), ("upload", "manifest.json"),
            ("delete", "ancient-2222222222222222.kfl")])
        self.assertIn("old-1111111111111111.kfl", api.store)
        self.assertNotIn("ancient-2222222222222222.kfl", api.store)
        self.assertEqual(api.store["manifest.json"], (self.dir / "manifest.json").read_bytes())

    def test_unparseable_previous_manifest_deletes_nothing(self):
        api = FakeApi({"manifest.json": b"not json", "stray-3333333333333333.kfl": b"?"})
        code, _, err = self.go(api)
        self.assertEqual(code, 0)
        self.assertIn("stray-3333333333333333.kfl", api.store)
        self.assertNotIn(("delete", "stray-3333333333333333.kfl"), api.ops())
        self.assertIn("warning", err)

    def test_no_previous_manifest_asset_means_empty_previous_set(self):
        api = FakeApi({"stray-3333333333333333.kfl": b"?"})
        self.assertEqual(self.go(api)[0], 0)
        self.assertNotIn("stray-3333333333333333.kfl", api.store)

    def test_step2_failure_leaves_published_manifest_untouched(self):
        store = {"manifest.json": manifest_for({}), "manifest.sig": b"x" * 64}
        api = FakeApi(store, fail_upload="malware-bbbbbbbbbbbbbbbb.khs")
        code, _, err = self.go(api)
        self.assertEqual(code, 1)
        self.assertTrue(err.startswith("error: "))
        self.assertNotIn(("delete", "manifest.json"), api.ops())
        self.assertNotIn(("delete", "manifest.sig"), api.ops())
        self.assertEqual(api.store["manifest.sig"], b"x" * 64)

    def test_dry_run_makes_no_writes_and_needs_no_token(self):
        api = FakeApi(release=False)
        code, out, _ = self.go(api, "--dry-run")
        self.assertEqual(code, 0)
        self.assertEqual(api.ops(), [])
        self.assertIn("would create release", out)
        self.assertIn("would upload manifest.json", out)
        # no api at all (no token): plan from --dir alone
        code, out, _ = run(["--repo", "o/r", "--dir", str(self.dir), "--dry-run"], environ={})
        self.assertEqual(code, 0)
        self.assertIn("would upload ads-aaaaaaaaaaaaaaaa.kfl", out)

    def test_real_run_without_token_fails(self):
        code, _, err = run(["--repo", "o/r", "--dir", str(self.dir)], environ={})
        self.assertEqual(code, 1)
        self.assertIn("GITHUB_TOKEN", err)

    def test_refuses_bad_local_input(self):
        def attempt(mutate):
            with tempfile.TemporaryDirectory() as t:
                d = make_dir(t, self.files)
                mutate(d)
                api = FakeApi()
                code, _, err = run(["--repo", "o/r", "--dir", str(d)], api=api, environ={})
                self.assertEqual(code, 1, err)
                self.assertEqual(api.calls, [])

        attempt(lambda d: (d / "ads-aaaaaaaaaaaaaaaa.kfl").unlink())
        attempt(lambda d: (d / "ads-aaaaaaaaaaaaaaaa.kfl").write_bytes(b"ZZZ"))  # same size, other hash
        attempt(lambda d: (d / "ads-aaaaaaaaaaaaaaaa.kfl").write_bytes(b"AAAA"))  # size differs
        attempt(lambda d: (d / "manifest.sig").write_bytes(b"short"))
        attempt(lambda d: (d / "manifest.sig").unlink())
        for bad in ("../x.kfl", "a/b.kfl", ".hidden", "manifest.json"):
            def m(d, bad=bad):
                doc = json.loads((d / "manifest.json").read_text())
                doc["lists"][0]["file"] = bad
                (d / "manifest.json").write_text(json.dumps(doc))
            attempt(m)

    def test_bad_repo_rejected(self):
        code, _, err = run(["--repo", "nope", "--dir", str(self.dir)], api=FakeApi(), environ={})
        self.assertEqual(code, 1)


class Server:
    """Minimal GitHub stand-in. Records (method, path, content-type); reflects auth in errors."""

    def __init__(self, mode="ok"):
        self.log, self.mode, outer = [], mode, self

        class H(BaseHTTPRequestHandler):
            def handle_any(self):
                n = int(self.headers.get("Content-Length") or 0)
                self.rfile.read(n)
                outer.log.append((self.command, self.path, self.headers.get("Content-Type"),
                                  self.headers.get("Authorization")))
                if outer.mode == "fail":
                    body = ("denied for " + str(self.headers.get("Authorization"))).encode()
                    self.send_response(403)
                else:
                    path = self.path.split("?")[0]
                    if self.command == "GET" and path.endswith("/releases/tags/lists-current"):
                        self.send_response(404)
                        body = b""
                    elif self.command == "GET":
                        self.send_response(200)
                        body = b"[]"
                    else:
                        self.send_response(201)
                        body = b'{"id": 7}'
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            do_GET = do_POST = do_DELETE = handle_any

            def log_message(self, *a):
                pass

        self.srv = HTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.base = "http://127.0.0.1:%d" % self.srv.server_port

    def close(self):
        self.srv.shutdown()
        self.srv.server_close()


class HttpTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = make_dir(self.tmp.name, {"ads-aaaaaaaaaaaaaaaa.kfl": b"AAA"})

    def serve(self, mode):
        s = Server(mode)
        self.addCleanup(s.close)
        return s

    def go(self, s, *extra):
        return run(["--repo", "o/r", "--dir", str(self.dir), *extra], environ={"GITHUB_TOKEN": TOKEN},
                   sleep=lambda s: None, api_base=s.base, upload_base=s.base)

    def test_end_to_end_success_never_prints_token(self):
        s = self.serve("ok")
        code, out, err = self.go(s)
        self.assertEqual(code, 0, err)
        self.assertNotIn(TOKEN, out + err)
        uploads = [e for e in s.log if e[1].startswith("/repos/o/r/releases/7/assets?name=")]
        self.assertEqual([e[1].split("=")[1] for e in uploads],
                         ["ads-aaaaaaaaaaaaaaaa.kfl", "manifest.sig", "manifest.json"])
        self.assertTrue(all(e[2] == "application/octet-stream" for e in uploads))
        self.assertTrue(all(e[3] == "Bearer " + TOKEN for e in s.log))

    def test_failure_never_prints_token(self):
        s = self.serve("fail")
        code, out, err = self.go(s)
        self.assertEqual(code, 1)
        self.assertNotIn(TOKEN, out + err)
        self.assertEqual(len(s.log), 1)  # 4xx is not retried
        self.assertIn("403", err)

    def test_dry_run_with_token_only_reads(self):
        s = self.serve("ok")
        code, out, err = self.go(s, "--dry-run")
        self.assertEqual(code, 0, err)
        self.assertEqual({e[0] for e in s.log}, {"GET"})
        self.assertNotIn(TOKEN, out + err)

    def test_5xx_retried_with_sleep_then_gives_up(self):
        sleeps = []

        class H(BaseHTTPRequestHandler):
            hits = 0

            def do_GET(self):
                H.hits += 1
                self.send_response(503)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, *a):
                pass

        srv = HTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        api = pl.GitHubApi("o/r", TOKEN, sleep=sleeps.append, api_base="http://127.0.0.1:%d" % srv.server_port)
        with self.assertRaises(pl.ApiError) as cm:
            api.list_assets(1)
        self.assertEqual(H.hits, 3)
        self.assertEqual(sleeps, [1, 2])
        self.assertNotIn(TOKEN, str(cm.exception))

    def test_redirect_to_other_host_drops_authorization(self):
        h = pl._Redirects()
        req = urllib.request.Request("https://api.github.com/x", headers={"Authorization": "Bearer t"})
        new = h.redirect_request(req, None, 302, "Found", {}, "https://objects.example/y")
        self.assertIsNone(new.get_header("Authorization"))


if __name__ == "__main__":
    unittest.main()
