#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
"""Tests for publish_lists.py. Network: only a local http.server on 127.0.0.1."""
import contextlib
import hashlib
import io
import json
import re
import sys
import tempfile
import threading
import unittest
from unittest import mock
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import plan_publish as pp  # noqa: E402
import publish_lists as pl  # noqa: E402

TOKEN = "ghp_SENTINEL-TOKEN-9876"
NOTICE = b"Fake NOTICE for tests\n- Example list (MIT) - https://lists.example/\n"


def manifest_for(files):
    lists = [{"id": n.split("-")[0], "kind": n.split("-")[0], "file": n,
              "sha256": hashlib.sha256(d).hexdigest(), "size": len(d), "sources": []}
             for n, d in files.items()]
    return json.dumps({"format": 1, "generated_at": "2026-12-04T00:00:00Z", "lists": lists}).encode()


ECHAP_PREFIX = "https://raw.githubusercontent.com/AssoEchap/stalkerware-indicators/master/"
ROOT = Path(__file__).resolve().parent.parent
CERT = {"name": "CERT Polska Warning List (NASK-PIB)", "url": "https://hole.cert.pl/domains/v2/domains.txt",
        "license": "LicenseRef-CERT-Polska-Warning-List"}
ET_OPEN = {"name": "Emerging Threats Open (phishing rules, ET-authored subset)",
           "url": "https://rules.emergingthreats.net/open/suricata-5.0/rules/emerging-phishing.rules",
           "license": "BSD-3-Clause"}


# A source of the kind that stands apart, under CC-BY-4.0 (data/sources.json has none today).
SPY_SOURCE = {"id": "spy", "kind": "stalkerware", "name": "Lista de ejemplo", "url": "https://listas.example/spy.csv",
              "license": "CC-BY-4.0"}


# The report of a build that ran every rule (Plan 5c Task FP-2: its last line).
# Plan 5c Task FP-5c: the three rule-7 counts every build that ran the control writes.
RETIRADA = "retirada_lines 0\nretirada_relisted 0\nretirada_relisted_since none\n"
REPORT = "source a entries=3 skipped=0\n" + RETIRADA + "publishable true\n"


# fetch_sources.py --upstream-out (lists.yml copies it to the output; publish_lists.py requires it).
UPSTREAM_DOC = json.dumps({"version": 1, "upstream_changed_at": {"cert-polska": "2026-12-20"},
                           "url": {"cert-polska": "https://hole.cert.pl/domains/v2/domains.txt"}}) + "\n"


def make_dir(root, files, sig=b"s" * 64):
    d = Path(root)
    for n, data in files.items():
        (d / n).write_bytes(data)
    (d / "manifest.json").write_bytes(manifest_for(files))
    (d / "manifest.sig").write_bytes(sig)
    (d / "build.out").write_text(pp.stamp(REPORT, manifest_for(files)), encoding="utf-8")
    (d / "upstream.json").write_text(UPSTREAM_DOC, encoding="utf-8")
    return d


def restamp(d):
    """Re-write build.out after a test changed manifest.json."""
    (d / "build.out").write_text(pp.stamp(REPORT, (d / "manifest.json").read_bytes()), encoding="utf-8")


# FakeApi's default release notes: PublishTests.go() replaces them with what publish writes for its manifest (the list
# licences included), so a test about assets sees no notes update.
CURRENT_NOTES = object()


class FakeApi:
    """Records every call. Assets are dicts; duplicates and non-"uploaded" states can be seeded."""

    def __init__(self, store=None, release=True, fail_upload=None, extra=(), states=None, fail_after=None,
                 body=None, keep_on_delete=(), apk_sources=frozenset()):
        self.calls = []
        self.release = release
        self.body = CURRENT_NOTES if body is None else body
        self.fail_upload = fail_upload
        self.fail_after = fail_after  # upload this name fails with 5xx-style ApiError
        self.keep_on_delete = set(keep_on_delete)
        self.apk_sources = apk_sources  # the source assets of the releases with an APK; None: they cannot be read
        self.next_id = 100
        self.assets = []
        for n, d in list(dict(store or {}).items()) + list(extra):
            self._add(n, d, (states or {}).get(n, "uploaded"))

    def _add(self, name, data, state="uploaded"):
        self.assets.append({"id": self.next_id, "name": name, "state": state, "size": len(data), "data": data})
        self.next_id += 1

    @property
    def store(self):
        return {a["name"]: a["data"] for a in self.assets}

    def get_release_by_tag(self, tag):
        self.calls.append(("get_release", tag))
        return {"id": 5, "body": self.body} if self.release else None

    def create_release(self, tag, body):
        self.calls.append(("create_release", tag))
        self.release = True
        self.body = body
        return {"id": 5, "body": body}

    def update_release_body(self, rid, body):
        self.calls.append(("update_release", rid))
        self.body = body

    def list_assets(self, rid):
        self.calls.append(("list_assets", rid))
        return [{k: v for k, v in a.items() if k != "data"} for a in self.assets]

    def download_asset(self, aid):
        self.calls.append(("download", aid))
        return next(a["data"] for a in self.assets if a["id"] == aid)

    def sources_of_apks(self):
        if self.apk_sources is None:
            raise pl.ApiError("boom")
        return self.apk_sources

    def upload_asset(self, rid, name, data):
        if name == self.fail_upload:
            raise pl.ApiError("boom")
        if name == self.fail_after:
            self.calls.append(("upload", name))
            self._add(name, data)
            raise pl.ApiError("POST: already_exists", 422)
        self.calls.append(("upload", name))
        self._add(name, data)

    def delete_asset(self, aid):
        name = next(a["name"] for a in self.assets if a["id"] == aid)
        self.calls.append(("delete", name))
        if name in self.keep_on_delete:  # a deletion that answers but leaves the asset served
            return
        self.assets = [a for a in self.assets if a["id"] != aid]

    def ops(self):
        return [c for c in self.calls if c[0] in ("create_release", "update_release", "upload", "delete")]


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def live_sha(api):
    """What lists.yml passes as --expect-live when nothing changed since its build: the sha256 of the release's
    uploaded manifest.json, or none."""
    live = [a["data"] for a in api.assets if a["name"] == "manifest.json" and a["state"] == "uploaded"]
    return sha(live[0]) if api.release and live else "none"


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
        self.notice_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.notice_dir.cleanup)
        self.notice = Path(self.notice_dir.name) / "NOTICE"
        self.notice.write_bytes(NOTICE)

    def go(self, api, *extra, env=None):
        if api.body is CURRENT_NOTES:
            api.body = pl.release_notes("o/r", json.loads((self.dir / "manifest.json").read_bytes()))
        if "--expect-live" not in extra:  # the build job saw what is live now (the usual case)
            extra = (*extra, "--expect-live", live_sha(api))
        return run(["--repo", "o/r", "--dir", str(self.dir), "--notice", str(self.notice), *extra],
                   api=api, environ=env or {})

    def previous(self, raw):
        """`--previous-manifest PATH`: a previous manifest korin verified in this run (lists.yml verifies it)."""
        p = Path(self.notice_dir.name) / "previous-manifest.json"
        p.write_bytes(raw)
        return "--previous-manifest", str(p)

    def test_missing_release_is_created_then_exact_order(self):
        api = FakeApi(release=False)
        code, out, _ = self.go(api)
        self.assertEqual(code, 0)
        self.assertEqual(api.ops(), [
            ("create_release", "lists-current"),
            ("upload", "ads-aaaaaaaaaaaaaaaa.kfl"), ("upload", "malware-bbbbbbbbbbbbbbbb.khs"),
            ("upload", "NOTICE.txt"),
            ("upload", "build.out"), ("upload", "manifest.sig"), ("upload", "manifest.json"),
            ("upload", "list-licences.json"), ("upload", "source-counts.json")])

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
        self.assertEqual(api.create_release("lists-current", pl.release_body("o/r")), {"id": 1})
        self.assertEqual(seen["body"]["body"], pl.release_body("o/r"))
        self.assertIs(seen["body"]["prerelease"], True)
        self.assertEqual(seen["body"]["tag_name"], "lists-current")
        self.assertEqual(seen["body"]["make_latest"], "false")

    def test_update_release_body_patches_only_the_body(self):
        seen = {}

        class H(BaseHTTPRequestHandler):
            def do_PATCH(self):
                seen["path"] = self.path
                seen["body"] = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                self.send_response(200)
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"{}")

            def log_message(self, *a):
                pass

        srv = HTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        api = pl.GitHubApi("o/r", TOKEN, api_base="http://127.0.0.1:%d" % srv.server_port)
        api.update_release_body(5, "notes")
        self.assertEqual(seen, {"path": "/repos/o/r/releases/5", "body": {"body": "notes"}})

    def test_existing_file_not_reuploaded_and_old_manifest_files_kept(self):
        old = {"ads-1111111111111111.kfl": b"o"}
        store = {"manifest.json": manifest_for(old), "manifest.sig": b"x" * 64,
                 "ads-1111111111111111.kfl": b"o", "trackers-2222222222222222.kfl": b"z",
                 "ads-aaaaaaaaaaaaaaaa.kfl": b"AAA", "NOTICE.txt": NOTICE}
        api = FakeApi(store)
        self.assertEqual(self.go(api, *self.previous(manifest_for(old)))[0], 0)
        self.assertEqual(api.ops(), [
            ("upload", "malware-bbbbbbbbbbbbbbbb.khs"),
            ("upload", "build.out"),
            ("delete", "manifest.sig"), ("upload", "manifest.sig"),
            ("delete", "manifest.json"), ("upload", "manifest.json"),
            ("upload", "list-licences.json"), ("upload", "source-counts.json"),
            ("delete", "trackers-2222222222222222.kfl")])
        self.assertIn("ads-1111111111111111.kfl", api.store)
        self.assertNotIn("trackers-2222222222222222.kfl", api.store)
        self.assertEqual(api.store["manifest.json"], (self.dir / "manifest.json").read_bytes())

    def test_unparseable_previous_manifest_deletes_nothing(self):
        api = FakeApi({"manifest.json": b"not json", "phishing-3333333333333333.kfl": b"?"})
        code, _, err = self.go(api, *self.previous(b"not json"))
        self.assertEqual(code, 0)
        self.assertIn("phishing-3333333333333333.kfl", api.store)
        self.assertNotIn(("delete", "phishing-3333333333333333.kfl"), api.ops())
        self.assertIn("warning", err)

    def test_no_previous_manifest_deletes_nothing_and_says_so(self):
        # Without a previous manifest korin verified in this run, step 4 deletes nothing.
        api = FakeApi({"phishing-3333333333333333.kfl": b"?", "notes.txt": b"hi"})
        code, out, _ = self.go(api)
        self.assertEqual(code, 0)
        self.assertIn("phishing-3333333333333333.kfl", api.store)
        self.assertIn("notes.txt", api.store)
        self.assertIn(pl.KEPT_NO_PREVIOUS, out)

    def test_previous_manifest_with_repeated_key_naming_current_files_deletes_nothing(self):
        # A repeated "lists" key: last-wins would read the empty list and delete ads-1111…, which the first
        # "lists" names. korin refuses such a manifest, so it is no previous manifest at all.
        old = "ads-1111111111111111.kfl"
        dup = (b'{"format":1,"generated_at":"2026-12-04T00:00:00Z","lists":[{"id":"ads","kind":"ads","file":"'
               + old.encode() + b'","sha256":"' + b"0" * 64 + b'","size":1,"sources":[]}],"lists":[]}')
        api = FakeApi({"manifest.json": dup, "manifest.sig": b"x" * 64, old: b"o",
                       "trackers-2222222222222222.kfl": b"z"})
        code, out, err = self.go(api, *self.previous(dup))
        self.assertEqual(code, 0)
        self.assertIn(old, api.store)
        self.assertIn("trackers-2222222222222222.kfl", api.store)
        self.assertEqual([n for op, n in api.ops() if op == "delete" and pl.FILE_RE.match(n)], [])
        self.assertIn(pl.KEPT_NO_PREVIOUS, out)
        self.assertIn("warning", err)

    def test_unverified_previous_manifest_in_the_release_deletes_nothing(self):
        # The release's manifest.json is valid and names nothing, but nobody verified it in this run (no
        # --previous-manifest): it is never read to choose deletions.
        api = FakeApi({"manifest.json": manifest_for({}), "manifest.sig": b"x" * 64,
                       "ads-1111111111111111.kfl": b"o"})
        code, out, _ = self.go(api)
        self.assertEqual(code, 0)
        self.assertIn("ads-1111111111111111.kfl", api.store)
        self.assertNotIn(("delete", "ads-1111111111111111.kfl"), api.ops())
        self.assertIn(pl.KEPT_NO_PREVIOUS, out)

    # The release's live manifest.json must be the one this run's build saw (or this run's own
    # new manifest, or none on both sides); otherwise «stale run», nothing uploaded, nothing deleted.
    def stale_release(self, live_files, seen_files):
        m_seen, m_live = manifest_for(seen_files), manifest_for(live_files)
        store = {"manifest.json": m_live, "manifest.sig": b"x" * 64, "NOTICE.txt": NOTICE}
        store.update({n: d for n, d in live_files.items()})
        return m_seen, m_live, FakeApi(store)

    def test_rerun_after_a_newer_publish_deletes_and_uploads_nothing(self):
        # Run A's build saw M0; run B published M2 since; «Re-run failed jobs» on A with M0 verified.
        m0, m2, api = self.stale_release({"ads-2222222222222222.kfl": b"two"}, {"ads-0000000000000000.kfl": b"z"})
        code, _, err = self.go(api, "--expect-live", sha(m0), *self.previous(m0))
        self.assertEqual(code, 1)
        self.assertIn("stale run", err)
        self.assertEqual(api.ops(), [])
        self.assertEqual(api.store["ads-2222222222222222.kfl"], b"two")
        self.assertEqual(api.store["manifest.json"], m2)

    def test_rerun_never_rolls_the_release_back(self):
        # The same, with no verified previous: the older new manifest must not replace the live newer one.
        m0, m2, api = self.stale_release({"ads-2222222222222222.kfl": b"two"}, {})
        code, _, err = self.go(api, "--expect-live", sha(m0))
        self.assertEqual(code, 1)
        self.assertIn("stale run", err)
        self.assertEqual(api.ops(), [])
        self.assertEqual(api.store["manifest.json"], m2)

    def test_own_manifest_live_finishes_a_cut_publish(self):
        # A publish cut after step 3: this run's own manifest is live. The re-run finishes (step 4 included).
        m0 = manifest_for({"ads-1111111111111111.kfl": b"o"})
        own = (self.dir / "manifest.json").read_bytes()
        api = FakeApi({"manifest.json": own, "manifest.sig": b"s" * 64, "NOTICE.txt": NOTICE,
                       "ads-aaaaaaaaaaaaaaaa.kfl": b"AAA", "malware-bbbbbbbbbbbbbbbb.khs": b"BBBB",
                       "ads-1111111111111111.kfl": b"o", "trackers-2222222222222222.kfl": b"z"})
        code, out, err = self.go(api, "--expect-live", sha(m0), *self.previous(m0))
        self.assertEqual(code, 0, err)
        self.assertIn(("delete", "trackers-2222222222222222.kfl"), api.ops())
        self.assertIn("ads-1111111111111111.kfl", api.store)
        self.assertEqual(api.store["manifest.json"], own)

    def test_none_expected_but_one_live_fails(self):
        # The build saw no manifest (first publish, bootstrap); one appeared since.
        _, m2, api = self.stale_release({"ads-2222222222222222.kfl": b"two"}, {})
        code, _, err = self.go(api, "--expect-live", "none")
        self.assertEqual(code, 1)
        self.assertIn("stale run", err)
        self.assertEqual(api.ops(), [])
        self.assertEqual(api.store["manifest.json"], m2)

    def test_unverified_but_current_publishes_and_deletes_nothing(self):
        # The build saw the live manifest but could not verify it (bootstrap): it is current, so the run
        # publishes; with no verified previous, step 4 deletes nothing.
        m0 = manifest_for({"ads-1111111111111111.kfl": b"o"})
        api = FakeApi({"manifest.json": m0, "manifest.sig": b"x" * 64, "ads-1111111111111111.kfl": b"o",
                       "trackers-2222222222222222.kfl": b"z", "NOTICE.txt": NOTICE})
        code, out, err = self.go(api, "--expect-live", sha(m0))
        self.assertEqual(code, 0, err)
        self.assertIn(("upload", "manifest.json"), api.ops())
        self.assertIn("ads-1111111111111111.kfl", api.store)
        self.assertIn("trackers-2222222222222222.kfl", api.store)  # named by no manifest, but none verified
        self.assertIn(pl.KEPT_NO_PREVIOUS, out)

    def test_a_new_manifest_file_is_never_in_the_deletion_set(self):
        new = set(self.files)
        assets = new | {"ads-1111111111111111.kfl", "manifest.json", "NOTICE.txt"}
        self.assertEqual(pl.stale_files(assets, new, set()), ["ads-1111111111111111.kfl"])
        self.assertEqual(pl.stale_files(assets, new, None), [])
        self.assertEqual(pl.stale_files(new, new, set()), [])
        # End to end: a previous manifest naming none of the new files still deletes none of them.
        api = FakeApi({"manifest.json": manifest_for({}), "ads-aaaaaaaaaaaaaaaa.kfl": b"AAA"})
        self.assertEqual(self.go(api, *self.previous(manifest_for({})))[0], 0)
        self.assertNotIn(("delete", "ads-aaaaaaaaaaaaaaaa.kfl"), api.ops())
        self.assertEqual(api.store["ads-aaaaaaaaaaaaaaaa.kfl"], b"AAA")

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
        self.assertIn("would upload NOTICE.txt", out)
        # no api at all (no token): plan from --dir alone, with the repository's own NOTICE
        code, out, _ = run(["--repo", "o/r", "--dir", str(self.dir), "--dry-run"], environ={})
        self.assertEqual(code, 0)
        self.assertIn("would upload ads-aaaaaaaaaaaaaaaa.kfl", out)
        self.assertIn("would upload NOTICE.txt", out)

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
        # Only the five published kinds: an "exclude" source is never a list file.
        for bad in ("../x.kfl", "a/b.kfl", ".hidden", "manifest.json", "ads.kfl", "ads-AAAAAAAAAAAAAAAA.kfl",
                    "exclude-aaaaaaaaaaaaaaaa.kfl"):
            def m(d, bad=bad):
                doc = json.loads((d / "manifest.json").read_text())
                doc["lists"][0]["file"] = bad
                (d / "manifest.json").write_text(json.dumps(doc))
            attempt(m)

    def test_wrong_size_or_unfinished_existing_asset_is_replaced(self):
        for state, data in (("uploaded", b"AA"), ("starter", b"AAA")):
            api = FakeApi({"ads-aaaaaaaaaaaaaaaa.kfl": data}, states={"ads-aaaaaaaaaaaaaaaa.kfl": state})
            self.assertEqual(self.go(api)[0], 0)
            self.assertEqual(api.ops()[:2], [("delete", "ads-aaaaaaaaaaaaaaaa.kfl"), ("upload", "ads-aaaaaaaaaaaaaaaa.kfl")])
            self.assertEqual(api.store["ads-aaaaaaaaaaaaaaaa.kfl"], b"AAA")

    def test_same_size_other_content_existing_asset_is_replaced(self):
        # Audit M2: an asset is kept only when its sha256 matches, not by name and size alone.
        api = FakeApi({"ads-aaaaaaaaaaaaaaaa.kfl": b"ZZZ"})
        self.assertEqual(self.go(api)[0], 0)
        self.assertEqual(api.ops()[:2], [("delete", "ads-aaaaaaaaaaaaaaaa.kfl"), ("upload", "ads-aaaaaaaaaaaaaaaa.kfl")])
        self.assertEqual(api.store["ads-aaaaaaaaaaaaaaaa.kfl"], b"AAA")

    def test_matching_existing_asset_is_kept_after_a_hash_check(self):
        api = FakeApi({"ads-aaaaaaaaaaaaaaaa.kfl": b"AAA"})
        code, out, _ = self.go(api)
        self.assertEqual(code, 0)
        self.assertIn("keep ads-aaaaaaaaaaaaaaaa.kfl (already published)", out)
        aid = next(a["id"] for a in api.assets if a["name"] == "ads-aaaaaaaaaaaaaaaa.kfl")
        self.assertIn(("download", aid), api.calls)
        self.assertNotIn(("upload", "ads-aaaaaaaaaaaaaaaa.kfl"), api.calls)

    def test_unreadable_existing_asset_fails_the_run_and_is_never_deleted(self):
        # rereview-trk-2 m-2: with stable names the live manifest may name this very file; a transient download
        # error must not delete it (and then leave the live manifest naming a missing file if the upload fails).
        class A(FakeApi):
            def download_asset(self, aid):
                if any(a["id"] == aid and a["name"].endswith(".kfl") for a in self.assets):
                    raise pl.ApiError("GET: HTTP status 500")
                return super().download_asset(aid)

        api = A({"ads-aaaaaaaaaaaaaaaa.kfl": b"AAA"})
        code, _, err = self.go(api)
        self.assertEqual(code, 1)
        self.assertIn("cannot check", err)
        self.assertNotIn(("delete", "ads-aaaaaaaaaaaaaaaa.kfl"), api.ops())
        self.assertEqual(api.store["ads-aaaaaaaaaaaaaaaa.kfl"], b"AAA")
        self.assertNotIn(("upload", "manifest.json"), api.ops())

    def test_upload_422_after_landed_retry_counts_as_success(self):
        api = FakeApi(fail_after="malware-bbbbbbbbbbbbbbbb.khs")
        self.assertEqual(self.go(api)[0], 0)
        self.assertEqual(api.ops()[-3:], [("upload", "manifest.json"), ("upload", "list-licences.json"),
                                          ("upload", "source-counts.json")])

    def test_upload_422_without_matching_asset_fails(self):
        class A(FakeApi):
            def upload_asset(self, rid, name, data):
                raise pl.ApiError("POST: HTTP status 422", 422)

        self.assertEqual(self.go(A())[0], 1)

    def test_duplicate_manifest_assets_are_all_deleted(self):
        # Duplicates of the live manifest with the same bytes (two different live manifests are no single
        # manifest the build saw, so that is a stale run, below).
        api = FakeApi({"manifest.json": manifest_for({}), "manifest.sig": b"x" * 64},
                      extra=[("manifest.json", manifest_for({})), ("manifest.sig", b"y" * 64)])
        self.assertEqual(self.go(api)[0], 0)
        ops = api.ops()
        self.assertEqual(ops.count(("delete", "manifest.sig")), 2)
        self.assertEqual(ops.count(("delete", "manifest.json")), 2)
        self.assertEqual(sorted(a["name"] for a in api.assets).count("manifest.json"), 1)
        api = FakeApi({"manifest.json": manifest_for({}), "manifest.sig": b"x" * 64},
                      extra=[("manifest.json", b"{}")])
        code, _, err = self.go(api)
        self.assertEqual(code, 1)
        self.assertIn("stale run", err)
        self.assertEqual(api.ops(), [])

    def test_step3_manifest_upload_failure_aborts_before_cleanup(self):
        store = {"manifest.json": manifest_for({}), "manifest.sig": b"x" * 64,
                 "trackers-2222222222222222.kfl": b"z"}
        api = FakeApi(store, fail_upload="manifest.json")
        code, _, err = self.go(api, *self.previous(manifest_for({})))
        self.assertEqual(code, 1)
        self.assertIn(("upload", "manifest.sig"), api.ops())
        self.assertNotIn(("upload", "manifest.json"), api.ops())
        self.assertIn("trackers-2222222222222222.kfl", api.store)  # step 4 never ran

    def test_dry_run_against_existing_release_reports_deletes_without_writes(self):
        old = {"ads-1111111111111111.kfl": b"o"}
        store = {"manifest.json": manifest_for(old), "manifest.sig": b"x" * 64,
                 "ads-1111111111111111.kfl": b"o", "trackers-2222222222222222.kfl": b"z"}
        api = FakeApi(store)
        before = dict(api.store)
        code, out, _ = self.go(api, "--dry-run", *self.previous(manifest_for(old)))
        self.assertEqual(code, 0)
        self.assertEqual(api.ops(), [])
        self.assertEqual(api.store, before)
        self.assertIn("would delete trackers-2222222222222222.kfl", out)
        self.assertIn("would delete manifest.sig", out)
        self.assertNotIn("would delete ads-1111111111111111.kfl", out)

    def test_notice_uploaded_after_lists_and_before_signature(self):
        api = FakeApi()
        self.assertEqual(self.go(api)[0], 0)
        names = [c[1] for c in api.ops() if c[0] == "upload"]
        self.assertLess(names.index("malware-bbbbbbbbbbbbbbbb.khs"), names.index("NOTICE.txt"))
        self.assertLess(names.index("NOTICE.txt"), names.index("manifest.sig"))
        self.assertEqual(api.store["NOTICE.txt"], NOTICE)

    def test_identical_notice_is_kept(self):
        api = FakeApi({"NOTICE.txt": NOTICE})
        code, out, _ = self.go(api)
        self.assertEqual(code, 0)
        self.assertNotIn(("upload", "NOTICE.txt"), api.ops())
        self.assertNotIn(("delete", "NOTICE.txt"), api.ops())
        self.assertIn("keep NOTICE.txt", out)

    def test_changed_or_unfinished_notice_is_replaced(self):
        for data, state in ((b"old notice\n", "uploaded"), (NOTICE, "starter")):
            api = FakeApi({"NOTICE.txt": data}, states={"NOTICE.txt": state})
            self.assertEqual(self.go(api)[0], 0)
            ops = api.ops()
            i = ops.index(("delete", "NOTICE.txt"))
            self.assertEqual(ops[i + 1], ("upload", "NOTICE.txt"))
            self.assertEqual(api.store["NOTICE.txt"], NOTICE)

    def test_dry_run_reports_notice_replacement_without_writes(self):
        api = FakeApi({"NOTICE.txt": b"old"})
        code, out, _ = self.go(api, "--dry-run")
        self.assertEqual(code, 0)
        self.assertEqual(api.ops(), [])
        self.assertIn("would delete NOTICE.txt", out)
        self.assertIn("would upload NOTICE.txt", out)

    def test_step4_never_deletes_notice(self):
        api = FakeApi({"manifest.json": manifest_for({}), "manifest.sig": b"x" * 64,
                       "NOTICE.txt": NOTICE, "trackers-2222222222222222.kfl": b"z"})
        self.assertEqual(self.go(api, *self.previous(manifest_for({})))[0], 0)
        self.assertIn(("delete", "trackers-2222222222222222.kfl"), api.ops())
        self.assertNotIn(("delete", "NOTICE.txt"), api.ops())
        self.assertEqual(api.store["NOTICE.txt"], NOTICE)
        self.assertFalse(pl.FILE_RE.match(pl.NOTICE_ASSET))

    def test_missing_or_empty_notice_fails_before_any_call(self):
        for mutate in (lambda: self.notice.unlink(), lambda: self.notice.write_bytes(b"")):
            mutate()
            api = FakeApi()
            code, _, err = self.go(api)
            self.assertEqual(code, 1)
            self.assertIn("NOTICE", err)
            self.assertEqual(api.calls, [])

    def test_release_body_points_to_notice_and_legal_opinion(self):
        body = pl.release_body("Owner/Repo")
        self.assertIn("https://github.com/Owner/Repo/blob/main/NOTICE", body)
        self.assertIn("https://github.com/Owner/Repo/blob/main/docs/legal/fuentes-de-datos.md", body)
        self.assertIn("NOTICE.txt", body)
        self.assertIn("third-party", body)

    def cc_by_manifest(self):
        return {"format": 1, "lists": [
            {"file": "malware-bbbbbbbbbbbbbbbb.khs", "sources": [
                {"id": "a", "license": "MIT"}, {"id": "echap", "license": "CC-BY-4.0"}]},
            {"file": "ads-aaaaaaaaaaaaaaaa.kfl", "sources": [{"id": "b", "license": "Unlicense"}]}]}

    def test_release_body_adds_cc_by_sentence(self):
        licences = pl.manifest_licences(self.cc_by_manifest())
        body = pl.release_body("o/r", licences)
        self.assertIn(pl.CC_BY_SENTENCE, body)
        self.assertEqual(
            pl.CC_BY_SENTENCE,
            "Lists are modified versions of the listed sources (normalised, deduplicated, filtered and "
            "merged); see NOTICE.")
        self.assertTrue(body.startswith(pl.release_body("o/r")))
        self.assertEqual(body.count(pl.CC_BY_SENTENCE), 1)

    def test_release_body_without_cc_by_is_unchanged(self):
        base = pl.release_body("o/r")
        self.assertEqual(pl.release_body("o/r", frozenset()), base)
        self.assertEqual(pl.release_body("o/r", frozenset({"MIT", "BSD-2-Clause", "cc-by-4.0"})), base)
        self.assertEqual(base, (
            "Signed EgtKorin lists (automatic). Not an app release.\n\n"
            "The lists derive from third-party sources, each under its own licence. "
            "Attribution and licence notices: https://github.com/o/r/blob/main/NOTICE (also attached here as "
            "NOTICE.txt). Source-by-source licence review: "
            "https://github.com/o/r/blob/main/docs/legal/fuentes-de-datos.md"))

    def test_manifest_licences_reads_every_source(self):
        self.assertEqual(pl.manifest_licences(self.cc_by_manifest()), frozenset({"MIT", "CC-BY-4.0", "Unlicense"}))
        self.assertEqual(pl.manifest_licences({"lists": [{"sources": []}, {"file": "x"}]}), frozenset())
        # A malformed manifest adds nothing (the publish step has validated its structure already).
        for bad in ({}, [], None, {"lists": "x"}, {"lists": [None, {"sources": [None, {"license": 3}, "x"]}]}):
            self.assertEqual(pl.manifest_licences(bad), frozenset())

    def test_publish_passes_the_manifest_licences_to_the_release_body(self):
        files = {"ads-aaaaaaaaaaaaaaaa.kfl": b"AAA", "malware-bbbbbbbbbbbbbbbb.kfl": b"MMM"}
        d = make_dir(self.tmp.name, files)
        doc = json.loads((d / "manifest.json").read_bytes())
        doc["lists"][0]["sources"] = [{"id": "echap", "license": "CC-BY-4.0"}]
        (d / "manifest.json").write_bytes(json.dumps(doc).encode())
        restamp(d)
        api = FakeApi(body="old")
        code, _, _ = run(["--repo", "o/r", "--dir", str(d), "--notice", str(self.notice), "--expect-live", live_sha(api)],
                           api=api, environ={})
        self.assertEqual(code, 0)
        self.assertEqual(api.body, pl.release_notes("o/r", doc))
        self.assertTrue(api.body.startswith(pl.release_body("o/r", frozenset({"CC-BY-4.0"}))))
        self.assertIn(pl.CC_BY_SENTENCE, api.body)

    def test_stale_release_body_is_updated(self):
        api = FakeApi(body="Signed EgtKorin lists (automatic). Not an app release.")
        self.assertEqual(self.go(api)[0], 0)
        self.assertEqual(api.ops()[-1], ("update_release", 5))  # after the manifest (review 13 m-1)
        self.assertEqual(api.body, pl.release_notes("o/r", json.loads((self.dir / "manifest.json").read_bytes())))
        api = FakeApi(body="old")
        code, out, _ = self.go(api, "--dry-run")
        self.assertEqual(api.ops(), [])
        self.assertIn("would update release notes", out)

    def cc_by_manifest_dir(self):
        """A local dir whose manifest has one CC-BY source, the one of the list `stalkerware`."""
        files = {"stalkerware-aaaaaaaaaaaaaaaa.khs": b"HHH", "malware-bbbbbbbbbbbbbbbb.kfl": b"MMM"}
        d = Path(tempfile.mkdtemp(dir=self.tmp.name))
        make_dir(d, files)
        doc = json.loads((d / "manifest.json").read_bytes())
        for lst in doc["lists"]:
            lst["sources"] = [{k: SPY_SOURCE[k] for k in ("name", "url", "license")}
                              for _ in range(lst["kind"] == SPY_SOURCE["kind"])]
        (d / "manifest.json").write_bytes(json.dumps(doc).encode())
        restamp(d)
        return d

    def test_publish_updates_release_notes_when_cc_by_source_appears(self):
        # lists-current already exists with today's notes; the first build with a CC-BY source updates them, also when
        # its only list is `stalkerware`.
        d = self.cc_by_manifest_dir()
        argv = ["--repo", "o/r", "--dir", str(d), "--notice", str(self.notice), "--expect-live", "none"]
        api = FakeApi(body=pl.release_body("o/r"))
        code, out, _ = run(argv + ["--dry-run"], api=api, environ={})
        self.assertEqual(code, 0)
        self.assertIn("would update release notes", out)
        self.assertEqual(api.ops(), [])
        code, out, _ = run(argv, api=api, environ={})
        self.assertEqual(code, 0)
        self.assertIn("update release notes", out)
        self.assertEqual(api.ops()[-1], ("update_release", 5))
        doc = json.loads((d / "manifest.json").read_bytes())
        self.assertEqual(api.body, pl.release_body("o/r") + "\n\n" + pl.CC_BY_SENTENCE + "\n\nLicence of each list:\n"
                         "- stalkerware (stalkerware-aaaaaaaaaaaaaaaa.khs): Apache-2.0\n"
                         "- malware (malware-bbbbbbbbbbbbbbbb.kfl): Apache-2.0")
        self.assertEqual(api.body, pl.release_notes("o/r", doc))

    def test_the_kind_stalkerware_is_published_as_a_hash_list(self):
        self.assertIn("stalkerware", pl.LIST_KINDS)
        self.assertTrue(pl.FILE_RE.fullmatch("stalkerware-0123456789abcdef.khs"))
        # Its other extensions are refused, as korin refuses them.
        for bad in ("stalkerware-0123456789abcdef.kfl", "stalkerware-0123456789abcdef.kps",
                    "stalkerware-0123456789abcde.khs", "stalkerware-0123456789ABCDEF.khs"):
            self.assertIsNone(pl.FILE_RE.fullmatch(bad), bad)
        self.assertEqual(pl.output_licence({"CC-BY-4.0"}, "stalkerware"), pl.output_licence({"CC-BY-4.0"}, "hashes"))

    def test_signature_and_manifest_replaced_back_to_back(self):
        """I2: the window without a matching pair is only delete+upload, nothing in between."""
        api = FakeApi({"manifest.json": manifest_for({}), "manifest.sig": b"x" * 64, "NOTICE.txt": b"old"})
        self.assertEqual(self.go(api)[0], 0)
        i = api.calls.index(("delete", "manifest.sig"))
        self.assertEqual(api.calls[i:i + 4], [("delete", "manifest.sig"), ("upload", "manifest.sig"),
                                              ("delete", "manifest.json"), ("upload", "manifest.json")])

    def test_build_out_replaced_right_before_the_signature(self):
        # Round 3: build.out (the per-source counts for the next --previous-sources) goes in the same step as the
        # manifest; it carries the manifest's sha256, so an interruption leaves a mismatch the next run refuses.
        api = FakeApi({"manifest.json": manifest_for({}), "manifest.sig": b"x" * 64, "build.out": b"old"})
        self.assertEqual(self.go(api)[0], 0)
        i = api.calls.index(("delete", "build.out"))
        self.assertEqual(api.calls[i:i + 4], [("delete", "build.out"), ("upload", "build.out"),
                                              ("delete", "manifest.sig"), ("upload", "manifest.sig")])
        self.assertEqual(api.store["build.out"], (self.dir / "build.out").read_bytes())

    def test_missing_or_foreign_build_out_publishes_nothing(self):
        for change in (lambda d: (d / "build.out").unlink(),
                       lambda d: (d / "build.out").write_text(pp.stamp(REPORT, b"{}"), encoding="utf-8"),
                       lambda d: (d / "build.out").write_text("source a entries=3 skipped=0\n", encoding="utf-8"),
                       lambda d: (d / "build.out").write_bytes(b"\xff\xfe")):
            with tempfile.TemporaryDirectory() as tmp:
                d = make_dir(tmp, self.files)
                change(d)
                api = FakeApi()
                code, _, err = run(["--repo", "o/r", "--dir", str(d), "--notice", str(self.notice)], api=api,
                                   environ={})
                self.assertEqual(code, 1, err)
                self.assertIn("build.out", err)
                self.assertEqual(api.ops(), [])

    def test_popularity_pending_build_is_never_published(self):
        # Plan 5c Task FP-2, decision (a): a build without rule 5 ends `publishable false`; a real run publishes
        # nothing (no API write at all). A dry run says so and goes on. A report without the line is not even stamped.
        with self.assertRaisesRegex(ValueError, "cut"):
            pp.stamp("source a entries=3 skipped=0\n" + RETIRADA, b"{}")
        pending = "source a entries=3 skipped=0\n" + RETIRADA + "popularity pending: rule 5 did not run; this build " \
                  "is never published\npublishable false\n"
        for report in (pending, "source a entries=3 skipped=0\n" + RETIRADA + "publishable true\npublishable false\n"):
            with tempfile.TemporaryDirectory() as tmp:
                d = make_dir(tmp, self.files)
                (d / "build.out").write_text(pp.stamp(report, (d / "manifest.json").read_bytes()), encoding="utf-8")
                api = FakeApi()
                code, _, err = run(["--repo", "o/r", "--dir", str(d), "--notice", str(self.notice),
                                    "--expect-live", "none"], api=api, environ={})
                self.assertEqual(code, 1, err)
                self.assertIn("publishable true", err)
                self.assertEqual(api.ops(), [])
                code, out, err = run(["--repo", "o/r", "--dir", str(d), "--notice", str(self.notice), "--dry-run"],
                                     environ={})
                self.assertEqual(code, 0, err)
                self.assertIn("not publishable", out)

    def test_source_counts_published_from_upstream_dates(self):
        # Plan 5c Task FP-2: the upstream date of each danger source goes in source-counts.json, after the manifest;
        # the next run reads it when a date lookup fails.
        (self.dir / "upstream.json").write_text(json.dumps(
            {"version": 1, "upstream_changed_at": {"cert-polska": "2026-12-20", "otra": "no_date"},
             "url": {"cert-polska": CERT["url"], "otra": "https://otra.test/lista.txt"}}))
        api = FakeApi(release=False)
        self.assertEqual(self.go(api)[0], 0)
        ops = api.ops()
        self.assertEqual(ops[-2:], [("upload", "list-licences.json"), ("upload", "source-counts.json")])
        # Plan 5c Task FP-3: each source line of build.out adds its entries (the next run's growth baseline).
        self.assertEqual(json.loads(api.store["source-counts.json"]), {"version": 1, "sources": {
            "a": {"entries": 3}, "cert-polska": {"upstream_changed_at": "2026-12-20"},
            "otra": {"upstream_changed_at": "no_date"}},
            # Plan 5c Task FP-5c: the rule-7 counts, at the first level (scripts/test_retirada_counts.py).
            "retirada_lines": 0, "retirada_relisted": 0, "retirada_relisted_since": None})
        # Unchanged: kept.
        code, out, _ = self.go(api)
        self.assertIn("keep source-counts.json (unchanged)", out)
        u = {"x": "https://otra.test/x.txt"}
        for bad in ({"version": 1, "upstream_changed_at": {"x": "2026-13-01"}, "url": u},
                    {"version": 2, "upstream_changed_at": {}, "url": {}}, {"upstream_changed_at": {}, "url": {}},
                    {"version": 1, "upstream_changed_at": {"X Y": "no_date"}, "url": {"X Y": "https://a.test/"}},
                    {"version": 1, "upstream_changed_at": {"x": "no_date"}},
                    {"version": 1, "upstream_changed_at": {"x": "no_date"}, "url": {}},
                    # Review of FP-2, r1-m3: never an empty source-counts.json.
                    {"version": 1, "upstream_changed_at": {}, "url": {}}):
            (self.dir / "upstream.json").write_text(json.dumps(bad))
            api = FakeApi(release=False)
            code, _, err = self.go(api)
            self.assertEqual(code, 1, bad)
            self.assertIn("upstream.json", err)
            self.assertEqual(api.ops(), [])

    def test_licence_state_is_never_published(self):
        # Plan 5c Task 18: the licence watch's state (licence-check.json) lives in the Actions
        # cache and is never a release file, not even when a file of that name is in --dir.
        (self.dir / "licence-check.json").write_text('{"version": 1, "last_verified": {"cert-polska": "2026-12-20"}}')
        api = FakeApi(release=False)
        self.assertEqual(self.go(api)[0], 0)
        self.assertNotIn("licence-check.json", api.store)
        self.assertNotIn("licence-check.json", [n for _, n in api.ops()])
        self.assertFalse(hasattr(pp, "LICENCE_CHECK"))

    def test_held_source_keeps_its_previous_growth_baseline(self):
        # Review of FP-3, I-1: a held source's entries in source-counts.json are its previous ones (held-baseline),
        # never today's, or the growth alarm would hold it for one day only; with no previous ones, none. Day 1:
        # a2 grows from 1 to 3 and is held; source-counts.json keeps 1, so day 2 (same download) holds it again.
        (self.dir / "upstream.json").write_text(json.dumps(
            {"version": 1, "upstream_changed_at": {"cert-polska": "2026-12-20"}, "url": {"cert-polska": CERT["url"]}}))
        doc = json.loads((self.dir / "manifest.json").read_bytes())
        day1 = ("source a1 entries=2 skipped=0\nsource a2 entries=3 skipped=0\nsource a3 entries=7 skipped=0\n"
                "held a2\nheld a3\nheld a4\nheld-baseline a2 entries=1\n"
                "held-baseline a4 entries=9\n" + RETIRADA + "publishable true\n")
        rows = json.loads(pl.load_source_counts(self.dir, doc, day1.encode()))["sources"]
        self.assertEqual(rows["a1"], {"entries": 2})
        self.assertEqual(rows["a2"], {"entries": 1})
        self.assertNotIn("a3", rows)  # held with no previous count: no baseline (only the cap the next day)
        self.assertEqual(rows["a4"], {"entries": 9})  # --hold: not read, its baseline still carried
        # Plan 5c Task 12 (I-1 (c)): a suricata-et source's filtered count is kept next to its entries, also
        # when it is held.
        rows = json.loads(pl.load_source_counts(
            self.dir, doc, ("source et entries=2 skipped=1 filtered=30\nsource e2 entries=4 skipped=0 filtered=0\n"
                            "source spy entries=5 skipped=0 not_reviewed=7\n"
                            "held e2\nheld-baseline e2 entries=3\n" + RETIRADA).encode()))["sources"]
        self.assertEqual(rows["et"], {"entries": 2, "filtered": 30})
        self.assertEqual(rows["e2"], {"entries": 3, "filtered": 0})
        self.assertEqual(rows["spy"], {"entries": 5})  # how many are not reviewed is only in the report
        # A held-baseline of a source that is not held is ignored.
        rows = json.loads(pl.load_source_counts(
            self.dir, doc, ("source a1 entries=2 skipped=0\nheld-baseline a1 entries=1\n" + RETIRADA).encode()))["sources"]
        self.assertEqual(rows["a1"], {"entries": 2})

    def withheld_run(self, **api_kw):
        """A publication that withholds trackers (a permission hold under its floor) over a live release that serves
        a trackers list and its source copy."""
        doc = json.loads((self.dir / "manifest.json").read_bytes())
        doc["withheld"] = ["trackers"]
        (self.dir / "manifest.json").write_bytes(json.dumps(doc).encode())
        (self.dir / "build.out").write_text(pp.stamp("held s-uno\nkind_withheld trackers held=s-uno entries=0 "
                                                     "floor=4\n" + REPORT, (self.dir / "manifest.json").read_bytes()),
                                            encoding="utf-8")
        old = {"trackers-cccccccccccccccc.kfl": b"T", "source-trackers-cccccccccccccccc.tar.gz": b"S",
               "ads-1111111111111111.kfl": b"OLD"}
        live = manifest_for({"trackers-cccccccccccccccc.kfl": b"T", "ads-1111111111111111.kfl": b"OLD"})
        api = FakeApi(dict(old, **{"manifest.json": live, "manifest.sig": b"x" * 64}), **api_kw)
        return api, self.go(api, *self.previous(live))

    def test_publish_lists_accepts_withheld_manifest(self):
        # A manifest that withholds a kind (a permission hold under its floor) publishes
        # without it, and the same run, after the new manifest and signature, deletes that kind's files and the
        # attached copy of its sources from the live release, then lists the release again.
        api, (code, out, err) = self.withheld_run()
        self.assertEqual(code, 0, err)
        ops = api.ops()
        for name in ("trackers-cccccccccccccccc.kfl", "source-trackers-cccccccccccccccc.tar.gz"):
            self.assertIn(("delete", name), ops)
            self.assertGreater(ops.index(("delete", name)), ops.index(("upload", "manifest.json")))
            self.assertGreater(ops.index(("delete", name)), ops.index(("upload", "manifest.sig")))
            self.assertNotIn(name, api.store)
        last_delete = max(i for i, c in enumerate(api.calls) if c[0] == "delete" and "trackers" in c[1])
        self.assertIn(("list_assets", 5), api.calls[last_delete:])
        self.assertEqual(pl.release_state(api.store), "complete")
        self.assertEqual(pl.withheld_assets(["trackers-cccccccccccccccc.kfl", "source-trackers-cccccccccccccccc"
                                             ".tar.gz", "ads-1111111111111111.kfl", "manifest.json"], ["trackers"]),
                         ["source-trackers-cccccccccccccccc.tar.gz", "trackers-cccccccccccccccc.kfl"])

    def test_the_source_of_a_withheld_kind_goes_even_if_an_apk_carries_its_list(self):
        # Decided: the release of that APK has its own copy attached (test_check_list_sources.py), and keeps it.
        for known in ({"source-trackers-cccccccccccccccc.tar.gz"}, None):
            api, (code, _, err) = self.withheld_run(apk_sources=known)
            self.assertEqual(code, 0, err)
            self.assertNotIn("source-trackers-cccccccccccccccc.tar.gz", api.store)

    def test_withheld_notes_go_with_the_list_gone_from_the_live_release(self):
        # Counsel's condition (d) of T-WITHHELD-1: notes saying a list is «no longer offered for download here» go
        # with no file of that kind in the live release, and only then (the notes name exactly the withheld kinds).
        api, (code, _, err) = self.withheld_run()
        self.assertEqual(code, 0, err)
        said = set(re.findall(r"^- list ([a-z]+): not included in this publication\. The previous \1 list is no "
                              r"longer offered for download here;", api.body, re.M))
        self.assertEqual(said, {"trackers"})
        for kind in said:
            self.assertEqual([n for n in api.store if n.startswith(kind + "-") or n.startswith("source-%s-" % kind)],
                             [])

    def test_withheld_kind_still_served_fails_the_run_and_the_next_start_names_it(self):
        # A file of a withheld kind still downloadable after the run is a red run that names it, and the
        # next run's start check names it again (and that run deletes it).
        api, (code, out, err) = self.withheld_run(keep_on_delete={"trackers-cccccccccccccccc.kfl"})
        self.assertEqual(code, 1, err)
        self.assertIn("trackers-cccccccccccccccc.kfl", err)
        self.assertIn("withheld", err)
        api.keep_on_delete = set()
        code, out, err = self.go(api)
        self.assertEqual(code, 0, err)
        self.assertIn("start check: the live release still serves a withheld kind: trackers-cccccccccccccccc.kfl",
                      out)
        self.assertNotIn("trackers-cccccccccccccccc.kfl", api.store)

    def test_served_defects_name_withheld_files_and_missing_files(self):
        # The check after the run and at the next start: a file of a withheld kind, or a file the manifest names that
        # is not uploaded.
        m = json.loads(manifest_for({"ads-aaaaaaaaaaaaaaaa.kfl": b"A"}))
        m["withheld"] = ["trackers"]
        assets = [{"name": "trackers-cccccccccccccccc.kfl", "state": "uploaded"},
                  {"name": "ads-aaaaaaaaaaaaaaaa.kfl", "state": "uploaded"}]
        self.assertEqual(pl.served_defects(m, assets), ["trackers-cccccccccccccccc.kfl"])
        self.assertEqual(pl.served_defects(m, assets[:1]),
                         ["ads-aaaaaaaaaaaaaaaa.kfl (named by the manifest, not in the release)",
                          "trackers-cccccccccccccccc.kfl"])
        self.assertEqual(pl.served_defects(m, [{"name": "ads-aaaaaaaaaaaaaaaa.kfl", "state": "starter"}]),
                         ["ads-aaaaaaaaaaaaaaaa.kfl (named by the manifest, not in the release)"])
        self.assertEqual(pl.served_defects(m, assets[1:]), [])

    def test_release_notes_carry_live_release_hits_by_hash(self):
        # Plan 5c Task FP-4: the live check's matches, added to the build's report by
        # check_live_release.py notes, go to the notes as list, rule and truncated hash; a malformed line is dropped.
        doc = json.loads((self.dir / "manifest.json").read_bytes())
        report = "live-release-hit phishing rule=3 sha256=0123456789ab\nlive-release-hit phishing rule=3 " \
            "sha256=ejemplo.test\n" + REPORT
        notes = pl.release_notes("o/r", doc, report.encode())
        self.assertIn("\n\n" + pl.LIVE_NOTE_HEADER + "\n- phishing rule=3 sha256=0123456789ab", notes)
        self.assertNotIn("ejemplo.test", notes)
        self.assertEqual(pl.live_note(REPORT), "")
        self.assertNotIn(pl.LIVE_NOTE_HEADER, pl.release_notes("o/r", doc, REPORT.encode()))

    def test_release_notes_name_an_incomplete_list_with_counsels_words(self):
        # One line per kind of the manifest's `incomplete`, with no amount, reason nor tie to a source: on its own before
        # what is not included, since the list is; the fixed sentence of the holds closes both.
        doc = json.loads((self.dir / "manifest.json").read_bytes())
        doc["incomplete"] = ["phishing"]
        notes = pl.release_notes("o/r", doc, ("held s-uno\n" + REPORT).encode())
        self.assertTrue(notes.endswith(
            "\n\n- list phishing: published incomplete. It may miss entries that another version of the list includes."
            "\n\nNot included in this publication:\n"
            "- source s-uno: not used in this publication"
            "\n\n" + pl.HOLD_NOTE_SENTENCE), notes)
        # With nothing left out, there is no heading for it.
        self.assertNotIn(pl.HOLD_NOTE_HEADER, pl.release_notes("o/r", doc, REPORT.encode()))
        self.assertTrue(pl.release_notes("o/r", doc, REPORT.encode()).endswith(pl.HOLD_NOTE_SENTENCE))
        self.assertEqual(notes.count(pl.HOLD_NOTE_SENTENCE), 1)
        for bad in (None, "phishing", {}, [1, None]):
            self.assertNotIn("published incomplete", pl.release_notes("o/r", dict(doc, incomplete=bad), b""))
        self.assertNotIn("published incomplete", pl.release_notes("o/r", dict(doc, incomplete=[]), b"held s-uno\n"))

    def test_release_notes_name_each_held_source_and_withheld_kind(self):
        # Plan 5c Task FP-3, with counsel's texts: every held source and every withheld kind is
        # named with the same neutral text whatever the reason (T-HOLD-1, T-HOLD-3, T-WITHHELD-1), then T-HOLD-2
        # once; a growth alarm without previous counts is said apart. build.out says `held <id>`, never why.
        doc = json.loads((self.dir / "manifest.json").read_bytes())
        doc["withheld"] = ["hosting"]
        (self.dir / "manifest.json").write_bytes(json.dumps(doc).encode())
        restamp(self.dir)
        report = "held s-uno\nheld s-dos\nkind_withheld hosting held=s-uno entries=0 floor=4\ngrowth-baseline none\n" \
            + REPORT
        notes = pl.release_notes("o/r", doc, report.encode())
        self.assertTrue(notes.startswith(pl.release_notes("o/r", doc, REPORT.encode()).split(
            "\n\nNot included")[0]), notes)
        self.assertIn(
            "\n\nNot included in this publication:\n"
            "- source s-uno: not used in this publication\n"
            "- source s-dos: not used in this publication\n"
            "- list hosting: not included in this publication. The previous hosting list is no longer offered for "
            "download here; a device that already has one may keep using the copy it downloaded for up to 7 days "
            "after that copy's date. A later publication may include the list again.\n\n"
            "Sources and lists are left out of a publication under the project's own publication rules. Leaving one "
            "out is not an assessment of the source, of its maintainers or of its data, and says nothing about any "
            "particular entry.", notes)
        self.assertEqual(notes.count("Sources and lists are left out"), 1)
        # Counsel's condition (c): this line may stay as it was.
        self.assertIn("\n\n- growth alarm: no previous source counts; only the absolute cap of each source applied",
                      notes)
        no_holds = dict(doc)
        no_holds.pop("withheld")
        self.assertEqual(pl.release_notes("o/r", no_holds, REPORT.encode()), pl.release_notes("o/r", no_holds))
        self.assertNotIn("Not included", pl.release_notes("o/r", no_holds))
        # The one-line text for the run summary, the Actions log and the daily issue (T-HOLD-LOG).
        self.assertEqual(pl.hold_log_line("s-uno"), "source s-uno: not used in this publication (project publication "
                                                    "rules; not an assessment of the source or its data)")
        # The published release carries them.
        (self.dir / "build.out").write_text(pp.stamp(report, (self.dir / "manifest.json").read_bytes()),
                                            encoding="utf-8")
        api = FakeApi(release=False)
        self.assertEqual(self.go(api)[0], 0)
        self.assertIn("- source s-dos: not used in this publication\n", api.body)

    def test_no_hold_reason_in_published_notes_or_build_out(self):
        # Counsel's condition (a) of T-HOLD: no reason is a word of the notes or of the published build.out; an old
        # `held <id> <reason>` line is not read as a hold at all (its reason would reach the notes).
        doc = json.loads((self.dir / "manifest.json").read_bytes())
        report = "held s-uno\nheld s-dos\n" + REPORT
        notes = pl.release_notes("o/r", doc, report.encode())
        # The notes' licence text says «licence» of every list: the holds paragraph is what names the sources.
        for text in (notes.split("Not included in this publication:")[1], report):
            words = set(re.split(r"[\s:=,()]+", text))
            self.assertFalse(words & HOLD_REASONS, (words & HOLD_REASONS, text))
        self.assertEqual(pl.holds_of("held s-uno licence\n")[0], [])

    def test_upstream_without_a_danger_source_of_the_manifest_publishes_nothing(self):
        # Review of FP-2, r1-m3: every danger source the manifest names has its date in upstream.json.
        doc = json.loads((self.dir / "manifest.json").read_bytes())
        for item in doc["lists"]:
            if item["kind"] == "malware":
                item["sources"] = [{"name": "Example list", "url": "https://lists.example/m.txt", "license": "MIT"}]
        (self.dir / "manifest.json").write_bytes(json.dumps(doc).encode())
        restamp(self.dir)
        api = FakeApi(release=False)
        code, _, err = self.go(api)
        self.assertEqual(code, 1, err)
        self.assertIn("no date for the danger source(s) https://lists.example/m.txt", err)
        self.assertEqual(api.ops(), [])
        up = json.loads(UPSTREAM_DOC)
        up["upstream_changed_at"]["ejemplo"] = "2026-12-18"
        up["url"]["ejemplo"] = "https://lists.example/m.txt"
        (self.dir / "upstream.json").write_text(json.dumps(up))
        api = FakeApi(release=False)
        code, _, err = self.go(api)
        self.assertEqual(code, 0, err)

    def test_missing_upstream_dates_publish_nothing(self):
        # Review of FP-2, m-6: without upstream.json nothing is published (never without the dates, in silence).
        (self.dir / "upstream.json").unlink()
        api = FakeApi(release=False)
        code, _, err = self.go(api)
        self.assertEqual(code, 1)
        self.assertIn("upstream.json is missing", err)
        self.assertEqual(api.ops(), [])

    def test_bad_repo_rejected(self):
        code, _, err = run(["--repo", "nope", "--dir", str(self.dir)], api=FakeApi(), environ={})
        self.assertEqual(code, 1)


# Every hold reason, past or present (counsel's condition (a) of T-HOLD: none in a public text).
HOLD_REASONS = {"licence", "gone", "unverified", "stale", "stale_unknown", "no_date", "exclude_unreadable", "alarm",
                "growth", "suffix_rules"}


def notes_manifest(**lists):
    """A parsed manifest with one list per keyword (its id), each naming the given sources."""
    return {"format": 1, "lists": [
        {"id": k, "kind": k, "file": "%s-%s.kfl" % (k, "a" * 16), "sha256": "0" * 64, "size": 1, "sources": list(v)}
        for k, v in lists.items()]}


class MalwareWithdrawalNoteTests(unittest.TestCase):
    """Plan 5c Task FP-R Step 3b (amendment 66; lawyer's opinion 2026-12-20, §6.4): the release notes of every
    publication whose manifest has no malware list carry the lawyer's withdrawal note, literal, and no other does."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.notice = Path(self.tmp.name) / "NOTICE"
        self.notice.write_bytes(NOTICE)

    def test_withdrawal_note_is_the_lawyers_literal(self):
        # Counsel's literal (Plan 5c, last legal reading); only counsel changes it.
        self.assertEqual(pl.MALWARE_WITHDRAWAL_NOTE, (
            "**Lista `malware`.** Esta publicación no incluye una lista de la categoría `malware`, y la app lo "
            "indica. Que una categoría no tenga lista no es una valoración de ninguna fuente, de quienes la "
            "mantienen ni de ningún dominio. La publicación incluye la lista de `phishing` (CERT Polska Warning "
            "List)."
            "\n\n"
            "**`malware` list.** This publication does not include a list for the `malware` category, and the app "
            "says so. A category without a list is not an assessment of any source, of its maintainers or of any "
            "domain. The publication includes the `phishing` list (CERT Polska Warning List)."))
        es, en = pl.MALWARE_WITHDRAWAL_NOTE.split("\n\n")
        self.assertTrue(es.startswith("**Lista `malware`.** Esta publicación no incluye"))
        self.assertIn("y la app lo indica", es)
        self.assertTrue(en.startswith("**`malware` list.** This publication does not include"))
        self.assertIn("and the app says so", en)
        self.assertNotIn("\n", es + en)
        self.assertNotIn("  ", es + en)

    def test_withdrawal_phishing_sentence_names_cert_polska_only(self):
        doc = json.loads((ROOT / "data" / "sources.json").read_text(encoding="utf-8"))
        cert = [s["url"] for s in doc["sources"] if s["id"] == "cert-polska"]
        self.assertEqual(pl.WITHDRAWAL_PHISHING_URLS, frozenset(cert))
        self.assertEqual(cert, [CERT["url"]])
        for note in pl.MALWARE_WITHDRAWAL_NOTE.split("\n\n"):
            self.assertIn("(CERT Polska Warning List)", note)

    def test_release_notes_carry_withdrawal_note_while_malware_is_absent(self):
        m = notes_manifest(phishing=[CERT], hashes=[{"name": "e", "url": ECHAP_PREFIX + "samples.csv",
                                                     "license": "CC-BY-4.0"}])
        body = pl.release_notes("o/r", m)
        self.assertEqual(body, pl.release_body("o/r", frozenset({"CC-BY-4.0", CERT["license"]}), lists=pl.list_rows(m))
                         + "\n\n" + pl.MALWARE_WITHDRAWAL_NOTE)
        self.assertTrue(body.endswith(pl.MALWARE_WITHDRAWAL_NOTE))
        self.assertEqual(body.count(pl.MALWARE_WITHDRAWAL_NOTE), 1)
        self.assertIn(pl.CC_BY_SENTENCE, body)
        self.assertEqual(pl.release_body("o/r", withdrawal=True),
                         pl.release_body("o/r") + "\n\n" + pl.MALWARE_WITHDRAWAL_NOTE)

    def test_withdrawal_note_absent_when_malware_is_published(self):
        for m in (notes_manifest(phishing=[CERT], malware=[]),
                  notes_manifest(phishing=[CERT, ET_OPEN], malware=[{"name": "x", "url": "https://x/y",
                                                                     "license": "MIT"}]),
                  notes_manifest(malware=[])):
            body = pl.release_notes("o/r", m)
            self.assertNotIn(pl.MALWARE_WITHDRAWAL_NOTE, body)
            self.assertNotIn("**Lista `malware`.**", body)
            self.assertEqual(body, pl.release_body("o/r", pl.manifest_licences(m), lists=pl.list_rows(m)))

    def test_withdrawal_note_phishing_sentence_matches_active_sources(self):
        # The sentence names CERT Polska alone: another active phishing source (et-open-phishing), or no phishing list
        # from CERT Polska, with the text not adjusted, fails the publication (the lawyer re-reads an adjusted text).
        for m in (notes_manifest(phishing=[CERT, ET_OPEN]), notes_manifest(phishing=[ET_OPEN]),
                  notes_manifest(phishing=[]), notes_manifest(ads=[]),
                  notes_manifest(phishing=[dict(CERT, url="https://hole.cert.pl/domains/v2/domains.json")])):
            with self.assertRaises(pl.PublishError) as cm:
                pl.release_notes("o/r", m)
            self.assertIn("withdrawal note", str(cm.exception))
        # End to end: nothing is written, and a dry run fails the same way.
        files = {"ads-aaaaaaaaaaaaaaaa.kfl": b"AAA", "phishing-bbbbbbbbbbbbbbbb.kfl": b"PPP"}
        d = make_dir(self.tmp.name, files)
        doc = json.loads((d / "manifest.json").read_bytes())
        doc["lists"][1]["sources"] = [CERT, ET_OPEN]
        (d / "manifest.json").write_bytes(json.dumps(doc).encode())
        restamp(d)
        for extra in ([], ["--dry-run"]):
            api = FakeApi(body="old")
            code, _, err = run(["--repo", "o/r", "--dir", str(d), "--notice", str(self.notice), "--expect-live",
                                live_sha(api)] + extra, api=api, environ={})
            self.assertEqual(code, 1, err)
            self.assertIn("withdrawal note", err)
            self.assertEqual(api.ops(), [])
            self.assertEqual(api.body, "old")

    def test_withdrawal_note_without_phishing_when_phishing_is_withheld(self):
        # Counsel's T-WITHDRAWAL-SIN-PHISHING and its rule: no malware and phishing withheld ⇒ the variant (the
        # sentence that keeps CERT Polska's list gives way to a pointer below); phishing listed with exactly CERT
        # Polska ⇒ the note in force; anything else ⇒ still an error.
        self.assertEqual(pl.MALWARE_WITHDRAWAL_NOTE_NO_PHISHING, (
            "**Lista `malware`.** Esta publicación no incluye una lista de la categoría `malware`, y la app lo "
            "indica. Que una categoría no tenga lista no es una valoración de ninguna fuente, de quienes la "
            "mantienen ni de ningún dominio. Esta publicación tampoco incluye la lista de `phishing` (ver más "
            "abajo)."
            "\n\n"
            "**`malware` list.** This publication does not include a list for the `malware` category, and the app "
            "says so. A category without a list is not an assessment of any source, of its maintainers or of any "
            "domain. This publication does not include the `phishing` list either (see below)."))
        m = notes_manifest(ads=[MIT_SRC])
        m["withheld"] = ["phishing"]
        body = pl.release_notes("o/r", m, b"held cert-polska\nkind_withheld phishing held=cert-polska entries=0 "
                                          b"floor=4\n")
        self.assertIn(pl.MALWARE_WITHDRAWAL_NOTE_NO_PHISHING, body)
        self.assertNotIn(pl.MALWARE_WITHDRAWAL_NOTE, body)
        self.assertNotIn("CERT Polska Warning List", body)
        self.assertLess(body.index(pl.MALWARE_WITHDRAWAL_NOTE_NO_PHISHING), body.index("Not included in this"))
        self.assertIn("- source cert-polska: not used in this publication\n- list phishing: not included in this "
                      "publication. The previous phishing list is no longer offered for download here", body)

    def test_publish_writes_the_withdrawal_note(self):
        files = {"ads-aaaaaaaaaaaaaaaa.kfl": b"AAA", "phishing-bbbbbbbbbbbbbbbb.kfl": b"PPP"}
        d = make_dir(self.tmp.name, files)
        doc = json.loads((d / "manifest.json").read_bytes())
        doc["lists"][1]["sources"] = [CERT]
        (d / "manifest.json").write_bytes(json.dumps(doc).encode())
        restamp(d)
        api = FakeApi(body=pl.release_body("o/r"))
        code, out, err = run(["--repo", "o/r", "--dir", str(d), "--notice", str(self.notice), "--expect-live",
                              live_sha(api)], api=api, environ={})
        self.assertEqual(code, 0, err)
        self.assertIn("update release notes", out)
        self.assertEqual(api.body, pl.release_body("o/r", frozenset({CERT["license"]}), lists=pl.list_rows(doc))
                         + "\n\n" + pl.MALWARE_WITHDRAWAL_NOTE)


# --- Plan 5c Task 13: licence of each compiled list and the corresponding source -----------------------------------

FDD = ROOT / "docs" / "legal" / "fuentes-de-datos.md"
GPL_SRC = {"name": "G", "url": "https://raw.githubusercontent.com/o/g/main/list.txt", "license": "GPL-3.0-or-later"}
SA_SRC = {"name": "S", "url": "https://raw.githubusercontent.com/o/s/main/list.txt", "license": "CC-BY-SA-4.0"}
MIT_SRC = {"name": "M", "url": "https://raw.githubusercontent.com/o/m/main/list.txt", "license": "MIT"}
KORIN = None


def korin():
    """The korin CLI (KORIN_BIN, or core/target/debug/korin, built on demand), as test_fetch_snapshot.py finds it."""
    global KORIN
    if KORIN is None:
        import os
        import subprocess
        KORIN = Path(os.environ.get("KORIN_BIN", ROOT / "core/target/debug/korin"))
        if not KORIN.is_file():
            subprocess.run(["cargo", "build", "-p", "korin-cli", "--locked"], cwd=ROOT / "core", check=True)
    return KORIN


def compile_list(tmp, fmt, text):
    """A KFL2 file compiled by korin from one input of the given format; returns its bytes."""
    import subprocess
    src, out = Path(tmp) / ("in-" + fmt), Path(tmp) / ("out-%s.kfl" % fmt)
    src.write_text(text, encoding="utf-8")
    subprocess.run([str(korin()), "lists", "compile", "--format", fmt, "--out", str(out), str(src)], check=True,
                   capture_output=True)
    return out.read_bytes()


def fdd_section_10_8():
    text = FDD.read_text(encoding="utf-8")
    return text.split("\n### 10.8 ", 1)[1].split("\n## ", 1)[0]


def squash(text):
    return " ".join(text.split())


class OutputLicenceTests(unittest.TestCase):
    def test_output_licence_table(self):
        # Every row of the table of §10.8 of docs/legal/fuentes-de-datos.md.
        rows = [
            ({"MIT", "CC-BY-4.0", "Unlicense"}, "ads", "Apache-2.0"),
            ({"BSD-2-Clause", "CC0-1.0", "CC-BY-4.0"}, "hashes", "Apache-2.0"),
            ({"ISC", "BSD-3-Clause", "Apache-2.0"}, "trackers", "Apache-2.0"),
            ({"LicenseRef-CERT-Polska-Warning-List"}, "phishing", "Apache-2.0"),
            (set(), "trackers", "Apache-2.0"),
            ({"CC-BY-SA-4.0", "Unlicense"}, "shorteners", "CC-BY-SA-4.0"),
            ({"CC-BY-SA-4.0"}, "malware", "CC-BY-SA-4.0"),
            ({"GPL-3.0-or-later", "MIT"}, "ads", "GPL-3.0-only"),
            ({"GPL-3.0-only"}, "trackers", "GPL-3.0-only"),
            ({"GPL-3.0-or-later", "CC-BY-SA-4.0", "CC-BY-4.0"}, "trackers", "GPL-3.0-only"),
            ({"MPL-2.0"}, "psl", "MPL-2.0"),
        ]
        for licences, kind, want in rows:
            self.assertEqual(pl.output_licence(set(licences), kind), want, (licences, kind))
        self.assertEqual(pl.COPYLEFT_OUTPUT, frozenset({"CC-BY-SA-4.0", "GPL-3.0-only", "MPL-2.0"}))

    def test_unknown_or_non_free_licences_are_errors(self):
        for lic in ("CC-BY-SA-3.0", "CC-BY-NC-4.0", "CC-BY-ND-4.0", "CC-BY-NC-SA-4.0", "GPL-2.0-only", "WTFPL", "",
                    "mit", None, 5):
            with self.assertRaises(ValueError, msg=repr(lic)):
                pl.output_licence({"MIT", lic}, "ads")

    def test_mpl_outside_psl_is_an_error(self):
        for licences, kind in (({"MPL-2.0"}, "ads"), ({"MPL-2.0", "MIT"}, "trackers"), ({"MPL-2.0"}, "hosting"),
                               ({"MPL-2.0", "MIT"}, "psl"), ({"MIT"}, "psl"), (set(), "psl"),
                               ({"MPL-2.0", "GPL-3.0-only"}, "psl")):
            with self.assertRaises(ValueError, msg=(licences, kind)):
                pl.output_licence(set(licences), kind)

    def test_modification_sentences_are_the_lawyers_text(self):
        section = squash(fdd_section_10_8())
        self.assertEqual(set(pl.MODIFICATION_SENTENCES), {"CC-BY-SA-4.0", "GPL-3.0-only", "MPL-2.0"})
        for lic, sentence in pl.MODIFICATION_SENTENCES.items():
            self.assertIn("«%s»" % squash(sentence), section, lic)
            self.assertIn("AAAA-MM-DD", sentence, lic)
            self.assertNotIn("  ", sentence)
        # M-4: the copyleft-list sentences say what the source asset really holds (no build script inside).
        for lic in ("CC-BY-SA-4.0", "GPL-3.0-only"):
            sentence = pl.MODIFICATION_SENTENCES[lic]
            self.assertIn("(the list as text, the downloaded files of its copyleft sources, and BUILD.json, which "
                          "gives the commit of https://github.com/Egt17baa/EgtKorin that holds the build scripts and "
                          "the project's own data) is attached to this release.", sentence, lic)
            self.assertNotIn("the build script)", sentence, lic)

    def test_section_10_8_has_the_literal_texts_of_i4_and_m9b(self):
        section = squash(fdd_section_10_8())
        for text in (
            "La «fuente adjunta» de cada lista copyleft es, en el mismo *release*: (1) la lista final en texto, una "
            "entrada por línea, que es su forma preferida para modificarla; (2) las entradas descargadas de sus "
            "fuentes copyleft (o su URL y SHA-256 fijados); (3) `BUILD.json` con la versión de `korin` y el "
            "*commit* de los *scripts* y de los datos propios usados. La lista de popularidad no forma parte de la "
            "fuente: solo quita entradas, y la lista final ya refleja su efecto (GPLv3 §6(d); CC BY-SA 4.0 §3(b); "
            "MPL-2.0 §3.2).",
            "solo datos permisivos → la selección y compilación del proyecto se publican bajo Apache-2.0, sin "
            "perjuicio de los avisos de cada fuente (MIT y BSD: aviso; CC BY 4.0, §3(a)(4): licencia del adaptador "
            "compatible), que van en NOTICE.",
        ):
            self.assertIn(squash(text), section)


def licence_manifest(generated_at="2026-12-04T10:00:00Z", **lists):
    m = notes_manifest(**lists)
    m["generated_at"] = generated_at
    return m


class ReleaseNotesLicenceTests(unittest.TestCase):
    def test_release_body_names_each_list_licence(self):
        m = licence_manifest(ads=[MIT_SRC], shorteners=[SA_SRC, MIT_SRC], trackers=[GPL_SRC, MIT_SRC],
                             malware=[MIT_SRC], phishing=[CERT])
        body = pl.release_notes("o/r", m)
        hexa = "a" * 16
        self.assertIn("Licence of each list:\n", body)
        self.assertIn("\n- ads (ads-%s.kfl): Apache-2.0\n" % hexa, body)
        self.assertIn("\n- phishing (phishing-%s.kfl): Apache-2.0\n" % hexa, body)
        self.assertIn("\n- shorteners (shorteners-%s.kfl): CC-BY-SA-4.0; source attached as "
                      "source-shorteners-%s.tar.gz\n" % (hexa, hexa), body)
        self.assertIn("\n- trackers (trackers-%s.kfl): GPL-3.0-only; source attached as "
                      "source-trackers-%s.tar.gz" % (hexa, hexa), body)
        for lic in ("CC-BY-SA-4.0", "GPL-3.0-only"):
            self.assertIn(pl.MODIFICATION_SENTENCES[lic].replace("AAAA-MM-DD", "2026-12-04"), body)
        self.assertNotIn(pl.MODIFICATION_SENTENCES["MPL-2.0"].split(" Modified")[0], body)
        self.assertNotIn("AAAA", body)
        self.assertTrue(body.startswith(pl.release_body("o/r")))
        # A publication of permissive lists only still names the licence of each one, with no copyleft sentence.
        body = pl.release_notes("o/r", licence_manifest(ads=[MIT_SRC], malware=[], phishing=[CERT]))
        self.assertIn("\n- ads (ads-%s.kfl): Apache-2.0" % hexa, body)
        self.assertNotIn("source attached", body)
        self.assertNotIn("Corresponding Source", body)

    def test_release_notes_refuse_a_licence_outside_the_table(self):
        for sources in ([{"name": "x", "url": "https://github.com/o/r", "license": "CC-BY-NC-4.0"}],
                        [{"name": "x", "url": "https://github.com/o/r", "license": "MPL-2.0"}]):
            with self.assertRaises(pl.PublishError):
                pl.release_notes("o/r", licence_manifest(ads=sources, malware=[]))

    def test_copyleft_sentence_needs_a_valid_publication_date(self):
        for bad in ("", "2026-12-04", None, "2026-13-04T00:00:00Z"):
            m = licence_manifest(trackers=[GPL_SRC], malware=[])
            m["generated_at"] = bad
            with self.assertRaises(pl.PublishError, msg=repr(bad)):
                pl.release_notes("o/r", m)


class SipHashTests(unittest.TestCase):
    def test_reference_vector(self):
        # SipHash-2-4, Aumasson and Bernstein 2012, appendix A: key 00..0f, message 00..0e.
        self.assertEqual(pl.siphash24(bytes(range(16)), bytes(range(15))), 0xa129ca6149be45e5)
        self.assertEqual(pl.siphash24(bytes(range(16)), b""), 0x726fdb47dd0e0e31)


class EntriesTextTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def test_bundle_entries_text_equals_compiled_list(self):
        # The text is the compiled list's own entries, each in its exact or suffix form, sorted: what korin built,
        # checked against every value of the KFL2 file, not a re-implementation of the build.
        kfl = compile_list(self.tmp.name, "adblock", "||Suffix.example^\n||b.example^\n||x.example^$third-party\n")
        text = pl.entries_text(kfl, ["! comment\n||Suffix.example^\n||b.example^\n||x.example^$third-party\n"])
        self.assertEqual(text, "||b.example^\n||suffix.example^\n")
        kfl = compile_list(self.tmp.name, "domains", "a.example\nc.example.\n# z.example\n")
        self.assertEqual(pl.entries_text(kfl, ["0.0.0.0 a.example\n", "C.EXAMPLE.\nnoise.example z.example\n"]),
                         "a.example\nc.example\n")
        # An entry of the list missing from the inputs: never a partial text.
        with self.assertRaises(ValueError):
            pl.entries_text(kfl, ["a.example\n"])
        for bad in (b"", b"KFL2" + b"\0" * 10, b"XXXX" + b"\0" * 32):
            with self.assertRaises(ValueError):
                pl.entries_text(bad, ["a.example\n"])

    def test_hash_and_suffix_lists_give_their_lines(self):
        digests = sorted(hashlib.sha256(b"%d" % i).digest() for i in range(3))
        khs = b"KHS1" + (1).to_bytes(2, "little") + b"\0\0" + (3).to_bytes(4, "little") + b"".join(digests)
        self.assertEqual(pl.entries_text(khs, []), "".join(d.hex() + "\n" for d in digests))
        self.assertEqual(pl.entries_text(b"KPS1\na.example\ncom\n", []), "a.example\ncom\n")


class SourceBundleTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def inputs(self):
        entries = self.root / "entries-trackers.txt"
        entries.write_text("a.example\n", encoding="utf-8")
        g = self.root / "g-list"
        g.write_bytes(b"a.example\n")
        return [g, entries]

    def members(self, data):
        import tarfile
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tf:
            return [(m.name, m.mtime, m.uid, m.gid, m.uname, m.gname, m.mode, tf.extractfile(m).read())
                    for m in tf.getmembers()]

    def test_source_bundle_is_reproducible(self):
        info = {"kind": "trackers", "generated_at": "2026-12-04T10:00:00Z", "korin": "korin 0.1.0",
                "commit": "0" * 40, "sources": []}
        a = pl.source_bundle("trackers", self.inputs(), info)
        import os
        for p in self.inputs():
            os.utime(p, (1, 1))
        b = pl.source_bundle("trackers", list(reversed(self.inputs())), dict(reversed(list(info.items()))))
        self.assertEqual(a, b)
        self.assertEqual(a[4:8], b"\0\0\0\0")  # gzip MTIME 0
        got = self.members(a)
        self.assertEqual([m[0] for m in got], ["BUILD.json", "entries-trackers.txt", "g-list"])
        for name, mtime, uid, gid, uname, gname, mode, _ in got:
            self.assertEqual((mtime, uid, gid, uname, gname, mode), (0, 0, 0, "", "", 0o644), name)
        self.assertEqual(json.loads(got[0][7]), info)
        self.assertEqual(got[1][7], b"a.example\n")

    def test_bundle_needs_its_entries_text_and_unique_names(self):
        info = {"kind": "trackers"}
        with self.assertRaises(ValueError):
            pl.source_bundle("trackers", self.inputs()[:1], info)
        other = self.root / "sub"
        other.mkdir()
        (other / "g-list").write_bytes(b"x")
        with self.assertRaises(ValueError):
            pl.source_bundle("trackers", self.inputs() + [other / "g-list"], info)
        with self.assertRaises(ValueError):
            pl.source_bundle("trackers", self.inputs() + [self.root / "BUILD.json"], info)


class MakeSourcesTests(unittest.TestCase):
    """`publish_lists.py sources`, the build-job step that writes the source asset of each copyleft list."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.out, self.dl, self.own = self.root / "out", self.root / "dl", self.root / "own"
        for d in (self.out, self.dl, self.own):
            d.mkdir()

    def build(self, sources, lists):
        """sources: [(id, kind, license, text)]; lists: {kind: KFL bytes}. Writes sources.json, downloads, out/."""
        doc = {"version": 1, "sources": []}
        for sid, kind, lic, text in sources:
            doc["sources"].append({"id": sid, "kind": kind, "format": "domains", "license": lic, "name": sid,
                                   "url": "https://raw.githubusercontent.com/o/%s/main/x" % sid, "archive": None,
                                   "auth": None, "max_bytes": 1000, "legal": "docs/legal/fuentes-de-datos.md#x"})
            (self.dl / sid).write_text(text, encoding="utf-8")
        (self.root / "sources.json").write_text(json.dumps(doc), encoding="utf-8")
        entries = []
        for kind, data in lists.items():
            name = "%s-%s.kfl" % (kind, hashlib.sha256(data).hexdigest()[:16])
            (self.out / name).write_bytes(data)
            entries.append({"id": kind, "kind": kind, "file": name, "sha256": sha(data), "size": len(data),
                            "sources": [{"name": s[0], "url": "https://raw.githubusercontent.com/o/%s/main/x" % s[0],
                                         "license": s[2]} for s in sources if s[1] == kind]})
        (self.out / "manifest.json").write_text(json.dumps({"format": 1, "generated_at": "2026-12-04T10:00:00Z",
                                                            "lists": entries}), encoding="utf-8")
        return {e["kind"]: e["file"] for e in entries}

    def sources(self, korin="korin 0.1.0", commit="c" * 40):
        return run(["sources", "--dir", str(self.out), "--downloads", str(self.dl), "--sources",
                    str(self.root / "sources.json"), "--own", str(self.own), "--korin-version", korin,
                    "--commit", commit])

    def test_build_info_needs_a_korin_version_and_a_full_commit(self):
        trackers = compile_list(self.root, "domains", "g.example\n")
        self.build([("gpl-src", "trackers", "GPL-3.0-only", "g.example\n")], {"trackers": trackers})
        for korin, commit in (("", "c" * 40), (" ", "c" * 40), ("korin 0.1.0", ""), ("korin 0.1.0", "c" * 39),
                              ("korin 0.1.0", "C" * 40), ("korin 0.1.0", "c" * 41), ("korin\n0.1.0", "c" * 40)):
            with self.subTest(korin=korin, commit=commit):
                code, _, err = self.sources(korin, commit)
                self.assertEqual(code, 1, err)
                self.assertEqual(sorted(self.out.glob("source-*")), [])
        self.assertEqual(self.sources(commit="c" * 64)[0], 0)

    def test_copyleft_list_gets_source_bundle(self):
        trackers = compile_list(self.root, "domains", "g.example\nm.example\nown.example\n")
        (self.own / "trackers.txt").write_text("own.example\n", encoding="utf-8")
        files = self.build([("gpl-src", "trackers", "GPL-3.0-or-later", "g.example\n"),
                            ("mit-src", "trackers", "MIT", "m.example\n")], {"trackers": trackers})
        code, out, err = self.sources()
        self.assertEqual(code, 0, err)
        name = pl.source_asset_name(files["trackers"])
        self.assertRegex(name, pl.SOURCE_RE)
        self.assertEqual(sorted(p.name for p in self.out.iterdir()), sorted([files["trackers"], name,
                                                                            "manifest.json"]))
        self.assertIn(name, out)
        self.assertNotIn("g.example", out + err)  # counts only, never an entry
        import tarfile
        with tarfile.open(self.out / name, "r:gz") as tf:
            got = {m.name: tf.extractfile(m).read() for m in tf.getmembers()}
        self.assertEqual(set(got), {"BUILD.json", "entries-trackers.txt", "gpl-src"})
        self.assertEqual(got["entries-trackers.txt"], b"g.example\nm.example\nown.example\n")
        self.assertEqual(got["gpl-src"], b"g.example\n")
        build = json.loads(got["BUILD.json"])
        self.assertEqual(build["korin"], "korin 0.1.0")
        self.assertEqual(build["commit"], "c" * 40)
        self.assertEqual(build["licence"], "GPL-3.0-only")
        self.assertEqual(build["modification"],
                         pl.MODIFICATION_SENTENCES["GPL-3.0-only"].replace("AAAA-MM-DD", "2026-12-04"))
        rows = {s["id"]: s for s in build["sources"]}
        self.assertEqual(set(rows), {"gpl-src", "mit-src"})
        self.assertEqual(rows["gpl-src"]["sha256"], sha(b"g.example\n"))
        self.assertEqual(rows["gpl-src"]["size"], 10)
        self.assertTrue(rows["gpl-src"]["included"])
        self.assertFalse(rows["mit-src"]["included"])
        self.assertRegex(rows["mit-src"]["fetched_at"], r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")
        self.assertEqual(rows["mit-src"]["url"], "https://raw.githubusercontent.com/o/mit-src/main/x")

    def test_bundle_exists_only_for_copyleft_output_licence(self):
        phishing = compile_list(self.root, "domains", "p.example\n")
        self.build([("mit-src", "phishing", "MIT", "p.example\n")], {"phishing": phishing})
        code, out, err = self.sources()
        self.assertEqual(code, 0, err)
        self.assertEqual([p.name for p in self.out.iterdir() if not p.name.endswith((".kfl", ".json"))], [])

    def test_no_danger_kind_entries_text_is_a_release_asset(self):
        # Neither the sources step nor publish ever writes or uploads an entries text: it lives only inside the
        # source asset of a copyleft list, and a danger list is permissive in V1.
        phishing = compile_list(self.root, "domains", "p.example\n")
        trackers = compile_list(self.root, "domains", "g.example\n")
        self.build([("cert", "phishing", "LicenseRef-CERT-Polska-Warning-List", "p.example\n"),
                    ("gpl-src", "trackers", "GPL-3.0-only", "g.example\n")],
                   {"phishing": phishing, "trackers": trackers})
        self.assertEqual(self.sources()[0], 0)
        self.assertEqual([p.name for p in self.out.iterdir() if "entries" in p.name or "phishing" in p.name
                          and p.name.startswith("source-")], [])

    def test_source_bundle_leaves_out_a_source_the_list_was_built_without(self):
        # A held source is not in the manifest: its download is not redistributed, and none is needed.
        trackers = compile_list(self.root, "domains", "g.example\n")
        for download in (b"held.example\n", None):
            with self.subTest(download=download):
                files = self.build([("gpl-src", "trackers", "GPL-3.0-or-later", "g.example\n"),
                                    ("gpl-held", "trackers", "GPL-3.0-or-later", "held.example\n")],
                                   {"trackers": trackers})
                path = self.out / "manifest.json"
                doc = json.loads(path.read_bytes())
                doc["lists"][0]["sources"] = [s for s in doc["lists"][0]["sources"] if "gpl-held" not in s["url"]]
                self.assertEqual(len(doc["lists"][0]["sources"]), 1)
                path.write_text(json.dumps(doc), encoding="utf-8")
                if download is None:
                    (self.dl / "gpl-held").unlink()
                code, _, err = self.sources()
                self.assertEqual(code, 0, err)
                import tarfile
                with tarfile.open(self.out / pl.source_asset_name(files["trackers"]), "r:gz") as tf:
                    got = {m.name: tf.extractfile(m).read() for m in tf.getmembers()}
                self.assertEqual(set(got), {"BUILD.json", "entries-trackers.txt", "gpl-src"})
                self.assertEqual([s["id"] for s in json.loads(got["BUILD.json"])["sources"]], ["gpl-src"])

    def test_missing_entry_or_download_fails_and_writes_nothing(self):
        trackers = compile_list(self.root, "domains", "g.example\nlost.example\n")
        self.build([("gpl-src", "trackers", "GPL-3.0-only", "g.example\n")], {"trackers": trackers})
        code, _, err = self.sources()
        self.assertEqual(code, 1)
        self.assertNotIn("lost.example", err)
        self.assertEqual([p.name for p in self.out.iterdir() if p.name.startswith("source-")], [])
        (self.dl / "gpl-src").unlink()
        self.assertEqual(self.sources()[0], 1)


class PublishSourcesTests(unittest.TestCase):
    """publish: source assets and list-licences.json in the release."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.files = {"ads-aaaaaaaaaaaaaaaa.kfl": b"AAA", "malware-bbbbbbbbbbbbbbbb.kfl": b"MMM",
                      "trackers-cccccccccccccccc.kfl": b"TTT"}
        self.dir = make_dir(self.tmp.name, self.files)
        doc = json.loads((self.dir / "manifest.json").read_bytes())
        for lst in doc["lists"]:
            lst["sources"] = [GPL_SRC, MIT_SRC] if lst["kind"] == "trackers" else [MIT_SRC]
        (self.dir / "manifest.json").write_bytes(json.dumps(doc).encode())
        restamp(self.dir)
        up = json.loads(UPSTREAM_DOC)  # the malware list's source is dated (review of FP-2, r1-m3)
        up["upstream_changed_at"]["mit"], up["url"]["mit"] = "2026-12-18", MIT_SRC["url"]
        (self.dir / "upstream.json").write_text(json.dumps(up))
        self.bundle_name = "source-trackers-cccccccccccccccc.tar.gz"
        self.bundle = self.make_bundle("trackers")
        (self.dir / self.bundle_name).write_bytes(self.bundle)
        self.notice = Path(self.tmp.name) / "NOTICE"
        self.notice.write_bytes(NOTICE)

    def make_bundle(self, kind):
        entries = Path(self.tmp.name) / ("entries-%s.txt" % kind)
        entries.write_text("t.example\n", encoding="utf-8")
        return pl.source_bundle(kind, [entries], {"kind": kind})

    def go(self, api, *extra):
        return run(["--repo", "o/r", "--dir", str(self.dir), "--notice", str(self.notice), "--expect-live",
                    live_sha(api), *extra], api=api, environ={})

    def test_copyleft_list_gets_source_bundle(self):
        api = FakeApi(body="old")
        code, _, err = self.go(api)
        self.assertEqual(code, 0, err)
        self.assertEqual(api.store[self.bundle_name], self.bundle)
        ups = [n for op, n in api.ops() if op == "upload"]
        self.assertLess(ups.index(self.bundle_name), ups.index("manifest.json"))
        self.assertLess(ups.index("trackers-cccccccccccccccc.kfl"), ups.index(self.bundle_name))
        # A second run keeps it (hash checked).
        api.calls.clear()
        self.assertEqual(self.go(api)[0], 0)
        self.assertNotIn(("upload", self.bundle_name), api.ops())

    def test_copyleft_list_without_its_source_asset_publishes_nothing(self):
        (self.dir / self.bundle_name).unlink()
        for extra in ([], ["--dry-run"]):
            api = FakeApi(body="old")
            code, _, err = self.go(api, *extra)
            self.assertEqual(code, 1)
            self.assertIn("source asset", err)
            self.assertEqual(api.ops(), [])
        (self.dir / self.bundle_name).write_bytes(b"not a tar.gz")
        self.assertEqual(self.go(FakeApi(body="old"))[0], 1)
        (self.dir / self.bundle_name).write_bytes(self.make_bundle("ads"))  # the entries text of another kind
        self.assertEqual(self.go(FakeApi(body="old"))[0], 1)

    def test_bundle_exists_only_for_copyleft_output_licence(self):
        (self.dir / "source-ads-aaaaaaaaaaaaaaaa.tar.gz").write_bytes(self.make_bundle("ads"))
        api = FakeApi(body="old")
        code, _, err = self.go(api)
        self.assertEqual(code, 1)
        self.assertIn("source asset", err)
        self.assertEqual(api.ops(), [])

    def test_no_danger_kind_entries_text_is_a_release_asset(self):
        (self.dir / "entries-phishing.txt").write_text("p.example\n", encoding="utf-8")
        (self.dir / "entries-trackers.txt").write_text("t.example\n", encoding="utf-8")
        api = FakeApi(body="old")
        self.assertEqual(self.go(api)[0], 0)
        self.assertEqual([n for n in api.store if n.startswith("entries-") or n.endswith(".txt")
                          and n != pl.NOTICE_ASSET], [])

    def test_list_licences_asset_names_each_kind(self):
        api = FakeApi(body="old")
        self.assertEqual(self.go(api)[0], 0)
        doc = json.loads(api.store[pl.LIST_LICENCES])
        self.assertEqual(doc["format"], 1)
        self.assertEqual(doc["lists"], {
            "ads": {"file": "ads-aaaaaaaaaaaaaaaa.kfl", "license": "Apache-2.0", "source": None},
            "malware": {"file": "malware-bbbbbbbbbbbbbbbb.kfl", "license": "Apache-2.0", "source": None},
            "trackers": {"file": "trackers-cccccccccccccccc.kfl", "license": "GPL-3.0-only",
                         "source": {"name": self.bundle_name, "sha256": sha(self.bundle)}},
        })
        ups = [n for op, n in api.ops() if op == "upload"]
        self.assertGreater(ups.index(pl.LIST_LICENCES), ups.index("manifest.json"))
        # Unchanged bytes are kept; the release notes name the same licences.
        api.calls.clear()
        self.assertEqual(self.go(api)[0], 0)
        self.assertNotIn(("upload", pl.LIST_LICENCES), api.ops())
        self.assertIn("- trackers (trackers-cccccccccccccccc.kfl): GPL-3.0-only; source attached as %s"
                      % self.bundle_name, api.body)

    def test_notes_and_list_licences_follow_the_manifest(self):
        api = FakeApi(body="old")
        self.assertEqual(self.go(api)[0], 0)
        ops = api.ops()
        manifest_at = ops.index(("upload", "manifest.json"))
        self.assertGreater(ops.index(("upload", pl.LIST_LICENCES)), manifest_at)
        self.assertGreater(ops.index(("update_release", 5)), manifest_at)
        # An interruption before the manifest leaves the old notes and the old list-licences.json in place.
        api = FakeApi({pl.LIST_LICENCES: b"old licences"}, body="old", fail_upload="manifest.json")
        self.assertEqual(self.go(api)[0], 1)
        self.assertEqual(api.store[pl.LIST_LICENCES], b"old licences")
        self.assertEqual(api.body, "old")

    def test_published_source_bundle_with_the_same_contents_is_kept(self):
        entries = Path(self.tmp.name) / "entries-trackers.txt"
        entries.write_text("t.example\n", encoding="utf-8")
        older = pl.source_bundle("trackers", [entries], {"kind": "trackers", "generated_at": "2026-12-01T00:00:00Z"})
        self.assertNotEqual(older, self.bundle)
        api = FakeApi({self.bundle_name: older}, body="old")
        code, out, err = self.go(api)
        self.assertEqual(code, 0, err)
        self.assertNotIn(("upload", self.bundle_name), api.ops())
        self.assertNotIn(("delete", self.bundle_name), api.ops())
        self.assertEqual(api.store[self.bundle_name], older)
        doc = json.loads(api.store[pl.LIST_LICENCES])
        self.assertEqual(doc["lists"]["trackers"]["source"]["sha256"], sha(older))
        self.assertIn("keep %s" % self.bundle_name, out)
        # Different contents (another entries text) are replaced.
        entries.write_text("other.example\n", encoding="utf-8")
        other = pl.source_bundle("trackers", [entries], {"kind": "trackers"})
        api = FakeApi({self.bundle_name: other}, body="old")
        self.assertEqual(self.go(api)[0], 0)
        self.assertEqual(api.store[self.bundle_name], self.bundle)
        self.assertEqual(json.loads(api.store[pl.LIST_LICENCES])["lists"]["trackers"]["source"]["sha256"],
                         sha(self.bundle))

    def test_stale_source_assets_are_removed(self):
        prev_files = {"ads-aaaaaaaaaaaaaaaa.kfl": b"AAA", "trackers-dddddddddddddddd.kfl": b"OLD"}
        prev = Path(self.tmp.name) / "prev.json"
        prev.write_bytes(manifest_for(prev_files))
        old = {"trackers-eeeeeeeeeeeeeeee.kfl": b"OLDER", "source-trackers-eeeeeeeeeeeeeeee.tar.gz": b"x",
               "trackers-dddddddddddddddd.kfl": b"OLD", "source-trackers-dddddddddddddddd.tar.gz": b"y",
               "source-other-ffffffffffffffff.tar.gz": b"z"}
        api = FakeApi(old, body="old")
        self.assertEqual(self.go(api, "--previous-manifest", str(prev))[0], 0)
        deleted = [n for op, n in api.ops() if op == "delete"]
        self.assertIn("source-trackers-eeeeeeeeeeeeeeee.tar.gz", deleted)
        self.assertIn("source-other-ffffffffffffffff.tar.gz", deleted)
        self.assertIn("trackers-eeeeeeeeeeeeeeee.kfl", deleted)
        self.assertNotIn("source-trackers-dddddddddddddddd.tar.gz", deleted)  # its list is the previous one
        self.assertIn(self.bundle_name, api.store)
        # The source of a list that a published APK carries stays; and if that cannot be read, all of them.
        for known, gone in (({"source-trackers-eeeeeeeeeeeeeeee.tar.gz"}, ["source-other-ffffffffffffffff.tar.gz"]), (None, [])):
            api = FakeApi(old, body="old")
            api.apk_sources = known
            code, out, _ = self.go(api, "--previous-manifest", str(prev))
            self.assertEqual(code, 0)
            self.assertEqual([n for op, n in api.ops() if op == "delete" and n in old and n.startswith("source-")], gone)
            self.assertNotIn("trackers-eeeeeeeeeeeeeeee.kfl", api.store)
            self.assertEqual("old source assets kept" in out, known is None)
        # Without a verified previous manifest nothing old is deleted, source assets included.
        api = FakeApi(old, body="old")
        self.assertEqual(self.go(api)[0], 0)
        self.assertEqual([n for op, n in api.ops() if op == "delete" and n in old], [])
        self.assertEqual(pl.stale_sources(["source-ads-1111111111111111.tar.gz", "x"], {"ads-1111111111111111.kfl"},
                                          set()), [])


class ReleaseStateTests(unittest.TestCase):
    """Classification lists.yml uses to choose --previous (final review I2)."""

    def test_states(self):
        st = pl.release_state
        self.assertEqual(st([]), "first")
        self.assertEqual(st(["NOTICE.txt", "notes.txt"]), "first")
        self.assertEqual(st(["manifest.json", "manifest.sig", "ads-aaaaaaaaaaaaaaaa.kfl"]), "complete")
        self.assertEqual(st(["manifest.json", "manifest.sig"]), "complete")
        self.assertEqual(st(["manifest.json", "ads-aaaaaaaaaaaaaaaa.kfl"]), "incomplete")
        self.assertEqual(st(["manifest.sig", "ads-aaaaaaaaaaaaaaaa.kfl"]), "incomplete")
        self.assertEqual(st(["manifest.sig"]), "incomplete")
        self.assertEqual(st(["phishing-3333333333333333.kfl", "NOTICE.txt"]), "incomplete")


class CautionKindsTests(unittest.TestCase):
    """Plan 5c Task 11: the three caution kinds of the link checker are list files the publisher handles (and step 4
    may delete), with korin's extensions: .kfl for shorteners and hosting, .kps for psl."""

    def test_file_re_accepts_caution_kinds(self):
        for name in ("shorteners-0123456789abcdef.kfl", "hosting-0123456789abcdef.kfl", "psl-0123456789abcdef.kps",
                     "ads-0123456789abcdef.kfl", "hashes-0123456789abcdef.khs"):
            self.assertTrue(pl.FILE_RE.match(name), name)
        for name in ("future-0123456789abcdef.kfl", "psl-0123456789abcdef.dat", "shorteners-0123456789ABCDEF.kfl",
                     "hosting-0123456789abcde.kfl", "psl-0123456789abcdef.kps.tmp", "x/psl-0123456789abcdef.kps",
                     "source-psl-0123456789abcdef.tar.gz"):
            self.assertFalse(pl.FILE_RE.match(name), name)

    def test_publish_dir_with_caution_kinds_is_valid(self):
        with tempfile.TemporaryDirectory() as tmp:
            files = {"ads-aaaaaaaaaaaaaaaa.kfl": b"AAA", "shorteners-bbbbbbbbbbbbbbbb.kfl": b"BB",
                     "hosting-cccccccccccccccc.kfl": b"C"}
            d = make_dir(tmp, files)
            manifest, _, loaded, _ = pl.load_local(d)
            self.assertEqual(sorted(loaded), sorted(files))
            self.assertEqual(pl._manifest_files(json.loads(manifest)), set(files))
            self.assertEqual(pl.release_state(["shorteners-bbbbbbbbbbbbbbbb.kfl"]), "incomplete")


class Server:
    """Minimal GitHub stand-in. Records (method, path, content-type); reflects auth in errors."""

    def __init__(self, mode="ok"):
        self.log, self.mode, self.uploaded, outer = [], mode, [], self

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
                    elif self.command == "GET" and path.endswith("/assets"):
                        # The uploads so far (the end check lists the release again).
                        self.send_response(200)
                        body = json.dumps([{"id": i, "name": n, "state": "uploaded", "size": 0}
                                           for i, n in enumerate(outer.uploaded)]).encode()
                    elif self.command == "GET":
                        self.send_response(200)
                        body = b"[]"
                    else:
                        if "?name=" in self.path:
                            outer.uploaded.append(urllib.parse.unquote(self.path.split("?name=")[1]))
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


class Whole(unittest.TestCase):
    """published_defects(): what a publication of today lacks, whatever the point where its publish was cut."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.n = 0
        (self.root / "NOTICE").write_bytes(NOTICE)
        self.old, self.new = self.build("a.example\n", 2), self.build("a.example\nb.example\n", 3)

    def folder(self):
        self.n += 1
        d = self.root / str(self.n)
        d.mkdir()
        return d

    def build(self, trackers, day):
        """A whole build with a copyleft list and its source."""
        d = self.folder()
        kfl = compile_list(d, "domains", trackers)
        for p in d.iterdir():
            p.unlink()
        name = "trackers-%s.kfl" % sha(kfl)[:16]
        make_dir(d, {name: kfl, "malware-bbbbbbbbbbbbbbbb.khs": b"BBBB"})
        doc = json.loads((d / "manifest.json").read_bytes())
        doc["generated_at"] = "2026-12-%02dT04:00:00Z" % day
        for item in doc["lists"]:
            if item["kind"] == "trackers":
                item["sources"] = [{"name": "g", "url": "https://listas.example/g", "license": "GPL-3.0-only"}]
        (d / "manifest.json").write_text(json.dumps(doc))
        report = re.sub(r"(?m)^(source \S+ entries=)\d+", r"\g<1>%d" % (100 + day), REPORT)
        self.assertNotEqual(report, REPORT)
        (d / "build.out").write_text(pp.stamp(report, (d / "manifest.json").read_bytes()))
        text = self.root / "entries-trackers.txt"
        text.write_text(pl.entries_text(kfl, [trackers]))
        (d / pl.source_asset_name(name)).write_bytes(pl.source_bundle("trackers", [text], {"kind": "trackers", "day": day}))
        return d

    def publish(self, api, d, previous=None):
        extra = ["--previous-manifest", str(previous / "manifest.json")] if previous else []
        return run(["--repo", "o/r", "--dir", str(d), "--notice", str(self.root / "NOTICE"), "--expect-live", live_sha(api), *extra],
                   api=api, environ={})

    def defects(self, api):
        d = self.folder()
        for name, data in api.store.items():
            (d / name).write_bytes(data)
        return pl.published_defects(d, api.body, "o/r", self.root / "NOTICE")

    def test_whole_and_then_cut_at_each_step(self):
        first = FakeApi(release=False)
        self.assertEqual(self.publish(first, self.old)[0], 0)
        self.assertEqual(self.defects(first), [])
        steps = ["build.out", "manifest.sig", "manifest.json", "list-licences.json", "source-counts.json"]
        for cut in steps + ["notes"]:
            with self.subTest(cut):
                api = FakeApi(first.store, body=first.body, fail_upload=cut)
                if cut == "notes":
                    api.update_release_body = mock.Mock(side_effect=pl.ApiError("boom"))
                self.assertEqual(self.publish(api, self.new, self.old)[0], 1, "the run that is cut is red")
                self.assertNotEqual(self.defects(api), [])
                if cut in steps[3:] + ["notes"]:  # the manifest was there already: the second run finishes it
                    again = FakeApi(api.store, body=api.body)
                    self.assertEqual(self.publish(again, self.new, self.old)[0], 0)
                    self.assertEqual(self.defects(again), [])

    def test_each_file_has_to_be_the_one_of_the_manifest(self):
        good = FakeApi(release=False)
        self.publish(good, self.new)
        source = next(n for n in good.store if n.startswith("source-t"))
        other = next(p for p in self.old.iterdir() if p.name.startswith("source-t")).read_bytes()
        names = [n for n in good.store]
        self.assertEqual(len(names), 9)
        for name in names:
            for data in (None, b"", b"{}", other):
                with self.subTest(name=name, data=data and data[:4]):
                    api = FakeApi({**{n: d for n, d in good.store.items() if n != name}, **({} if data is None else {name: data})},
                                  body=good.body)
                    bad = self.defects(api)
                    self.assertTrue(bad)
                    self.assertNotIn("example", " ".join(bad))
        self.assertTrue(source in names)
        for body in (None, "", good.body + "x"):
            self.assertEqual(self.defects(FakeApi(good.store, body=body if body is not None else 7)), ["the notes"])
        # GitHub may give the same text with other ends of line.
        self.assertEqual(self.defects(FakeApi(good.store, body=good.body.replace("\n", "\r\n"))), [])

    def test_the_licences_and_counts_of_the_day_before(self):
        # Well formed, and of another publication: each one is seen on its own.
        before, api = FakeApi(release=False), FakeApi(release=False)
        self.publish(before, self.old)
        self.publish(api, self.new)
        for name in ("list-licences.json", "source-counts.json"):
            self.assertNotEqual(before.store[name], api.store[name])
            self.assertEqual(self.defects(FakeApi({**api.store, name: before.store[name]}, body=api.body)), [name])

    def test_a_notice_of_another_day(self):
        api = FakeApi(release=False)
        self.publish(api, self.new)
        (self.root / "NOTICE").write_bytes(NOTICE + b"more")
        self.assertEqual(self.defects(api), ["NOTICE.txt"])


class HttpTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        # A phishing list from CERT Polska alone and no malware list, as published since FP-R: the notes carry the
        # malware withdrawal note.
        self.dir = make_dir(self.tmp.name, {"phishing-aaaaaaaaaaaaaaaa.kfl": b"AAA"})
        doc = json.loads((self.dir / "manifest.json").read_bytes())
        doc["lists"][0]["sources"] = [CERT]
        (self.dir / "manifest.json").write_bytes(json.dumps(doc).encode())
        restamp(self.dir)

    def serve(self, mode):
        s = Server(mode)
        self.addCleanup(s.close)
        return s

    def go(self, s, *extra):
        return run(["--repo", "o/r", "--dir", str(self.dir), "--expect-live", "none", *extra],
                   environ={"GITHUB_TOKEN": TOKEN},
                   sleep=lambda s: None, api_base=s.base, upload_base=s.base)

    def test_end_to_end_success_never_prints_token(self):
        s = self.serve("ok")
        code, out, err = self.go(s)
        self.assertEqual(code, 0, err)
        self.assertNotIn(TOKEN, out + err)
        uploads = [e for e in s.log if e[1].startswith("/repos/o/r/releases/7/assets?name=")]
        self.assertEqual([e[1].split("=")[1] for e in uploads],
                         ["phishing-aaaaaaaaaaaaaaaa.kfl", "NOTICE.txt", "build.out", "manifest.sig",
                          "manifest.json", "list-licences.json", "source-counts.json"])
        self.assertTrue(all(e[2] == "application/octet-stream" for e in uploads))
        self.assertTrue(all(e[3] == "Bearer " + TOKEN for e in s.log))

    def test_the_sources_of_the_releases_with_an_apk(self):
        name = "source-trackers-%016x.tar.gz"
        asset = lambda n: {"name": n, "state": "uploaded"}  # noqa: E731
        apk = lambda i: {"tag_name": "v%d" % i, "assets": [asset("EgtKorin.apk"), asset("x"), asset(name % i)]}  # noqa: E731
        pages = [[apk(i) for i in range(100)], [apk(100), {"tag_name": "x", "assets": [asset(name % 101)]}]]
        api, asked = pl.GitHubApi("o/r", TOKEN, sleep=lambda s: None), []

        def request(method, url, **_):
            asked.append(url)
            return 200, json.dumps(pages[int(url.rsplit("=", 1)[1]) - 1]).encode()
        with mock.patch.object(api, "_request", request):
            self.assertEqual(api.sources_of_apks(), {name % i for i in range(101)})
            self.assertEqual(len(asked), 2)
            for bad in ({}, [3], [{"assets": None}], [{"assets": [3]}], [apk(1)] * 100):
                pages[:] = [bad] * pl.MAX_RELEASE_PAGES
                with self.assertRaises(pl.ApiError):
                    api.sources_of_apks()
            self.assertLessEqual(len(asked), 7 + pl.MAX_RELEASE_PAGES)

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

    def test_upload_retries_5xx_then_succeeds(self):
        sleeps, seen = [], []

        class H(BaseHTTPRequestHandler):
            def do_POST(self):
                n = int(self.headers["Content-Length"])
                seen.append((self.path, self.rfile.read(n), self.headers["Content-Type"]))
                self.send_response(502 if len(seen) < 3 else 201)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, *a):
                pass

        srv = HTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        api = pl.GitHubApi("o/r", TOKEN, sleep=sleeps.append, upload_base="http://127.0.0.1:%d" % srv.server_port)
        api.upload_asset(9, "ads-aaaaaaaaaaaaaaaa.kfl", b"DATA")
        self.assertEqual(len(seen), 3)
        self.assertEqual(sleeps, [1, 2])
        self.assertTrue(all(x == ("/repos/o/r/releases/9/assets?name=ads-aaaaaaaaaaaaaaaa.kfl", b"DATA",
                                  "application/octet-stream") for x in seen))

    def test_list_assets_paginates_beyond_100(self):
        pages = []

        class H(BaseHTTPRequestHandler):
            def do_GET(self):
                page = int(self.path.rsplit("&page=", 1)[1])
                pages.append(page)
                n = {1: 100, 2: 100, 3: 7}[page]
                body = json.dumps([{"id": page * 1000 + i, "name": "x"} for i in range(n)]).encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *a):
                pass

        srv = HTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        api = pl.GitHubApi("o/r", TOKEN, api_base="http://127.0.0.1:%d" % srv.server_port)
        self.assertEqual(len(api.list_assets(3)), 207)
        self.assertEqual(pages, [1, 2, 3])

    def test_redirect_to_other_host_drops_authorization(self):
        h = pl._Redirects()
        req = urllib.request.Request("https://api.github.com/x", headers={"Authorization": "Bearer t"})
        new = h.redirect_request(req, None, 302, "Found", {}, "https://objects.example/y")
        self.assertIsNone(new.get_header("Authorization"))



class ErrorBodiesClosed(unittest.TestCase):
    """An HTTP error response is closed where it is caught, on a 404, another 4xx and every retried 5xx: left to
    the collector, Python warns about it on stderr, with its status in the text."""

    def request_with(self, code, method="GET"):
        bodies, errors = [], []

        class Opener:
            def open(self, req, timeout=None):
                bodies.append(io.BytesIO(b"error page"))
                # Held here, so the collector cannot close the body for the code under test.
                errors.append(urllib.error.HTTPError(req.full_url, code, "x", {}, bodies[-1]))
                raise errors[-1]

        api = pl.GitHubApi("o/r", "t", sleep=lambda s: None, api_base="https://api.example",
                           upload_base="https://uploads.example")
        api._opener = Opener()
        try:
            api._request(method, "https://api.example/repos/o/r/x")
        except pl.ApiError:
            pass
        return bodies

    def test_get_404_closes_the_body(self):
        bodies = self.request_with(404)
        self.assertEqual(len(bodies), 1)
        self.assertTrue(bodies[0].closed)

    def test_other_4xx_closes_the_body(self):
        bodies = self.request_with(403, "POST")
        self.assertEqual(len(bodies), 1)
        self.assertTrue(bodies[0].closed)

    def test_every_retried_5xx_body_is_closed(self):
        bodies = self.request_with(503)
        self.assertEqual(len(bodies), pl.ATTEMPTS)
        self.assertTrue(all(b.closed for b in bodies))


if __name__ == "__main__":
    unittest.main()
