#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Egt17baa. Additional terms (GNU GPL v3, section 7): see NOTICE.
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
DICTAMEN = ROOT / "docs" / "legal" / "dictamenes" / "2026-12-20-c02-ronda3.md"
CERT = {"name": "CERT Polska Warning List (NASK-PIB)", "url": "https://hole.cert.pl/domains/v2/domains.txt",
        "license": "LicenseRef-CERT-Polska-Warning-List"}
ET_OPEN = {"name": "Emerging Threats Open (phishing rules, ET-authored subset)",
           "url": "https://rules.emergingthreats.net/open/suricata-5.0/rules/emerging-phishing.rules",
           "license": "BSD-3-Clause"}


def lawyer_withdrawal_note():
    """The block quote of §6.4 of the lawyer's opinion of 2026-12-20 (the two paragraphs, ES and EN), each paragraph
    on one line: the text MALWARE_WITHDRAWAL_NOTE must be, character for character."""
    section = DICTAMEN.read_text(encoding="utf-8").split("\n### 6.4 ", 1)[1].split("\n### ", 1)[0]
    paragraphs, cur = [], []
    for line in section.splitlines():
        if line == ">":
            paragraphs.append(" ".join(cur))
            cur = []
        elif line.startswith("> "):
            cur.append(line[2:])
    paragraphs.append(" ".join(cur))
    return "\n\n".join(paragraphs)


def echap_sources():
    """The Echap entries of data/sources.json, found by URL prefix (never by name)."""
    doc = json.loads((Path(__file__).resolve().parent.parent / "data" / "sources.json").read_text(encoding="utf-8"))
    return [s for s in doc["sources"] if s["url"].startswith(ECHAP_PREFIX)]


REPORT = "source a entries=3 skipped=0\n"


def make_dir(root, files, sig=b"s" * 64):
    d = Path(root)
    for n, data in files.items():
        (d / n).write_bytes(data)
    (d / "manifest.json").write_bytes(manifest_for(files))
    (d / "manifest.sig").write_bytes(sig)
    (d / "build.out").write_text(pp.stamp(REPORT, manifest_for(files)), encoding="utf-8")
    return d


def restamp(d):
    """Re-write build.out after a test changed manifest.json."""
    (d / "build.out").write_text(pp.stamp(REPORT, (d / "manifest.json").read_bytes()), encoding="utf-8")


class FakeApi:
    """Records every call. Assets are dicts; duplicates and non-"uploaded" states can be seeded."""

    def __init__(self, store=None, release=True, fail_upload=None, extra=(), states=None, fail_after=None,
                 body=None):
        self.calls = []
        self.release = release
        self.body = pl.release_body("o/r") if body is None else body
        self.fail_upload = fail_upload
        self.fail_after = fail_after  # upload this name fails with 5xx-style ApiError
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
            ("upload", "build.out"), ("upload", "manifest.sig"), ("upload", "manifest.json")])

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
        # decisions-7 §20: without a previous manifest korin verified in this run, step 4 deletes nothing.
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

    # decisions-7 §21: the release's live manifest.json must be the one this run's build saw (or this run's own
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
        # publishes; with no verified previous, step 4 deletes nothing (§20.1.2).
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
        self.assertEqual(api.ops()[-1], ("upload", "manifest.json"))

    def test_upload_422_without_matching_asset_fails(self):
        class A(FakeApi):
            def upload_asset(self, rid, name, data):
                raise pl.ApiError("POST: HTTP status 422", 422)

        self.assertEqual(self.go(A())[0], 1)

    def test_duplicate_manifest_assets_are_all_deleted(self):
        # Duplicates of the live manifest with the same bytes (§21: two different live manifests are no single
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
        self.assertEqual(api.body, pl.release_body("o/r", frozenset({"CC-BY-4.0"})))
        self.assertIn(pl.CC_BY_SENTENCE, api.body)

    def test_stale_release_body_is_updated(self):
        api = FakeApi(body="Signed EgtKorin lists (automatic). Not an app release.")
        self.assertEqual(self.go(api)[0], 0)
        self.assertEqual(api.ops()[0], ("update_release", 5))
        self.assertEqual(api.body, pl.release_body("o/r"))
        api = FakeApi(body="old")
        code, out, _ = self.go(api, "--dry-run")
        self.assertEqual(api.ops(), [])
        self.assertIn("would update release notes", out)

    def echap_manifest_dir(self):
        """A local dir whose manifest names the real Echap entries of data/sources.json (name, url, license)."""
        files = {"hashes-aaaaaaaaaaaaaaaa.khs": b"HHH", "malware-bbbbbbbbbbbbbbbb.kfl": b"MMM"}
        d = Path(tempfile.mkdtemp(dir=self.tmp.name))
        make_dir(d, files)
        doc = json.loads((d / "manifest.json").read_bytes())
        for lst in doc["lists"]:
            lst["sources"] = [{k: s[k] for k in ("name", "url", "license")} for s in echap_sources()
                              if (s["kind"] == "hashes") == (lst["kind"] == "hashes")]
        (d / "manifest.json").write_bytes(json.dumps(doc).encode())
        restamp(d)
        return d

    def test_publish_updates_release_notes_when_cc_by_source_appears(self):
        # Task 7c: lists-current already exists with today's notes; the first build with Echap updates them.
        d = self.echap_manifest_dir()
        argv = ["--repo", "o/r", "--dir", str(d), "--notice", str(self.notice), "--expect-live", "none"]
        api = FakeApi(body=pl.release_body("o/r"))
        code, out, _ = run(argv + ["--dry-run"], api=api, environ={})
        self.assertEqual(code, 0)
        self.assertIn("would update release notes", out)
        self.assertEqual(api.ops(), [])
        code, out, _ = run(argv, api=api, environ={})
        self.assertEqual(code, 0)
        self.assertIn("update release notes", out)
        self.assertEqual(api.ops()[0], ("update_release", 5))
        self.assertEqual(api.body, pl.release_body("o/r") + "\n\n" + pl.CC_BY_SENTENCE)

    def test_echap_licence_is_the_exact_cc_by_key(self):
        # The CC-BY sentence keys on the exact string: another spelling would drop the attribution silently.
        echap = echap_sources()
        self.assertEqual(len(echap), 1)  # FP-R: the hashes source alone
        for s in echap:
            self.assertEqual(s["license"], pl.CC_BY_LICENCE, s["id"])
        manifest = {"lists": [{"sources": [{k: s[k] for k in ("name", "url", "license")}]} for s in echap]}
        self.assertIn(pl.CC_BY_LICENCE, pl.manifest_licences(manifest))
        self.assertIn(pl.CC_BY_SENTENCE, pl.release_body("o/r", pl.manifest_licences(manifest)))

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

    def test_bad_repo_rejected(self):
        code, _, err = run(["--repo", "nope", "--dir", str(self.dir)], api=FakeApi(), environ={})
        self.assertEqual(code, 1)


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
        # The opinion is the byte-for-byte copy of Plan 5c Task 1 Step 0 (its SHA-256), so the text compared with is
        # the lawyer's own.
        self.assertEqual(hashlib.sha256(DICTAMEN.read_bytes()).hexdigest(),
                         "5f4b9a6e15d26468ca417b798d76898997fd38846be646cda2ef8d758515a710")
        self.assertEqual(pl.MALWARE_WITHDRAWAL_NOTE, lawyer_withdrawal_note())
        es, en = pl.MALWARE_WITHDRAWAL_NOTE.split("\n\n")
        self.assertTrue(es.startswith("**Retirada de la lista `malware` (2026-12-20).** Esta publicación ya no "
                                      "incluye"))
        self.assertTrue(es.endswith("la app indica que no tiene lista de dominios de malware."))
        self.assertTrue(en.startswith("**Withdrawal of the `malware` list (2026-12-20).** This publication no longer"))
        self.assertTrue(en.endswith("the app shows that it has no malware domain list."))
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
        self.assertEqual(body, pl.release_body("o/r", frozenset({"CC-BY-4.0", CERT["license"]})) + "\n\n"
                         + pl.MALWARE_WITHDRAWAL_NOTE)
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
            self.assertNotIn("Retirada", body)
            self.assertEqual(body, pl.release_body("o/r", pl.manifest_licences(m)))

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
        self.assertEqual(api.body, pl.release_body("o/r") + "\n\n" + pl.MALWARE_WITHDRAWAL_NOTE)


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
                         ["phishing-aaaaaaaaaaaaaaaa.kfl", "NOTICE.txt", "build.out", "manifest.sig", "manifest.json"])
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


if __name__ == "__main__":
    unittest.main()
